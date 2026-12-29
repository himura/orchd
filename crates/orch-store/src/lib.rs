//! イベントの記録。監査ログを兼ねるので、追記しかできない。

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};

/// 適用済みの数を `user_version` に記録する。追加だけして、既存の要素は書き換えない。
const MIGRATIONS: [&str; 1] = ["
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    agent_id TEXT,
    session_id TEXT,
    detail TEXT NOT NULL
) STRICT;
CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("event database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("event detail is not valid JSON: {0}")]
    Detail(#[from] serde_json::Error),
    #[error("event database was created by a newer orchd (schema {0})")]
    TooNew(i64),
}

/// 記録するイベント。
#[derive(Debug, Clone)]
pub struct NewEvent<'a> {
    pub kind: &'a str,
    pub agent_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub detail: serde_json::Value,
}

/// 記録されたイベント。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    /// UNIX 時間（ミリ秒）。
    pub at_ms: i64,
    pub kind: String,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub detail: serde_json::Value,
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let applied: i64 = sqlx::query("PRAGMA user_version")
            .fetch_one(&pool)
            .await?
            .try_get(0)?;
        let pending = usize::try_from(applied)
            .ok()
            .and_then(|applied| MIGRATIONS.get(applied..))
            .ok_or(StoreError::TooNew(applied))?;
        for (version, migration) in (applied + 1..).zip(pending) {
            let mut transaction = pool.begin().await?;
            sqlx::raw_sql(*migration).execute(&mut *transaction).await?;
            // PRAGMA には値をバインドできない。`version` は整数なので、そのまま埋め込める。
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "PRAGMA user_version = {version}"
            )))
            .execute(&mut *transaction)
            .await?;
            transaction.commit().await?;
        }
        Ok(Self { pool })
    }

    pub async fn append(&self, event: NewEvent<'_>) -> Result<i64, StoreError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let result = sqlx::query(
            "INSERT INTO events (at_ms, kind, agent_id, session_id, detail) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(i64::try_from(now.as_millis()).unwrap_or(i64::MAX))
        .bind(event.kind)
        .bind(event.agent_id)
        .bind(event.session_id)
        .bind(event.detail.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.last_insert_rowid())
    }

    /// 新しいほうから `limit` 件を選び、古い順に返す。
    pub async fn recent(
        &self,
        agent_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<Event>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM events WHERE ?1 IS NULL OR agent_id = ?1 ORDER BY id DESC LIMIT ?2",
        )
        .bind(agent_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().rev().map(read_event).collect()
    }
}

fn read_event(row: &SqliteRow) -> Result<Event, StoreError> {
    Ok(Event {
        id: row.try_get("id")?,
        at_ms: row.try_get("at_ms")?,
        kind: row.try_get("kind")?,
        agent_id: row.try_get("agent_id")?,
        session_id: row.try_get("session_id")?,
        detail: serde_json::from_str(row.try_get("detail")?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event<'a>(kind: &'a str, agent_id: Option<&'a str>) -> NewEvent<'a> {
        NewEvent {
            kind,
            agent_id,
            session_id: None,
            detail: json!({ "n": 1 }),
        }
    }

    #[tokio::test]
    async fn events_survive_reopening_and_are_listed_oldest_first() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.db");
        let store = Store::open(&path).await.unwrap();
        for (kind, agent) in [
            ("a", Some("x")),
            ("b", Some("y")),
            ("c", Some("x")),
            ("d", None),
        ] {
            store.append(event(kind, agent)).await.unwrap();
        }
        drop(store);

        let store = Store::open(&path).await.unwrap();
        let kinds = |events: Vec<Event>| events.into_iter().map(|e| e.kind).collect::<Vec<_>>();
        assert_eq!(
            kinds(store.recent(None, 10).await.unwrap()),
            ["a", "b", "c", "d"]
        );
        assert_eq!(kinds(store.recent(None, 2).await.unwrap()), ["c", "d"]);
        let of_x = store.recent(Some("x"), 10).await.unwrap();
        assert_eq!(of_x[0].detail, json!({ "n": 1 }));
        assert_eq!(kinds(of_x), ["a", "c"]);
    }

    #[tokio::test]
    async fn events_cannot_be_changed_or_deleted() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(&directory.path().join("events.db"))
            .await
            .unwrap();
        store.append(event("a", None)).await.unwrap();
        for statement in ["UPDATE events SET kind = 'b'", "DELETE FROM events"] {
            let error = sqlx::raw_sql(statement)
                .execute(&store.pool)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("append-only"), "{error}");
        }
        assert_eq!(store.recent(None, 10).await.unwrap()[0].kind, "a");
    }

    #[tokio::test]
    async fn a_newer_schema_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.db");
        let store = Store::open(&path).await.unwrap();
        sqlx::raw_sql("PRAGMA user_version = 99")
            .execute(&store.pool)
            .await
            .unwrap();
        drop(store);
        assert!(matches!(
            Store::open(&path).await,
            Err(StoreError::TooNew(99))
        ));
    }
}
