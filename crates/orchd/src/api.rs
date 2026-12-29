use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, ensure};
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Path as UrlPath, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::serve::IncomingStream;
use axum::{Json, Router};
use orch_store::{Event, Store};
use serde::Deserialize;
use serde_json::json;
use tokio::net::UnixListener;

use crate::manager::{AgentStatus, Manager, ManagerError};

const MAX_EVENTS: u32 = 1000;

/// 管理用 API のソケットと、それを使えるユーザー。
pub struct AdminListener {
    listener: UnixListener,
    owner: u32,
}

pub fn bind(path: &Path) -> anyhow::Result<AdminListener> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory).context("failed to create the socket directory")?;
    }
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            metadata.file_type().is_socket(),
            "{} exists and is not a socket",
            path.display()
        );
        fs::remove_file(path).context("failed to remove the old socket")?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("failed to bind {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let owner = fs::metadata(path)?.uid();
    Ok(AdminListener { listener, owner })
}

#[derive(Clone)]
struct Api {
    manager: Arc<Manager>,
    store: Store,
}

/// 接続元のプロセスの UID（`SO_PEERCRED`）。取れなければ `None`。
#[derive(Debug, Clone, Copy)]
struct PeerUid(Option<u32>);

impl Connected<IncomingStream<'_, UnixListener>> for PeerUid {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        Self(stream.io().peer_cred().ok().map(|cred| cred.uid()))
    }
}

pub async fn serve(
    listener: AdminListener,
    manager: Arc<Manager>,
    store: Store,
) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/v1/agents", get(list_agents))
        .route("/v1/agents/{id}/start", post(start_agent))
        .route("/v1/agents/{id}/stop", post(stop_agent))
        .route("/v1/events", get(list_events))
        .with_state(Api { manager, store })
        .layer(middleware::from_fn_with_state(
            listener.owner,
            require_owner,
        ));
    axum::serve(
        listener.listener,
        app.into_make_service_with_connect_info::<PeerUid>(),
    )
    .await
    .context("the admin API stopped")
}

async fn require_owner(
    State(owner): State<u32>,
    ConnectInfo(PeerUid(uid)): ConnectInfo<PeerUid>,
    request: Request,
    next: Next,
) -> Response {
    if uid == Some(owner) {
        next.run(request).await
    } else {
        error(
            StatusCode::FORBIDDEN,
            "orchd を動かしているユーザーだけが操作できます",
        )
    }
}

async fn list_agents(State(api): State<Api>) -> Json<Vec<AgentStatus>> {
    Json(api.manager.list())
}

async fn start_agent(
    State(api): State<Api>,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<AgentStatus>, ManagerError> {
    api.manager.start(&id).await.map(Json)
}

#[derive(Deserialize)]
struct StopOptions {
    #[serde(default)]
    delete_workspace: bool,
}

async fn stop_agent(
    State(api): State<Api>,
    UrlPath(id): UrlPath<String>,
    Query(options): Query<StopOptions>,
) -> Result<Json<serde_json::Value>, ManagerError> {
    api.manager.stop(&id, options.delete_workspace).await?;
    Ok(Json(json!({ "id": id, "state": "stopped" })))
}

#[derive(Deserialize)]
struct EventFilter {
    agent: Option<String>,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    50
}

async fn list_events(
    State(api): State<Api>,
    Query(filter): Query<EventFilter>,
) -> Result<Json<Vec<Event>>, ManagerError> {
    let events = api
        .store
        .recent(filter.agent.as_deref(), filter.limit.min(MAX_EVENTS))
        .await
        .map_err(anyhow::Error::from)?;
    Ok(Json(events))
}

impl IntoResponse for ManagerError {
    fn into_response(self) -> Response {
        match self {
            Self::UnknownAgent(id) => error(
                StatusCode::NOT_FOUND,
                &format!("{id} はポリシーにないエージェントです"),
            ),
            Self::Conflict(message) => error(StatusCode::CONFLICT, &message),
            Self::Internal(cause) => {
                let message = format!("{cause:#}");
                tracing::error!(error = message, "request failed");
                error(StatusCode::INTERNAL_SERVER_ERROR, &message)
            }
        }
    }
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}
