use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tokio::sync::mpsc::OwnedPermit;

/// 長いパスで記録を膨らませられないようにする。
const MAX_TEXT: usize = 2048;

/// 通信1件の記録。クエリと本文は含めない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum EgressEvent {
    Request {
        host: String,
        port: u16,
        method: String,
        path: String,
        status: Option<u16>,
        request_bytes: u64,
        response_bytes: u64,
        outcome: Outcome,
    },
    Denied {
        /// `connect`、`request`、`dns` のどれか。
        operation: &'static str,
        target: String,
        rule: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    /// 応答の途中で、どちらかが接続を切った。
    Aborted,
    /// 転送先につながらなかった。
    UpstreamError,
}

pub(crate) fn truncated(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// 通信中のリクエスト。どう終わっても、破棄されるときに必ず1件記録する。
pub(crate) struct RequestRecord {
    permit: Option<OwnedPermit<EgressEvent>>,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub request_bytes: Arc<AtomicU64>,
    pub response_bytes: u64,
    pub outcome: Outcome,
}

impl RequestRecord {
    pub fn new(
        permit: OwnedPermit<EgressEvent>,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Self {
        Self {
            permit: Some(permit),
            host: host.to_owned(),
            port,
            method: truncated(method),
            path: truncated(path),
            status: None,
            request_bytes: Arc::default(),
            response_bytes: 0,
            outcome: Outcome::Aborted,
        }
    }
}

impl Drop for RequestRecord {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            permit.send(EgressEvent::Request {
                host: std::mem::take(&mut self.host),
                port: self.port,
                method: std::mem::take(&mut self.method),
                path: std::mem::take(&mut self.path),
                status: self.status,
                request_bytes: self.request_bytes.load(Ordering::Relaxed),
                response_bytes: self.response_bytes,
                outcome: self.outcome,
            });
        }
    }
}
