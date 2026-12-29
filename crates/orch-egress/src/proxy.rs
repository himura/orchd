use std::collections::HashMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::{Authority, PathAndQuery, Scheme};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use orch_policy::{Denial, EgressRules};
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::record::{RequestRecord, truncated};
use crate::upstream::Body;
use crate::{CertificateAuthority, EgressEvent, InjectedHeader, Listen, Outcome, Route, Upstream};

const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 接続ごとの意味しか持たないので、転送しないヘッダー。
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// コンテナからは受け取らない資格情報。
///
/// 攻撃者のキーを使って、許可された宛先にある攻撃者のアカウントへデータを送る経路をふさぐ。
const CLIENT_CREDENTIALS: [HeaderName; 5] = [
    header::AUTHORIZATION,
    header::COOKIE,
    HeaderName::from_static("api-key"),
    HeaderName::from_static("x-api-key"),
    HeaderName::from_static("x-goog-api-key"),
];

/// 1つのエージェントのための設定と、記録の送り先。
pub(crate) struct Session {
    pub listen: Listen,
    pub rules: EgressRules,
    pub upstream: Arc<Upstream>,
    credentials: HashMap<String, InjectedHeader>,
    ca: Arc<CertificateAuthority>,
    events: mpsc::Sender<EgressEvent>,
}

/// 記録先が閉じている。記録できない通信は通さない。
pub(crate) struct RecorderClosed;

/// CONNECT を受け付けたあと、同じ接続のタスクに引き継ぐもの。
type AcceptedTunnel = Mutex<Option<(OnUpgrade, String, u16)>>;

impl Session {
    pub fn new(
        listen: Listen,
        routes: Vec<Route>,
        ca: Arc<CertificateAuthority>,
        upstream: Arc<Upstream>,
        events: mpsc::Sender<EgressEvent>,
    ) -> anyhow::Result<Self> {
        let mut rules = EgressRules::default();
        let mut credentials = HashMap::new();
        for route in routes {
            anyhow::ensure!(
                route.destination.credential.is_some() == route.credential.is_some(),
                "credential for destination {} does not match the policy",
                route.destination.id
            );
            if let Some(credential) = route.credential {
                credentials.insert(
                    authority(&route.destination.host, route.destination.port),
                    credential,
                );
            }
            rules.destinations.push(route.destination);
        }
        Ok(Self {
            listen,
            rules,
            upstream,
            credentials,
            ca,
            events,
        })
    }

    pub async fn record_denial(
        &self,
        operation: &'static str,
        target: &str,
        denial: &Denial,
    ) -> Result<(), RecorderClosed> {
        self.events
            .send(EgressEvent::Denied {
                operation,
                target: truncated(target),
                rule: denial.rule.clone(),
                reason: truncated(&denial.reason),
            })
            .await
            .map_err(|_| RecorderClosed)
    }

    async fn deny(&self, operation: &'static str, target: &str, denial: Denial) -> Response<Body> {
        match self.record_denial(operation, target, &denial).await {
            Ok(()) => error_response(
                StatusCode::FORBIDDEN,
                "denied_by_policy",
                &denial.to_string(),
            ),
            Err(RecorderClosed) => recorder_unavailable(),
        }
    }

    /// プロキシ宛ての最初のリクエスト。CONNECT だけを受け付ける。
    async fn accept_connect(
        &self,
        mut request: Request<Incoming>,
        tunnel: &AcceptedTunnel,
    ) -> Response<Body> {
        if request.method() != Method::CONNECT {
            let target = format!(
                "{} {}://{}{}",
                request.method(),
                request.uri().scheme_str().unwrap_or("http"),
                request.uri().authority().map_or("", Authority::as_str),
                request.uri().path()
            );
            let denial = Denial {
                rule: "egress".into(),
                reason: "暗号化されていない HTTP は使えません".into(),
                hint: "https の URL を使ってください",
            };
            return self.deny("connect", &target, denial).await;
        }
        let Some((host, port)) = request
            .uri()
            .authority()
            .and_then(|a| Some((a.host().to_owned(), a.port_u16()?)))
        else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "CONNECT には host:port が必要です",
            );
        };
        let host = match self.rules.check_connect(&host, port) {
            Ok(destination) => destination.host.clone(),
            Err(denial) => {
                return self.deny("connect", &authority(&host, port), denial).await;
            }
        };
        *tunnel.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((hyper::upgrade::on(&mut request), host, port));
        Response::new(empty())
    }

    /// 終端した TLS の中のリクエストを判定し、転送する。
    async fn forward(&self, request: Request<Incoming>, host: &str, port: u16) -> Response<Body> {
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        let target = format!("{method} https://{}{path}", authority(host, port));

        // CONNECT の判定後に、中のリクエストで別のホストを名乗ることは許さない。
        if !names_only(&request, host, port) {
            let denial = Denial {
                rule: "egress".into(),
                reason: format!("Host ヘッダーが接続先の {host} と一致しません"),
                hint: "接続先と同じホスト名を使ってください",
            };
            return self.deny("request", &target, denial).await;
        }
        let private_network = match self
            .rules
            .check_connect(host, port)
            .and_then(|destination| {
                destination.check_request(method.as_str(), &path)?;
                Ok(destination.private_network)
            }) {
            Ok(private_network) => private_network,
            Err(denial) => return self.deny("request", &target, denial).await,
        };

        let Ok(permit) = self.events.clone().reserve_owned().await else {
            return recorder_unavailable();
        };
        let mut record = RequestRecord::new(permit, host, port, method.as_str(), &path);

        let (parts, body) = request.into_parts();
        let query_and_path = parts
            .uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/"));
        let uri = Uri::builder()
            .scheme(Scheme::HTTPS)
            .authority(authority(host, port))
            .path_and_query(query_and_path)
            .build();
        let Ok(uri) = uri else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "URL を解釈できません",
            );
        };
        let mut headers = parts.headers;
        strip_hop_by_hop(&mut headers);
        for name in CLIENT_CREDENTIALS {
            headers.remove(name);
        }
        for name in [header::HOST, header::CONTENT_LENGTH, header::EXPECT] {
            headers.remove(name);
        }
        if let Some(credential) = self.credentials.get(&authority(host, port)) {
            headers.insert(credential.name.clone(), credential.value.clone());
        }
        let body = CountedBody {
            inner: body,
            bytes: record.request_bytes.clone(),
        };
        let mut outgoing = Request::new(body.map_err(Into::into).boxed_unsync());
        *outgoing.method_mut() = method;
        *outgoing.uri_mut() = uri;
        *outgoing.version_mut() = Version::HTTP_11;
        *outgoing.headers_mut() = headers;

        match self.upstream.send(outgoing, private_network).await {
            Ok(response) => {
                record.status = Some(response.status().as_u16());
                let (mut parts, body) = response.into_parts();
                strip_hop_by_hop(&mut parts.headers);
                parts.headers.remove(header::ALT_SVC);
                parts.version = Version::HTTP_11;
                if body.is_end_stream() {
                    record.outcome = Outcome::Completed;
                }
                let body = RecordedBody {
                    inner: body,
                    record,
                };
                Response::from_parts(parts, body.map_err(Into::into).boxed_unsync())
            }
            Err(error) => {
                record.outcome = Outcome::UpstreamError;
                tracing::warn!(host, error = %error_chain(&error), "upstream request failed");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream_error",
                    &format!("{host} に接続できませんでした"),
                )
            }
        }
    }
}

pub(crate) async fn serve(listener: TcpListener, session: Arc<Session>) {
    let mut connections = JoinSet::new();
    loop {
        while connections.len() >= MAX_CONNECTIONS {
            connections.join_next().await;
        }
        while connections.try_join_next().is_some() {}
        match listener.accept().await {
            Ok((stream, peer)) if session.listen.accepts(peer) => {
                connections.spawn(serve_connection(stream, session.clone()));
            }
            Ok((_, peer)) => {
                tracing::warn!(%peer, "rejected a connection from outside the agent network")
            }
            Err(error) => {
                tracing::warn!(%error, "failed to accept a connection");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_connection(stream: TcpStream, session: Arc<Session>) {
    let tunnel = AcceptedTunnel::default();
    let service = service_fn(|request| {
        let (session, tunnel) = (&session, &tunnel);
        async move { Ok::<_, Infallible>(session.accept_connect(request, tunnel).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    if let Err(error) = connection.await {
        tracing::debug!(%error, "proxy connection ended with an error");
        return;
    }
    let accepted = tunnel.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some((upgrade, host, port)) = accepted
        && let Err(error) = serve_tunnel(upgrade, &host, port, &session).await
    {
        tracing::debug!(host, %error, "tunnel ended with an error");
    }
}

async fn serve_tunnel(
    upgrade: OnUpgrade,
    host: &str,
    port: u16,
    session: &Session,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(session.ca.server_config(host)?);
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let upgraded = upgrade.await?;
        anyhow::Ok(acceptor.accept(TokioIo::new(upgraded)).await?)
    })
    .await??;
    let service = service_fn(|request| async move {
        Ok::<_, Infallible>(session.forward(request, host, port).await)
    });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(TokioIo::new(stream), service)
        .await?;
    Ok(())
}

fn authority(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

/// リクエストが名乗るホストが、すべて接続先と一致するか。
fn names_only<B>(request: &Request<B>, host: &str, port: u16) -> bool {
    let is_expected = |authority: &Authority| {
        authority.host().eq_ignore_ascii_case(host)
            && authority.port_u16().unwrap_or(443) == port
            && !authority.as_str().contains('@')
    };
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let (Some(host_header), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    Authority::try_from(host_header.as_bytes()).is_ok_and(|a| is_expected(&a))
        && request.uri().authority().is_none_or(is_expected)
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in listed.into_iter().chain(HOP_BY_HOP) {
        headers.remove(name);
    }
}

fn empty() -> Body {
    Full::default().map_err(|e| match e {}).boxed_unsync()
}

/// Anthropic と OpenAI のクライアントがどちらも読める形でエラーを返す。
fn error_response(status: StatusCode, kind: &str, message: &str) -> Response<Body> {
    let body = json!({ "error": { "type": kind, "message": message } }).to_string();
    let mut response = Response::new(Full::from(body).map_err(|e| match e {}).boxed_unsync());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn recorder_unavailable() -> Response<Body> {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "recorder_unavailable",
        "通信を記録できないため、転送しませんでした",
    )
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

struct CountedBody {
    inner: Incoming,
    bytes: Arc<AtomicU64>,
}

impl HttpBody for CountedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &frame {
            self.bytes.fetch_add(data_len(frame), Ordering::Relaxed);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// 応答の本文。最後まで流れたか、途中で切れたかを記録する。
struct RecordedBody {
    inner: Incoming,
    record: RequestRecord,
}

impl HttpBody for RecordedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        match &frame {
            Poll::Ready(Some(Ok(frame))) => {
                self.record.response_bytes += data_len(frame);
                if self.inner.is_end_stream() {
                    self.record.outcome = Outcome::Completed;
                }
            }
            Poll::Ready(None) => self.record.outcome = Outcome::Completed,
            _ => {}
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn data_len(frame: &Frame<Bytes>) -> u64 {
    frame.data_ref().map_or(0, |data| data.remaining() as u64)
}
