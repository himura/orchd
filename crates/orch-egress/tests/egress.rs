//! 127.0.0.1 をゲートウェイ、127.0.0.2 をコンテナに見立てて、待ち受けから転送までを確かめる。

// clippy.toml の例外は #[test] の関数だけに効くので、補助関数のために許す。
#![allow(clippy::unwrap_used)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::future::BoxFuture;
use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use orch_egress::{
    CertificateAuthority, Egress, EgressEvent, InjectedHeader, Listen, Outcome, Resolve, Route,
    Upstream,
};
use orch_policy::{AllowRule, Credential, Destination};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "api.example.test";
const GATEWAY: Ipv4Addr = Ipv4Addr::LOCALHOST;
const CONTAINER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const REAL_KEY: &str = "real-key";

struct Loopback;

impl Resolve for Loopback {
    fn resolve(&self, _: String) -> BoxFuture<'_, io::Result<Vec<IpAddr>>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

type Seen = Arc<Mutex<Vec<(hyper::http::request::Parts, Bytes)>>>;

struct Fixture {
    egress: Egress,
    events: mpsc::Receiver<EgressEvent>,
    client_tls: Arc<ClientConfig>,
    port: u16,
    seen: Seen,
}

fn client_config(certificate: CertificateDer<'static>) -> (RootCertStore, Arc<ClientConfig>) {
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    (roots, Arc::new(config))
}

/// 受け取ったリクエストを覚えておくだけの API サーバー。`/slow` は応答を終わらせない。
async fn start_upstream(seen: Seen) -> (u16, CertificateDer<'static>) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![HOST.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((GATEWAY, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service = service_fn(|request: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await?.to_bytes();
                        let slow = parts.uri.path() == "/v1/slow";
                        seen.lock().unwrap().push((parts, body));
                        let first = Ok::<_, hyper::Error>(Frame::data(Bytes::from("hello")));
                        let chunks = futures_util::stream::once(async { first });
                        let body = if slow {
                            let endless = futures_util::StreamExt::chain(
                                chunks,
                                futures_util::stream::pending(),
                            );
                            StreamBody::new(endless).boxed()
                        } else {
                            StreamBody::new(chunks).boxed()
                        };
                        Ok::<_, hyper::Error>(Response::new(body))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (port, certificate.der().clone())
}

async fn start(private_network: bool) -> Fixture {
    let seen = Seen::default();
    let (port, upstream_certificate) = start_upstream(seen.clone()).await;
    let ca = Arc::new(CertificateAuthority::generate().unwrap());
    let ca_certificate = CertificateDer::from_pem_slice(ca.certificate_pem().as_bytes()).unwrap();
    let route = Route {
        destination: Destination {
            id: "api".into(),
            host: HOST.into(),
            port,
            allow: vec![AllowRule {
                methods: vec!["GET".into(), "POST".into()],
                path: "/v1/**".into(),
            }],
            credential: Some(Credential {
                secret: "key".into(),
                header: "x-api-key".into(),
                prefix: String::new(),
                dummy_env: None,
            }),
            private_network,
        },
        credential: Some(InjectedHeader::new("x-api-key", REAL_KEY).unwrap()),
    };
    let upstream = Upstream::new(client_config(upstream_certificate).0, Arc::new(Loopback));
    let listen = Listen {
        gateway: GATEWAY,
        prefix_len: 8,
        proxy_port: 0,
        dns_port: 0,
    };
    let (egress, events) = Egress::start(listen, vec![route], ca, Arc::new(upstream.unwrap()))
        .await
        .unwrap();
    Fixture {
        egress,
        events,
        client_tls: client_config(ca_certificate).1,
        port,
        seen,
    }
}

impl Fixture {
    async fn connect_from(&self, source: Ipv4Addr) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::from((source, 0))).unwrap();
        socket.connect(self.egress.proxy_addr).await.unwrap()
    }

    /// 生のリクエストをプロキシに送り、応答のヘッダーまでを読む。
    async fn proxy_request(&self, request: &str) -> (TcpStream, String) {
        let mut stream = self.connect_from(CONTAINER).await;
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        (stream, String::from_utf8(head).unwrap())
    }

    /// コンテナ内のクライアントと同じ手順で、CONNECT と TLS を経てリクエストを送る。
    async fn send(&self, request: Request<Full<Bytes>>) -> Response<Incoming> {
        let port = self.port;
        let (stream, head) = self
            .proxy_request(&format!("CONNECT {HOST}:{port} HTTP/1.1\r\n\r\n"))
            .await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let stream = TlsConnector::from(self.client_tls.clone())
            .connect(ServerName::try_from(HOST).unwrap(), stream)
            .await
            .unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        sender.send_request(request).await.unwrap()
    }

    fn request(&self, method: &str, path: &str) -> hyper::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("{HOST}:{}", self.port))
    }

    async fn event(&mut self) -> EgressEvent {
        tokio::time::timeout(Duration::from_secs(5), self.events.recv())
            .await
            .expect("no event was recorded")
            .unwrap()
    }

    async fn resolve(&self, name: &str, record_type: RecordType) -> Message {
        let mut query = Message::query();
        query.metadata.op_code = OpCode::Query;
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
        let socket = UdpSocket::bind((CONTAINER, 0)).await.unwrap();
        socket
            .send_to(&query.to_vec().unwrap(), self.egress.dns_addr)
            .await
            .unwrap();
        let mut buffer = [0; 512];
        let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
            .await
            .expect("no DNS response")
            .unwrap();
        Message::from_vec(&buffer[..length]).unwrap()
    }
}

#[tokio::test]
async fn allowed_request_gets_the_real_credential_and_is_recorded() {
    let mut fixture = start(true).await;
    let request = fixture
        .request("POST", "/v1/messages?beta=secret-query")
        .header("x-api-key", "attacker-key")
        .header("authorization", "Bearer attacker-key")
        .header("connection", "x-internal")
        .header("x-internal", "1")
        .header("anthropic-version", "2023-06-01")
        .body(Full::from("question"))
        .unwrap();
    let response = fixture.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "hello"
    );

    {
        let seen = fixture.seen.lock().unwrap();
        let [(parts, body)] = seen.as_slice() else {
            panic!("expected one upstream request, got {}", seen.len());
        };
        let keys: Vec<_> = parts.headers.get_all("x-api-key").iter().collect();
        assert_eq!(keys, [REAL_KEY]);
        assert!(!parts.headers.contains_key("authorization"));
        assert!(!parts.headers.contains_key("x-internal"));
        assert_eq!(parts.headers["anthropic-version"], "2023-06-01");
        assert_eq!(parts.uri, "/v1/messages?beta=secret-query");
        assert_eq!(body, "question");
    }
    let expected = EgressEvent::Request {
        host: HOST.into(),
        port: fixture.port,
        method: "POST".into(),
        path: "/v1/messages".into(),
        status: Some(200),
        request_bytes: 8,
        response_bytes: 5,
        outcome: Outcome::Completed,
    };
    assert_eq!(fixture.event().await, expected);
}

#[tokio::test]
async fn streaming_response_arrives_before_it_ends_and_abort_is_recorded() {
    let mut fixture = start(true).await;
    let request = fixture.request("GET", "/v1/slow").body(Full::default());
    let mut response = fixture.send(request.unwrap()).await;
    let first = tokio::time::timeout(Duration::from_secs(5), response.body_mut().frame())
        .await
        .expect("the first chunk was held back");
    assert_eq!(first.unwrap().unwrap().into_data().unwrap(), "hello");
    drop(response);
    let event = fixture.event().await;
    assert!(
        matches!(
            event,
            EgressEvent::Request {
                outcome: Outcome::Aborted,
                response_bytes: 5,
                ..
            }
        ),
        "{event:?}"
    );
}

#[tokio::test]
async fn unlisted_destinations_never_get_a_tunnel() {
    let mut fixture = start(true).await;
    let port = fixture.port;
    for request in [
        format!("CONNECT evil.test:{port} HTTP/1.1\r\n\r\n"),
        format!("CONNECT {HOST}:1 HTTP/1.1\r\n\r\n"),
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),
        format!("GET http://{HOST}/v1/a HTTP/1.1\r\nHost: {HOST}\r\n\r\n"),
    ] {
        let (_, head) = fixture.proxy_request(&request).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{request}: {head}");
        assert!(matches!(
            fixture.event().await,
            EgressEvent::Denied {
                operation: "connect",
                ..
            }
        ));
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn disallowed_requests_inside_a_tunnel_are_not_forwarded() {
    let mut fixture = start(true).await;
    let port = fixture.port;
    let requests = [
        fixture.request("DELETE", "/v1/a"),
        fixture.request("GET", "/v2/a"),
        fixture.request("GET", "/v1/../v2/a"),
        Request::get("/v1/a").header("host", "evil.test"),
        Request::get("/v1/a").header("host", format!("{HOST}:1")),
        Request::get(format!("https://evil.test:{port}/v1/a"))
            .header("host", format!("{HOST}:{port}")),
        fixture.request("GET", "/v1/a").header("host", "evil.test"),
    ];
    for request in requests {
        let request = request.body(Full::default()).unwrap();
        let description = format!("{request:?}");
        let response = fixture.send(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{description}");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("拒否しました"));
        assert!(matches!(
            fixture.event().await,
            EgressEvent::Denied {
                operation: "request",
                ..
            }
        ));
    }
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_public_destination_cannot_resolve_to_a_private_address() {
    let mut fixture = start(false).await;
    let request = fixture.request("GET", "/v1/a").body(Full::default());
    let response = fixture.send(request.unwrap()).await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(fixture.seen.lock().unwrap().is_empty());
    assert!(matches!(
        fixture.event().await,
        EgressEvent::Request {
            outcome: Outcome::UpstreamError,
            status: None,
            ..
        }
    ));
    let response = fixture.resolve(HOST, RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn processes_on_the_host_cannot_use_the_proxy() {
    let fixture = start(true).await;
    let mut stream = fixture.connect_from(GATEWAY).await;
    // 接続はすぐ閉じられるので、書き込みは失敗してもよい。
    let _ = stream
        .write_all(format!("CONNECT {HOST}:{} HTTP/1.1\r\n\r\n", fixture.port).as_bytes())
        .await;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    assert!(response.is_empty());
}

#[tokio::test]
async fn nothing_is_forwarded_when_it_cannot_be_recorded() {
    let mut fixture = start(true).await;
    fixture.events.close();
    let request = fixture.request("GET", "/v1/a").body(Full::default());
    let response = fixture.send(request.unwrap()).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fixture.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dns_answers_only_listed_names() {
    let mut fixture = start(true).await;
    let response = fixture.resolve("API.example.test.", RecordType::A).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    let addresses: Vec<_> = response.answers.iter().map(|r| r.data.clone()).collect();
    assert_eq!(addresses, [RData::A(Ipv4Addr::LOCALHOST.into())]);

    let response = fixture.resolve(HOST, RecordType::TXT).await;
    assert!(response.answers.is_empty());

    for name in ["evil.test.", "data.api.example.test."] {
        for record_type in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let response = fixture.resolve(name, record_type).await;
            assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
            assert!(response.answers.is_empty());
            assert!(matches!(
                fixture.event().await,
                EgressEvent::Denied {
                    operation: "dns",
                    ..
                }
            ));
        }
    }
}
