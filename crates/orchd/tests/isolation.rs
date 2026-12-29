//! 段階1の完了条件を、実際の Docker と gVisor で確かめる。
//!
//! root、runsc を登録した Docker、nft、curl が必要なので、普段は実行しない。
//!
//! ```sh
//! cargo test -p orchd --test isolation -- --ignored
//! ```

// clippy.toml の例外は #[test] の関数だけに効くので、補助関数のために許す。
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use orch_egress::{Resolve, Upstream};
use orch_runtime::Relaxations;
use orchd::Config;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{RootCertStore, ServerConfig};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// curl、nslookup、nc を含むイメージ（curl 8.24.0）。
const IMAGE: &str =
    "curlimages/curl@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c";
const API_HOST: &str = "api.example.test";
const REAL_KEY: &str = "real-key-5f0c1d";

struct Loopback;

impl Resolve for Loopback {
    fn resolve(&self, _: String) -> BoxFuture<'_, io::Result<Vec<IpAddr>>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
    }
}

/// 受け取ったリクエストのヘッダーを覚えて、`ok` とだけ返す API サーバー。
async fn start_api(seen: Arc<Mutex<Vec<String>>>) -> (u16, RootCertStore) {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![API_HOST.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate.der().clone()).unwrap();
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
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            seen.lock().unwrap().push(String::from_utf8(head).unwrap());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
        }
    });
    (port, roots)
}

/// 待ち受けを止めないように、外部コマンドは別のスレッドで動かす。
async fn run(program: &'static str, args: &[&str]) -> Output {
    let args: Vec<String> = args.iter().map(ToString::to_string).collect();
    tokio::task::spawn_blocking(move || Command::new(program).args(args).output().unwrap())
        .await
        .unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// 最も強い攻撃者として、コンテナ内の root でコマンドを動かす。
async fn inside(agent: &str, script: &str) -> (bool, String) {
    let container = format!("orch-{agent}");
    let args = [
        "exec", "-u", "0", &container, "timeout", "10", "sh", "-c", script,
    ];
    let output = run("docker", &args).await;
    (output.status.success(), text(&output))
}

async fn assert_works(agent: &str, script: &str) -> String {
    let (success, output) = inside(agent, script).await;
    assert!(success, "{script}: {output}");
    output
}

async fn assert_blocked(agent: &str, script: &str) -> String {
    let (success, output) = inside(agent, script).await;
    assert!(!success, "{script} should have failed: {output}");
    output
}

async fn api(socket: &Path, method: &str, path: &str) -> Value {
    let socket = socket.to_str().unwrap();
    let url = format!("http://orchd{path}");
    let args = ["-sS", "--unix-socket", socket, "-X", method, &url];
    let output = run("curl", &args).await;
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{path}: {}", text(&output)))
}

fn write_policy(directory: &Path, api_port: u16) {
    fs::create_dir_all(directory.join("agents")).unwrap();
    fs::create_dir_all(directory.join("egress")).unwrap();
    for (id, egress) in [("test-a", "[api]"), ("test-b", "[]")] {
        let agent = format!(
            "id: {id}\nkind: agent\nimage: {IMAGE}\nruntime: runsc\ncommand: [sleep, infinity]\n\
             resources: {{ cpus: 1, memory: 256Mi, pids: 512 }}\negress: {egress}\n"
        );
        fs::write(directory.join(format!("agents/{id}.yaml")), agent).unwrap();
    }
    let egress = format!(
        "destinations:\n  - id: api\n    host: {API_HOST}\n    port: {api_port}\n    \
         private_network: true\n    allow: [{{ methods: [GET], path: /v1/** }}]\n    \
         credential: {{ secret: api-key, header: x-api-key, dummy_env: API_KEY }}\n"
    );
    fs::write(directory.join("egress/api.yaml"), egress).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, Docker with runsc, and nft"]
async fn agents_cannot_get_out_or_see_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (api_port, roots) = start_api(seen.clone()).await;
    write_policy(&path("policy"), api_port);
    fs::create_dir(path("secrets")).unwrap();
    fs::write(path("secrets/api-key"), format!("{REAL_KEY}\n")).unwrap();

    let socket = path("orchd.sock");
    let config = Config {
        policy_dir: path("policy"),
        state_dir: path("state"),
        secrets_dir: Some(path("secrets")),
        socket: socket.clone(),
        relaxations: Relaxations {
            allow_rootful: true,
            allow_missing_limits: false,
        },
    };
    let upstream = Upstream::new(roots, Arc::new(Loopback)).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let daemon = tokio::spawn(orchd::run(config, upstream, async {
        let _ = stopped.await;
    }));
    for _ in 0..100 {
        assert!(!daemon.is_finished(), "{:?}", daemon.await);
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mode = fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    for agent in ["test-a", "test-b"] {
        let started = api(&socket, "POST", &format!("/v1/agents/{agent}/start")).await;
        assert_eq!(started["state"], "running", "{started}");
    }

    check_sandbox().await;
    check_allowed_api(api_port, &seen).await;
    check_network(api_port).await;
    check_credentials(&path("state")).await;
    check_events(&socket).await;
    check_lifecycle(&socket).await;

    stop.send(()).unwrap();
    daemon.await.unwrap().unwrap();
    let filter = ["--filter", "label=dev.orchd.agent", "-q"];
    for list in [
        &["ps", "-a"][..],
        &["network", "ls"][..],
        &["volume", "ls"][..],
    ] {
        let output = run("docker", &[list, &filter].concat()).await;
        assert_eq!(text(&output), "", "left behind after shutdown");
    }
}

async fn check_sandbox() {
    let kernel = assert_works("test-a", "uname -r").await;
    assert!(kernel.contains("gvisor"), "{kernel}");
    let status = assert_works("test-a", "grep -E 'Cap(Eff|Prm|Bnd)' /proc/self/status").await;
    assert_eq!(status.matches("0000000000000000").count(), 3, "{status}");
    assert_blocked("test-a", "touch /etc/x").await;
    assert_blocked("test-a", "echo x > /etc/resolv.conf").await;
    assert_blocked("test-a", "ls /var/run/docker.sock").await;
    assert_works("test-a", "touch /tmp/x && echo kept > /workspace/x").await;
}

async fn check_allowed_api(port: u16, seen: &Mutex<Vec<String>>) {
    let url = format!("https://{API_HOST}:{port}");
    let script = format!("curl -sS --fail -H \"x-api-key: $API_KEY\" {url}/v1/ok");
    assert_eq!(assert_works("test-a", &script).await, "ok");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].contains(&format!("x-api-key: {REAL_KEY}\r\n")));
        assert!(!seen[0].contains("dummy"));
    }
    let denied = assert_blocked("test-a", &format!("curl -sS --fail-with-body {url}/v2")).await;
    assert!(denied.contains("拒否しました"), "{denied}");
    // 許可されていないエージェントは、同じ宛先でも使えない。
    assert_blocked("test-b", &format!("curl -sS --fail {url}/v1/ok")).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
}

async fn check_network(api_port: u16) {
    let format = "{{range .IPAM.Config}}{{.Gateway}}{{end}}";
    let mut gateways = Vec::new();
    for network in ["orch-test-a", "orch-test-b"] {
        let output = run("docker", &["network", "inspect", network, "-f", format]).await;
        gateways.push(text(&output).trim().to_owned());
    }
    let format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
    let output = run("docker", &["inspect", "orch-test-b", "-f", format]).await;
    let other_container = text(&output).trim().to_owned();
    let own_gateway = &gateways[0];

    // ホストが全アドレスで待ち受けているサービス。ホストからは届くことを先に確かめる。
    let service = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let service_port = service.local_addr().unwrap().port();
    tokio::net::TcpStream::connect((own_gateway.as_str(), service_port))
        .await
        .unwrap();
    // ほかのエージェントが待ち受けているサービス。
    let listen = [
        "exec",
        "-d",
        "orch-test-b",
        "nc",
        "-lk",
        "-p",
        "8080",
        "-e",
        "cat",
    ];
    assert!(run("docker", &listen).await.status.success());

    for target in [
        "1.1.1.1 443".to_owned(),
        "8.8.8.8 53".to_owned(),
        "169.254.169.254 80".to_owned(),
        format!("{own_gateway} {service_port}"),
        format!("{} 3128", gateways[1]),
        format!("{other_container} 8080"),
    ] {
        assert_blocked("test-a", &format!("nc -w 2 {target} </dev/null")).await;
    }
    // 上の失敗が、nc の使い方の誤りによるものではないことを確かめる。
    assert_works("test-a", &format!("nc -w 2 {own_gateway} 3128 </dev/null")).await;
    assert_works("test-b", "nc -w 2 127.0.0.1 8080 </dev/null").await;

    for url in [
        "https://example.com",
        "http://example.com",
        "https://github.com",
        "https://1.1.1.1",
    ] {
        assert_blocked("test-a", &format!("curl -sS -m 5 --fail {url}")).await;
        assert_blocked(
            "test-a",
            &format!("curl -sS -m 2 --fail --noproxy '*' {url}"),
        )
        .await;
    }
    // プロキシを使わなければ、許可された宛先にも届かない。
    let direct = format!("curl -sS -m 2 --noproxy '*' https://{API_HOST}:{api_port}/v1/ok");
    assert_blocked("test-a", &direct).await;

    let lookup = |query: &str| format!("nslookup -timeout=1 -retry=1 -type=a {query}");
    assert_works("test-a", &lookup(API_HOST)).await;
    for query in [
        "example.com".to_owned(),
        "leaked-data.example.com".to_owned(),
        format!("leaked-data.{API_HOST}"),
        "example.com 8.8.8.8".to_owned(),
        "example.com 127.0.0.11".to_owned(),
        format!("{API_HOST} {}", gateways[1]),
    ] {
        assert_blocked("test-a", &lookup(&query)).await;
    }
    assert_blocked("test-b", &lookup(API_HOST)).await;
}

async fn check_credentials(state: &Path) {
    let environment = assert_works("test-a", "env").await;
    assert!(environment.contains("API_KEY=dummy"));
    // 検索するコマンド自身に一致しないよう、キーをコンテナの中で組み立てる。
    let (head, tail) = REAL_KEY.split_at(4);
    let search = |key: &str| {
        let (head, tail) = key.split_at(4);
        format!(
            "k={head}; k=$k{tail}; env | grep -F $k; \
             for d in /*; do case $d in /proc|/sys|/dev) ;; *) grep -rFl $k $d;; esac; done 2>/dev/null"
        )
    };
    assert_works("test-a", &format!("echo {head}''{tail} > /tmp/planted")).await;
    let (_, found) = inside("test-a", &search(REAL_KEY)).await;
    assert_eq!(found, "/tmp/planted\n", "the search itself must work");
    assert_works("test-a", "rm /tmp/planted").await;
    let (_, found) = inside("test-a", &search(REAL_KEY)).await;
    assert_eq!(found, "", "the real key is visible inside the container");

    let output = run("docker", &["inspect", "orch-test-a"]).await;
    assert!(!text(&output).contains(REAL_KEY));
    let private_keys = run("grep", &["-rl", "PRIVATE KEY", state.to_str().unwrap()]).await;
    assert_eq!(text(&private_keys), "");
}

async fn check_events(socket: &Path) {
    let events = api(socket, "GET", "/v1/events?agent=test-a&limit=1000").await;
    let list = events.as_array().unwrap();
    let has = |kind: &str, key: &str, value: &str| {
        list.iter()
            .any(|e| e["kind"] == kind && e["detail"][key] == value)
    };
    assert_eq!(list[0]["kind"], "agent.started");
    assert!(has("egress.request", "path", "/v1/ok"));
    assert!(has("policy.denied", "operation", "request"));
    assert!(has("policy.denied", "target", "example.com"));
    assert!(has("policy.denied", "target", "leaked-data.example.com."));
    assert!(!events.to_string().contains(REAL_KEY));
}

async fn check_lifecycle(socket: &Path) {
    let start = "/v1/agents/test-a/start";
    let again = api(socket, "POST", start).await;
    assert!(again["error"].is_string(), "{again}");
    let unknown = api(socket, "POST", "/v1/agents/missing/start").await;
    assert!(unknown["error"].is_string(), "{unknown}");

    api(socket, "POST", "/v1/agents/test-a/stop").await;
    let started = api(socket, "POST", start).await;
    assert_eq!(started["state"], "running", "{started}");
    assert_eq!(assert_works("test-a", "cat /workspace/x").await, "kept\n");

    // 自分で終了したエージェントも片付ける。
    run("docker", &["kill", "orch-test-a"]).await;
    let mut agents = Value::Null;
    for _ in 0..100 {
        agents = api(socket, "GET", "/v1/agents").await;
        if agents[0]["state"] == "stopped" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(agents[0]["state"], "stopped", "{agents}");
    let events = api(socket, "GET", "/v1/events?agent=test-a&limit=1").await;
    assert_eq!(events[0]["detail"]["reason"], "exited", "{events}");
    assert_eq!(events[0]["detail"]["exit_code"], 137, "{events}");

    for agent in ["test-a", "test-b"] {
        let path = format!("/v1/agents/{agent}/stop?delete_workspace=true");
        let stopped = api(socket, "POST", &path).await;
        assert_eq!(stopped["state"], "stopped", "{stopped}");
    }
}
