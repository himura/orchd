//! エージェントのコンテナから外へ出る唯一の経路。
//!
//! エージェントごとに、そのエージェントのネットワークのゲートウェイアドレスで
//! HTTP プロキシと DNS を待ち受ける。許可された宛先への通信だけを、TLS を終端して中身を
//! 判定したうえで、資格情報を付けて転送する。

mod ca;
mod dns;
mod proxy;
mod record;
mod upstream;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Context;
use hyper::header::{HeaderName, HeaderValue};
use orch_policy::Destination;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub use ca::CertificateAuthority;
pub use record::{EgressEvent, Outcome};
pub use upstream::{Resolve, SystemResolver, Upstream};

pub const PROXY_PORT: u16 = 3128;
pub const DNS_PORT: u16 = 53;

/// 同時に処理できるリクエスト数。記録用の枠を先に確保するので、記録が追いつかなければ
/// 通信のほうを待たせる。
const MAX_IN_FLIGHT: usize = 256;

/// 許可された宛先と、付与する資格情報。
pub struct Route {
    pub destination: Destination,
    pub credential: Option<InjectedHeader>,
}

/// リクエストに付けるヘッダー。値は `Debug` に出ない。
#[derive(Debug, Clone)]
pub struct InjectedHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl InjectedHeader {
    pub fn new(name: &str, value: &str) -> anyhow::Result<Self> {
        let name = HeaderName::try_from(name).context("invalid header name")?;
        // 元のエラーには値が含まれうるので、つながない。
        let mut value = HeaderValue::try_from(value)
            .map_err(|_| anyhow::anyhow!("credential contains characters not allowed in HTTP"))?;
        value.set_sensitive(true);
        Ok(Self { name, value })
    }
}

/// 待ち受けるネットワーク。
#[derive(Debug, Clone, Copy)]
pub struct Listen {
    pub gateway: Ipv4Addr,
    pub prefix_len: u8,
    pub proxy_port: u16,
    pub dns_port: u16,
}

impl Listen {
    /// このネットワークのコンテナからの接続か。ホスト上の別のプロセスに資格情報を使わせない。
    fn accepts(&self, peer: SocketAddr) -> bool {
        let SocketAddr::V4(peer) = peer else {
            return false;
        };
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix_len))
            .unwrap_or(0);
        *peer.ip() != self.gateway && peer.ip().to_bits() & mask == self.gateway.to_bits() & mask
    }
}

/// 1つのエージェントのための egress。破棄すると、待ち受けも通信中の接続も止まる。
pub struct Egress {
    tasks: [JoinHandle<()>; 2],
    pub proxy_addr: SocketAddr,
    pub dns_addr: SocketAddr,
}

impl Egress {
    /// 待ち受けを始める。通信の記録は、返した受信側に届く。
    pub async fn start(
        listen: Listen,
        routes: Vec<Route>,
        ca: Arc<CertificateAuthority>,
        upstream: Arc<Upstream>,
    ) -> anyhow::Result<(Self, mpsc::Receiver<EgressEvent>)> {
        let tcp = TcpListener::bind((listen.gateway, listen.proxy_port))
            .await
            .with_context(|| {
                format!(
                    "failed to bind proxy on {}:{}",
                    listen.gateway, listen.proxy_port
                )
            })?;
        let udp = UdpSocket::bind((listen.gateway, listen.dns_port))
            .await
            .with_context(|| {
                format!(
                    "failed to bind DNS on {}:{}",
                    listen.gateway, listen.dns_port
                )
            })?;
        let (proxy_addr, dns_addr) = (tcp.local_addr()?, udp.local_addr()?);
        let (events, receiver) = mpsc::channel(MAX_IN_FLIGHT);
        let session = Arc::new(proxy::Session::new(listen, routes, ca, upstream, events)?);
        let tasks = [
            tokio::spawn(proxy::serve(tcp, session.clone())),
            tokio::spawn(dns::serve(udp, session)),
        ];
        let egress = Self {
            tasks,
            proxy_addr,
            dns_addr,
        };
        Ok((egress, receiver))
    }
}

impl Drop for Egress {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_containers_on_the_same_network_are_accepted() {
        let listen = Listen {
            gateway: Ipv4Addr::new(172, 18, 0, 1),
            prefix_len: 16,
            proxy_port: 0,
            dns_port: 0,
        };
        for (peer, expected) in [
            ("172.18.0.2:1", true),
            ("172.18.255.9:1", true),
            ("172.18.0.1:1", false),
            ("172.19.0.2:1", false),
            ("127.0.0.1:1", false),
            ("[::1]:1", false),
        ] {
            assert_eq!(listen.accepts(peer.parse().unwrap()), expected, "{peer}");
        }
    }

    #[test]
    fn credential_is_not_printed() {
        let header = InjectedHeader::new("x-api-key", "real-key").unwrap();
        assert!(!format!("{header:?}").contains("real-key"));
        let error = InjectedHeader::new("x-api-key", "real\nkey").unwrap_err();
        assert!(!format!("{error:?}").contains("real"));
    }
}
