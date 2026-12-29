use std::process::Stdio;

use anyhow::{Context, ensure};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const BRIDGE_PREFIX: &str = "orch-";

/// Linux のインターフェース名は15文字までなので、セッション ID の先頭だけを使う。
pub(crate) fn bridge_name(session_id: &str) -> String {
    let short: String = session_id.chars().take(10).collect();
    format!("{BRIDGE_PREFIX}{short}")
}

/// コンテナからホストへの通信を、egressd のポートだけに絞る。
///
/// Docker の internal ネットワークは外へのルートを消すだけで、コンテナからは、ホストが
/// 全アドレスで待ち受けているサービス（SSH など）にゲートウェイ経由で届いてしまう。
#[derive(Debug, Clone, Copy)]
pub struct Firewall {
    pub proxy_port: u16,
    pub dns_port: u16,
}

impl Firewall {
    /// ルールを入れ直す。Docker のブリッジと同じネットワーク名前空間で動かすこと。
    pub async fn apply(&self) -> anyhow::Result<()> {
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("failed to run nft")?;
        let mut stdin = child.stdin.take().context("nft has no stdin")?;
        // nft が先に終了した場合の原因は、下で標準エラーから報告する。
        let written = stdin.write_all(self.ruleset().as_bytes()).await;
        drop(stdin);
        let output = child.wait_with_output().await?;
        ensure!(
            output.status.success(),
            "nft failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        written.context("failed to pass rules to nft")
    }

    fn ruleset(&self) -> String {
        let Self {
            proxy_port,
            dns_port,
        } = self;
        // 1回の nft -f は全体が一度に反映されるので、入れ直す間も無防備にならない。
        format!(
            r#"table inet orchd
delete table inet orchd
table inet orchd {{
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname "{BRIDGE_PREFIX}*" jump from_agent
  }}
  chain from_agent {{
    tcp dport {proxy_port} accept
    udp dport {dns_port} accept
    drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    iifname "{BRIDGE_PREFIX}*" oifname != "{BRIDGE_PREFIX}*" drop
    iifname != "{BRIDGE_PREFIX}*" oifname "{BRIDGE_PREFIX}*" drop
  }}
}}
"#
        )
    }
}

#[cfg(test)]
mod tests {
    use super::bridge_name;

    #[test]
    fn bridge_name_fits_linux_limit_and_matches_the_firewall() {
        let name = bridge_name("0123456789abcdef");
        assert_eq!(name, "orch-0123456789");
        assert!(name.len() <= 15);
    }
}
