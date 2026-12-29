use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use orch_egress::Upstream;
use orch_runtime::Relaxations;
use orchd::Config;
use tokio::signal::unix::{SignalKind, signal};
use tracing::info;
use tracing_subscriber::EnvFilter;

/// エージェントを隔離したコンテナで動かすデーモン。
#[derive(Debug, Parser)]
#[command(version)]
struct Args {
    /// ポリシーのディレクトリ
    #[arg(long, env = "ORCHD_POLICY_DIR", default_value = "/etc/orchd/policy")]
    policy_dir: PathBuf,
    /// イベントの記録などを置くディレクトリ
    #[arg(long, env = "ORCHD_STATE_DIR", default_value = "/var/lib/orchd")]
    state_dir: PathBuf,
    /// 資格情報のファイルを置いたディレクトリ（systemd の credentials に対応）
    #[arg(long, env = "CREDENTIALS_DIRECTORY")]
    secrets_dir: Option<PathBuf>,
    /// 管理用の Unix ソケット
    #[arg(long, env = "ORCHD_SOCKET", default_value = "/run/orchd/orchd.sock")]
    socket: PathBuf,
    /// root で動く Docker を許す（隔離が弱くなる）
    #[arg(long)]
    allow_rootful: bool,
    /// CPU、メモリ、PID 数の上限が効かない Docker を許す（隔離が弱くなる）
    #[arg(long)]
    allow_missing_limits: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();

    let mut sigterm = signal(SignalKind::terminate()).context("failed to listen for SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("failed to listen for SIGINT")?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => info!("received SIGTERM"),
            _ = sigint.recv() => info!("received SIGINT"),
        }
    };

    info!(version = env!("CARGO_PKG_VERSION"), "orchd started");
    let config = Config {
        policy_dir: args.policy_dir,
        state_dir: args.state_dir,
        secrets_dir: args.secrets_dir,
        socket: args.socket,
        relaxations: Relaxations {
            allow_rootful: args.allow_rootful,
            allow_missing_limits: args.allow_missing_limits,
        },
    };
    orchd::run(config, Upstream::system()?, shutdown).await?;
    info!("orchd stopped");
    Ok(())
}
