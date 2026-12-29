//! orchd 本体。ポリシーを読み込み、エージェントと管理用 API を動かす。

mod api;
mod manager;

use std::fs::{self, DirBuilder, File, TryLockError};
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use orch_egress::{CertificateAuthority, DNS_PORT, PROXY_PORT, Upstream};
use orch_policy::Policy;
use orch_runtime::{Firewall, Relaxations, Runtime};
use orch_store::Store;
use tracing::info;

use manager::Manager;

#[derive(Debug, Clone)]
pub struct Config {
    pub policy_dir: PathBuf,
    pub state_dir: PathBuf,
    /// 資格情報を1つずつ、ポリシーに書いた名前のファイルで置いたディレクトリ。
    pub secrets_dir: Option<PathBuf>,
    pub socket: PathBuf,
    pub relaxations: Relaxations,
}

/// `shutdown` が終わるまで動かし、最後にすべてのエージェントを止める。
pub async fn run(
    config: Config,
    upstream: Upstream,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let policy = load_policy(&config.policy_dir).context("failed to load the policy")?;
    info!(agents = policy.agents.len(), "policy loaded");

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config.state_dir)
        .context("failed to create the state directory")?;
    let _lock = lock(&config.state_dir)?;
    let store = Store::open(&config.state_dir.join("events.db")).await?;

    let runtime = Runtime::connect(config.relaxations).await?;
    runtime.remove_leftovers().await?;
    let firewall = Firewall {
        proxy_port: PROXY_PORT,
        dns_port: DNS_PORT,
    };
    firewall
        .apply()
        .await
        .context("failed to set up the firewall")?;

    let manager = Arc::new(Manager::new(
        policy,
        runtime,
        firewall,
        store.clone(),
        CertificateAuthority::generate()?,
        upstream,
        &config,
    )?);
    let listener = api::bind(&config.socket)?;
    info!(socket = %config.socket.display(), "orchd is ready");
    let served = tokio::select! {
        result = api::serve(listener, manager.clone(), store) => result,
        () = shutdown => Ok(()),
    };
    manager.shut_down().await;
    let _ = fs::remove_file(&config.socket);
    served
}

/// 同じ状態ディレクトリで2つ目の orchd が動いて、エージェントを消し合うのを防ぐ。
fn lock(state_dir: &Path) -> anyhow::Result<File> {
    let file = File::create(state_dir.join("lock")).context("failed to create the lock file")?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!("another orchd is using {}", state_dir.display()),
        Err(TryLockError::Error(error)) => Err(error).context("failed to lock the state directory"),
    }
}

fn load_policy(directory: &Path) -> anyhow::Result<Policy> {
    let mut files = Vec::new();
    collect_files(directory, "", &mut files)?;
    Ok(Policy::parse(
        files
            .iter()
            .map(|(path, content)| (path.as_str(), content.as_str())),
    )?)
}

fn collect_files(
    directory: &Path,
    prefix: &str,
    files: &mut Vec<(String, String)>,
) -> anyhow::Result<()> {
    let describe = |path: &Path| format!("failed to read {}", path.display());
    for entry in fs::read_dir(directory).with_context(|| describe(directory))? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| format!("invalid file name: {}", path.display()))?;
        // .git や、エディターの一時ファイル。
        if name.starts_with('.') {
            continue;
        }
        let relative = format!("{prefix}{name}");
        if path.is_dir() {
            collect_files(&path, &format!("{relative}/"), files)?;
        } else if prefix.is_empty() {
            // ルート直下の README などはポリシーではない。
            if relative.ends_with(".yaml") || relative.ends_with(".yml") {
                bail!("{relative}: policy files must be in agents/ or egress/");
            }
        } else {
            let content = fs::read_to_string(&path).with_context(|| describe(&path))?;
            files.push((relative, content));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_policy_is_valid() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/policy");
        let policy = load_policy(&directory).unwrap();
        let agent = &policy.agents["claude-dev"];
        assert!(agent.egress.check_connect("api.anthropic.com", 443).is_ok());
    }

    #[test]
    fn misplaced_policy_files_are_errors() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("README.md"), "").unwrap();
        assert!(load_policy(directory.path()).unwrap().agents.is_empty());
        fs::write(directory.path().join("claude-dev.yaml"), "").unwrap();
        assert!(load_policy(directory.path()).is_err());
    }

    #[test]
    fn a_state_directory_is_used_by_one_orchd() {
        let directory = tempfile::tempdir().unwrap();
        let first = lock(directory.path()).unwrap();
        assert!(lock(directory.path()).is_err());
        drop(first);
        assert!(lock(directory.path()).is_ok());
    }
}
