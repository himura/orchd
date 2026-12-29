//! エージェントのコンテナと、そのネットワーク、ボリュームの管理。

mod container;
mod firewall;

use std::collections::HashMap;
use std::net::Ipv4Addr;

use anyhow::{Context, bail, ensure};
use bollard::Docker;
use bollard::errors::Error as DockerError;
use bollard::models::{NetworkCreateRequest, NetworkInspect, SystemInfo, VolumeCreateRequest};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, CreateImageOptionsBuilder, InspectImageOptions,
    InspectNetworkOptions, ListContainersOptionsBuilder, ListNetworksOptionsBuilder,
    RemoveContainerOptionsBuilder, RemoveVolumeOptions, StartContainerOptions,
    StopContainerOptionsBuilder, WaitContainerOptions,
};
use futures_util::{StreamExt, TryStreamExt};
use orch_policy::Agent;

pub use container::{AgentContainer, container_name};
pub use firewall::Firewall;

const AGENT_LABEL: &str = "dev.orchd.agent";
const SESSION_LABEL: &str = "dev.orchd.session";
const STOP_TIMEOUT_SECONDS: i32 = 10;

/// 隔離が弱まる構成を、承知のうえで許すかどうか。
#[derive(Debug, Clone, Copy, Default)]
pub struct Relaxations {
    /// root で動く Docker を許す。
    pub allow_rootful: bool,
    /// CPU、メモリ、PID 数の上限が効かない Docker を許す。
    pub allow_missing_limits: bool,
}

/// エージェント専用のネットワーク。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentNetwork {
    pub gateway: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Clone)]
pub struct Runtime {
    docker: Docker,
}

impl Runtime {
    /// `DOCKER_HOST` か既定のソケットにつなぎ、必要な隔離ができるかを確かめる。
    pub async fn connect(relaxations: Relaxations) -> anyhow::Result<Self> {
        let docker = Docker::connect_with_unix_defaults()
            .context("failed to find the Docker socket")?
            .negotiate_version()
            .await
            .context("failed to connect to Docker")?;
        let info = docker.info().await.context("failed to query Docker")?;
        check_daemon(&info, relaxations)?;
        Ok(Self { docker })
    }

    /// 前回の orchd が残したコンテナとネットワークを消す。ワークスペースは残す。
    pub async fn remove_leftovers(&self) -> anyhow::Result<()> {
        let filters = HashMap::from([("label", vec![AGENT_LABEL])]);
        let options = ListContainersOptionsBuilder::new()
            .all(true)
            .filters(&filters)
            .build();
        for container in self.docker.list_containers(Some(options)).await? {
            if let Some(id) = container.id {
                tracing::info!(container = id, "removing a leftover container");
                self.remove_container(&id).await?;
            }
        }
        let options = ListNetworksOptionsBuilder::new().filters(&filters).build();
        for network in self.docker.list_networks(Some(options)).await? {
            if let Some(id) = network.id {
                tracing::info!(network = id, "removing a leftover network");
                self.docker.remove_network(&id).await?;
            }
        }
        Ok(())
    }

    /// 外へのルートを持たない、このエージェントだけのネットワークを作る。
    pub async fn create_network(
        &self,
        agent_id: &str,
        session_id: &str,
    ) -> anyhow::Result<AgentNetwork> {
        let name = container_name(agent_id);
        self.docker
            .create_network(network_request(agent_id, session_id))
            .await
            .context("failed to create the agent network")?;
        let network = self
            .docker
            .inspect_network(&name, None::<InspectNetworkOptions>)
            .await?;
        parse_network(&network)
    }

    pub async fn ensure_image(&self, image: &str) -> anyhow::Result<()> {
        match self
            .docker
            .inspect_image(image, None::<InspectImageOptions>)
            .await
        {
            Ok(_) => return Ok(()),
            Err(error) if is_status(&error, 404) => {}
            Err(error) => return Err(error).context("failed to inspect the agent image"),
        }
        if !image.contains('@') {
            bail!("agent image {image} does not exist on this host");
        }
        tracing::info!(image, "pulling the agent image");
        let options = CreateImageOptionsBuilder::new().from_image(image).build();
        self.docker
            .create_image(Some(options), None, None)
            .try_for_each(|_| async { Ok(()) })
            .await
            .with_context(|| format!("failed to pull {image}"))
    }

    /// ワークスペースのボリュームを用意する。すでにあれば、そのまま使う。
    pub async fn ensure_workspace(&self, agent: &Agent) -> anyhow::Result<()> {
        let driver_opts = agent
            .resources
            .disk
            .map(|bytes| HashMap::from([("size".to_owned(), bytes.to_string())]));
        self.docker
            .create_volume(VolumeCreateRequest {
                name: Some(container::workspace_name(&agent.id)),
                driver_opts,
                labels: Some(HashMap::from([(AGENT_LABEL.to_owned(), agent.id.clone())])),
                ..Default::default()
            })
            .await
            .context(
                "failed to create the workspace volume (resources.disk needs a Docker data \
                 directory on a filesystem with project quotas)",
            )?;
        Ok(())
    }

    pub async fn start_container(&self, container: &AgentContainer<'_>) -> anyhow::Result<()> {
        let name = container_name(&container.agent.id);
        let options = CreateContainerOptionsBuilder::new().name(&name).build();
        let created = self
            .docker
            .create_container(Some(options), container.to_request())
            .await
            .context("failed to create the agent container")?;
        for warning in created.warnings {
            tracing::warn!(container = name, warning, "Docker reported a warning");
        }
        self.docker
            .start_container(&name, None::<StartContainerOptions>)
            .await
            .context("failed to start the agent container")?;
        Ok(())
    }

    /// コンテナが終わるまで待ち、終了コードを返す。
    pub async fn wait(&self, agent_id: &str) -> anyhow::Result<i64> {
        let name = container_name(agent_id);
        let mut results = self
            .docker
            .wait_container(&name, None::<WaitContainerOptions>);
        match results.next().await {
            Some(Ok(response)) => Ok(response.status_code),
            // bollard は 0 以外の終了コードをエラーとして返す。
            Some(Err(DockerError::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(error)) => Err(error).context("failed to wait for the agent container"),
            None => bail!("Docker stopped reporting on the agent container"),
        }
    }

    /// コンテナとネットワークを消す。すでにないものは無視する。
    pub async fn remove_agent(&self, agent_id: &str) -> anyhow::Result<()> {
        let name = container_name(agent_id);
        let options = StopContainerOptionsBuilder::new()
            .t(STOP_TIMEOUT_SECONDS)
            .build();
        if let Err(error) = self.docker.stop_container(&name, Some(options)).await
            && !is_status(&error, 404)
            && !is_status(&error, 304)
        {
            tracing::warn!(container = name, %error, "failed to stop gracefully");
        }
        self.remove_container(&name).await?;
        match self.docker.remove_network(&name).await {
            Err(error) if !is_status(&error, 404) => {
                Err(error).context("failed to remove the agent network")
            }
            _ => Ok(()),
        }
    }

    pub async fn remove_workspace(&self, agent_id: &str) -> anyhow::Result<()> {
        let name = container::workspace_name(agent_id);
        match self
            .docker
            .remove_volume(&name, None::<RemoveVolumeOptions>)
            .await
        {
            Err(error) if !is_status(&error, 404) => {
                Err(error).context("failed to remove the workspace volume")
            }
            _ => Ok(()),
        }
    }

    async fn remove_container(&self, name: &str) -> anyhow::Result<()> {
        // `v` で消えるのは無名のボリュームだけで、ワークスペースは残る。
        let options = RemoveContainerOptionsBuilder::new()
            .force(true)
            .v(true)
            .build();
        match self.docker.remove_container(name, Some(options)).await {
            Err(error) if !is_status(&error, 404) => {
                Err(error).context("failed to remove the agent container")
            }
            _ => Ok(()),
        }
    }
}

fn is_status(error: &DockerError, expected: u16) -> bool {
    matches!(error, DockerError::DockerResponseServerError { status_code, .. } if *status_code == expected)
}

fn check_daemon(info: &SystemInfo, relaxations: Relaxations) -> anyhow::Result<()> {
    let has_runsc = info
        .runtimes
        .as_ref()
        .is_some_and(|runtimes| runtimes.contains_key(container::RUNSC));
    ensure!(
        has_runsc,
        "the gVisor runtime \"runsc\" is not registered with Docker"
    );

    let rootless = info
        .security_options
        .iter()
        .flatten()
        .any(|option| option.split(',').any(|part| part == "name=rootless"));
    if !rootless {
        ensure!(
            relaxations.allow_rootful,
            "Docker is running as root; use rootless Docker or pass --allow-rootful"
        );
        tracing::warn!("Docker is running as root");
    }

    let missing: Vec<_> = [
        ("cpu", info.cpu_cfs_quota),
        ("memory", info.memory_limit),
        ("pids", info.pids_limit),
    ]
    .into_iter()
    .filter(|(_, supported)| *supported != Some(true))
    .map(|(name, _)| name)
    .collect();
    if !missing.is_empty() {
        let missing = missing.join(", ");
        ensure!(
            relaxations.allow_missing_limits,
            "Docker cannot enforce these limits: {missing}; enable cgroup v2 delegation or pass \
             --allow-missing-limits"
        );
        tracing::warn!(missing, "Docker cannot enforce some resource limits");
    }
    Ok(())
}

fn network_request(agent_id: &str, session_id: &str) -> NetworkCreateRequest {
    NetworkCreateRequest {
        name: container_name(agent_id),
        driver: Some("bridge".into()),
        internal: Some(true),
        enable_ipv6: Some(false),
        options: Some(HashMap::from([(
            "com.docker.network.bridge.name".into(),
            firewall::bridge_name(session_id),
        )])),
        labels: Some(labels(agent_id, session_id)),
        ..Default::default()
    }
}

fn parse_network(network: &NetworkInspect) -> anyhow::Result<AgentNetwork> {
    ensure!(
        network.internal == Some(true),
        "Docker did not create an internal network"
    );
    let config = network
        .ipam
        .as_ref()
        .and_then(|ipam| ipam.config.as_ref())
        .and_then(|configs| configs.first())
        .context("the agent network has no address range")?;
    let gateway = config
        .gateway
        .as_deref()
        .context("the agent network has no gateway")?;
    let (_, prefix_len) = config
        .subnet
        .as_deref()
        .and_then(|subnet| subnet.split_once('/'))
        .context("the agent network has no subnet")?;
    Ok(AgentNetwork {
        gateway: gateway.parse().context("invalid gateway address")?,
        prefix_len: prefix_len.parse().context("invalid subnet")?,
    })
}

fn labels(agent_id: &str, session_id: &str) -> HashMap<String, String> {
    HashMap::from([
        (AGENT_LABEL.to_owned(), agent_id.to_owned()),
        (SESSION_LABEL.to_owned(), session_id.to_owned()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::Runtime as DockerRuntime;

    fn daemon() -> SystemInfo {
        SystemInfo {
            runtimes: Some(HashMap::from([("runsc".into(), DockerRuntime::default())])),
            security_options: Some(vec![
                "name=seccomp,profile=builtin".into(),
                "name=rootless".into(),
            ]),
            cpu_cfs_quota: Some(true),
            memory_limit: Some(true),
            pids_limit: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn weak_daemons_are_refused_unless_explicitly_allowed() {
        let strict = Relaxations::default();
        assert!(check_daemon(&daemon(), strict).is_ok());

        let mut rootful = daemon();
        rootful.security_options = None;
        assert!(check_daemon(&rootful, strict).is_err());
        let relaxed = Relaxations {
            allow_rootful: true,
            ..strict
        };
        assert!(check_daemon(&rootful, relaxed).is_ok());

        let mut unlimited = daemon();
        unlimited.pids_limit = None;
        assert!(check_daemon(&unlimited, relaxed).is_err());
        let relaxed = Relaxations {
            allow_missing_limits: true,
            ..strict
        };
        assert!(check_daemon(&unlimited, relaxed).is_ok());

        let mut without_gvisor = daemon();
        without_gvisor.runtimes = None;
        let relaxed = Relaxations {
            allow_rootful: true,
            allow_missing_limits: true,
        };
        assert!(check_daemon(&without_gvisor, relaxed).is_err());
    }
}
