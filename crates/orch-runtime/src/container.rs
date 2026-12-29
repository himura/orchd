use std::collections::HashMap;
use std::path::Path;

use bollard::models::{ContainerCreateBody, HostConfig, HostConfigLogConfig, Mount, MountType};
use orch_policy::{Agent, Runtime};

use crate::{AgentNetwork, labels};

pub(crate) const RUNSC: &str = "runsc";
const WORKSPACE: &str = "/workspace";
const CA_PATH: &str = "/run/orchd/ca.crt";
const TMP_OPTIONS: &str = "rw,nosuid,nodev,size=1g,mode=1777";

/// CA 証明書の場所を伝える環境変数。egressd がすべての TLS を終端するので、信頼する CA は
/// 1つで足りる。
const CA_VARIABLES: [&str; 8] = [
    "AWS_CA_BUNDLE",
    "CARGO_HTTP_CAINFO",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
];

/// エージェントのコンテナとネットワークの名前。
pub fn container_name(agent_id: &str) -> String {
    format!("orch-{agent_id}")
}

pub(crate) fn workspace_name(agent_id: &str) -> String {
    format!("orch-workspace-{agent_id}")
}

/// 起動するコンテナの内容。
pub struct AgentContainer<'a> {
    pub agent: &'a Agent,
    pub session_id: &'a str,
    pub network: &'a AgentNetwork,
    pub proxy_port: u16,
    /// ホスト側に置いた CA 証明書と resolv.conf。
    pub ca_file: &'a Path,
    pub resolv_conf: &'a Path,
}

impl AgentContainer<'_> {
    pub(crate) fn to_request(&self) -> ContainerCreateBody {
        let Agent {
            id,
            image,
            runtime,
            command,
            resources,
            egress: _,
        } = self.agent;
        let runtime = match runtime {
            Runtime::Runsc => RUNSC,
        };
        let memory = i64::try_from(resources.memory).unwrap_or(i64::MAX);
        // ポリシーの検証で 1024 以下に限っているので、桁あふれしない。
        let nano_cpus = (resources.cpus * 1e9) as i64;
        let bind = |source: &Path, target: &str| Mount {
            typ: Some(MountType::BIND),
            source: Some(source.display().to_string()),
            target: Some(target.into()),
            read_only: Some(true),
            ..Default::default()
        };

        ContainerCreateBody {
            hostname: Some(id.clone()),
            image: Some(image.clone()),
            cmd: command.clone(),
            env: Some(self.environment()),
            working_dir: Some(WORKSPACE.into()),
            labels: Some(labels(id, self.session_id)),
            // `docker attach` で対話できるようにする。
            tty: Some(true),
            open_stdin: Some(true),
            host_config: Some(HostConfig {
                runtime: Some(runtime.into()),
                network_mode: Some(container_name(id)),
                privileged: Some(false),
                cap_drop: Some(vec!["ALL".into()]),
                security_opt: Some(vec!["no-new-privileges".into()]),
                readonly_rootfs: Some(true),
                init: Some(true),
                memory: Some(memory),
                // スワップを使わせない。
                memory_swap: Some(memory),
                nano_cpus: Some(nano_cpus),
                pids_limit: Some(i64::from(resources.pids)),
                tmpfs: Some(HashMap::from([("/tmp".into(), TMP_OPTIONS.into())])),
                mounts: Some(vec![
                    Mount {
                        typ: Some(MountType::VOLUME),
                        source: Some(workspace_name(id)),
                        target: Some(WORKSPACE.into()),
                        ..Default::default()
                    },
                    bind(self.ca_file, CA_PATH),
                    // Docker 内蔵の DNS（127.0.0.11）を使わせず、egressd に向ける。
                    bind(self.resolv_conf, "/etc/resolv.conf"),
                ]),
                log_config: Some(HostConfigLogConfig {
                    typ: Some("json-file".into()),
                    config: Some(HashMap::from([
                        ("max-size".into(), "10m".into()),
                        ("max-file".into(), "3".into()),
                    ])),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn environment(&self) -> Vec<String> {
        let proxy = format!("http://{}:{}", self.network.gateway, self.proxy_port);
        let mut environment: Vec<String> =
            ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]
                .into_iter()
                .map(|name| format!("{name}={proxy}"))
                .collect();
        environment.extend(CA_VARIABLES.iter().map(|name| format!("{name}={CA_PATH}")));
        environment.extend([
            "NO_PROXY=localhost,127.0.0.1".into(),
            "no_proxy=localhost,127.0.0.1".into(),
            // Node.js の fetch は、これがないとプロキシの環境変数を見ない。
            "NODE_USE_ENV_PROXY=1".into(),
            // ルートファイルシステムは読み取り専用なので、書ける場所を HOME にする。
            format!("HOME={WORKSPACE}"),
        ]);
        environment.extend(
            self.agent
                .egress
                .destinations
                .iter()
                .filter_map(|d| d.credential.as_ref()?.dummy_env.as_ref())
                .map(|name| format!("{name}=dummy")),
        );
        environment
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orch_policy::Policy;

    fn request() -> ContainerCreateBody {
        let digest = "0".repeat(64);
        let agent = format!(
            "{{ id: dev, kind: agent, image: 'example@sha256:{digest}', runtime: runsc, \
             resources: {{ cpus: 1.5, memory: 1Gi, pids: 512 }}, egress: [llm] }}"
        );
        let llm = "destinations: [{ id: a, host: a.test, allow: [], \
                   credential: { secret: real-secret-name, header: x-api-key, dummy_env: A_KEY } }]";
        let policy = Policy::parse([
            ("agents/dev.yaml", agent.as_str()),
            ("egress/llm.yaml", llm),
        ])
        .unwrap();
        AgentContainer {
            agent: &policy.agents["dev"],
            session_id: "s1",
            network: &AgentNetwork {
                gateway: "172.18.0.1".parse().unwrap(),
                prefix_len: 16,
            },
            proxy_port: 3128,
            ca_file: Path::new("/state/ca.crt"),
            resolv_conf: Path::new("/state/resolv.conf"),
        }
        .to_request()
    }

    #[test]
    fn container_is_locked_down() {
        let host = request().host_config.unwrap();
        assert_eq!(host.runtime.as_deref(), Some("runsc"));
        assert_eq!(host.cap_drop, Some(vec!["ALL".into()]));
        assert_eq!(host.cap_add, None);
        assert_eq!(host.security_opt, Some(vec!["no-new-privileges".into()]));
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.privileged, Some(false));
        assert_eq!(host.network_mode.as_deref(), Some("orch-dev"));
        assert_eq!(host.nano_cpus, Some(1_500_000_000));
        assert_eq!(host.memory, Some(1 << 30));
        assert_eq!(host.memory_swap, host.memory);
        assert_eq!(host.pids_limit, Some(512));
        assert_eq!((host.binds, host.devices), (None, None));

        let writable: Vec<_> = host
            .mounts
            .unwrap()
            .into_iter()
            .filter(|m| m.read_only != Some(true))
            .map(|m| (m.typ.unwrap(), m.target.unwrap()))
            .collect();
        assert_eq!(writable, [(MountType::VOLUME, "/workspace".into())]);
    }

    #[test]
    fn environment_has_dummy_credentials_and_the_proxy() {
        let environment = request().env.unwrap();
        for expected in [
            "A_KEY=dummy",
            "HTTPS_PROXY=http://172.18.0.1:3128",
            "SSL_CERT_FILE=/run/orchd/ca.crt",
        ] {
            assert!(environment.iter().any(|e| e == expected), "{expected}");
        }
        assert!(!environment.iter().any(|e| e.contains("real-secret-name")));
    }
}
