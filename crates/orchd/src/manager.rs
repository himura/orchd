use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::Context;
use orch_egress::{
    CertificateAuthority, DNS_PORT, Egress, EgressEvent, InjectedHeader, Listen, PROXY_PORT, Route,
    Upstream,
};
use orch_policy::{Agent, Destination, Policy};
use orch_runtime::{AgentContainer, AgentNetwork, Firewall, Runtime};
use orch_store::{NewEvent, Store};
use serde::Serialize;
use serde_json::json;
use tokio::sync::{RwLock, mpsc};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::Config;

/// エージェントの起動と停止。ネットワーク、egress、コンテナの寿命をそろえる。
pub struct Manager {
    policy: Policy,
    runtime: Runtime,
    firewall: Firewall,
    store: Store,
    ca: Arc<CertificateAuthority>,
    upstream: Arc<Upstream>,
    secrets_dir: Option<PathBuf>,
    files_dir: PathBuf,
    ca_file: PathBuf,
    agents: Mutex<HashMap<String, State>>,
    /// 起動と停止は読み取りロックを持って進める。終了時に書き込みロックを取って `true` にし、
    /// 以後の起動を断る。
    closed: RwLock<bool>,
}

enum State {
    Starting,
    Running(Session),
    Stopping,
}

struct Session {
    id: String,
    egress: Egress,
    recorder: JoinHandle<()>,
}

#[derive(Debug, Serialize)]
pub struct AgentStatus {
    pub id: String,
    /// `stopped`、`starting`、`running`、`stopping` のどれか。
    pub state: &'static str,
    pub session_id: Option<String>,
}

#[derive(Debug)]
pub enum ManagerError {
    UnknownAgent(String),
    Conflict(String),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ManagerError {
    fn from(error: anyhow::Error) -> Self {
        Self::Internal(error)
    }
}

impl Manager {
    pub fn new(
        policy: Policy,
        runtime: Runtime,
        firewall: Firewall,
        store: Store,
        ca: CertificateAuthority,
        upstream: Upstream,
        config: &Config,
    ) -> anyhow::Result<Self> {
        // コンテナにマウントするので、Docker から見える絶対パスにする。
        let files_dir = fs::canonicalize(&config.state_dir)?.join("mounts");
        fs::create_dir_all(&files_dir)?;
        let ca_file = files_dir.join("ca.crt");
        fs::write(&ca_file, ca.certificate_pem()).context("failed to write the CA certificate")?;
        Ok(Self {
            policy,
            runtime,
            firewall,
            store,
            ca: Arc::new(ca),
            upstream: Arc::new(upstream),
            secrets_dir: config.secrets_dir.clone(),
            files_dir,
            ca_file,
            agents: Mutex::default(),
            closed: RwLock::new(false),
        })
    }

    pub fn list(&self) -> Vec<AgentStatus> {
        let states = self.states();
        self.policy
            .agents
            .keys()
            .map(|id| {
                let (state, session_id) = match states.get(id) {
                    None => ("stopped", None),
                    Some(State::Starting) => ("starting", None),
                    Some(State::Running(session)) => ("running", Some(session.id.clone())),
                    Some(State::Stopping) => ("stopping", None),
                };
                AgentStatus {
                    id: id.clone(),
                    state,
                    session_id,
                }
            })
            .collect()
    }

    /// エージェントを起動する。呼び出し側が途中でいなくなっても、最後まで進める。
    pub async fn start(self: &Arc<Self>, id: &str) -> Result<AgentStatus, ManagerError> {
        let (this, id) = (self.clone(), id.to_owned());
        join(tokio::spawn(async move { this.start_inner(&id).await })).await
    }

    /// エージェントを止める。`delete_workspace` なら、ワークスペースも消す。
    pub async fn stop(
        self: &Arc<Self>,
        id: &str,
        delete_workspace: bool,
    ) -> Result<(), ManagerError> {
        let (this, id) = (self.clone(), id.to_owned());
        join(tokio::spawn(async move {
            this.stop_inner(&id, delete_workspace).await
        }))
        .await
    }

    pub async fn shut_down(self: &Arc<Self>) {
        *self.closed.write().await = true;
        let running: Vec<String> = self.states().keys().cloned().collect();
        let stops: Vec<_> = running
            .into_iter()
            .map(|id| {
                let this = self.clone();
                tokio::spawn(async move {
                    if let Some(session) = this.take_running(&id) {
                        this.end_session(&id, session, "shutdown", None).await
                    } else {
                        Ok(())
                    }
                })
            })
            .collect();
        for stop in stops {
            if let Err(ManagerError::Internal(error)) = join(stop).await {
                error!(error = format!("{error:#}"), "failed to stop an agent");
            }
        }
    }

    async fn start_inner(self: Arc<Self>, id: &str) -> Result<AgentStatus, ManagerError> {
        let closed = self.closed.read().await;
        if *closed {
            return Err(ManagerError::Conflict("orchd は終了処理中です".into()));
        }
        let agent = self.agent(id)?;
        {
            let mut states = self.states();
            if states.contains_key(id) {
                return Err(ManagerError::Conflict(format!("{id} はすでに動いています")));
            }
            states.insert(id.to_owned(), State::Starting);
        }
        let session = match self.launch(agent).await {
            Ok(session) => session,
            Err(error) => {
                if let Err(error) = self.runtime.remove_agent(id).await {
                    warn!(
                        agent = id,
                        error = format!("{error:#}"),
                        "failed to clean up"
                    );
                }
                self.states().remove(id);
                return Err(error.into());
            }
        };
        let session_id = session.id.clone();
        info!(agent = id, session = session_id, "agent started");
        self.states().insert(id.to_owned(), State::Running(session));
        tokio::spawn(self.clone().watch(id.to_owned(), session_id.clone()));
        Ok(AgentStatus {
            id: id.to_owned(),
            state: "running",
            session_id: Some(session_id),
        })
    }

    /// 外への経路をすべて整えてから、最後にコンテナを動かす。
    async fn launch(&self, agent: &Agent) -> anyhow::Result<Session> {
        let random = getrandom::u64()
            .map_err(|error| anyhow::anyhow!("failed to create a session ID: {error}"))?;
        let session_id = &format!("{random:016x}");
        let routes = agent
            .egress
            .destinations
            .iter()
            .map(|destination| self.route(destination))
            .collect::<anyhow::Result<Vec<_>>>()?;
        self.runtime.ensure_image(&agent.image).await?;
        self.runtime.ensure_workspace(agent).await?;

        // ほかの管理ツールがルールを消していても、起動のたびに戻す。
        self.firewall.apply().await?;
        let network = self.runtime.create_network(&agent.id, session_id).await?;
        let listen = Listen {
            gateway: network.gateway,
            prefix_len: network.prefix_len,
            proxy_port: PROXY_PORT,
            dns_port: DNS_PORT,
        };
        let (egress, events) =
            Egress::start(listen, routes, self.ca.clone(), self.upstream.clone())
                .await
                .context("orchd must run in the network namespace that has Docker's bridges")?;
        let recorder = tokio::spawn(record_egress(
            self.store.clone(),
            agent.id.clone(),
            session_id.to_owned(),
            events,
        ));

        let resolv_conf = self.write_resolv_conf(&agent.id, &network)?;
        let container = AgentContainer {
            agent,
            session_id,
            network: &network,
            proxy_port: PROXY_PORT,
            ca_file: &self.ca_file,
            resolv_conf: &resolv_conf,
        };
        self.record(
            "agent.started",
            &agent.id,
            session_id,
            json!({ "image": agent.image }),
        )
        .await?;
        if let Err(error) = self.runtime.start_container(&container).await {
            self.record(
                "agent.exited",
                &agent.id,
                session_id,
                json!({ "reason": "start_failed" }),
            )
            .await?;
            return Err(error);
        }
        Ok(Session {
            id: session_id.to_owned(),
            egress,
            recorder,
        })
    }

    async fn stop_inner(
        self: Arc<Self>,
        id: &str,
        delete_workspace: bool,
    ) -> Result<(), ManagerError> {
        let _closed = self.closed.read().await;
        self.agent(id)?;
        match self.take_running(id) {
            Some(session) => self.end_session(id, session, "stopped", None).await?,
            None if self.states().contains_key(id) => {
                return Err(ManagerError::Conflict(format!(
                    "{id} は起動か停止の途中です"
                )));
            }
            None if !delete_workspace => {
                return Err(ManagerError::Conflict(format!("{id} は動いていません")));
            }
            None => {}
        }
        if delete_workspace {
            self.runtime.remove_workspace(id).await?;
        }
        Ok(())
    }

    /// コンテナが自分で終了したときに片付ける。
    async fn watch(self: Arc<Self>, id: String, session_id: String) {
        let exit_code = match self.runtime.wait(&id).await {
            Ok(code) => Some(code),
            Err(error) => {
                warn!(
                    agent = id,
                    error = format!("{error:#}"),
                    "lost track of the agent"
                );
                None
            }
        };
        let _closed = self.closed.read().await;
        // 停止の操作が先に進んでいるか、次のセッションが始まっていれば何もしない。
        let is_current = matches!(
            self.states().get(&id),
            Some(State::Running(session)) if session.id == session_id
        );
        if !is_current {
            return;
        }
        if let Some(session) = self.take_running(&id)
            && let Err(ManagerError::Internal(error)) =
                self.end_session(&id, session, "exited", exit_code).await
        {
            error!(
                agent = id,
                error = format!("{error:#}"),
                "failed to clean up"
            );
        }
    }

    /// 動いているセッションを、停止中の状態に変えて取り出す。
    fn take_running(&self, id: &str) -> Option<Session> {
        let mut states = self.states();
        let state = states.get_mut(id)?;
        match std::mem::replace(state, State::Stopping) {
            State::Running(session) => Some(session),
            other => {
                *state = other;
                None
            }
        }
    }

    async fn end_session(
        &self,
        id: &str,
        session: Session,
        reason: &str,
        exit_code: Option<i64>,
    ) -> Result<(), ManagerError> {
        let removed = self.runtime.remove_agent(id).await;
        drop(session.egress);
        // 通信の記録を書き終えてから、終了を記録する。
        if tokio::time::timeout(Duration::from_secs(5), session.recorder)
            .await
            .is_err()
        {
            warn!(agent = id, "egress events were still being written");
        }
        self.states().remove(id);
        info!(agent = id, session = session.id, reason, "agent ended");
        self.record(
            "agent.exited",
            id,
            &session.id,
            json!({ "reason": reason, "exit_code": exit_code }),
        )
        .await?;
        Ok(removed?)
    }

    fn agent(&self, id: &str) -> Result<&Agent, ManagerError> {
        self.policy
            .agents
            .get(id)
            .ok_or_else(|| ManagerError::UnknownAgent(id.to_owned()))
    }

    fn states(&self) -> MutexGuard<'_, HashMap<String, State>> {
        self.agents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn route(&self, destination: &Destination) -> anyhow::Result<Route> {
        let credential = destination
            .credential
            .as_ref()
            .map(|credential| {
                let directory = self.secrets_dir.as_ref().with_context(|| {
                    format!(
                        "secret {} is needed but no secrets directory is set",
                        credential.secret
                    )
                })?;
                let secret = fs::read_to_string(directory.join(&credential.secret))
                    .with_context(|| format!("failed to read secret {}", credential.secret))?;
                let secret = secret.trim_end_matches(['\r', '\n']);
                anyhow::ensure!(!secret.is_empty(), "secret {} is empty", credential.secret);
                InjectedHeader::new(
                    &credential.header,
                    &format!("{}{secret}", credential.prefix),
                )
            })
            .transpose()?;
        Ok(Route {
            destination: destination.clone(),
            credential,
        })
    }

    fn write_resolv_conf(&self, id: &str, network: &AgentNetwork) -> anyhow::Result<PathBuf> {
        let path = self.files_dir.join(format!("{id}.resolv.conf"));
        fs::write(&path, format!("nameserver {}\n", network.gateway))
            .context("failed to write resolv.conf")?;
        Ok(path)
    }

    async fn record(
        &self,
        kind: &str,
        agent_id: &str,
        session_id: &str,
        detail: serde_json::Value,
    ) -> anyhow::Result<()> {
        self.store
            .append(NewEvent {
                kind,
                agent_id: Some(agent_id),
                session_id: Some(session_id),
                detail,
            })
            .await
            .with_context(|| format!("failed to record {kind}"))?;
        Ok(())
    }
}

async fn join<T>(task: JoinHandle<Result<T, ManagerError>>) -> Result<T, ManagerError> {
    task.await
        .unwrap_or_else(|error| Err(ManagerError::Internal(error.into())))
}

/// 通信の記録を保存する。保存できなくなったら受信をやめ、以後の通信を止めさせる。
async fn record_egress(
    store: Store,
    agent_id: String,
    session_id: String,
    mut events: mpsc::Receiver<EgressEvent>,
) {
    while let Some(event) = events.recv().await {
        let kind = match event {
            EgressEvent::Request { .. } => "egress.request",
            EgressEvent::Denied { .. } => "policy.denied",
        };
        let appended = async {
            let event = NewEvent {
                kind,
                agent_id: Some(&agent_id),
                session_id: Some(&session_id),
                detail: serde_json::to_value(&event)?,
            };
            anyhow::Ok(store.append(event).await?)
        };
        if let Err(error) = appended.await {
            error!(
                agent = agent_id,
                error = format!("{error:#}"),
                "failed to record egress; blocking further traffic"
            );
            return;
        }
    }
}
