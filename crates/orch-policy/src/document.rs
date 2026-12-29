use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, de};

use crate::egress::{Destination, EgressRules};

/// gVisor 自体が約30本のスレッドを使うので、これより小さいと実用にならない。
const MIN_PIDS: u32 = 256;

/// 検証済みのポリシー全体。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Policy {
    pub agents: BTreeMap<String, Agent>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Agent {
    pub id: String,
    pub image: String,
    pub runtime: Runtime,
    /// 省略時はイメージの既定のコマンドを使う。
    pub command: Option<Vec<String>>,
    pub resources: Resources,
    pub egress: EgressRules,
}

/// エージェントに使えるランタイム。runc は選べない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Runsc,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub cpus: f64,
    #[serde(deserialize_with = "byte_size")]
    pub memory: u64,
    /// gVisor が使うホスト側のスレッド数の上限。中のプロセス1つにつき約2本使う。
    /// 超えると、fork が失敗するのではなくコンテナごと終了する。
    pub pids: u32,
    /// ワークスペースの容量。Docker の保存先がクォータに対応している場合だけ指定できる。
    #[serde(default, deserialize_with = "optional_byte_size")]
    pub disk: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
#[error("{path}: {message}")]
pub struct PolicyError {
    path: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentFile {
    id: String,
    #[serde(rename = "kind")]
    _kind: AgentKind,
    image: String,
    runtime: Runtime,
    #[serde(default)]
    command: Option<Vec<String>>,
    resources: Resources,
    #[serde(default)]
    egress: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum AgentKind {
    Agent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressFile {
    destinations: Vec<Destination>,
}

impl Policy {
    /// ポリシーを読み込む。`files` は、ポリシーのルートからの相対パスと中身の組。
    ///
    /// 読めないファイルや知らない項目が1つでもあれば、全体を失敗させる。
    pub fn parse<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Policy, PolicyError> {
        let mut egress: BTreeMap<&str, Vec<Destination>> = BTreeMap::new();
        let mut agent_files = Vec::new();
        for (path, content) in files {
            let error = |message: String| PolicyError {
                path: path.into(),
                message,
            };
            let (directory, name) = path
                .strip_suffix(".yaml")
                .and_then(|p| p.split_once('/'))
                .filter(|(_, name)| is_id(name))
                .ok_or_else(|| {
                    error("agents/<id>.yaml か egress/<名前>.yaml に置いてください".into())
                })?;
            match directory {
                "agents" => {
                    let file: AgentFile =
                        serde_saphyr::from_str(content).map_err(|e| error(e.to_string()))?;
                    if file.id != name {
                        return Err(error(format!("id「{}」がファイル名と違います", file.id)));
                    }
                    agent_files.push((path, file));
                }
                "egress" => {
                    let file: EgressFile =
                        serde_saphyr::from_str(content).map_err(|e| error(e.to_string()))?;
                    let mut ids = std::collections::BTreeSet::new();
                    for destination in &file.destinations {
                        validate_destination(destination)
                            .map_err(|m| error(format!("宛先「{}」: {m}", destination.id)))?;
                        if !ids.insert(&destination.id) {
                            return Err(error(format!("宛先「{}」が重複", destination.id)));
                        }
                    }
                    egress.insert(name, file.destinations);
                }
                _ => return Err(error(format!("{directory}/ にはまだ対応していません"))),
            }
        }

        let mut agents = BTreeMap::new();
        for (path, file) in agent_files {
            let agent = resolve_agent(file, &egress).map_err(|message| PolicyError {
                path: path.into(),
                message,
            })?;
            agents.insert(agent.id.clone(), agent);
        }
        Ok(Policy { agents })
    }
}

fn resolve_agent(
    file: AgentFile,
    egress: &BTreeMap<&str, Vec<Destination>>,
) -> Result<Agent, String> {
    if !is_pinned_image(&file.image) {
        return Err("image は digest（@sha256:...）で固定してください".into());
    }
    let resources = file.resources;
    if !(resources.cpus > 0.0 && resources.cpus <= 1024.0) {
        return Err("resources.cpus は 0 より大きい値にしてください".into());
    }
    if resources.memory < 64 << 20 {
        return Err("resources.memory は 64Mi 以上にしてください".into());
    }
    if resources.pids < MIN_PIDS {
        return Err(format!("resources.pids は {MIN_PIDS} 以上にしてください"));
    }
    if resources.disk == Some(0) {
        return Err("resources.disk は 0 より大きい値にしてください".into());
    }

    let mut destinations: Vec<Destination> = Vec::new();
    for reference in &file.egress {
        let (group, id) = match reference.split_once('/') {
            Some((group, id)) => (group, Some(id)),
            None => (reference.as_str(), None),
        };
        let selected: Vec<_> = egress
            .get(group)
            .into_iter()
            .flatten()
            .filter(|d| id.is_none_or(|id| d.id == id))
            .collect();
        if selected.is_empty() {
            return Err(format!("egress「{reference}」が見つかりません"));
        }
        for destination in selected {
            if destinations
                .iter()
                .any(|d| d.host == destination.host && d.port == destination.port)
            {
                return Err(format!(
                    "{}:{} が複数の宛先に含まれています",
                    destination.host, destination.port
                ));
            }
            destinations.push(destination.clone());
        }
    }
    Ok(Agent {
        id: file.id,
        image: file.image,
        runtime: file.runtime,
        command: file.command,
        resources,
        egress: EgressRules { destinations },
    })
}

fn validate_destination(destination: &Destination) -> Result<(), String> {
    let host = &destination.host;
    if !is_id(&destination.id) {
        return Err("id には英小文字、数字、ハイフンだけを使えます".into());
    }
    if !is_dns_name(host) {
        return Err("host は小文字のドメイン名で書いてください".into());
    }
    if host == "github.com" || host.ends_with(".github.com") {
        return Err("GitHub への直接の通信は許可できません".into());
    }
    for rule in &destination.allow {
        if rule.methods.is_empty()
            || !rule
                .methods
                .iter()
                .all(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err("methods は大文字で1つ以上書いてください".into());
        }
        if rule.methods.iter().any(|m| m == "CONNECT") {
            return Err("CONNECT は許可できません".into());
        }
        let mut segments = rule.path.split('/');
        let starts_with_slash = segments.next() == Some("");
        let segments: Vec<_> = segments.collect();
        let wildcards_are_valid = segments.iter().enumerate().all(|(i, segment)| {
            !segment.contains('*')
                || *segment == "*"
                || (*segment == "**" && i + 1 == segments.len())
        });
        if !starts_with_slash || !wildcards_are_valid {
            return Err(format!(
                "path「{}」は / で始め、* は区切り全体に、** は末尾にだけ使ってください",
                rule.path
            ));
        }
    }
    if let Some(credential) = &destination.credential {
        if !is_id(&credential.secret) {
            return Err("secret には英小文字、数字、ハイフンだけを使えます".into());
        }
        let is_token = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        if !is_token(&credential.header) {
            return Err("credential.header がヘッダー名として正しくありません".into());
        }
        if !credential
            .prefix
            .bytes()
            .all(|b| b == b' ' || b.is_ascii_graphic())
        {
            return Err("credential.prefix に使えない文字があります".into());
        }
        if credential
            .dummy_env
            .as_deref()
            .is_some_and(|name| !is_token(name) || name.contains('-'))
        {
            return Err("credential.dummy_env が環境変数名として正しくありません".into());
        }
    }
    Ok(())
}

/// Docker の名前やファイル名にそのまま使える識別子か。
fn is_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_dns_name(host: &str) -> bool {
    let labels: Vec<_> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| is_id(l) && !l.ends_with('-'))
        // IP アドレスを弾く。
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_lowercase()))
}

fn is_pinned_image(image: &str) -> bool {
    // `sha256:...` だけの形は、手元でビルドしたイメージの ID。
    let digest = match image.split_once('@') {
        Some((name, digest)) if !name.is_empty() => digest,
        Some(_) => return false,
        None => image,
    };
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn byte_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_byte_size(&text)
        .ok_or_else(|| de::Error::custom(format!("「{text}」は 512Mi や 8Gi の形で書いてください")))
}

fn optional_byte_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
    byte_size(deserializer).map(Some)
}

fn parse_byte_size(text: &str) -> Option<u64> {
    let (number, shift) = [("Ki", 10), ("Mi", 20), ("Gi", 30), ("Ti", 40)]
        .into_iter()
        .find_map(|(unit, shift)| Some((text.strip_suffix(unit)?, shift)))?;
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = number.parse::<u64>().ok()?.checked_mul(1 << shift)?;
    // Docker の API は符号付き 64 ビットで受け取る。
    i64::try_from(bytes).ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    const LLM: &str = "
destinations:
  - id: anthropic
    host: api.anthropic.com
    allow:
      - { methods: [POST], path: /v1/messages }
    credential: { secret: anthropic-api-key, header: x-api-key, dummy_env: ANTHROPIC_API_KEY }
  - id: openai
    host: api.openai.com
    allow: []
";

    fn agent(extra: &str) -> String {
        format!(
            "id: dev\nkind: agent\nimage: example/agent@{DIGEST}\nruntime: runsc\n\
             resources: {{ cpus: 1.5, memory: 8Gi, pids: 1024 }}\n{extra}\n"
        )
    }

    fn parse(files: &[(&str, &str)]) -> Result<Policy, String> {
        Policy::parse(files.iter().copied()).map_err(|e| e.to_string())
    }

    #[test]
    fn agent_gets_only_the_destinations_it_references() {
        let one = agent("egress: [llm/anthropic]");
        let policy = parse(&[("agents/dev.yaml", &one), ("egress/llm.yaml", LLM)]).unwrap();
        let dev = &policy.agents["dev"];
        assert_eq!(dev.resources.memory, 8 << 30);
        assert!(dev.egress.check_connect("api.anthropic.com", 443).is_ok());
        assert!(dev.egress.check_connect("api.openai.com", 443).is_err());

        let all = agent("egress: [llm]");
        let policy = parse(&[("egress/llm.yaml", LLM), ("agents/dev.yaml", &all)]).unwrap();
        assert_eq!(policy.agents["dev"].egress.destinations.len(), 2);

        let none = agent("");
        let policy = parse(&[("egress/llm.yaml", LLM), ("agents/dev.yaml", &none)]).unwrap();
        assert!(policy.agents["dev"].egress.destinations.is_empty());
    }

    #[test]
    fn invalid_agents_are_rejected() {
        let valid = agent("");
        assert!(parse(&[("agents/dev.yaml", &valid)]).is_ok());
        for (from, to) in [
            ("runtime: runsc", "runtime: runc"),
            ("kind: agent", "kind: service"),
            (DIGEST, "latest"),
            ("id: dev", "id: other"),
            ("8Gi", "8"),
            ("8Gi", "1Mi"),
            ("8Gi", "99999999999Ti"),
            ("pids: 1024", "pids: 255"),
            ("cpus: 1.5", "cpus: 0"),
            ("cpus: 1.5", "cpus: .nan"),
            ("runtime: runsc", "runtime: runsc\nprivileged: true"),
            ("runtime: runsc", "runtime: runsc\negress: [missing]"),
        ] {
            let broken = valid.replace(from, to);
            assert_ne!(broken, valid);
            assert!(parse(&[("agents/dev.yaml", &broken)]).is_err(), "{to}");
        }
    }

    #[test]
    fn invalid_destinations_are_rejected() {
        assert!(parse(&[("egress/llm.yaml", LLM)]).is_ok());
        for (from, to) in [
            ("api.openai.com", "github.com"),
            ("api.openai.com", "api.github.com"),
            ("api.openai.com", "\"*.openai.com\""),
            ("api.openai.com", "192.0.2.1"),
            ("api.openai.com", "localhost"),
            ("api.openai.com", "API.openai.com"),
            ("id: openai", "id: anthropic"),
            ("[POST]", "[post]"),
            ("[POST]", "[]"),
            ("/v1/messages", "v1/messages"),
            ("/v1/messages", "/v1/**/messages"),
            ("/v1/messages", "/v1/mess*"),
            ("secret: anthropic-api-key", "secret: ../key"),
            ("header: x-api-key", "header: \"x: y\""),
            ("allow: []", "allow: []\n    tunnel: true"),
        ] {
            let broken = LLM.replace(from, to);
            assert_ne!(broken, LLM);
            assert!(parse(&[("egress/llm.yaml", &broken)]).is_err(), "{to}");
        }
    }

    #[test]
    fn the_same_host_cannot_be_granted_twice() {
        let dev = agent("egress: [llm, more]");
        let files = [
            ("agents/dev.yaml", dev.as_str()),
            ("egress/llm.yaml", LLM),
            ("egress/more.yaml", LLM),
        ];
        assert!(parse(&files).unwrap_err().contains("複数の宛先"));
    }

    #[test]
    fn unsupported_files_are_rejected() {
        for path in [
            "hooks/default.yaml",
            "agents/Dev.yaml",
            "agents/a/b.yaml",
            "agents/dev.yml",
            "x.yaml",
        ] {
            assert!(parse(&[(path, "{}")]).is_err(), "{path}");
        }
    }
}
