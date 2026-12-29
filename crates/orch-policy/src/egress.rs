use std::fmt;

use serde::Deserialize;

/// コンテナから接続してよい宛先。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub id: String,
    /// 完全一致で照合する。ワイルドカードは使えない。
    pub host: String,
    #[serde(default = "https_port")]
    pub port: u16,
    /// 許可するリクエスト。どれにも一致しなければ拒否する。
    pub allow: Vec<AllowRule>,
    #[serde(default)]
    pub credential: Option<Credential>,
    /// 宛先がプライベートアドレスに解決されることを許す。
    #[serde(default)]
    pub private_network: bool,
}

fn https_port() -> u16 {
    443
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
    pub methods: Vec<String>,
    /// `*` は1区切り、末尾の `**` は残り全部に一致する。
    pub path: String,
}

/// egressd がリクエストに付ける資格情報。値はポリシーに書かず、名前だけを書く。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub secret: String,
    pub header: String,
    /// 値の前に付ける文字列。`Bearer ` など。
    #[serde(default)]
    pub prefix: String,
    /// コンテナ内でダミーの値を設定する環境変数。
    #[serde(default)]
    pub dummy_env: Option<String>,
}

/// 拒否の内容。エージェントにそのまま返すので、理由と代替手段を含める。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub rule: String,
    pub reason: String,
    pub hint: &'static str,
}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "拒否しました: {}（ルール: {}）。{}",
            self.reason, self.rule, self.hint
        )
    }
}

const ADD_TO_POLICY: &str =
    "必要な宛先や操作は、ポリシーの egress/ に追加する変更を提案してください";

/// 1つのエージェントに許可された宛先の一覧。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressRules {
    pub destinations: Vec<Destination>,
}

impl EgressRules {
    /// 接続先を判定する。
    pub fn check_connect(&self, host: &str, port: u16) -> Result<&Destination, Denial> {
        let host = normalize_host(host);
        self.destinations
            .iter()
            .find(|d| d.host == host && d.port == port)
            .ok_or_else(|| Denial {
                rule: "egress".into(),
                reason: format!("{host}:{port} は許可された宛先にありません"),
                hint: ADD_TO_POLICY,
            })
    }

    /// 名前解決を判定する。
    pub fn check_resolve(&self, name: &str) -> Result<&Destination, Denial> {
        let name = normalize_host(name);
        self.destinations
            .iter()
            .find(|d| d.host == name)
            .ok_or_else(|| Denial {
                rule: "egress".into(),
                reason: format!("{name} は許可された宛先にありません"),
                hint: ADD_TO_POLICY,
            })
    }
}

fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

impl Destination {
    /// メソッドとパス（クエリを除く）を判定する。
    pub fn check_request(&self, method: &str, path: &str) -> Result<(), Denial> {
        let deny = |reason| Denial {
            rule: format!("egress/{}", self.id),
            reason,
            hint: ADD_TO_POLICY,
        };
        let decoded = decode_path(path)
            .ok_or_else(|| deny(format!("{} へのパスの書き方が曖昧です", self.host)))?;
        // 転送先が `%2F` を区切りと見るかは分からないので、どちらの読み方でも許可される場合だけ通す。
        let allowed = [path, decoded.as_str()].iter().all(|path| {
            self.allow
                .iter()
                .any(|rule| rule.methods.iter().any(|m| m == method) && matches(&rule.path, path))
        });
        if allowed {
            Ok(())
        } else {
            Err(deny(format!(
                "{} への {method} {path} は許可されていません",
                self.host
            )))
        }
    }
}

/// パスを復号する。サーバーによって解釈が分かれる書き方なら `None` を返す。
fn decode_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            let value = u8::try_from(high * 16 + low).ok()?;
            // 二重エンコードを通さない。
            if value == b'%' {
                return None;
            }
            decoded.push(value);
        } else {
            decoded.push(byte);
        }
    }
    if decoded.iter().any(|b| b.is_ascii_control() || *b == b'\\') {
        return None;
    }
    let decoded = String::from_utf8(decoded).ok()?;
    let is_dot_segment = |segment: &str| {
        let name = segment.split(';').next().unwrap_or(segment);
        name == "." || name == ".."
    };
    if decoded.contains("//") || decoded.split('/').any(is_dot_segment) {
        return None;
    }
    Some(decoded)
}

fn matches(pattern: &str, path: &str) -> bool {
    let mut segments = path.split('/');
    for expected in pattern.split('/') {
        if expected == "**" {
            return true;
        }
        match segments.next() {
            Some(actual) if expected == actual || (expected == "*" && !actual.is_empty()) => {}
            _ => return false,
        }
    }
    segments.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn destination(rules: &[(&str, &str)]) -> Destination {
        Destination {
            id: "test".into(),
            host: "api.example.com".into(),
            port: 443,
            allow: rules
                .iter()
                .map(|(method, path)| AllowRule {
                    methods: vec![(*method).into()],
                    path: (*path).into(),
                })
                .collect(),
            credential: None,
            private_network: false,
        }
    }

    #[test]
    fn only_listed_hosts_and_ports_are_reachable() {
        let rules = EgressRules {
            destinations: vec![destination(&[])],
        };
        for host in ["api.example.com", "API.Example.COM", "api.example.com."] {
            assert!(rules.check_connect(host, 443).is_ok(), "{host}");
            assert!(rules.check_resolve(host).is_ok(), "{host}");
        }
        assert!(rules.check_connect("api.example.com", 80).is_err());
        for host in [
            "",
            "example.com",
            "x.api.example.com",
            "api.example.com.evil.test",
            "api.example.com..",
            "192.0.2.1",
        ] {
            assert!(rules.check_connect(host, 443).is_err(), "{host}");
            assert!(rules.check_resolve(host).is_err(), "{host}");
        }
    }

    #[test]
    fn empty_rules_deny_everything() {
        assert!(EgressRules::default().check_connect("a.test", 443).is_err());
        assert!(destination(&[]).check_request("GET", "/").is_err());
    }

    #[test]
    fn method_and_path_must_match_the_same_rule() {
        let d = destination(&[("GET", "/**"), ("POST", "/v1/messages"), ("PUT", "/a/*/c")]);
        let cases = [
            ("GET", "/", true),
            ("GET", "/any/thing", true),
            ("POST", "/v1/messages", true),
            ("POST", "/v1/messages/batches", false),
            ("POST", "/v1/files", false),
            ("POST", "/v1/messages/", false),
            ("PUT", "/a/b/c", true),
            ("PUT", "/a//c", false),
            ("PUT", "/a/b/b/c", false),
            ("DELETE", "/any", false),
            ("get", "/any", false),
        ];
        for (method, path, allowed) in cases {
            assert_eq!(
                d.check_request(method, path).is_ok(),
                allowed,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn ambiguous_paths_are_denied() {
        let d = destination(&[("GET", "/v1/public/**")]);
        assert!(d.check_request("GET", "/v1/public/@scope%2Fname").is_ok());
        for path in [
            "/v1/public/../files",
            "/v1/public/%2e%2E/files",
            "/v1/public/..%2ffiles",
            "/v1/public/..;x/files",
            "/v1/public/%252e%252e/files",
            "/v1/public/..%5cfiles",
            "/v1/public//files",
            "/v1/public/%00",
            "/v1/public/%zz",
            "/v1/public/%2",
            "v1/public/a",
        ] {
            assert!(d.check_request("GET", path).is_err(), "{path}");
        }
    }

    #[test]
    fn encoded_separator_must_be_allowed_in_both_readings() {
        let d = destination(&[("GET", "/packages/*")]);
        assert!(d.check_request("GET", "/packages/name").is_ok());
        assert!(d.check_request("GET", "/packages/name%2Fsecret").is_err());
    }

    #[test]
    fn denial_explains_rule_and_alternative() {
        let message = destination(&[])
            .check_request("PUT", "/x")
            .unwrap_err()
            .to_string();
        assert!(message.contains("egress/test"), "{message}");
        assert!(message.contains("PUT /x"), "{message}");
        assert!(message.contains(ADD_TO_POLICY), "{message}");
    }
}
