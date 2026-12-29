use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::UnixStream;

/// orchd を操作するコマンド。
#[derive(Debug, Parser)]
#[command(name = "orch", version, arg_required_else_help = true)]
struct Cli {
    /// orchd の管理用ソケット
    #[arg(
        long,
        global = true,
        env = "ORCHD_SOCKET",
        default_value = "/run/orchd/orchd.sock"
    )]
    socket: PathBuf,
    /// JSON で出力する
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// エージェントの起動と停止
    #[command(subcommand)]
    Agent(AgentCommand),
    /// 記録されたイベントを、新しいものから選んで古い順に表示する
    Events(EventsArgs),
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// ポリシーにあるエージェントと状態を表示する
    List,
    /// エージェントを起動する
    Start { id: AgentId },
    /// エージェントを止める
    Stop {
        id: AgentId,
        /// ワークスペースも消す（元に戻せない）
        #[arg(long)]
        delete_workspace: bool,
    },
}

#[derive(Debug, Args)]
struct EventsArgs {
    /// このエージェントのイベントだけを表示する
    #[arg(long)]
    agent: Option<AgentId>,
    /// 表示する件数（最大 1000）
    #[arg(long, default_value_t = 50)]
    limit: u32,
}

/// URL にそのまま入れられることを確かめた、エージェントの ID。
#[derive(Debug, Clone)]
struct AgentId(String);

impl std::str::FromStr for AgentId {
    type Err = &'static str;

    fn from_str(id: &str) -> Result<Self, Self::Err> {
        let is_valid = !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        is_valid
            .then(|| Self(id.to_owned()))
            .ok_or("英小文字、数字、ハイフンだけを使えます")
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli).await {
        Ok(output) => {
            // `| head` などで先に閉じられても、エラーにしない。
            let _ = std::io::stdout().write_all(output.as_bytes());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("エラー: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: &Cli) -> anyhow::Result<String> {
    let (method, path) = request_line(&cli.command);
    let response = call(&cli.socket, method, &path).await?;
    if cli.json {
        return Ok(format!("{response:#}\n"));
    }
    Ok(match &cli.command {
        Command::Agent(AgentCommand::List) => format_agents(&response),
        Command::Agent(AgentCommand::Start { id: AgentId(id) }) => {
            format!("{id} を起動しました。docker attach orch-{id} で操作できます。\n")
        }
        Command::Agent(AgentCommand::Stop {
            id: AgentId(id),
            delete_workspace,
        }) => {
            let workspace = if *delete_workspace {
                "ワークスペースも消しました"
            } else {
                "ワークスペースは残っています"
            };
            format!("{id} を止めました。{workspace}。\n")
        }
        Command::Events(_) => format_events(&response),
    })
}

fn request_line(command: &Command) -> (Method, String) {
    match command {
        Command::Agent(AgentCommand::List) => (Method::GET, "/v1/agents".into()),
        Command::Agent(AgentCommand::Start { id: AgentId(id) }) => {
            (Method::POST, format!("/v1/agents/{id}/start"))
        }
        Command::Agent(AgentCommand::Stop {
            id: AgentId(id),
            delete_workspace,
        }) => (
            Method::POST,
            format!("/v1/agents/{id}/stop?delete_workspace={delete_workspace}"),
        ),
        Command::Events(EventsArgs { agent, limit }) => {
            let mut path = format!("/v1/events?limit={limit}");
            if let Some(AgentId(agent)) = agent {
                path.push_str("&agent=");
                path.push_str(agent);
            }
            (Method::GET, path)
        }
    }
}

async fn call(socket: &Path, method: Method, path: &str) -> anyhow::Result<Value> {
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("orchd に接続できません（{}）", socket.display()))?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "orchd")
        .body(Empty::<Bytes>::new())?;
    let response = sender.send_request(request).await?;
    let status = response.status();
    let body = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        let message = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|body| Some(body.get("error")?.as_str()?.to_owned()));
        bail!(message.unwrap_or_else(|| format!("orchd が {status} を返しました")));
    }
    serde_json::from_slice(&body).context("orchd の応答を読めません")
}

fn format_agents(agents: &Value) -> String {
    let mut output = String::new();
    for agent in agents.as_array().into_iter().flatten() {
        let _ = writeln!(
            output,
            "{:<24} {}",
            text(&agent["id"]),
            text(&agent["state"])
        );
    }
    output
}

fn format_events(events: &Value) -> String {
    let mut output = String::new();
    for event in events.as_array().into_iter().flatten() {
        let _ = writeln!(
            output,
            "{} {:<15} {:<16} {}",
            format_time(event["at_ms"].as_i64().unwrap_or_default()),
            text(&event["kind"]),
            text(&event["agent_id"]),
            event["detail"]
        );
    }
    output
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("-")
}

/// UNIX 時間（ミリ秒）を UTC の `2026-01-02T03:04:05Z` の形にする。
fn format_time(at_ms: i64) -> String {
    let seconds = at_ms.div_euclid(1000);
    let (days, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // 3月始まりの400年周期で数える（Howard Hinnant の civil_from_days）。
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn agent_id_cannot_change_the_request() {
        for id in ["", "../x", "a/stop?x=", "A", "a b"] {
            assert!(
                Cli::try_parse_from(["orch", "agent", "start", id]).is_err(),
                "{id}"
            );
        }
        let cli = Cli::try_parse_from(["orch", "agent", "stop", "dev"]).unwrap();
        assert_eq!(
            request_line(&cli.command),
            (
                Method::POST,
                "/v1/agents/dev/stop?delete_workspace=false".into()
            )
        );
    }

    #[test]
    fn time_is_formatted_in_utc() {
        for (at_ms, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399_999, "2000-02-28T23:59:59Z"),
            (951_782_400_000, "2000-02-29T00:00:00Z"),
            (1_798_508_644_737, "2026-12-29T01:44:04Z"),
        ] {
            assert_eq!(format_time(at_ms), expected);
        }
    }
}
