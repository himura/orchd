# orchd

AI エージェントを強く隔離したコンテナで動かし、コンテナの外に影響する操作を決定論的なポリシーと人の承認で制御するオーケストレーターです。

設計は [docs/design.md](docs/design.md) にあります。現在は段階1（隔離とネットワーク）まで実装しています。GitHub の操作と承認はまだ使えません。

## 構成

| crate | 内容 |
| --- | --- |
| `crates/orch-policy` | ポリシーの判定。I/O を持たない |
| `crates/orch-store` | イベントの記録（SQLite） |
| `crates/orch-runtime` | コンテナ、ネットワーク、ファイアウォール |
| `crates/orch-egress` | egress プロキシと DNS |
| `crates/orchd` | デーモン本体と管理用 API |
| `crates/orch-cli` | `orch` コマンド |

ほかの crate は、設計書の「実装の段階」に合わせて追加します。

## 使い方

必要なもの：

- rootless モードの Docker。CPU、メモリ、PID 数の上限を効かせるには cgroup v2 と systemd が必要です。
- Docker に `runsc` という名前で登録した [gVisor](https://gvisor.dev/docs/user_guide/install/)。cgroup v2 の rootless Docker でデバイスのフィルターを設定できずに起動が失敗する場合は、[gVisor の文書](https://gvisor.dev/docs/user_guide/rootless/)にある `--device-cgroup=best-effort` を検討してください。
- `nft` コマンド

1. [examples/policy](examples/policy) をコピーし、`agents/` のイメージを自分のものに置き換えます。イメージは digest で固定します。`/workspace` に書き込めるユーザーで動くようにしてください。
2. API キーを、ポリシーの `secret` に書いた名前のファイルに保存します（例：`secrets/anthropic-api-key`）。
3. Docker と同じユーザーで、rootless Docker のネットワーク名前空間に入って起動します。

   ```sh
   run=$XDG_RUNTIME_DIR/dockerd-rootless
   pid=$(cat "$run/child_pid")
   nsenter -U --preserve-credentials -t "$pid" --net="/proc/$pid/root$run/netns" \
     orchd --policy-dir policy --secrets-dir secrets \
           --state-dir ~/.local/state/orchd --socket "$XDG_RUNTIME_DIR/orchd.sock"
   ```

4. 別の端末から操作します。

   ```sh
   export ORCHD_SOCKET=$XDG_RUNTIME_DIR/orchd.sock
   orch agent start claude-dev
   docker attach orch-claude-dev   # Ctrl-P Ctrl-Q で離れる
   orch events                     # 通信の記録と、拒否された操作
   orch agent stop claude-dev      # ワークスペースは残る
   ```

root で動く Docker を使う場合は、orchd を root で起動し、`--allow-rootful` を付けます。隔離は弱くなります。

## 開発

Rust のバージョンは `rust-toolchain.toml` で固定しています。rustup があれば自動で入ります。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

実際のコンテナから外に出られないことを確かめるテストは、root、`runsc` を登録した Docker、`nft` が必要です。

```sh
cargo test -p orchd --test isolation --locked -- --ignored
```
