# orchd

AI エージェントを強く隔離したコンテナで動かし、コンテナの外に影響する操作を決定論的なポリシーと人の承認で制御するオーケストレーターです。

設計は [docs/design.md](docs/design.md) にあります。現在は初期設定だけの段階で、隔離や承認の機能はまだ実装していません。

## 構成

| crate | 内容 |
| --- | --- |
| `crates/orch-policy` | ポリシーの判定。I/O を持たない |
| `crates/orchd` | デーモン本体 |
| `crates/orch-cli` | `orch` コマンド |

ほかの crate は、設計書の「実装の段階」に合わせて追加します。

## 開発

Rust のバージョンは `rust-toolchain.toml` で固定しています。rustup があれば自動で入ります。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run -p orchd    # RUST_LOG=debug でログを増やす。Ctrl-C か SIGTERM で終了
```
