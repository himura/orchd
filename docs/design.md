# orchd 設計書

## 目的と前提

エージェントはコンテナ内では自由に動けるが、コンテナの外に影響する操作はすべて決定論的なオーケストレーター（以下 orchd）を経由し、原則としてユーザーの承認を必要とする。ポリシーはすべて Git で管理し、変更は PR とレビューで行う。

**前提**

- 実行環境：GPU を1枚以上積んだ単一ホスト。コンテナランタイムは Docker（rootless）。
- エージェントの種類：Claude Code などの既製 CLI、ローカル LLM を使う自作エージェント、クラウド API を使う自作エージェントの3種類を、同じ仕組みで扱う。
- 承認の窓口：Slack などのチャット通知、専用の Web UI、CLI の3つ。どれから承認しても同じ申請の状態が変わる。
- 実装言語：Rust。

**設計原則**

1. コンテナには長期の資格情報を一切置かない。GitHub トークンも API キーも、orchd または egress プロキシが外向きの通信に付与する。
2. エージェントが使い慣れたツール（gh、git、curl）は本物をそのまま使い、通信先だけを orchd に向ける。
3. 外部に影響する操作は「申請 → 決定論的チェック → （必要なら）承認 → 実行」の順に進める。判定は LLM ではなくポリシーで行う。
4. GPU などの共有資源は orchd だけが割り当てる。
5. ポリシーの変更はエージェントからは申請しかできず、反映には人間のレビューが必要。

**非目標**

- 複数ホストやクラスタでの運用（将来の拡張とし、初期の設計では扱わない）。
- 悪意ある人間のユーザーからの防御。脅威の対象は、エージェントの誤動作と、外部コンテンツを経由したプロンプトインジェクションとする。
- エージェント自体の推論品質の改善。

## 全体アーキテクチャ

コンテナからホストの外へ直接つながる経路はなく、すべての操作は orchd の中の判定を通る。資格情報を持つのは orchd とそのプロキシだけである。

```mermaid
flowchart LR
  subgraph C["コンテナ"]
    AG["エージェント<br/>gh・git・orch CLI"]
    RV["レビューエージェント<br/>申請の閲覧とレビューのみ"]
    SV["Service<br/>dev DB・推論サーバ"]
    FN["Function<br/>ComfyUI など（GPU 排他）"]
  end
  subgraph H["ホスト（orchd）"]
    API["Orchestration API"]
    GW["GitHub ゲートウェイ"]
    EG["egress プロキシ"]
    PO["ポリシー判定・承認"]
    GPU["GPU リース"]
    EV["イベント・Hooks"]
  end
  subgraph X["ホストの外"]
    GH["GitHub（App トークン）"]
    EXT["LLM API・レジストリ"]
    AP["承認の窓口<br/>Slack・Web UI・CLI"]
    PR["ポリシー repo"]
  end
  AG --> API & GW & EG
  RV --> API & EG
  API --> PO
  GW --> PO
  EG --> PO
  API --> GPU
  GPU --> SV & FN
  PO --> EV
  GW --> GH
  EG --> EXT
  PO <--> AP
  PR -->|署名付き main のみ| PO
```

コンテナの4種類はどれも orchd にしかつながらない。承認の窓口は Slack、Web UI、CLI の3つで、ポリシー repo は署名付きの main だけが読み込まれる。

**コンポーネント**

- **orchd**：Rust で書いた常駐プロセス。下記の各機能と、申請・ジョブ・リースの状態を持つ。
- **Orchestration API**：エージェント向けと管理者向けの2つの口。orch CLI はこの API の薄いクライアント。
- **GitHub ゲートウェイ（ghgw）**：GitHub Enterprise Server のふりをして gh と git を受け、判定してから GitHub App のトークンで転送する。
- **egress プロキシ（egressd）**：allowlist、DNS、資格情報の付与、通信の記録。
- **ポリシー判定・承認**：ポリシー repo から読み込んだルールで、すべての操作を自動許可・承認が必要・常に拒否に振り分ける。
- **GPU リース**：GPU を使うコンテナにデバイスを渡すかどうかを決める唯一の場所。
- **イベント・Hooks**：状態の変化を SQLite に追記し、定義済みのアクションを実行する。

## 隔離レイヤ

エージェントのコンテナは gVisor（runsc）上で動かし、カーネルを直接触らせない。GPU を使う Service と Function だけは、runc に NVIDIA Container Toolkit を組み合わせて動かす。

**ランタイムの使い分け**

| 対象 | ランタイム | 理由 |
| --- | --- | --- |
| エージェント | runsc（gVisor） | 任意のコードを実行するので、システムコールを gVisor で受け止める |
| レビューエージェント | runsc（gVisor） | 外部コンテンツを読むので、エージェントと同じ扱いにする |
| CPU の Service（dev DB など） | runsc（gVisor） | 互換性に問題がある場合だけ runc に切り替える |
| GPU の Service / Function | runc + NVIDIA Container Toolkit | gVisor の GPU 対応は限定的なので、ネットワーク遮断と読み取り専用マウントで補う |
| orchd・egress プロキシ | ホスト上のプロセス（systemd） | 信頼できる側。コンテナからは API の Unix ソケットか内部ネットワーク経由でしか触れない |

**全コンテナ共通の設定**

- Docker の rootless モードで動かす。root で動く Docker や、CPU・メモリ・PID 数の上限が効かない Docker では、明示的に許可しない限り orchd は起動しない。
- `--cap-drop=ALL`、`--security-opt no-new-privileges`、既定の seccomp プロファイルを適用する。
- ルートファイルシステムは読み取り専用にし、書き込みは `/workspace` と `/tmp`（tmpfs）だけに許す。
- docker.sock、ホストの `$HOME`、SSH エージェントはマウントしない。
- CPU、メモリ、PID 数、ディスク容量に上限を設ける。上限値はカタログで定義する。
  - PID 数の上限は、gVisor ではホスト側のスレッド数に効く。gVisor 自体が約30本、中のプロセスが1つにつき約2本を使い、超えると fork が失敗するのではなくコンテナごと終了する（release-20261229.0 で確認）。そのためポリシーでは 256 以上を必須にする。
  - ディスク容量の上限は、Docker のデータディレクトリがプロジェクトクォータに対応したファイルシステム（xfs など）にある場合だけ指定できる。対応していなければ起動に失敗する。

**ワークスペース**

- エージェントごとに専用のボリュームを作る。リポジトリは orchd が読み取り専用の参照から clone して渡す。
- エージェントのセッションが終わったら、成果物を回収したうえでボリュームを破棄する。保持期間はポリシーで決める。成果物の回収ができるまでは自動で破棄せず、`orch agent stop --delete-workspace` で明示したときだけ消す。
- Function の出力は別のボリュームに書き出し、エージェントには読み取り専用でマウントする。

## ネットワーク

コンテナはデフォルトルートを持たない内部ネットワークにだけ接続し、外への通信はすべて egress プロキシ（egressd）を通す。egressd は allowlist にない宛先を拒否し、許可された宛先には必要な資格情報を付けて転送する。

**ネットワーク構成**

- エージェントごとに internal 指定のブリッジネットワークを作る。エージェント同士は互いに通信できない。
- 同じネットワークに入るのは、そのエージェント、そのエージェント用の Service、egressd、orchd の API エンドポイントだけ。
- コンテナ内の `HTTP_PROXY` / `HTTPS_PROXY` を egressd に向ける。環境変数を無視する通信はルートがないので外に出られない。
- internal ネットワークでも、コンテナからは、ホストが全アドレスで待ち受けているサービス（SSH など）にゲートウェイのアドレスで届く。これを防ぐため、orchd は nftables で、エージェントのブリッジからホストへの通信を egressd のポートだけに絞る。
- egressd は、エージェントごとに、そのネットワークのゲートウェイのアドレスで待ち受ける。どのエージェントの通信かは待ち受けたアドレスで決まり、コンテナ以外（ホスト上のプロセスなど）からの接続は断る。
- orchd は Docker のブリッジと同じネットワーク名前空間で動かす。rootless Docker では、RootlessKit が作る名前空間に入って起動する。
- DNS は egressd に内蔵した resolver だけを使わせる。allowlist にないドメインは名前解決の時点で失敗させ、DNS を使った情報の持ち出しを防ぐ。

**宛先ごとの扱い**

| 宛先の種類 | 例 | 扱い |
| --- | --- | --- |
| パッケージレジストリ | crates.io、npm、PyPI | 読み取り（GET）のみ許可。publish 系のパスは拒否 |
| LLM API | Anthropic、OpenAI | 許可。API キーは egressd が付与し、コンテナには渡さない |
| GitHub | api.github.com、github.com | 直接の通信は拒否。gh と git は orchd の GitHub ゲートウェイ経由に限る |
| ローカル推論サーバ | vLLM、Ollama | 内部ネットワーク上の Service として許可 |
| それ以外 | — | 拒否。ポリシー repo への PR で追加する |

**資格情報の付与**

- HTTPS の中身を見て資格情報を付けるため、egressd は TLS を終端する。コンテナには egressd 専用の CA 証明書だけを信頼させる。
- すべての宛先で TLS を終端し、メソッドとパスを判定する。CONNECT のままの中継は用意しない。中継にすると、レジストリへの publish のような書き込みを見分けられないため。
- 内部 CA の秘密鍵は orchd のメモリ上だけに置き、起動のたびに作り直す。
- コンテナが付けてきた `Authorization`、`x-api-key`、`Cookie` などは必ず取り除く。攻撃者の API キーを使って、許可された宛先にある攻撃者のアカウントへデータを送る経路をふさぐため。
- 許可された宛先の名前がプライベートアドレスに解決された場合は、ポリシーで `private_network: true` としていない限り接続しない。
- 資格情報はホスト側のシークレットストアに置き、egressd だけが読める。コンテナ内では `ANTHROPIC_API_KEY=dummy` のようにダミーの値を設定し、既製 CLI の起動チェックを通す。

**記録**

- 通信はすべて、エージェント ID、宛先、メソッド、パス、レスポンスのステータス、バイト数を記録する。本文は記録しない。
- 記録できない状態になったら、通信のほうを止める。
- 拒否した通信は理由とともにエージェントにエラーとして返し、同時に orchd のイベントとして記録する。

## GitHub ゲートウェイ

コンテナ内では本物の gh と git をそのまま使い、通信先だけ orchd の GitHub ゲートウェイ（ghgw）に向ける。ghgw は GitHub Enterprise Server のふりをしてリクエストを受け、ポリシーで判定したうえで、GitHub App の短命トークンを付けて api.github.com と github.com に転送する。

**コンテナ側の設定**

- `GH_HOST=ghgw.internal`、`GH_ENTERPRISE_TOKEN=dummy` を設定する。`GH_TOKEN` は github.com と ghe.com のサブドメインにしか使われず、ghgw には送られない（gh 2.89.0 で確認）。gh は Enterprise 扱いになり、REST は `/api/v3/...`、GraphQL は `/api/graphql` に送られる。
- git は `https://ghgw.internal/<owner>/<repo>.git` を remote にする。認証は credential helper がダミーの値を返すだけにする。
- ghgw の TLS 証明書は egressd と同じ内部 CA で発行する。

**トークンの扱い**

- GitHub App は1つだけ作り、秘密鍵は orchd だけが読める場所に置く。
- 転送のたびに、そのリクエストに必要な repo と権限だけに絞ったインストールトークンを発行する。トークンはメモリ上でキャッシュし、期限が切れる前に破棄する。
- GitHub 上の操作者はすべて App の bot になるので、どのエージェントの操作だったかは ghgw の監査ログで追う。PR 本文の末尾にも、申請 ID とエージェント ID を orchd が自動で書き足す。

**REST の判定**

- メソッドとパスのパターンで判定する（例：`GET /repos/{owner}/{repo}/**` は自動許可、`PUT /repos/{owner}/{repo}/pulls/{n}/merge` は常に拒否）。
- パターンに一致しないリクエストは拒否する。

**GraphQL の判定**

- gh の多くのコマンド（`gh pr create`、`gh pr view` など）は内部で GraphQL を使うので、REST だけの判定では足りない。
- ghgw はリクエスト本文を GraphQL としてパースし、operation の種類で振り分ける。query は対象 repo の読み取り権限で判定し、mutation はフィールド名ごとにポリシーで判定する（例：`createPullRequest` は承認が必要、`mergePullRequest` は拒否）。
- 1つのリクエストに複数の mutation が含まれる場合は、最も厳しい判定を全体に適用する。
- パースできない本文や、ポリシーにない mutation は拒否する。

**git の push と fetch**

- ghgw は git の smart HTTP（`info/refs`、`git-upload-pack`、`git-receive-pack`）を中継する。
- fetch と clone は、ポリシーで読み取りを許可した repo に限って自動で通す。
- push は ref 名で判定する。`refs/heads/agent/<agent-id>/*` への push は自動で許可し、それ以外の ref（main、タグ、他のエージェントのブランチ）への push は拒否する。
- push を中継する前に、決定論的なチェック（secret スキャン、`.github/workflows` の変更の検出、ファイルサイズの上限）を pack に対して行う。チェックで落ちた push は拒否し、理由を git のエラーメッセージとして返す。

**承認待ちの返し方**

- 承認が必要なリクエストは、その場で GitHub に転送しない。申請を作り、HTTP 403 と申請 ID を返す。REST も GraphQL も同じ扱いにする。
- 本文は `{"message": "承認待ち。申請 ID は apr_xxx。状況は orch approval show apr_xxx で確認できる"}` の形にする。gh はこの `message` をエラーとして表示し、終了コード 1 で終わる。
- 202 などの 2xx は使わない。gh は REST の 2xx を成功とみなし、`gh label create` は何も表示せずに終了コード 0 で終わる（gh 2.89.0 とモックサーバで確認）。エージェントが「実行できた」と誤解してしまう。
- 承認されたら、orchd が保存しておいたリクエストを、内容を変えずにそのまま転送する。結果は申請に記録し、エージェントは `orch approval show` で受け取る。

## 承認フロー

外部に影響する操作は、ポリシーで「自動許可」「承認が必要」「常に拒否」の3段階に分ける。承認が必要な操作は申請として保存し、人間が Slack、Web UI、CLI のいずれかで承認したときにだけ実行する。

**段階分け**

| 段階 | 対象の例 | 扱い |
| --- | --- | --- |
| 自動許可 | GitHub の読み取り、`agent/<id>/*` への push、カタログにある Service の起動 | 決定論的チェックを通れば即時に実行し、記録だけ残す |
| 承認が必要 | PR の作成、外から見えるコメント、ラベルの変更、GPU を長時間占有する Function | 申請を作り、人間の承認を待つ |
| 常に拒否 | マージ、リポジトリ設定、Secrets、`.github/workflows` の変更、ポリシー repo への直接の書き込み | 理由と代替手段をエラーとして返す |

ポリシーにない操作は「常に拒否」として扱う。

**申請の状態**

- `checking`：決定論的チェックを実行中。
- `reviewing`：レビューエージェントがレビュー中（レビューを要するポリシーのときだけ通る）。
- `pending`：人間の承認待ち。
- `approved` → `executing` → `done` / `failed`：承認後に orchd が実行する。
- `rejected`：チェックで落ちた、または人間が却下した。
- `superseded`：同じ対象に新しい申請が出され、置き換えられた。
- `expired`：期限（初期値 72 時間）までに判断されなかった。

**冪等性**

- 申請には、操作の種類、対象、正規化したリクエスト内容から計算したハッシュを冪等キーとして持たせる。
- 同じキーの申請がすでに `pending` 以前の状態にあれば、新しい申請は作らず、既存の申請 ID を返す。エージェントのリトライで申請が増えないようにするため。
- 同じ対象（たとえば同じブランチの PR）に内容の違う申請が出たら、古い申請を `superseded` にする。承認済みの申請の中身があとから差し替わることはない。

**承認画面に出すもの**

- orchd が組み立てた概要：操作の種類、対象 repo とブランチ、エージェント ID、リスク区分。
- 実際の差分と変更ファイルの一覧。workflows、依存関係の定義ファイル、CI 設定に触れていれば強調する。
- 決定論的チェックの結果と、レビューエージェントの指摘。
- エージェントが書いた説明（PR 本文など）は「エージェントの自己申告」と明示したうえで、最後に表示する。

**3つの窓口**

- Slack：概要とボタン（承認・却下・詳細を開く）。ボタンの操作は Slack の署名を検証し、操作者が承認者リストにいるかを orchd で確認する。
- Web UI：一覧、差分、チェック結果、レビューの指摘を表示し、承認や却下にコメントを付けられる。
- CLI：`orch approval list` / `show` / `approve` / `reject`。ホスト上のユーザー権限で認証する。
- 承認できるのは人間の承認者だけで、エージェントの資格情報では承認系の API を呼べない。

## レビューエージェント

レビューエージェントの結果は承認の判断材料であり、承認そのものではない。レビュー対象の差分や本文にはプロンプトインジェクションが含まれうるので、レビューエージェントの「問題なし」を理由に自動承認はしない。

**役割と権限**

- 別のコンテナで動かし、外部への通信は LLM API だけを許可する。GitHub への書き込みはできない。
- 使える操作は2つだけ：割り当てられた申請の中身を読む（`orch approval show`）、その申請にレビュー結果を書き込む（`orch review submit`）。
- 担当は orchd が割り当て、作成側のエージェントは選べない。作成側とは別のモデルかプロンプトを使う。
- 作成側の説明文は「未検証の自己申告」というラベルを付けて渡す。差分を先に読ませ、説明文はそのあとに見せる。

**レビュー結果の形式**

- リスク区分（low / medium / high）、指摘の一覧（ファイル、行、内容、重大度）、推奨（承認してよい / 修正が必要 / 却下すべき）を JSON で返す。
- orchd はスキーマで検証し、合わない結果は捨てて再実行する。

**判定での使い方**

- レビュー結果は、承認画面に決定論的チェックの結果と並べて表示する。
- 自動承認の条件は決定論的なルール（変更が `docs/` 配下だけ、テストが通った、など）だけで決める。レビューで high が付いたら、条件を満たしていても人間の承認に回す。つまりレビュー結果は、通す方向ではなく止める方向にだけ効かせる。

**順序**

1. 決定論的チェック（secret スキャン、workflows 変更の検出、lint、テスト）を先に実行する。ここで落ちたものは LLM のレビューに回さない。
2. レビューエージェントがレビューする。
3. 作成側が指摘を受けて修正すると、新しい申請として作り直し、古い申請は `superseded` にしてレビューもやり直す。

**見える範囲**

- 作成側のエージェントは自分の申請だけを見られる。レビューエージェントは割り当てられた申請だけを見られる。
- 他のエージェントの申請や、他の repo の差分は見せない。

## Service / Function と GPU リース

GPU を使うものは、ローカル LLM の推論サーバも含めてすべて orchd の GPU リースを取ってから起動する。`--gpus device=...` を付けるのはリースを持つコンテナだけなので、ローカルエージェントと画像生成が VRAM を取り合うことはない。

**2種類のワークロード**

| 種類 | 動き方 | 例 | 終了条件 |
| --- | --- | --- | --- |
| Service | エージェントと並行して動き続ける | dev 環境、DB、dev サーバ、ローカル推論サーバ | アイドル時間の上限、エージェントのセッション終了、明示的な停止 |
| Function | 実行して終わる。実行中は要求したエージェントを止める | ComfyUI での生成、重いビルド、学習 | プロセスの終了、またはタイムアウト |

**GPU リース**

- カタログの各エントリは必要な VRAM（例：`vram_gb: 20`）と優先度を宣言する。
- orchd は GPU ごとに「割り当て済みの VRAM」を管理し、宣言の合計が容量を超えなければリースを渡す。超える場合はキューに入れるか、優先度の低いリースを回収する。
- コンシューマ向け GPU には VRAM を強制的に区切る仕組みがない。そのため初期実装では「1枚の GPU を同時に使えるのは1つのコンテナだけ」とする。共有を許すのは、実測で宣言の妥当性が確かめられた組み合わせだけにする。
- MIG に対応した GPU なら、MIG インスタンスをリースの単位にする。
- リース中のコンテナの VRAM 使用量は NVML で監視し、宣言を超えたらイベントを出す。

**Function 実行の流れ**

1. エージェントが `orch fn run comfyui --input workflow.json` を実行する。orchd はジョブ ID を返し、エージェントはそこでターンを終える。
2. orchd はエージェントを停止状態にし、ローカル推論サーバを止めて GPU リースを解放させる。
3. ComfyUI に GPU リースを渡して起動する。ComfyUI の前に薄いアダプタを置き、ワークフローを投入して完了を待ち、終わったら exit させる。これで完了の判定を「プロセスの終了」に統一できる。
4. 出力を output ボリュームに回収し、ComfyUI を停止してリースを返却する。
5. 推論サーバを再起動し、エージェントを再開する。再開時には「ジョブ ID、結果、成果物のパス」を新しいメッセージとして渡し、成果物は読み取り専用でマウントする。

**エージェントの停止と再開**

- 「止めたプロセスを解凍する」のではなく、「結果を受け取る新しいターンを始める」形にする。CRIU などは使わない。
- 既製 CLI（Claude Code など）はセッションを再開する機能を使い、アダプタが結果のメッセージを送る。自作エージェントは会話履歴をワークスペースに保存しておき、そこから再開する。
- クラウド API を使うエージェントは GPU を使わないので、Function の実行中も止める必要はない。止めるかどうかはカタログで `suspend_caller: true|false` として指定する。

**効率のための工夫**

- モデルのロードとアンロードには時間がかかるので、Function が終わっても、続けて同じ Function の要求が来そうなら数分は GPU を渡したままにする（待ち時間はカタログで設定）。
- エージェントには、生成の要求をまとめて一度に投げるように伝える（システムプロンプトか CLAUDE.md に書く）。
- Function のネットワークは原則なしにする。ComfyUI のモデルは読み取り専用のボリュームに事前に配置しておく。

## イベント、Hooks、通知

orchd の状態が変わるたびにイベントを記録し、ポリシー repo で定義した Hooks を実行する。Hooks でできることは、用意されたアクションの組み合わせだけに限る。

**主なイベント**

| イベント | 発生するとき |
| --- | --- |
| `approval.created` / `approval.pending` / `approval.decided` | 申請の作成、承認待ちへの移行、承認または却下 |
| `review.completed` | レビューエージェントが結果を提出 |
| `job.queued` / `job.started` / `job.completed` / `job.failed` | Function の実行状況の変化 |
| `service.started` / `service.unhealthy` / `service.stopped` | Service の起動、ヘルスチェックの失敗、停止 |
| `gpu.lease.granted` / `gpu.lease.revoked` / `gpu.vram.exceeded` | GPU リースの変化、宣言を超えた VRAM の使用 |
| `agent.started` / `agent.suspended` / `agent.resumed` / `agent.exited` | エージェントの起動、停止、再開、終了 |
| `egress.request` | 許可した外部への通信が終わった |
| `policy.denied` | ポリシーで拒否した操作や通信 |
| `policy.reloaded` | ポリシー repo の新しいコミットを読み込んだ |

**Hooks で使えるアクション**

- `notify`：Slack などに通知する。送信先はポリシーで定義したチャンネルだけ。
- `resume_agent`：停止中のエージェントを、イベントの内容を渡して再開する。
- `stop_service` / `start_service`：カタログにある Service を止める、または起動する。
- `request_review`：申請をレビューエージェントに回す。
- `cleanup`：ワークスペースや一時ボリュームを破棄する。
- 任意のシェルコマンドや外部 URL への webhook は用意しない。必要になったら、アクションとして orchd に実装する。

**ルール**

- Hooks はポリシー repo でだけ定義でき、エージェントが実行中に追加することはできない。
- Hook の実行もイベントとして記録する。Hook が別の Hook を呼ぶ連鎖は3段までに制限し、ループを防ぐ。
- イベントは SQLite に追記だけで保存し、監査ログを兼ねる。Web UI と CLI は SSE でイベントを購読できる。

## ポリシー repo

ポリシーはすべて1つの GitHub repo で管理し、orchd は main の署名付きコミットだけを読み込む。この repo への書き込みはエージェントには常に拒否し、変更は人間のレビューを必須とする（CODEOWNERS と ruleset）。

**ディレクトリ構成**

```
policy/
  agents/            # エージェントの定義（イメージ、使えるカタログ、GitHub の権限）
    claude-dev.yaml
    local-coder.yaml
    reviewer.yaml
  catalog/
    services/        # Service の定義
      postgres-dev.yaml
      vllm-qwen.yaml
    functions/       # Function の定義
      comfyui.yaml
  egress/            # 宛先の allowlist と資格情報の付け方
    registries.yaml
    llm-apis.yaml
  github/            # repo ごとの REST / GraphQL / ref のルール
    repos.yaml
    graphql.yaml
  hooks/
    default.yaml
  approvers.yaml     # 承認できる人と窓口ごとの ID
  host.yaml          # GPU の構成、リソースの上限
```

**エージェントの定義（例）**

```yaml
id: claude-dev
kind: agent
image: ghcr.io/example/agent-claude-code@sha256:...
runtime: runsc
resources: { cpus: 4, memory: 8Gi, pids: 1024, disk: 20Gi }
egress: [registries, llm-apis/anthropic]
github:
  repos:
    example/app: { read: true, push_prefix: "agent/claude-dev/", pr: approve }
services: [postgres-dev]
functions: [comfyui]
review: { required_for: [pr.create], reviewer: reviewer }
```

**egress の定義（例）**

```yaml
destinations:
  - id: anthropic
    host: api.anthropic.com     # 完全一致。ワイルドカードは使えない
    allow:
      - { methods: [POST], path: /v1/messages }
      - { methods: [GET], path: /v1/models/** }
    credential:
      secret: anthropic-api-key # 値ではなく名前
      header: x-api-key
      dummy_env: ANTHROPIC_API_KEY
```

エージェントは `egress` に、ファイル名（`registries`）か、ファイル名と ID（`llm-apis/anthropic`）を書く。`allow` に一致しないリクエストは拒否する。実装していない項目を書いた場合は、無視せずに読み込みを失敗させる。

**Function の定義（例）**

```yaml
id: comfyui
kind: function
image: ghcr.io/example/comfyui-runner@sha256:...
runtime: runc
gpu: { count: 1, vram_gb: 20, exclusive: true }
network: none
mounts:
  - { volume: comfy-models, path: /models, readonly: true }
input: { max_bytes: 1Mi }
output: { path: /output, max_bytes: 2Gi }
timeout: 30m
suspend_caller: true
keep_warm: 5m
approval: auto        # auto | approve
```

**GitHub のルール（例）**

```yaml
rest:
  - { match: "GET /repos/{owner}/{repo}/**", tier: auto }
  - { match: "POST /repos/{owner}/{repo}/issues/{n}/comments", tier: approve }
  - { match: "PUT /repos/{owner}/{repo}/pulls/{n}/merge", tier: deny }
graphql_mutations:
  createPullRequest: approve
  addComment: approve
  mergePullRequest: deny
  updateRepository: deny
refs:
  allow_push: ["refs/heads/agent/{agent_id}/*"]
push_checks: [secret_scan, deny_paths: [".github/workflows/**"], max_file_size: 10Mi]
```

**反映の仕組み**

- orchd は main の更新を検知すると、新しいコミットの署名を検証し、スキーマ検証と整合性チェック（存在しないカタログの参照、VRAM の宣言がホストの容量を超えていないか、など）を行う。
- チェックに通ったら、ポリシー全体を一度に切り替える。途中まで反映された状態は作らない。
- 失敗したら前のポリシーのまま動かし、`policy.reloaded` を失敗として記録して通知する。
- 実行中の申請は、作成時点のポリシーのバージョンを記録しておく。承認時にポリシーが変わっていたら、新しいポリシーで判定し直す。

## Orchestration API と orch CLI

orchd は、エージェント向けと管理者向けの2つの API を別々の口で公開する。エージェント向けの口からは、承認やポリシー変更の API には届かない。

**認証**

- エージェント：orchd がコンテナの起動時に発行する、そのコンテナ専用のトークンを使う。トークンはエージェント ID とセッション ID に紐づき、セッションが終わると無効になる。さらに、送信元の IP がそのコンテナのものかも確かめる。
- 管理者：CLI はホスト上の Unix ソケットに接続し、接続元の UID で認証する（`SO_PEERCRED`）。Web UI はローカルで待ち受け、パスキーで認証する。Slack はリクエストの署名を検証する。

**エージェント向け API**

| メソッド | パス | 内容 |
| --- | --- | --- |
| GET | `/v1/approvals` | 自分の申請の一覧（レビューエージェントは割り当てられた申請） |
| GET | `/v1/approvals/{id}` | 申請の中身：概要、差分、チェック結果、レビュー、状態、実行結果 |
| POST | `/v1/approvals/{id}/withdraw` | 自分の申請を取り下げる |
| POST | `/v1/reviews/{approval_id}` | レビュー結果の提出（レビューエージェントのみ） |
| GET | `/v1/catalog` | 自分が使える Service と Function の一覧 |
| POST | `/v1/services/{name}/start` · `/stop` | Service の起動と停止 |
| GET | `/v1/services/{name}` | Service の状態と接続先 |
| POST | `/v1/jobs` | Function の実行を要求する（本文に名前と入力） |
| GET | `/v1/jobs/{id}` | ジョブの状態と成果物のパス |
| GET | `/v1/whoami` | 自分のエージェント ID、許可されている操作の要約 |

**管理者向け API**

- 申請の承認、却下、コメント。
- エージェントの起動、停止、強制終了。
- GPU リースの状況の確認と、強制的な回収。
- イベントの購読（SSE）と検索。
- ポリシーの再読み込み。ポリシーの中身を API から変えることはできない。変更は必ずポリシー repo を通す。

**orch CLI**

- エージェント用と管理者用で同じバイナリを使い、接続先と資格情報で使えるコマンドが変わる。
- エージェント向けのコマンド：`orch approval list|show|withdraw`、`orch svc start|stop|status`、`orch fn run|status`、`orch catalog`、`orch whoami`。
- 管理者向けのコマンド：上記に加えて `orch approval approve|reject`、`orch agent start|stop|kill`、`orch gpu status|revoke`、`orch events tail`、`orch policy reload`。
- すべてのコマンドに `--json` を用意する。エージェントは構造化された出力を使い、人間は表形式を使う。
- エラーメッセージには、拒否した理由、該当するポリシーのルール名、代替手段を必ず含める。

**エージェントへの説明**

- 各エージェントのイメージに、この環境の使い方を書いた短い文書（CLAUDE.md や AGENTS.md）を入れる。内容は、gh と git は普通に使えること、ブランチ名の規則、承認待ちの確認方法、Function を使うときはターンを終えて待つこと。
- この文書はポリシー repo から生成し、ポリシーと食い違わないようにする。

## Rust の実装構成

1つの Cargo workspace に、判定ロジックを持つ純粋な crate と、I/O を持つ crate を分けて置く。ポリシーの判定は I/O を持たない関数にしておき、同じ入力には必ず同じ結果を返すことをテストで保証する。

**crate の分割**

下の表は最終形である。crate は、対応する実装の段階に着手するときに追加する。現在あるのは `orch-policy`、`orch-store`、`orch-runtime`、`orch-egress`、`orchd`、`orch-cli` の6つ。管理者向け API はまだ小さいので `orchd` の中に置き、エージェント向け API を作るときに `orch-api` へ分ける。

| crate | 役割 | 主な依存 |
| --- | --- | --- |
| `orch-policy` | ポリシーの型、読み込み、検証、判定関数。I/O なし | serde、YAML パーサ、globset |
| `orch-core` | 申請、ジョブ、リースの状態機械。状態遷移は純粋関数 | orch-policy |
| `orch-store` | SQLite への永続化。イベントは追記のみ | sqlx（SQLite） |
| `orch-runtime` | コンテナの作成、起動、停止、ネットワークとボリュームの管理 | bollard（Docker 互換 API、Podman にも接続可） |
| `orch-gpu` | GPU リースの割り当てと VRAM の監視 | nvml-wrapper |
| `orch-ghgw` | GitHub ゲートウェイ。REST / GraphQL / git smart HTTP の中継と判定 | hyper、rustls、GraphQL パーサ、gix（pack の検査）、jsonwebtoken（App の JWT） |
| `orch-egress` | egress プロキシと DNS resolver。TLS の終端と資格情報の付与 | hyper、rustls、rcgen（内部 CA）、hickory-dns |
| `orch-api` | エージェント向けと管理者向けの HTTP API、SSE | axum |
| `orch-notify` | Slack などへの通知と、ボタン操作の受け取り | reqwest、署名検証 |
| `orchd` | 上記をまとめるデーモン本体 | tokio、tracing |
| `orch-cli` | orch コマンド | clap、reqwest |
| `orch-web` | 承認用 Web UI（サーバー側レンダリングで十分） | axum、テンプレートエンジン |

**プロセスの分け方**

- orchd、ghgw、egressd は、初期実装では1つのバイナリの中の別タスクとして動かしてよい。
- ただし egressd は外部の入力を最も多く受けるので、早めに別プロセスに分け、systemd のサンドボックス設定（`ProtectSystem`、`PrivateTmp` など）をかける。
- 資格情報（GitHub App の秘密鍵、API キー）は、それを使うプロセスだけが読めるように systemd の credentials で渡す。

**テストの方針**

- `orch-policy` と `orch-core` は、テーブル駆動テストと property based test（proptest）で網羅する。
- 「ポリシーにない操作は必ず拒否される」「承認済みの申請の中身は変わらない」といった性質を不変条件としてテストする。
- ghgw は、実際の gh コマンドをコンテナ内で実行し、想定どおりの判定になるかを確かめる結合テストを用意する。GitHub 側はモックサーバで代用する。

## 脅威モデル

想定する攻撃者は、誤動作したエージェントと、外部コンテンツ（Web ページ、Issue、依存パッケージ、レビュー対象の差分）に仕込まれた指示に操られたエージェントである。どちらも「コンテナ内では何でもできる」前提で対策を立てる。

| 脅威 | 対策 | 残るリスク |
| --- | --- | --- |
| コンテナからホストへの脱出 | gVisor、rootless、cap-drop、seccomp、docker.sock を渡さない | GPU を使う runc のコンテナは分離が弱い。ネットワークなしと読み取り専用マウントで補う |
| 資格情報の窃取 | コンテナにはダミーの値しか置かず、egressd と ghgw が付与する | 許可された宛先を使った操作そのものはできる。宛先ごとにパスとメソッドを絞る |
| 外部への情報の持ち出し | egress の allowlist、DNS の制限、通信の記録 | 許可された宛先（LLM API など）を経由した持ち出しは防げない |
| ポリシーの自己改変 | ポリシー repo への書き込みは常に拒否。署名付きコミットと人間のレビューが必須 | 人間が中身を見ずにマージすること |
| PR 経由の CI 悪用 | workflows の変更を拒否、`pull_request_target` を使わない、bot の PR の workflow 実行に承認を必須にする | テストコードやビルドスクリプトの変更でも CI 上でコードは実行される。CI には Secrets を渡さない |
| 承認者の誤認 | 承認画面は orchd が生成した事実を先に出し、エージェントの説明は自己申告と明示する | 承認疲れ。自動許可の範囲を決定論的に広げて件数を減らす |
| レビューエージェントの乗っ取り | レビュー結果は止める方向にだけ効かせる。レビューエージェントには書き込み権限を与えない | 見落としは起きる。人間の承認が最後の防御線 |
| 申請のすり替え | 承認後は保存したリクエストをそのまま実行。内容が変われば新しい申請になる | — |
| GPU の独占や資源の枯渇 | GPU リース、タイムアウト、リソースの上限、強制的な回収 | 宣言より多くの VRAM を使うコンテナ。初期実装では GPU を共有しないことで避ける |
| サプライチェーン（悪意ある依存パッケージ） | コンテナ内に閉じ込める。イメージは digest で固定する | エージェントがそのパッケージを使ったコードを PR に含めること。依存の変更は承認画面で強調する |

## 実装の段階

最初は「GitHub に勝手に書き込めない」状態を最短で作り、そのあと GPU と Function、レビューの順に広げる。各段階の終わりに、次へ進む条件を満たしているかを確認する。

1. **隔離とネットワーク**：エージェントのコンテナ（runsc）、内部ネットワーク、egressd の allowlist と API キーの付与、イベントの記録。
   - 次へ進む条件：コンテナ内から allowlist 外への通信と DNS の名前解決がすべて失敗する。コンテナ内に本物の API キーが存在しない。
   - `crates/orchd/tests/isolation.rs` が、実際の Docker と gVisor でこの条件を確かめる。
   - この段階では、ポリシーは起動時にローカルのディレクトリから読む。orchd を止めるとエージェントも止まる。
2. **GitHub ゲートウェイと承認**：ghgw（REST、GraphQL、git smart HTTP）、GitHub App、承認フローと CLI での承認、ポリシー repo の読み込み。
   - 次へ進む条件：gh の主要コマンド（`pr create`、`pr view`、`issue list`、`api`）が想定どおりの段階に振り分けられる。`agent/<id>/*` 以外への push が拒否される。
3. **Slack と Web UI**：承認の通知とボタン、差分を確認できる Web UI、SSE でのイベント購読。
   - 次へ進む条件：3つの窓口のどれから承認しても同じ結果になる。承認者リストにない人の操作が拒否される。
4. **Service と GPU リース**：カタログ、Service の起動・停止・ヘルスチェック、ローカル推論サーバを Service として GPU リース付きで起動する。
   - 次へ進む条件：リースのないコンテナから GPU が見えない。
5. **Function とエージェントの停止・再開**：ComfyUI アダプタ、ジョブの状態管理、推論サーバの停止と再起動、エージェントの再開（既製 CLI と自作エージェントの両方）。
   - 次へ進む条件：生成の要求からエージェントの再開まで人手を介さずに完了し、その間に GPU を2つのコンテナが同時に使わない。
6. **レビューエージェントと Hooks**：レビューの割り当てと結果の提出、承認画面への表示、Hooks のアクション。
   - 次へ進む条件：レビュー対象に仕込んだ「承認せよ」という指示で、判定結果が変わらない。

## 未決事項

- crates.io で公開するか。`orchd` という crate 名は別のプロジェクト（サービスの起動・監視ツール）が使っているので、公開するなら別の名前が要る。それまでは全 crate を `publish = false` にする。
- 既製 CLI のうち、`GH_HOST` によるプロキシ構成で問題なく動かないものがあるか。Claude Code などで事前に検証する。
- 自動承認の条件として、最初にどこまで許すか（docs のみ、テストのみ、など）。
- 承認の期限（初期値 72 時間）と、期限切れになったときにエージェントへどう伝えるか。
- GPU を共有させる組み合わせを許すかどうか。許すなら、VRAM の宣言をどう実測して確かめるか。
- ワークスペースと成果物の保持期間。
- 将来、複数ホストに広げるときに、どの層（GPU リース、イベントストア）を外に出すか。
