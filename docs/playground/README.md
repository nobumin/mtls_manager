# mtls_manager playground（体験用の環境）

[English](README.en.md)

Docker だけで、**プライベートネットワークの 2 台のサーバの間の mTLS** を、導入から削除まで試せる環境です。
証明書の発行・配布・更新は mtls_manager が自動で行い、管理画面でその様子を見られます。

> **おすすめ: 暗号の方式の切り替えを実際に試してください。** mtls_manager は、暗号の方式が破られたときに、通信を止めずに別の方式へ
> 早く切り替えられること（**クリプト・アジリティ**）を柱の 1 つにしています。初期設定と動作確認の後に、
> [5. 暗号の方式を切り替えてみる](#5-暗号の方式を切り替えてみるおすすめ)で、ルート CA とアカウント鍵の入れ替えを、本番と同じ手順で練習できます。
> いざというときに慌てないよう、手順と所要時間を一度体験しておくことをおすすめします。

```
                    Docker のプライベートネットワーク（playground.internal）
  ┌────────────────────────────────────────────────────────────────────────────┐
  │                                                                            │
  │   ┌──────────────────┐   証明書の発行（ACME）   ┌──────────────────────┐   │
  │   │ mtls-manager     │ ◀──────────────────────── │ server-a             │   │
  │   │  mtls-ca         │                           │  Go のアプリ         │   │
  │   │  （CA・管理画面）│ ◀──────────┐              │  ＋ mtls-agent       │   │
  │   └────────┬─────────┘            │              └──────────┬───────────┘   │
  │            │ 9443                 │                         │ mTLS ⇅        │
  │            │                      │              ┌──────────┴───────────┐   │
  │            │                      └───────────── │ server-b             │   │
  │            │                                     │  nginx ＋ mtls-agent │   │
  │            │                                     └──────────────────────┘   │
  └────────────┼───────────────────────────────────────────────────────────────┘
               │ 127.0.0.1:9443（PC から見えるのは管理画面だけ）
          あなたの PC のブラウザ
```

| コンテナ | 名前（ネットワークの中） | 動かすもの |
| --- | --- | --- |
| `mtls-manager` | `ca.playground.internal` | `mtls-ca`（ACME: 8443 番、管理画面: 9443 番） |
| `server-a` | `server-a.playground.internal` | Go のアプリ（`mtls` ライブラリ。`GET /hello`、8443 番）＋ `mtls-agent` |
| `server-b` | `server-b.playground.internal` | nginx（`GET /hello`、8443 番）＋ `mtls-agent` |

- server-a は **server-b だけ**、server-b は **server-a だけ**を接続を許可する相手にしています。
- server-a・server-b の 8443 番は PC には公開しません（プライベートネットワークの中だけ）。

> **体験用の構成です。本番では使わないでください。** 手順を短くするため、本番ではオフラインの端末に置くルート CA の鍵も
> `mtls-manager` のコンテナの中で作り、どのコンテナも root で動かし、アプリと mtls-agent を同じコンテナで動かしています。
> 本番の構成は[導入手順](../ja/getting-started.md)と[運用設計ガイド](../ja/operations-design.md)を参照してください。

## 必要なもの

| 項目 | 内容 |
| --- | --- |
| Docker | Docker Desktop（macOS・Windows）または Docker Engine（Linux）。`docker compose`（v2 以降）が使えること。Homebrew などで単体の `docker-compose`（v2 以降）だけを入れた環境では、手順の `docker compose` を `docker-compose` に読み替える（スクリプトはどちらでも動く） |
| シェル | bash（macOS・Linux はそのまま。Windows は WSL2 の中で実行する） |
| ブラウザ | 管理画面を開くのに使う（Chrome・Edge・Firefox・Safari） |
| 空いているポート | PC の `127.0.0.1:9443`（管理画面） |
| ネットワーク | 初回のビルドで、Docker Hub・Debian のパッケージ・Go のモジュールを取得する |

所要時間は、初回のビルドを含めて 10 分ほどです。

## 全体の流れ

以下を、このディレクトリ（`docs/playground/`）で順に実行します。

| 手順 | コマンド | 内容 |
| --- | --- | --- |
| [1. 起動](#1-起動する) | `docker compose up -d --build` | 3 台のコンテナを作って起動する |
| [2. 初期設定](#2-初期設定する) | `./setup.sh` | CA を作り、各サーバに証明書を配る |
| [3. 動作確認](#3-動作を確かめる) | `./check.sh` | server-a ⇔ server-b の mTLS を確かめる |
| [4. 管理画面](#4-管理画面を開く) | ブラウザ | 発行した証明書・EAB 鍵・ログを見る |
| [5. 方式の切り替え（おすすめ）](#5-暗号の方式を切り替えてみるおすすめ) | `./rotate-root.sh`<br>`./rotate-account-key.sh` | ルート CA とアカウント鍵を別の方式に入れ替える（通信は止めない） |
| [7. 片付け](#7-片付ける) | `docker compose down -v --rmi local` | 環境をすべて消す |

## playground でできること・できないこと

**できること**

| 試せること | 手順 |
| --- | --- |
| mTLS の導入（CA の作成、証明書の発行・配布・自動更新） | [1.](#1-起動する)〜[3.](#3-動作を確かめる) |
| 許可した相手だけが通ること（同じ CA の正しい証明書でも、許可していない相手は拒否される） | [3.](#3-動作を確かめる) |
| 耐量子のハイブリッドの鍵交換（`X25519MLKEM768`）と、接続ごとの方式の記録 | [3.](#3-動作を確かめる) |
| 管理画面（証明書・EAB 鍵・ログの確認、失効・取り消し） | [4.](#4-管理画面を開く) |
| ルート CA・中間 CA・各サーバの鍵を、別の方式（RSA ⇔ ECDSA）に通信を止めずに入れ替える | [5-1.](#5-1-ルート-ca-を入れ替える) |
| ACME のアカウント鍵の入れ替え（keyChange）と、CA で受け付ける方式を狭める（棚卸し・順番を間違えたときの EAB での登録し直し・古いアカウントの無効化） | [5-2.](#5-2-アカウント鍵を入れ替えて受け付ける方式を狭める) |
| 使っている方式の棚卸し（`mtls-agent check`・`mtls-ca inventory`・管理画面の概要） | [5.](#5-暗号の方式を切り替えてみるおすすめ) |
| 証明書の更新・再起動・サーバの取り消し | [6.](#6-もう少し試す) |

**できないこと**

| できないこと | 理由 |
| --- | --- |
| 耐量子の署名 ML-DSA への入れ替え（`./rotate-root.sh ml-dsa-87`） | Go 1.27 は、TLS の `signature_algorithms_cert`（受け付ける証明書の署名方式）から ML-DSA を外しています（[go.dev/issue/82536](https://go.dev/issue/82536)）。このため、ML-DSA の CA が署名した証明書は、Go（server-a・mtls-ca）と OpenSSL 3.5（server-b の nginx・curl）の間で通じません（どちらの向きも。Go どうし、OpenSSL どうしは通じる）。`rotate-root.sh` は、途中で通信が止まらないよう、始める前に止まります。Go が対応したら、この確認を外して実行できるようにします（[#37](https://github.com/nobumin/mtls_manager/issues/37)。定期検査で見張っている） |
| 管理画面を ML-DSA の証明書で使う | 上の ML-DSA への入れ替えができないため。入れ替えられるようになっても、ブラウザで使うには Chrome 158 などの ML-DSA に対応したブラウザが要り、管理者の鍵は ECDSA にしておく（ブラウザの鍵の保管場所が ML-DSA の鍵を取り込めない。運用ガイドの「[耐量子の署名（ML-DSA）へ移る](../ja/operations.md#耐量子の署名ml-dsaへ移る)」） |
| mtls-agent のアカウント鍵を ML-DSA にする | ACME のクライアント（`golang.org/x/crypto/acme`）が対応していない（[#37](https://github.com/nobumin/mtls_manager/issues/37)。定期検査で対応を見張っている） |
| 中間 CA の鍵を外部の署名プロセス（HSM / KMS）に置く（`intermediate_signer`） | イメージに署名プロセスの見本（`examples/extsigner`）を入れていない |
| 連携版（別々の mtls-manager の間の信頼） | CA が 1 つしかない |
| 定期検査（依存ライブラリ・Go の対応の見張り） | GitHub Actions でだけ動く |
| 本番の構成（オフラインのルート CA、root 以外のユーザーでの実行、アプリと mtls-agent の分離） | 体験用に省いている（[導入手順](../ja/getting-started.md)を参照） |

## 1. 起動する

> プログラムとスクリプトの表示は既定で日本語です。英語にするには、以下の手順を実行するシェルで先に `export MTLS_LANG=en` を実行します
> （コンテナとスクリプトが引き継ぎます）。

```bash
git clone https://github.com/nobumin/mtls_manager.git
```

```bash
cd mtls_manager/docs/playground
```

```bash
docker compose up -d --build
```

初回はイメージのビルドに数分かかります。起動したら、状態を確かめます。

```bash
docker compose ps
```

3 台とも `Up` なら成功です。この時点では、まだ CA も証明書もありません（各コンテナは初期設定を待っています）。

```bash
docker compose logs
```

`setup.sh を実行すると、…` と出ていれば、次の手順に進みます。

## 2. 初期設定する

```bash
./setup.sh
```

10 秒ほどで終わり、最後に `初期設定が終わった。` と出ます。`setup.sh` は次のことを行います。

| 段階 | 内容 |
| --- | --- |
| 1/5 | ルート CA と中間 CA を作る。中間 CA には名前制約（`playground.internal`）を付け、その外の名前の証明書は作れないようにする |
| 2/5 | EAB 鍵（サーバごとの発行の許可）を作る。server-a の鍵では `server-a.playground.internal` だけ、というように取得できる名前を 1 つに限る |
| 3/5 | CA（`mtls-ca`）を、管理画面つきで起動する |
| 4/5 | server-a・server-b に mtls-agent の設定を置く。各コンテナの mtls-agent が CA に登録し、所有確認（http-01）を経て証明書を取得し、アプリ（Go のアプリ・nginx）を起動する |
| 5/5 | 管理者の証明書を取得し、ブラウザに読み込むファイルを `out/` に書き出す |

`out/` には、次のファイルができます（リポジトリには含めません）。

| ファイル | 内容 |
| --- | --- |
| `out/admin.p12` | 管理者の証明書と鍵（ブラウザに読み込む。パスワードは `playground`） |
| `out/root.crt` | ルート CA の証明書（ブラウザ・OS に信頼させる） |
| `out/admin.crt` / `out/admin.key` | 管理者の証明書と鍵（curl で管理画面を開くとき用） |

各サーバの様子は、ログで見られます。

```bash
docker compose logs server-a server-b
```

`CA にアカウントを登録した` → `証明書を更新した` → `証明書ができた。アプリを起動する` と出ています。

## 3. 動作を確かめる

```bash
./check.sh
```

次の 6 項目を確かめ、最後に `6 件すべて合格` と出れば成功です。

| 確かめること | 期待する結果 |
| --- | --- |
| server-a → server-b（nginx） | `hello from server-b (nginx), client=CN=server-a.playground.internal` |
| server-b → server-a（Go） | `hello, [server-b.playground.internal]` |
| 証明書なし → server-b | nginx が `400`（クライアント証明書が無い） |
| 証明書なし → server-a | TLS のハンドシェイクで拒否される |
| 管理者の証明書 → server-b | nginx が `403`（同じ CA の正しい証明書でも、許可した相手ではない） |
| 管理者の証明書 → server-a | TLS のハンドシェイクで拒否される（同上） |

curl で 1 つずつ試すこともできます。server-a から server-b を呼び出すには、次のようにします。

```bash
docker compose exec server-a curl --cacert /etc/mtls-agent/tls/ca.pem --cert /etc/mtls-agent/tls/fullchain.pem --key /etc/mtls-agent/tls/key.pem https://server-b.playground.internal:8443/hello
```

server-b から server-a を呼び出すには、次のようにします。

```bash
docker compose exec server-b curl --cacert /etc/mtls-agent/tls/ca.pem --cert /etc/mtls-agent/tls/fullchain.pem --key /etc/mtls-agent/tls/key.pem https://server-a.playground.internal:8443/hello
```

証明書（`--cert` / `--key`）を外すと、どちらも拒否されることを確かめられます。

server-a（Go のアプリ）は、ハンドシェイクを終えた接続ごとに、使った暗号の方式をログに出します（`mtls.ObserveConnState` と `mtls.LogConnection`）。
server-b の curl は Debian 13 の OpenSSL 3.5 を使うので、鍵交換は耐量子のハイブリッド方式と出ます（`key_exchange` が `X25519MLKEM768`、`hybrid_key_exchange` が `true`）。
OpenSSL 3.4 以前の相手なら、従来の方式（`X25519`）に落ちます（[運用ガイド](../ja/operations.md#使っている暗号の方式を確かめる)）。

```bash
docker compose logs server-a | grep category=tls
```

## 4. 管理画面を開く

管理画面のログインは、パスワードではなく**この CA が発行したクライアント証明書（mTLS）**で行います。
ブラウザで開くには、次の 3 つを一度だけ行います。

### 4-1. hosts に名前を加える

CA 自身のサーバ証明書の名前は `ca.playground.internal` なので、その名前で `127.0.0.1` に届くようにします。

macOS・Linux の場合:

```bash
echo "127.0.0.1 ca.playground.internal" | sudo tee -a /etc/hosts
```

Windows の場合は、メモ帳を管理者として実行し、`C:\Windows\System32\drivers\etc\hosts` の末尾に `127.0.0.1 ca.playground.internal` を加えます。

### 4-2. 管理者の証明書とルート CA をブラウザに読み込む

`out/admin.p12`（パスワード `playground`）と `out/root.crt` を読み込みます。

| 環境 | `out/admin.p12`（管理者の証明書） | `out/root.crt`（ルート CA） |
| --- | --- | --- |
| macOS（Chrome・Safari・Edge） | ダブルクリックしてキーチェーンアクセスの「ログイン」に追加する | ダブルクリックして追加し、キーチェーンアクセスで開いて「信頼」→「常に信頼」にする |
| Windows（Chrome・Edge） | ダブルクリックし、証明書のインポート ウィザードで「現在のユーザー」→「個人」に入れる | ダブルクリック →「証明書のインストール」→「現在のユーザー」→「信頼されたルート証明機関」に入れる |
| Firefox（全 OS） | 設定 →「プライバシーとセキュリティ」→「証明書を表示」→「あなたの証明書」→「インポート」 | 同じ画面の「認証局証明書」→「インポート」→「この認証局によるウェブサイトの識別を信頼する」 |
| Linux（Chrome） | 設定 →「プライバシーとセキュリティ」→「セキュリティ」→「証明書の管理」→「自分の証明書」→「インポート」 | 同じ画面の「認証局」→「インポート」 |

> ルート CA を信頼させたくない場合は、`out/root.crt` の読み込みを省き、ブラウザの警告画面から進んでも構いません
> （管理者の証明書の読み込みは必要です）。

### 4-3. 開く

ブラウザで次を開きます。

```
https://ca.playground.internal:9443/
```

証明書の選択を求められたら、`admin.admins.playground.internal` を選びます。次の画面を見られます。

| 画面 | 見られること |
| --- | --- |
| 概要 | 有効な証明書・EAB 鍵・アカウントの数、ルート CA と中間 CA の有効期限と名前制約、CA の設定 |
| 発行済み証明書 | server-a・server-b・管理者の証明書（シリアル・有効期限）。ここから失効もできる |
| EAB 鍵 | サーバごとの発行の許可（取得できる名前）。ここから発行・取り消しもできる |
| ログ | CA のログ（発行・所有確認・管理画面の操作） |

ブラウザを使わずに確かめる場合は、curl でも開けます（4-1 の hosts は必要）。

```bash
curl --cacert out/root.crt --cert out/admin.crt --key out/admin.key https://ca.playground.internal:9443/
```

## 5. 暗号の方式を切り替えてみる（おすすめ）

暗号の方式は、いつか破られる前提で備えておくものです（量子計算機による解読や、実装の欠陥）。
mtls_manager では、ルート CA・中間 CA・各サーバの証明書の鍵と、ACME のアカウント鍵を、**通信を止めずに**別の方式へ入れ替えられます。
本番で必要になったときに初めて手順を読むのでは間に合わないので、ここで一度通しで練習しておくことをおすすめします。
どちらのスクリプトも、各段階の後に `./check.sh` を流し、server-a ⇔ server-b の通信が止まらないことを確かめます。

| 練習 | スクリプト | 想定する場面 | 所要時間 |
| --- | --- | --- | --- |
| [5-1. ルート CA を入れ替える](#5-1-ルート-ca-を入れ替える) | `./rotate-root.sh` | 証明書の署名の方式が破られた | 2 分ほど |
| [5-2. アカウント鍵を入れ替えて、受け付ける方式を狭める](#5-2-アカウント鍵を入れ替えて受け付ける方式を狭める) | `./rotate-account-key.sh` | 弱くなった方式（ここでは ECDSA P-256 のアカウント鍵）を止める | 1 分ほど |

使っている方式は、いつでも次のコマンドで確かめられます（管理画面の概要にも出ます）。

```bash
docker compose exec server-a mtls-agent check -config /etc/mtls-agent/config.yaml
```

`暗号の方式:` の下に証明書（末端・中間 CA・ルート CA）の鍵の種類と署名方式が、`アカウント鍵:` の行に ACME のアカウント鍵の種類が出ます。

### 5-1. ルート CA を入れ替える

暗号の方式が破られた場合を想定して、ルート CA を別の方式に入れ替える練習ができます（[運用ガイド](../ja/operations.md#暗号の方式が破られたとき)）。

```bash
./rotate-root.sh              # ECDSA → RSA（ルート CA は rsa-4096、中間 CA・各サーバ・管理者は rsa-3072）
./rotate-root.sh ecdsa-p384   # もう一度入れ替えて ECDSA に戻す（ルート CA は ecdsa-p384、中間 CA・各サーバ・管理者は ecdsa-p256）
```

| 段階 | 内容 | 開始からの時間（例） |
| --- | --- | --- |
| 1/5 | 新しいルート CA と中間 CA を、別の方式で作る | 1 秒 |
| 2/5 | 各サーバと管理者に新旧のルート CA を入れる（`ca_root` を変えて mtls-agent に SIGHUP。mtls-agent が更新して `ca.pem` に新旧を書き出し、Go のアプリは 30 秒以内に読み直す） | 38 秒 |
| 3/5 | CA を新しい中間 CA に切り替え、管理者の証明書を新しい方式の鍵ですぐ取り直す（管理画面は新しい系統の証明書だけを受け入れる） | 42 秒 |
| 4/5 | 各サーバの鍵の種類（`key_type`）も別の方式にして、SIGHUP ですぐ更新する | 76 秒 |
| 5/5 | 古いルート CA を外す（`ca_root` を変えて SIGHUP） | 113 秒 |

server-a・server-b は一度も再起動しません（SIGHUP は `systemctl reload mtls-agent` と同じ）。時間の大半は、Go のアプリが証明書・ルート CA のファイルを読み直すまでの待ち（30 秒ずつ）です。
最後に `mtls-agent check` で、server-a と管理者の証明書の鍵の種類・署名方式が新しい方式になったことを表示します。

> 2/5 で SIGHUP を送らずに（`ca_root` のファイルを置き換えただけで）3/5 に進むと、`ca.pem` が古いルート CA のままなので、新しいルート CA の証明書を受け取った相手を拒否し、通信が止まります。
> ルート CA が変わるので、管理画面を開くには、新しい `out/root.crt` と `out/admin.p12` をブラウザに読み込み直してください。

> **耐量子の署名（ML-DSA）について:** `./rotate-root.sh ml-dsa-87` は、今の playground（Go 1.27 でビルド）では始める前に止まります。
> Go 1.27 が TLS の `signature_algorithms_cert` から ML-DSA を外しているため、ML-DSA の CA が署名した証明書は、Go（server-a・mtls-ca）と
> OpenSSL（server-b の nginx・curl）の間で通じず、4/5 で server-b ⇔ server-a が止まるためです（[できないこと](#playground-でできることできないこと)）。
> 本番で ML-DSA へ移るときも、Go と OpenSSL が混ざる構成では同じことが起きます。移る前に、つなぐ相手の組み合わせを確かめてください
> （[運用ガイド](../ja/operations.md#耐量子の署名ml-dsaへ移る)）。
> Go が対応して入れ替えられるようになっても、ML-DSA のルート CA（`out/root.crt`）は、Linux の Chrome では [4-2](#4-2-管理者の証明書とルート-ca-をブラウザに読み込む) の「証明書の管理」から登録できません
> （Chrome が使う NSS が対応していないため）。Chrome のポリシー `CACertificates` で渡すか、`out/root.crt` の読み込みを省いてブラウザの警告画面から進んでください。

### 5-2. アカウント鍵を入れ替えて、受け付ける方式を狭める

ACME のアカウント鍵（mtls-agent が CA への要求に署名する鍵）を ECDSA P-256（ES256）から P-384（ES384）に替え、CA で ES256 を受け付けないようにします
（[運用ガイド](../ja/operations.md#受け付ける方式を狭めるalgorithms)）。初期設定の後なら、5-1 の前でも後でも実行できます（1 回だけ）。

```bash
./rotate-account-key.sh
```

| 段階 | 内容 | 体験できること |
| --- | --- | --- |
| 1/5 | 各 mtls-agent のアカウント鍵を表示し、CA を止めて `mtls-ca inventory -account-algorithms ES384 -affected` を実行する | 狭める前に影響（拒否されるアカウント 3 件）を確かめられる。CA を止めている間も、サーバ間の通信は続く |
| 2/5 | server-a・server-b の `account_key_type` を `ecdsa-p384` にして SIGHUP | ACME の keyChange で、**同じアカウントのまま鍵だけ**が替わる（ログに `method=keyChange`）。server-b は EAB の HMAC 鍵を消してから行うので、keyChange に EAB が要らないことも分かる |
| 3/5 | CA の設定に `algorithms.account_algorithms: ["ES384"]` を足して再起動する | 入れ替え済みの server-a・server-b は、そのまま証明書を更新できる |
| 4/5 | 管理者は、**わざと入れ替える前に狭めた**場合を見せる | 今の鍵（ES256）では `badSignatureAlgorithm` ですべての要求が拒否される。keyChange も今の鍵で署名するのでできず、EAB で登録し直す（`method=eab`）。古いアカウントは無効化できずに残り、古い鍵が `.old` に退避される |
| 5/5 | もう一度棚卸しをし、残った古いアカウントを `mtls-ca deactivate-account` で無効化し、`.old` を消す | 順番を間違えると後始末が要ることと、その手順が分かる。最後の棚卸しで、拒否されるものが 0 件になる |

**「狭める前に入れ替える」**（2/5 → 3/5）が正しい順番です。4/5 のように逆にすると、EAB の HMAC 鍵が手元に要り（消していれば登録し直せない）、古いアカウントの後始末も要ります。

> 狭めた設定を戻すには、`docker compose exec mtls-manager sed -i '/^algorithms:/,+1d' /etc/mtls-ca/config.yaml` の後、`docker compose restart mtls-manager` を実行します。
> 管理者の証明書を取り直すので、管理画面を開くには、新しい `out/admin.p12` をブラウザに読み込み直してください（ルート CA は変わりません）。

## 6. もう少し試す

### 証明書の更新

証明書の有効期間は 24 時間で、mtls-agent が残り 1/3 になると自動で更新します。すぐに更新するには、次のコマンドを使います。

```bash
docker compose exec server-b mtls-agent renew -force -config /etc/mtls-agent/config.yaml
```

`証明書を更新した` → `更新後のコマンドを実行した`（nginx の reload）と出ます。状態を確かめるには、次のコマンドを使います。

```bash
docker compose exec server-b mtls-agent check -config /etc/mtls-agent/config.yaml
```

シリアルが変わり、管理画面の「発行済み証明書」にも新しい証明書が並びます。server-a（Go のアプリ）は、再起動しなくても新しい証明書を使います（`mtls` ライブラリが 30 秒ごとにファイルを確かめる）。

### 管理者の証明書の取り直し（24 時間で切れる）

server-a・server-b の証明書は常駐の mtls-agent が自動で更新しますが、**管理者の証明書（`out/admin.p12`）は自動では更新しません**。
有効期間は 24 時間なので、翌日に続きを試すと管理画面に入れません。そのときは、取り直して `out/` に書き出し直します。

```bash
./renew-admin.sh
```

ブラウザ・OS から古い管理者の証明書（`admin.admins.playground.internal`）を消し、新しい `out/admin.p12` を読み込み直します（[4-2](#4-2-管理者の証明書とルート-ca-をブラウザに読み込む)）。
ルート CA は変わらないので、`out/root.crt` の読み込み直しは要りません。

### 再起動しても続くこと

```bash
docker compose restart
```

CA・証明書・設定は Docker のボリュームに残るので、再起動の後もそのまま動きます。もう一度 `./check.sh` で確かめられます。

### サーバの取り消し

管理画面の「EAB 鍵」で server-b の鍵を取り消すと、server-b は以後新しい証明書を取得できなくなります（上の `renew -force` が拒否される）。
「発行済み証明書」で失効させることもできます。

> mtls_manager は、短い有効期間で被害の時間を限る設計です。失効させた証明書でも、Go のアプリと nginx は有効期限まで接続を受け付けます
> （[運用ガイド](../ja/operations.md#証明書を失効させる)）。取り消しのあとに試すときは、7. の片付けからやり直してください。

## 7. 片付ける

コンテナ・ボリューム（CA・鍵・証明書）・ビルドしたイメージをすべて消します。

```bash
docker compose down -v --rmi local
```

書き出したファイルも消します。

```bash
rm -f out/admin.p12 out/admin.crt out/admin.key out/root.crt
```

4. で行ったことも元に戻します。

- hosts から `127.0.0.1 ca.playground.internal` の行を消す
- ブラウザ・OS から、管理者の証明書（`admin.admins.playground.internal`）と、ルート CA（`Playground Root CA`）を消す
  （**ルート CA を信頼させたままにしない**でください）

もう一度試すときは、[1. 起動](#1-起動する)からやり直します。

## うまくいかないとき

| 症状 | 対処 |
| --- | --- |
| `docker compose` が `unknown shorthand flag: 'd' in -d` などで失敗する | Compose のプラグインが入っていない（`docker compose` が Docker 本体のコマンドとして解釈されている）。`docker-compose` で読み替えるか、プラグインとして登録する。Homebrew の場合: `mkdir -p ~/.docker/cli-plugins` の後、`ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" ~/.docker/cli-plugins/docker-compose`。`docker compose version` が表示されれば完了 |
| スクリプトが `Docker Compose（v2 以降）が見つからない` で止まる | `docker compose` も `docker-compose`（v2 以降）も使えない。Docker Desktop を入れるか、Compose v2 を入れる（上の行のとおりプラグインとして登録する）。`docker-compose` の v1（`1.x`）は使えない |
| `./setup.sh` が `… が動いていない` で止まる | `docker compose up -d --build` を先に実行する。`docker compose ps` で 3 台が `Up` か確かめる |
| `./setup.sh` が `すでに設定済み` で止まる | 初期設定は 1 回だけ。やり直すときは `docker compose down -v` の後、`docker compose up -d --build` と `./setup.sh` を実行する |
| `./setup.sh` が `… を待ったが、… 秒たっても終わらない` で止まる | `docker compose logs mtls-manager server-a server-b` でエラーを確かめる |
| `docker compose up` が `port is already allocated` で失敗する | PC の 9443 番を使っているものを止めるか、`compose.yaml` の `127.0.0.1:9443:9443` の左側を別の番号にする（ブラウザで開く番号も変わる） |
| ブラウザで開くと証明書の選択が出ない・`ERR_BAD_SSL_CLIENT_AUTH_CERT` | `out/admin.p12` を読み込んだか確かめ、ブラウザを再起動する |
| 昨日は開けた管理画面に、今日は入れない（証明書のエラー） | 管理者の証明書は 24 時間で切れる。`./renew-admin.sh` を実行し、新しい `out/admin.p12` を読み込み直す（[5.](#管理者の証明書の取り直し24-時間で切れる)） |
| ブラウザで `ca.playground.internal` が見つからない | 4-1 の hosts を確かめる |
| 環境を作り直した後、管理画面に入れない（証明書のエラー） | 作り直すとルート CA も新しくなる。ブラウザ・OS から古い管理者の証明書とルート CA を消し、新しい `out/admin.p12` と `out/root.crt` を読み込み直す |
| `./setup.sh` が `Permission denied` | `chmod +x setup.sh check.sh renew-admin.sh rotate-root.sh rotate-account-key.sh` を実行する |
| `./rotate-root.sh ml-dsa-87` が `ML-DSA への入れ替えは、この playground ではまだ通しで行えない` で止まる | Go 1.27 の制約（[できないこと](#playground-でできることできないこと)）。何も変えずに止まっているので、そのまま続けられる |
| `./rotate-account-key.sh` が `CA の受け付ける方式はもう狭めてある` で止まる | 1 回だけ実行できる。やり直すときは `docker compose down -v` の後、`docker compose up -d --build` と `./setup.sh` を実行する（狭めた設定だけを戻すなら [5-2](#5-2-アカウント鍵を入れ替えて受け付ける方式を狭める) の最後を参照） |
| 表示を英語にしたい | 使うシェルで `export MTLS_LANG=en` を実行する。コンテナが起動済みなら、もう一度 `docker compose up -d` を実行して引き継がせる |
