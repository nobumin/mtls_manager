# 設定リファレンス

[English](../en/configuration.md)

設定ファイルは YAML です。**未知のキーはエラー**になります（綴り間違いを黙って無視しないため）。
期間は `30s` / `10m` / `24h` のような Go の書式に加えて、`7d`（日）・`2y`（365 日単位の年）が使えます。
設定ファイルには秘密情報そのものを書かず、鍵などはファイルのパスで指します。
同梱の `examples/ca.example.yaml` と `examples/agent.example.yaml` がそのまま読めることを、テストで確かめています。

## 表示の言語（環境変数 `MTLS_LANG`）

ログ・エラー・CLI の表示・ACME のエラーの説明・管理画面の言語は、環境変数 `MTLS_LANG` で決めます（設定ファイルの項目ではありません）。

| 値 | 言語 |
| --- | --- |
| 未設定・`ja` | 日本語（既定） |
| `en` | 英語（`en_US.UTF-8` のような書き方も受け付ける） |

解釈できない値（例: `fr`）のときは日本語で表示し、起動時に警告を出します。`mtls-ca`・`mtls-agent`・`mtlsctl` の 3 つとも同じ決め方です。
管理画面は、`mtls-ca` を起動したときの言語で表示します（ブラウザの言語設定では切り替わりません。ログやエラーの文言と言語をそろえるため）。

- **ログで監視するとき**: ログの文言（`msg`）は言語で変わります。監視やアラートは、文言ではなく属性（`category=audit`・`serial=…` など。キーと値は言語によらない）で絞り込むか、言語を切り替えたら監視の条件も見直してください。
- **`mtls` ライブラリ**: エラー文やログの文言は、ライブラリを組み込んだアプリのプロセスの `MTLS_LANG` に従います。

- **systemd**: `sudo systemctl edit mtls-ca`（`mtls-agent` も同様）で、次を加えて再起動する。

  ```ini
  [Service]
  Environment=MTLS_LANG=en
  ```

- **launchd（macOS）**: plist の `EnvironmentVariables` に `MTLS_LANG` を加える。
- **sudo**: sudo は既定で環境変数を引き継がないので、`sudo MTLS_LANG=en mtlsctl ...` のように指定するか、
  `/etc/sudoers.d/` に `Defaults env_keep += "MTLS_LANG"` を加える。
- **playground（Docker）**: `MTLS_LANG=en docker compose up -d` のように、PC の環境変数を引き継ぐ（[playground](../playground/README.md)）。

## mtls-ca

| キー | 既定値 | 内容 |
| --- | --- | --- |
| `listen` | `":8443"` | 待ち受けアドレス |
| `external_url` | （必須） | クライアントから見た CA の URL（`https://ホスト[:ポート]`）。ACME の各 URL と、署名付きリクエストの `url` の照合に使う |
| `hostnames` | `external_url` のホスト名 | CA 自身の TLS サーバ証明書に載せる名前。証明書は中間 CA で自動発行し、7 日ごとに作り直す。中間 CA の名前制約の範囲内であること |
| `data_dir` | （必須） | アカウント・注文・発行履歴のデータベース（bbolt）の置き場所。0700 で作る |
| `root_cert` | （必須） | ルート CA の証明書 |
| `intermediate_cert` | （必須） | 中間 CA の証明書 |
| `intermediate_key` | （これか `intermediate_signer` のどちらかが必須） | 中間 CA の秘密鍵。**0600 でなければ起動しない** |
| `intermediate_signer.command` | （なし） | 中間 CA の鍵を HSM / KMS に置くときの、外部の署名プロセス（コマンドと引数。例 `["/usr/local/bin/hsm-sign", "--slot", "1"]`）。`intermediate_key` とは同時に指定できない。先頭は絶対パスで、**他人が差し替えられる配置だと起動しない**（シンボリックリンクでないこと。ファイルとそれを置いたディレクトリから `/` までの各段が、root か mtls-ca の利用者の所有で、group / other が書けないこと〔sticky ビットのあるディレクトリは例外〕）。署名のたびに起動する。起動の時点で試しに 1 回署名させ、中間 CA の証明書の公開鍵で検証できなければ起動しない（[運用ガイド](operations.md#中間-ca-の鍵を-hsm--kms-に置くintermediate_signer)） |
| `intermediate_signer.timeout` | `"10s"` | 1 回の署名の待ち時間（上限 `5m`） |
| `eab_file` | （必須） | EAB 鍵ファイル（`mtlsctl eab` で管理）。**0600 でなければ起動しない**。変更は再起動なしで反映される |
| `allowed_client_cidrs` | `[]`（制限なし） | CA に接続できる送信元（CIDR または IP アドレス）。TCP の接続元で判定し、`X-Forwarded-For` は見ない |
| `key_exchange` | `"default"` | TLS の鍵交換の方針（ACME サーバと管理画面）。`default`（Go の既定）/ `hybrid`（耐量子のハイブリッド方式だけ）/ `cnsa2`（ML-KEM-1024 を使う方式だけ）。`hybrid` / `cnsa2` は TLS 1.3 だけ（[運用ガイド](operations.md#鍵交換を耐量子の方式に限るkey_exchange)） |
| `algorithms.cert_keys` | `[]`（狭めない） | 発行する証明書の鍵の種類（mtls-agent の `key_type` と同じ表記）。指定すると、それ以外の鍵の CSR を拒否する。RSA は 2048 / 3072 / 4096 bit ちょうどのものだけが当てはまる。設定では狭めることだけができる（一覧に無い値・重複はエラー）。止める前に `mtls-ca inventory` で影響を確かめる（[運用ガイド](operations.md#受け付ける方式を狭めるalgorithms)） |
| `algorithms.account_algorithms` | `[]`（狭めない。`ES256` / `ES384` / `RS256` / `EdDSA` / `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`） | ACME のアカウント鍵の署名方式。指定すると、それ以外で署名した要求を、**既存のアカウントのものも**拒否する（そのアカウントの mtls-agent は更新できなくなる。先に mtls-agent の `account_key_type` を変える） |
| `algorithms.partner_root_keys` | `[]`（狭めない） | 連携先のルート CA の鍵の種類（`cert_keys` と同じ表記。連携版を使うときだけ）。指定すると、それ以外の連携先は、連携情報・ルート CA の入れ替えの予告の取り込みを拒否し、**承認済みでも**トラストバンドルに入れない（各サーバが信頼しなくなる）。予告の署名は連携先の古いルートの鍵で行うので、古いルートが範囲外の予告は取り込まず、次のルートの承認もしない（その方式もこれで狭まる。初回と同じ連携をやり直す）。次のルートだけが範囲外なら、次のルートの承認・切り替えを拒否し、承認済みのものはトラストバンドルから次のルートだけを外す（今のルートで続ける）。先に連携先にルート CA の入れ替えを頼む |
| `policy.allowed_domains` | （必須） | 発行してよいドメイン（そのドメイン自身とサブドメイン）。中間 CA の名前制約の範囲内であること |
| `policy.max_names_per_order` | `10` | 1 枚の証明書に載せられる名前の上限（1〜100） |
| `cert.validity` | `"24h"` | 発行する証明書の有効期間（10m〜90d）。中間 CA の期限で切り詰められる。切り詰めた結果がこの値の半分を下回る場合は発行を拒否する（中間 CA を更新する合図） |
| `challenge.types` | `["http-01", "tls-alpn-01"]` | 受け付ける所有確認の方式（重複はエラー） |
| `challenge.http01_port` | `80` | http-01 で接続するポート |
| `challenge.tlsalpn01_port` | `443` | tls-alpn-01 で接続するポート |
| `challenge.resolver` | （OS の設定） | 所有確認の名前解決に使う DNS サーバ（`"10.0.0.2:53"`） |
| `challenge.timeout` | `"10s"` | 1 回の確認の制限時間 |
| `challenge.attempts` | `3` | 失敗とみなすまでの試行回数（2 秒間隔、1〜10） |
| `crl.validity` | `"24h"` | CRL の有効期間（`NextUpdate`）。有効期間の半分が過ぎるか、失効があると作り直す |
| `log.level` | `"info"` | `debug` / `info` / `warn` / `error` |
| `log.format` | `"text"` | `text` / `json` |
| `admin.listen` | （空 = 無効） | 管理画面の待ち受けアドレス。ACME とは別のポートにし、localhost か管理用のサブネットのアドレスで待ち受ける（例: `"127.0.0.1:9443"`） |
| `admin.allowed_clients` | （`admin.listen` を指定したら必須） | 管理画面に入れる管理者の証明書の名前（パターン）。ログインはこの CA が発行したクライアント証明書による mTLS で、パスワードは使わない。**サーバとは別のサブドメイン**（例: `*.admins.internal.example.com`）にする。一致する名前の証明書は、その名前をワイルドカードを使わずに許可した EAB 鍵でだけ発行される。失効させた証明書では入れない |
| `admin.operators` | `[]`（全員が閲覧のみ） | 管理画面から変更（EAB 鍵の発行・取り消し、証明書の失効）ができる管理者の証明書の名前（パターン）。`admin.allowed_clients` にも含まれている必要がある。指定すると、mtls-ca が `eab_file` を書き換えるため、そのディレクトリに mtls-ca が書き込めないと起動しない（[運用設計ガイド 9-6](operations-design.md#9-6-管理画面からの変更の操作)） |
| `admin.allowed_cidrs` | `[]`（制限なし） | 管理画面に接続できる送信元。localhost 以外で待ち受けるのに空のままだと、起動時に警告する |
| `admin.log_buffer` | `5000` | 管理画面で閲覧できる直近のログの件数（100〜100000）。メモリに保持し、起動以降の分だけ |
| `federation.file` | （空 = 連携版を使わない） | 連携版の連携情報のファイル（`mtlsctl federation` で管理する。秘密情報は含まない）。指定すると、`/federation/bundle` でトラストバンドルを配る。**名前制約の無い中間 CA では起動しない**（自分の範囲を名前制約から得るため）。[連携版の設計](federation-design.md) |
| `federation.bundle_validity` | `"48h"` | トラストバンドルの有効期限（1h〜168h）。「CA が止まっても連携が続く期間」と「停止が届かないときの最悪の期間」を兼ねる |

### エンドポイント

| パス | 内容 |
| --- | --- |
| `/acme/directory` | ACME のディレクトリ（クライアントにはこの URL を設定する） |
| `/crl` | 中間 CA が署名した CRL（DER） |
| `/healthz` | 死活監視用（`ok` を返す） |
| `/federation/bundle` | トラストバンドル（中間 CA の鍵で署名した JWS。`federation.file` を指定したときだけ） |

管理画面（`admin.listen`）は別のポートで、次の画面を表示します。

| パス | 内容 |
| --- | --- |
| `/` | 概要（CA の証明書の期限、件数、警告） |
| `/certs` | 発行済み証明書（`admin.operators` の管理者は失効も） |
| `/eab` | EAB 鍵（`admin.operators` の管理者は発行・取り消しも） |
| `/federation` | 連携（連携版。`admin.operators` の管理者は取り込み・申請・承認・停止・削除も）。`federation.file` を指定したときだけ |
| `/logs` | ログ |

鍵や HMAC などの秘密情報は表示しません（EAB 鍵を発行した直後に、その HMAC 鍵を 1 回だけ表示するのを除く）。使い方は[運用設計ガイド](operations-design.md#9-管理画面)を参照してください。

### 管理用のサブコマンド

データベースを直接開くので、**mtls-ca を止めてから**実行します。

```sh
mtls-ca certs  -config /etc/mtls-ca/config.yaml [-all]               # 発行済みの証明書の一覧（状態: 有効・失効・期限切れ・未完了）
mtls-ca revoke -config /etc/mtls-ca/config.yaml -serial <16進> [-reason 1]
mtls-ca inventory -config /etc/mtls-ca/config.yaml [-cert-keys ecdsa-p384] [-account-algorithms ES384] [-partner-root-keys ecdsa-p384] [-affected]
                                                                     # 有効なアカウント・証明書の暗号の方式と、狭めたときに影響を受けるもの
mtls-ca deactivate-account -config /etc/mtls-ca/config.yaml -id <アカウントの ID>
                                                                     # アカウントを無効化する（以後の要求を拒否。発行済みの証明書は失効させない）
```

## mtls-agent

| キー | 既定値 | 内容 |
| --- | --- | --- |
| `ca_url` | （必須） | ACME ディレクトリの URL（`https://.../acme/directory`） |
| `ca_root` | （必須） | ルート CA の証明書。CA への接続と、発行された証明書の検証に使う。ルート CA の入れ替え中は新旧を 1 つのファイルに並べてよい |
| `account_key` | （必須） | ACME アカウントの鍵。無ければ初回に作る（0600）。内部状態をアカウント鍵のファイル名に `.state.json` を付けたファイル（例: `account.key.state.json`。取得した時刻と中間 CA。0600）に置く |
| `eab.kid` | | `mtlsctl eab create` が表示する kid。初回の登録にだけ使う（`account_key_type` を変えたときに keyChange ができず、登録し直すときにも使う） |
| `eab.hmac_file` | | HMAC 鍵のファイル（**0600 必須**）。環境変数 `MTLS_AGENT_EAB_HMAC` でも渡せる。初回の登録後は不要（`account_key_type` を変えたときに keyChange ができなければ、登録し直す間だけ要る） |
| `names` | （必須） | 証明書に載せる名前（FQDN）。EAB 鍵で許可された名前であること |
| `key_type` | `"ecdsa-p256"` | `ecdsa-p256` / `ecdsa-p384` / `rsa-2048` / `rsa-3072` / `rsa-4096` / `ed25519` / `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87`（耐量子の署名。相手に OpenSSL 3.5 以降が要る。[運用ガイド](operations.md#耐量子の署名ml-dsaへ移る)） |
| `key_exchange` | `"default"` | CA への接続の TLS の鍵交換の方針。`default` / `hybrid` / `cnsa2`（mtls-ca の `key_exchange` と同じ）。`systemctl reload` で反映される |
| `account_key_type` | `"ecdsa-p256"` | ACME のアカウント鍵の種類。`ecdsa-p256`（署名 ES256）/ `ecdsa-p384`（ES384）。ML-DSA は使えない（ACME のクライアント `golang.org/x/crypto/acme` が未対応）。今の鍵と違えば、次に CA へつなぐときに新しい鍵を作り、ACME の keyChange で同じアカウントのまま鍵を替えて、`account_key` を置き換える（EAB は要らない）。keyChange ができなければ（CA が今の鍵の方式をもう受け付けていない等）、新しい鍵を EAB で登録し直す（どちらもできなければ今の鍵で続け、警告を出す）。入れ替えの途中の鍵は `account_key` の隣の `.new`（入れ替え前の新しい鍵）に置く。EAB で登録し直したときは、古い鍵を `.old` に置き、古い鍵で古いアカウントを無効化できたら消す（無効化できなければ `.old` を残して警告を出す）。`systemctl reload` で反映される |
| `challenge.type` | `"http-01"` | `http-01` / `tls-alpn-01` |
| `challenge.listen` | http-01: `":80"`、tls-alpn-01: `":443"` | 所有確認の間だけ開くアドレス |
| `challenge.webroot` | | 指定すると http-01 で待ち受けず、既存の Web サーバの公開ディレクトリに応答ファイルを置く |
| `output.cert` | （必須） | 証明書（末端のみ）。最後に書かれるので、更新の検知に使える |
| `output.key` | （必須） | 秘密鍵 |
| `output.chain` | | 中間 CA |
| `output.fullchain` | | 証明書 + 中間 CA（アプリにはこれを指定する） |
| `output.ca` | | ルート CA の写し（`ca_root` の内容） |
| `output.key_mode` | `"0600"` | 秘密鍵の権限。`"0600"` または `"0640"`（同じグループのアプリに読ませる） |
| `output.trust_bundle` | | 連携版のトラストバンドル（署名付き）。`mtls` ライブラリの `TrustBundleFile` に指定する。`output.trust_bundle` か `output.federation_dir` を指定すると、CA からトラストバンドルを取得する |
| `output.federation_dir` | | 連携先ごとのルート CA（`<識別子>.pem`）と範囲（`<識別子>.domains`）。nginx などで連携先からの接続を受けるときに使う。停止・期限切れの連携先は「どこにもつながらない PEM」に置き換わる（消えない） |
| `renew.fraction` | `0.66` | 有効期間のこの割合が過ぎたら更新する（0.1〜0.9） |
| `renew.check_interval` | `"1m"` | 状態を確かめる間隔 |
| `renew.timeout` | `"5m"` | 1 回の取得の制限時間 |
| `hooks.post_renew` | | 更新後に実行するコマンド。**シェルを介さず**実行する（例: `["systemctl", "reload", "nginx"]`）。環境変数 `MTLS_AGENT_NAMES` / `MTLS_AGENT_CERT` / `MTLS_AGENT_KEY` / `MTLS_AGENT_FULLCHAIN` が渡される |
| `hooks.timeout` | `"60s"` | 更新後のコマンドの制限時間（`post_renew` / `post_bundle` 共通） |
| `hooks.post_bundle` | | トラストバンドル（連携先）の更新後に実行するコマンド（例: `["/bin/sh", "-c", "nginx -t && systemctl reload nginx"]`）。失敗したら 30 秒〜15 分の指数バックオフで成功するまで再試行し、その間は `check` が終了コード 1 を返す。環境変数 `MTLS_AGENT_TRUST_BUNDLE` / `MTLS_AGENT_FEDERATION_DIR` が渡される |
| `log.level` / `log.format` | `info` / `text` | mtls-ca と同じ |

取得に失敗したときは 30 秒から始めて最大 15 分まで、間隔を倍にしながら再試行します。

### サブコマンド

```sh
mtls-agent run   -config FILE           # 常駐して自動更新する（SIGHUP で設定を読み直して、すぐ更新）
mtls-agent renew -config FILE [-force]  # 1 回だけ確認し、必要なら更新して終了する
mtls-agent check -config FILE           # 証明書と連携版の状態を表示する（問題があれば終了コード 1）
```

## mtlsctl

```sh
mtlsctl root create -out-dir DIR -cn NAME [-org ORG] [-key-type ecdsa-p384] [-validity 10y]
mtlsctl intermediate csr  -out-dir DIR -cn NAME [-org ORG] [-key-type ecdsa-p256]
mtlsctl intermediate sign -root-cert F -root-key F -csr F -out F -permitted-domain D[,D...] [-validity 2y]
mtlsctl eab create -file F -names P[,P...] [-note TEXT] [-hmac-out F]
mtlsctl eab list   -file F
mtlsctl eab revoke -file F -kid KID
mtlsctl federation export  -config CA設定 [-org ORG] [-contacts ..] [-domains ..] [-out F]
mtlsctl federation import  -config CA設定 -in F -id ID
mtlsctl federation request -config CA設定 -id ID -compared-with TEXT [-fingerprint FP] [-domains ..] [-validity 1y]
mtlsctl federation approve -config CA設定 -id ID [-fingerprint FP]
mtlsctl federation suspend -config CA設定 -id ID [-reason TEXT]
mtlsctl federation remove  -config CA設定 -id ID
mtlsctl federation list    -config CA設定 [-id ID]
mtlsctl federation announce     -config CA設定 -id ID -in F
mtlsctl federation approve-next -config CA設定 -id ID
mtlsctl federation retire-root  -config CA設定 -id ID
mtlsctl federation cancel-next  -config CA設定 -id ID
mtlsctl root announce -old-root-cert F -old-root-key F -new-root-cert F -domains D[,D...] -out F [-switch-at YYYY-MM-DD] [-validity 90d]
mtlsctl inspect FILE
```

鍵のファイルは常に新規作成で、既存のファイルは上書きしません。

### 名前のパターン（`eab create -names`、ライブラリの `AllowedPeers`）

| パターン | 一致する名前 |
| --- | --- |
| `web1.internal.example.com` | 完全一致のみ |
| `*.batch.internal.example.com` | `batch.internal.example.com` の直下 1 ラベル（`a.batch...` は一致、`a.b.batch...` と `batch...` 自身は不一致） |
