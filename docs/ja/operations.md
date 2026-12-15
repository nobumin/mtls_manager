# 運用ガイド

[English](../en/operations.md)

## サーバを追加する

1. CA サーバで EAB 鍵を作る。

   ```sh
   sudo mtlsctl eab create -file /etc/mtls-ca/eab.json -names web2.internal.example.com -note "web2" -hmac-out ./web2.hmac
   ```

2. `root.crt` と `web2.hmac` を web2 に運び、[導入手順の 5.](getting-started.md#5-各サーバで-mtls-agent-を起動する) のとおり mtls-agent を起動する。

CA の再起動は不要です（EAB 鍵ファイルの変更は自動で反映されます）。

管理画面で `admin.operators` を設定していれば、「EAB 鍵」の画面からも発行できます（HMAC 鍵は発行直後に 1 回だけ表示。[運用設計ガイド 9-6](operations-design.md#9-6-管理画面からの変更の操作)）。

## サーバを取り消す（廃棄・乗っ取りの疑い）

```sh
sudo mtlsctl eab list   -file /etc/mtls-ca/eab.json
sudo mtlsctl eab revoke -file /etc/mtls-ca/eab.json -kid <kid>
```

その EAB 鍵で登録したアカウントは、以後**新しい証明書を取得できません**。
発行済みの証明書は有効期限（既定 24 時間）まで使えます。すぐに使えなくするには、続けて失効させます。
管理画面（`admin.operators`）の「EAB 鍵」の画面からも取り消せます。

## 証明書を失効させる

```sh
sudo systemctl stop mtls-ca
sudo -u mtls-ca mtls-ca certs  -config /etc/mtls-ca/config.yaml
sudo -u mtls-ca mtls-ca revoke -config /etc/mtls-ca/config.yaml -serial <シリアル> -reason 1
sudo systemctl start mtls-ca
```

失効は CRL（`https://ca.internal.example.com:8443/crl`）に反映されます。

管理画面（`admin.operators`）の「発行済み証明書」の画面からは、**CA を止めずに**失効させられます。

`certs` で状態が「未完了」のものは、署名の前に記録したまま、発行を完了できなかったシリアルです（CA の停止やディスクの障害で起き得ます）。
クライアントには返していないので外に出ている可能性は低いですが、念のため失効させることもできます。

> **注意**: v0.x の `mtls` ライブラリと `mtls-agent` は CRL を確かめません。失効の効果があるのは、CRL を読むように設定したソフトだけです。
> ただし、**nginx の `ssl_crl` は、この CA の CRL だけでは使えません**。nginx はチェーンのすべての段（中間 CA を発行したルート CA の段も含む）の
> CRL を求めますが、ルート CA の CRL は無いため、失効していない証明書も含めてすべての接続を拒否します（error.log に `unable to get certificate CRL`）。
> 回避するには、ルート CA の空の CRL（中間 CA を失効させていないもの）を、オフラインの端末でルート CA の鍵を使って作り、CA の CRL と 1 つのファイルに並べて指定します。ルート CA の CRL にも有効期限があるので、定期的に作り直す必要があります。今の `mtlsctl` にはこの機能が無く、ルート CA の CRL を作る機能（`mtlsctl root crl` など）は今後の課題です。
> 失効したかどうかは `openssl verify -crl_check` で確かめられます（[動作テスト手順書 5.](test-procedure.md#5-失効と-eab-鍵の取り消し)）。
> mtls_manager は、**有効期間を短くする**（既定 24 時間）ことで、
> 失効に頼らずに済む設計にしています。急ぎの場合は、相手側のアプリの許可リスト（`AllowedPeers`）から外すことも検討してください。

サーバ自身が、ACME の失効要求（`lego revoke` など）で自分の証明書を失効させることもできます。

## 証明書の名前を変える

EAB 鍵に許可された名前の範囲内なら、mtls-agent の設定の `names` を変えて `systemctl restart mtls-agent` するだけです
（設定は起動時に読むので、`reload` では反映されません。起動すると名前の違いを検知してすぐに取得し直します）。
範囲外の名前にする場合は、新しい EAB 鍵を作り、mtls-agent の `account_key` を削除してから、新しい `eab.kid` / `eab.hmac_file` で起動し直します。

## 中間 CA を更新する（有効期限の前）

中間 CA の既定の有効期間は 2 年です。mtls-ca は残り 30 日を切ると、起動時と 1 日ごとに警告を出します。
残りが証明書の有効期間（`cert.validity`）の半分を切ると、短い証明書を出さずに**発行を拒否**します
（全サーバが短い証明書を取り直し続けるのを防ぐため）。それまでに更新してください。
ルート CA が同じなので、**各サーバ側の作業は不要**です。

1. CA サーバで、新しい鍵と CSR を別のディレクトリに作る。

   ```sh
   sudo install -d -m 0750 -o root -g mtls-ca /etc/mtls-ca/2028
   sudo mtlsctl intermediate csr -out-dir /etc/mtls-ca/2028 -cn "Example mTLS CA 2028"
   sudo chown mtls-ca:mtls-ca /etc/mtls-ca/2028/intermediate.key
   ```

2. オフラインの端末で署名する（[導入手順の 3-2.](getting-started.md#3-2-オフラインの端末-署名する)）。
3. 証明書を `/etc/mtls-ca/2028/` に置き、`config.yaml` の `intermediate_cert` / `intermediate_key` を書き換えて、`sudo systemctl restart mtls-ca`。

古い中間 CA で発行した証明書は有効期限まで使え、各サーバは次の更新で新しい中間 CA の証明書に切り替わります。

## 中間 CA の鍵を HSM / KMS に置く（intermediate_signer）

既定では、中間 CA の鍵は CA サーバのファイル（0600）です。CA サーバが侵害されると鍵ごと持ち出され、別の場所で名前制約の範囲内の証明書を作られます。
鍵を HSM / KMS に置くと、鍵は持ち出せなくなります（侵害されている間に署名させられることは防げませんが、侵害を止めれば偽造も止まります）。

mtls-ca は HSM / KMS の API を直接は呼びません。設定 `intermediate_signer` で指定した**コマンド**を署名のたびに起動し、標準入力で署名する内容を渡し、標準出力で署名を受け取ります。
HSM / KMS とつなぐコマンドは利用者が用意します（製品ごとの違い〔PKCS#11・クラウドの KMS など〕をコマンドの側に閉じ込め、mtls-ca の依存を増やさないため）。

- 入出力の形式は `internal/extsigner` のパッケージの説明にあります。見本 `examples/extsigner` は PEM の鍵ファイルで署名するもので、入出力の確かめと、コマンドを書くときのひな形に使えます（本番の鍵の保管には使わない）。
- mtls-ca は受け取った署名を、中間 CA の証明書の公開鍵で必ず検証してから使います。起動の時点でも試しに 1 回署名させ、検証できなければ起動しません（鍵の取り違え・コマンドの誤りに起動時に気づける）。
- コマンドは実体のファイルの絶対パスで指定します（シンボリックリンクは使えない）。ファイルと、それを置いたディレクトリから `/` までの各段が、root か mtls-ca の利用者の所有で、group / other が書けないこと（sticky ビットのあるディレクトリは例外。途中の段が `/bin` のようなシンボリックリンクなら、リンクの先の各段も確かめる）。コマンドを差し替えられると、HSM / KMS の鍵でどんな内容にも署名させられ、正しい鍵の署名なので mtls-ca も気づけないため。署名のたびに確かめます。`root` の所有の `/usr/local/bin` に置けば満たせます。
- 標準エラーの先頭は mtls-ca のエラーの表示（ログ）に含まれます。コマンドは標準エラーに秘密を書かないでください。
- 中間 CA の鍵では、末端の証明書・CRL・CA 自身のサーバ証明書・連携版のトラストバンドルに署名します。署名の回数は、証明書の発行の回数と同じくらいです（既定の 24 時間の証明書なら、サーバ 1 台につき 1 日に 1〜2 回）。

手順（中間 CA の更新と同じ流れで、鍵を HSM / KMS の中で作ります）:

1. HSM / KMS の中で鍵を作り、その公開鍵の CSR を作る（HSM / KMS の道具を使う。`mtlsctl intermediate csr` は鍵をファイルに作るので使わない）。
   鍵の種類は、HSM / KMS が対応しているもの（ML-DSA に対応した製品なら `ml-dsa-65` など）。
2. オフラインの端末で署名する（[導入手順の 3-2.](getting-started.md#3-2-オフラインの端末-署名する)）。
3. 署名のコマンドを置く（例 `/usr/local/bin/hsm-sign`。`root` の所有で `0755`）。
4. `config.yaml` の `intermediate_key` を消し、次を書いて `sudo systemctl restart mtls-ca`。起動のログに `intermediate_signer=true` が出ます。

   ```yaml
   intermediate_cert: "/etc/mtls-ca/2028/intermediate.crt"
   intermediate_signer:
     command: ["/usr/local/bin/hsm-sign", "--key", "mtls-intermediate-2028"]
     timeout: "10s"
   ```

**ファイルの鍵にも戻せます**（`intermediate_signer` を消し、`intermediate_key` を書く）。HSM / KMS の耐量子の署名（ML-DSA）への対応は製品しだいです。
HSM / KMS が対応していない方式へ急いで移る必要があるとき（[暗号の方式が破られたとき](#暗号の方式が破られたとき)）は、その方式の中間 CA をファイルの鍵で作り、一時的にファイルの鍵で運用できます（方式の切り替えを HSM / KMS の対応待ちにしない）。

## ルート CA を入れ替える

ルート CA の有効期限が近い場合、鍵が漏れた疑いがある場合、暗号の方式が破られた場合（[次の節](#暗号の方式が破られたとき)）に行います。全サーバに手を入れる作業です。

> **各サーバでは、ルート CA を読み直させる操作が要ります。** mtls-agent は `systemctl reload`（SIGHUP）で設定（`ca_root` を含む）を読み直し、
> すぐ更新して、アプリ用の `output.ca` に新しいルート CA を書き出します。Go のアプリ（`mtls` ライブラリ）は、`CAFile` を `ReloadInterval`（既定 30 秒）ごとに確かめて読み直すので、再起動は要りません。
> `ca_root` のファイルを置き換えただけで（reload せずに）CA を切り替えると、新しいルート CA の証明書を受け取った相手を拒否し、**通信が止まります**（playground の練習で確認）。
> この版より前の mtls-agent・`mtls` ライブラリは、ルート CA を起動したときにしか読みません。その場合は reload の代わりに mtls-agent とアプリを再起動し、`mtls-agent renew -force` で更新してください。

1. オフラインの端末で新しいルート CA を作る（方式を変えるときは `-key-type`）。
2. 全サーバで、**新旧のルート CA を 1 つのファイルに並べたもの**を `ca_root` に置き、次を行う。

   ```sh
   sudo systemctl reload mtls-agent   # 設定を読み直し、すぐ更新して、output.ca に新旧の両方を書き出す
   ```

   Go のアプリは 30 秒以内に新旧のルート CA を読み直す（nginx は path ユニットか更新後のコマンドで reload される）。
   確かめるのは、アプリが読む `output.ca` に新旧の 2 枚があること（`grep -c 'BEGIN CERTIFICATE' /etc/mtls-agent/tls/ca.pem` が 2）。
   `mtls-agent check` の「暗号の方式:」は `ca_root` を読んで表示するので、`output.ca` の確認にはならない。

   管理者も、管理者の証明書を取る mtls-agent の `ca_root` を新旧にし、ブラウザ・OS に**新しいルート CA を追加で**読み込んでおく（古いものは消さない）。
   **全サーバで終わり、アプリが読み直すまで（30 秒）待ってから、手順 3 に進む。**
3. 新しいルート CA で中間 CA を作り、CA サーバを切り替える（設定の `root_cert` / `intermediate_cert` / `intermediate_key` を差し替えて再起動）。
   **すぐに管理者の証明書を取り直し（`mtls-agent renew -force`）、ブラウザに読み込み直す。** 管理画面は、切り替えた時点から新しいルート CA の系統の証明書だけを受け入れる。
   方式が破られた場合は、取り直す前に、管理者の mtls-agent の `key_type` も別の方式にする（[次の節](#暗号の方式が破られたとき)）。
4. 全サーバで `sudo systemctl reload mtls-agent`（すぐ更新）。待つ場合は、既定で最長約 16 時間（有効期間の 2/3）で更新される。
   「暗号の方式:」で、末端の証明書と中間 CA が新しい系統になったことを確かめる。
5. 全サーバで `ca_root` を新しいルート CA だけにし、手順 2 と同じく `sudo systemctl reload mtls-agent` を行う（Go のアプリは 30 秒以内に読み直す）。
   `output.ca` が 1 枚になったこと（上の `grep -c` が 1）を確かめる。管理者の `ca_root` とブラウザ・OS からも古いルート CA を外す。
   読み直したルート CA は新しい接続から効き、確立済みの接続（keep-alive・HTTP/2）はそのまま続く。方式が破られた場合は、この後にアプリ（nginx なども）を再起動して、確立済みの接続を切る（[次の節](#暗号の方式が破られたとき)）。

playground では、この手順を `./rotate-root.sh` で練習できます（2 台と管理者で約 2 分。うち約 90 秒は Go のアプリが読み直すまでの待ち。[playground の手順書](../playground/README.md#ルート-ca-の入れ替えを練習する)）。

**連携版を使っている場合**は、連携先にも新しいルート CA を信頼してもらう必要があります。

- 手順 1 の後、手順 3 の前に、オフラインの端末で**古いルート CA の鍵で署名した予告**を作り、各連携先に渡す。連携先は、いま信頼している古いルートで署名を確かめて取り込み、承認する（指紋の照合は不要）。

  ```sh
  mtlsctl root announce -old-root-cert old/root.crt -old-root-key old/root.key -new-root-cert new/root.crt \
    -domains a.example.com -switch-at 2026-12-01 -out announce.jws
  ```

  `-domains` は、連携先に申告している範囲を超えないようにする（予告で範囲は広げられない）。予告の有効期限は既定 90 日。
- 手順 4 の後、各連携先に古いルート CA を外してもらう（`retire-root`）。
- **ルート CA の鍵が漏れた疑いがある場合は、予告を使わない**（漏れた鍵で署名した予告は信用できない）。各連携先に停止を依頼し、新しいルート CA で初回と同じ連携（照合と 2 人の承認）をやり直す。

## 暗号の方式が破られたとき

署名の方式（例: ECDSA）が破られたと分かったら、その方式の証明書は誰でも偽造できるとみなします。
偽造は破られた後にしかできない（通信を保存しておき後で解読する攻撃と違い、前もって用意されることはない）ので、**入れ替えの速さ**で被害の期間が決まります。

[ルート CA を入れ替える](#ルート-ca-を入れ替える)手順で行います。鍵の漏えいとの違いは次のとおりです。

| | 鍵の漏えい | 方式が破られた |
| --- | --- | --- |
| 新しいルート CA・中間 CA | 同じ方式でよい | **別の方式**で作る（`mtlsctl` の `-key-type`。例: ECDSA が破られたら RSA）。同じ数学に基づく方式（ECDSA と Ed25519 はどちらも楕円曲線）は避ける。原因が量子計算機なら ML-DSA にする（[次の節](#耐量子の署名ml-dsaへ移る)） |
| 各サーバと管理者の鍵（`key_type`） | 変えなくてよい | 別の方式にする（各サーバは手順 4 の前、管理者は手順 3 の直後に取り直すとき）。証明書は公開されているので、公開鍵から秘密鍵を求められるほど方式が破られると、古い方式の鍵のままの証明書と秘密鍵の組を揃えられ、なりすませるため。管理者（特に `admin.operators`）を忘れない |
| 手順 4 の更新 | 待ってもよい | **待たずに**、全サーバですぐ更新する（`systemctl reload mtls-agent`） |
| 連携版の予告 | 使えない | 使えない（古いルートの署名も偽造できる）。各連携先に停止を依頼し、新しいルート CA で初回の連携（照合と 2 人の承認）をやり直す |
| 失効 | 被害の確認に使える | 頼れない（偽造された証明書は CA の記録に無い。`mtls` ライブラリと mtls-agent は CRL を確かめない） |

- 手順 5（古いルート CA を外す）までは、古いルートの系統で偽造された証明書も受け入れてしまいます。手順 2〜5 を続けて行ってください。
- 手順 5 の後に、各サーバのアプリ（Go のアプリ、nginx など）を再起動してください。ルート CA の読み直しは新しい接続にしか効かず、それまでに偽造された証明書で確立された接続（keep-alive・HTTP/2）は切れずに続くためです（nginx の reload も、古い接続が閉じるまで古いワーカーを残します）。
- 管理画面は、手順 3 の直後から新しい系統の管理者の証明書でないと入れません。偽造の有無や監査ログ（`category=audit`）を確かめるために、手順 3 の直後に管理者の証明書を取り直してください。
- かかる時間は、サーバの台数と、`ca_root` の配布と `systemctl reload mtls-agent` を自動にしているかで決まります（playground の 2 台と管理者では約 2 分。うち約 90 秒は Go のアプリが読み直すまでの待ち）。
  台数が多い場合は、構成管理の仕組み（Ansible など）で `ca_root` を配り、`systemctl reload mtls-agent` を一斉に行えるようにしておいてください。
- 方式の入れ替えは年単位のまれな作業なので、playground の `./rotate-root.sh` で手順を練習しておくことをおすすめします。


## 耐量子の署名（ML-DSA）へ移る

量子計算機や新しい攻撃で従来の署名（RSA・ECDSA・Ed25519）が破られると、証明書を偽造されます。
耐量子の署名 **ML-DSA**（FIPS 204）の鍵の種類 `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` を、ルート CA・中間 CA（`mtlsctl` の `-key-type`）と各サーバ（`key_type`）で使えます。
数字が大きいほど強く、証明書も大きくなります。米国の CNSA 2.0 は `ml-dsa-87` を求めています。

### 移る前に確かめること

| 相手・機能 | ML-DSA の証明書 |
| --- | --- |
| Go のアプリ（`mtls` ライブラリ）・mtls-agent・mtls-ca | Go どうしなら使える（Go 1.27 以降でビルドしたもの）。OpenSSL を使うものとの間は次の行 |
| nginx・curl など OpenSSL を使うもの | OpenSSL を使うものどうしなら、**OpenSSL 3.5 以降**で使える（nginx 1.29 と curl 8.14 の Debian trixie 版〔OpenSSL 3.5.5〕で確認済み）。OpenSSL 3.0（Debian bookworm・Ubuntu 24.04 など）では使えない。**Go 1.27 でビルドしたもの（Go のアプリ・mtls-agent・mtls-ca）との間では、ML-DSA の CA が署名した証明書が通じない**: Go 1.27 は TLS の `signature_algorithms_cert`（受け付ける証明書の署名方式）から ML-DSA を外している（[go.dev/issue/82536](https://go.dev/issue/82536)）ため、OpenSSL のクライアントは Go のサーバにクライアント証明書を送らず（Go の側のログは `client didn't provide a certificate`）、OpenSSL のサーバは Go のクライアントとのハンドシェイクを `handshake failure` で断る（Go 1.27.4 と OpenSSL 3.5.5 で確認）。OpenSSL のクライアントが Go のサーバの証明書を検証すること（ACME サーバへの接続など、クライアント証明書を使わない接続）はできる。Go の対応を待つ |
| ACME クライアント（lego・certbot・acme.sh・cert-manager など、旧版の mtls-agent） | mtls-ca の ACME サーバの証明書は中間 CA が署名するので、中間 CA を ML-DSA にすると、ML-DSA に対応していないクライアントは ACME サーバにつながらない。**証明書を更新できず、末端の証明書（既定 24 時間）が切れて通信が止まる**。手順 3 の前に、すべてを対応した版（Go 1.27 以降でビルドしたもの、または OpenSSL 3.5 以降を使うもの）にしておく |
| 上の表に無い TLS の実装（Go 1.27 より前でビルドした Go のアプリ、Java・.NET・rustls・BoringSSL〔Envoy など〕など） | ML-DSA の証明書の検証と、TLS の署名方式（`mldsa44` / `mldsa65` / `mldsa87`）への対応を、移る前に確かめる |
| TLS 1.2 | **ML-DSA は TLS 1.3 でしか使えない**。TLS 1.2 だけの相手とは、`remote error: tls: internal error` など原因の分かりにくいエラーでつながらない。`mtls.Config.MinVersion`（既定は TLS 1.3）や nginx の `ssl_protocols` で TLS 1.2 を許している場合は、相手が TLS 1.3 を使えることを確かめる |
| 管理画面（ブラウザ） | 管理画面のサーバ証明書は中間 CA が署名するので、中間 CA を ML-DSA にすると、ML-DSA に対応していないブラウザでは開けない。**Chrome 158 では開けることを確かめた**（Linux の Chrome for Testing 158.0.8127.36。ルート CA が `ml-dsa-87`、中間 CA が `ml-dsa-65`、管理者の鍵が `ecdsa-p256`）。ただし、管理者の鍵（`key_type`）は ECDSA にしておく: ブラウザが使う鍵の保管場所（Linux の NSS 3.98）は ML-DSA の鍵を取り込めない（`pk12util` が `SEC_ERROR_PKCS12_UNABLE_TO_IMPORT_KEY`）。ML-DSA のルート CA も同じ NSS には登録できない（`certutil -A` が `SEC_ERROR_ADDING_CERT`）ので、Linux の Chrome では、ルート CA を「証明書の管理」から入れられず、**Chrome のポリシー `CACertificates` で渡す必要がある**（確認もこの方法で行った）。ほかのブラウザ・版、Windows・macOS の鍵の保管場所は確かめていない。管理者の `key_type` を ML-DSA にするなら、`admin.p12` を作る `openssl pkcs12 -export` にも **OpenSSL 3.5 以降**が要る（Debian bookworm などの OpenSSL 3.0 では作れない。`hooks.post_renew` で作っている場合は、更新のたびに失敗する）。curl など OpenSSL のクライアントで管理画面を開く場合も、Go 1.27 の間は管理者の証明書を送らないので入れない（上の OpenSSL の行） |
| 連携版 | 使える（トラストバンドルは中間 CA の鍵、ルート CA の入れ替えの予告は古いルート CA の鍵で、ML-DSA の署名〔RFC 9964〕をする）。ただし、**受け取る側を先にこの版以降にする**: 全サーバの mtls-agent（トラストバンドルを確かめる）と、各連携先の mtls-ca・`mtlsctl`（予告を取り込む）。古い版は ML-DSA の署名を読めず、トラストバンドルの更新に失敗し続け、トラストバンドルの有効期限（既定 2 日）が切れると連携先を信頼しなくなる。連携先が `algorithms.partner_root_keys` を狭めていれば、ML-DSA の鍵の種類を足してもらう |
| ACME のアカウント鍵 | mtls-agent は ECDSA のまま（ACME のクライアント `golang.org/x/crypto/acme` が ML-DSA に対応していない）。CA は ML-DSA（`ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`）のアカウント鍵も受け付ける（ML-DSA に対応したほかの ACME クライアント向け）。アカウント鍵で偽造できるのは発行の要求で、EAB 鍵で許可された名前の範囲に限られる。公開鍵は CA にしか渡らない |

- 大きさ: 証明書 1 枚が約 7 KB（ECDSA は 1 KB 未満）になり、ハンドシェイクでやり取りするデータが 10 KB 以上増えます。
- 偽造を防ぐのは **CA（ルート・中間）の署名**です。末端だけを ML-DSA にしても、CA が従来の方式のままでは、破られたときに偽造を防げません。末端の鍵を ML-DSA にすると、公開鍵から秘密鍵を求めてなりすますことを防げます。両方を ML-DSA にしてください。

### 手順

[ルート CA を入れ替える](#ルート-ca-を入れ替える)手順で行います。違いは次のとおりです。

1. 手順 1 で、ルート CA を `-key-type ml-dsa-87`、中間 CA を `-key-type ml-dsa-65`（CNSA 2.0 に合わせるなら `ml-dsa-87`）で作る。
2. 手順 1 の後（手順 3 の前）に、各サーバの ACME クライアントとつなぐ相手が ML-DSA に対応していることを、上の表に沿って確かめる。mtls-agent・mtls-ca・mtlsctl の `version`（例: `mtls-agent version`）は、ビルドした Go の版も表示する（出力の例: `mtls-agent v1.2.3 (go1.27.5)`。Go 1.27 以降なら対応）。括弧の付かない出力（例: `mtls-agent v1.2.3`）なら、Go の版を表示する前の版なので、`go version <バイナリのパス>` で確かめる。lego・cert-manager など Go 製のほかのクライアントは `go version <バイナリのパス>` でビルドした Go の版が分かる（確かめる機械に Go が要る）。OpenSSL の版は `openssl version`。Go と OpenSSL を使うものが mTLS でつながる組み合わせ（Go のアプリ ⇔ nginx など）があれば、上の表のとおり Go 1.27 では通じないので、手順 3 に進まない。
3. 手順 3 で中間 CA を切り替えると、ML-DSA に対応していないブラウザからは管理画面を開けなくなる。管理画面をブラウザで使い続ける場合は、使うブラウザの対応を確かめてから手順 3 に進み、管理者の `key_type` は ECDSA のままにする（上の表の「管理画面（ブラウザ）」の行）。
4. 手順 4 で、各サーバの `key_type` を `ml-dsa-65`（または `ml-dsa-87`）にしてから `sudo systemctl reload mtls-agent` を行う。

移った後の方式は、`mtls-agent check` の「暗号の方式:」と管理画面の概要で確かめられます（[使っている暗号の方式を確かめる](#使っている暗号の方式を確かめる)）。

## 別の組織と連携する（連携版）

A 社のサーバと B 社のサーバのように、**別々の mtls-ca（別々のルート CA）で管理するサーバ間**を mTLS でつなぎます。
互いのルート CA を、**相手の範囲（ドメイン）の名前に限って**信頼します。設計の詳細は [連携版の設計](federation-design.md) を参照してください。

前提:

- A と B は別のドメインを使う（例: A は `a.example.com`、B は `b.example.net`）
- 各組織の中間 CA に名前制約がある（`mtlsctl intermediate sign -permitted-domain`）。名前制約の無い中間 CA では連携版を使えない

### 1. CA で連携版を有効にする（両方の組織）

`config.yaml` に次を加えて、mtls-ca を再起動します。

```yaml
federation:
  file: "/etc/mtls-ca/federation.json"
```

管理画面（`admin.operators`）から連携先を管理する場合は、mtls-ca が `federation.file` を書き換えるので、EAB 鍵ファイルと同じく
mtls-ca が書き込めるディレクトリ（同梱の systemd ユニットなら `/var/lib/mtls-ca/federation.json`）に置きます（書き込めないと起動しない）。

### 2. 連携情報を交換する（両方の組織）

```sh
sudo mtlsctl federation export -config /etc/mtls-ca/config.yaml -org "A 社" -contacts security@a.example.com -out a.json
```

`a.json` を相手に渡します（秘密情報は含まないので、メールでかまいません）。相手からは `b.json` を受け取り、取り込みます。

```sh
sudo mtlsctl federation import -config /etc/mtls-ca/config.yaml -in b.json -id b-corp
```

`-id` は自分の側で付ける識別子です（英小文字・数字・ハイフン。ファイル名に使う）。

### 3. 指紋を照合し、2 人で承認する

1. 表示された指紋の**全体（64 桁）**を、**ファイルとは無関係に前もって知っている相手の連絡先**（契約書の窓口など）と、
   電話・対面など**ファイルとは別の経路**で読み合わせる。ファイルに書かれた連絡先は相手の申告（未検証）なので使わない
2. 1 人目の管理者が申請する（指紋は読み上げを聞いて入力する）。

   ```sh
   sudo mtlsctl federation request -config /etc/mtls-ca/config.yaml -id b-corp \
     -compared-with "契約書記載の B 社 情報システム部 △△ 氏、電話" -by alice
   ```

   範囲を狭めるには `-domains api.b.example.net` を付けます（相手の申告より広くはできない）。
3. **別の**管理者が承認する（指紋をもう一度入力する）。

   ```sh
   sudo mtlsctl federation approve -config /etc/mtls-ca/config.yaml -id b-corp -by bob
   ```

相手の組織も、同じ手順で A を承認します（**双方が承認して初めて**通信できる）。
`mtlsctl federation list -config ... [-id b-corp]` で状態と操作の記録を確認できます。

**管理画面の「連携」画面でも、同じ操作（取り込み・申請・承認・停止・削除、自分の連携情報の書き出し）ができます。こちらを推奨します。**
管理画面では、操作した管理者の名前をログインに使った証明書（mTLS）で確かめるので、申請者と承認者が本当に別の人であることを保証できます。
指紋の入力欄は貼り付けできず、読み上げを聞いて入力します。
**承認は申請と同じ経路で行います**（画面で申請したものは画面で、CLI で申請したものは CLI で）。画面と CLI では名前の付け方（証明書の名前と自己申告の名前）が違い、混ぜると 1 人で 2 人の承認を通せてしまうためです。

> CLI では、`-by` の名前は自己申告です（2 人の承認は「別の名前」であることだけを確かめる）。CLI で申請・承認した連携先は、
> 管理画面で「CLI（自己申告）を含む」と表示されます。CA サーバにログインできる人を限り、操作の記録（`federation list -id`）を定期的に確かめてください。

### 4. 各サーバの mtls-agent で連携先を受け取る

mtls-agent の設定に、出力先と（nginx などを使う場合は）更新後のコマンドを加えて再起動します。

```yaml
output:
  trust_bundle: "/etc/mtls-agent/tls/trust-bundle.jws"   # mtls ライブラリ用
  federation_dir: "/etc/mtls-agent/federation"           # nginx など用（<識別子>.pem / <識別子>.domains）
hooks:
  post_bundle: ["/bin/sh", "-c", "nginx -t && systemctl reload nginx"]
```

mtls-agent は既定 1 分ごとに CA からトラストバンドルを取得し、署名と内容を確かめて書き出します。

### 5. アプリで連携先を受け入れる

- **Go（`mtls` ライブラリ）**: `TrustBundleFile` を加え、`AllowedPeers` に相手のサーバの名前を加えます。`CertFile` には fullchain を指定します。

  ```go
  cfg, err := mtls.NewServerTLSConfig(mtls.Config{
      CertFile: "/etc/mtls-agent/tls/fullchain.pem", KeyFile: "/etc/mtls-agent/tls/key.pem",
      CAFile: "/etc/mtls-agent/tls/ca.pem", TrustBundleFile: "/etc/mtls-agent/tls/trust-bundle.jws",
      AllowedPeers: []string{"app1.a.example.com", "web1.b.example.net"},
  })
  ```

  - 連携先の相手は、必ず `AllowedPeers` に名前を書きます（`AllowAnyPeer` は自分の組織の相手にだけ効く）。
  - クライアント側は、**ホスト名（DNS 名）で接続**します。IP アドレスでの接続はホスト名を確かめられないので拒否されます（`tls.Config.ServerName` を指定すれば接続できる）。

- **nginx など**: 範囲を確かめられないので、**連携先からの接続を受けるポートを分け**、そのポートでは
  `federation_dir/<識別子>.pem`（その連携先のルート CA だけ）を信頼し、相手の名前を**完全一致**で許可します（ワイルドカードを書かない）。
  導入時と停止の後に、`nginx -t` が通ること、reload 後に連携先からの接続が拒否されることを確かめます。

### 6. 連携を停止する

```sh
sudo mtlsctl federation suspend -config /etc/mtls-ca/config.yaml -id b-corp -reason "侵害の疑い" -by carol
```

停止は 1 人で即時にできます。各サーバには既定 1 分以内に届き、`federation_dir` の PEM は「どこにもつながらない PEM」に置き換わります。
**CA と各サーバの通信が妨げられている場合、最悪はトラストバンドルの有効期限（既定 2 日）まで信頼が残ります**。
急ぐ場合は、各アプリの `AllowedPeers`（nginx は許可リスト）からも相手の名前を外してください。
再開は、照合と 2 人の承認（手順 3）をやり直します。不要になったら `mtlsctl federation remove` で消します。消すと操作の記録もファイルから消えるので、先に `mtlsctl federation list -config ... -id <識別子>` で記録を控えてください（監査ログには要約が残ります）。

### 7. 連携先のルート CA の入れ替えに追従する

連携先がルート CA を入れ替えるときは、連携先から**古いルート CA の鍵で署名した予告**が届きます。

1. 予告を取り込む（管理画面の「連携」画面の詳細から貼り付ける。または CLI）。署名は、いま信頼している古いルートで確かめるので、指紋の照合は不要。

   ```sh
   sudo mtlsctl federation announce -config /etc/mtls-ca/config.yaml -id b-corp -in announce.jws
   ```

   範囲を広げる予告・期限切れの予告・停止中の連携先への予告・新しいルートが自分のルート CA と同じ予告は受け付けない。
   次のルートがすでにある（承認待ち・承認済み）ときも受け付けない（黙って置き換えない）。別の予告を取り込むなら、先に `mtlsctl federation cancel-next` で取り消す。
2. 次のルートを承認する（1 人でよい）。承認すると、新旧の両方のルートを同じ範囲で信頼する。

   ```sh
   sudo mtlsctl federation approve-next -config /etc/mtls-ca/config.yaml -id b-corp
   ```

3. 連携先が新しいルートで発行し始めたと連絡を受けたら、古いルートを外す（`mtlsctl federation retire-root`）。取りやめる場合は `cancel-next`。

連携先が「鍵の漏えい」を理由にルート CA を入れ替える場合、予告は使えません。連携を停止し、新しいルート CA で初回と同じ手順（照合と 2 人の承認）をやり直します。

### 監視

`mtls-agent check` は、トラストバンドルの期限切れ・期限が 1 日を切った・更新後のコマンドが失敗し続けている場合に、終了コード 1 を返します。
連携の有効期限（既定 1 年）が 30 日を切ると、mtls-ca のログに警告が出ます。期限までに照合と承認をやり直してください。

## 使っている暗号の方式を確かめる

暗号の方式を入れ替える前に、どの証明書・どの接続がどの方式を使っているかを確かめます（[クリプト・アジリティ](security.md#クリプトアジリティ暗号の入れ替えへの備え)）。

### 証明書の鍵の種類と署名方式

- **各サーバ**: `mtls-agent check` が、末端の証明書・発行した中間 CA・信頼するルート CA の鍵の種類・署名方式・有効期限を表示します。
  設定の `key_type` と今の証明書の鍵が違うときは、その旨を表示します（次の更新で入れ替わる）。
  ACME のアカウント鍵の種類と署名方式（`アカウント鍵: ecdsa-p256（ACME の署名 ES256）`）も表示します。設定の `account_key_type` と違うときは、その旨を表示します。

  ```text
  暗号の方式:
    末端の証明書: 鍵 ecdsa-p256、署名 ECDSA-SHA256、有効期限 2026-12-01T09:00:00+09:00（web1.internal.example.com）
    中間 CA: 鍵 ecdsa-p256、署名 ECDSA-SHA384、有効期限 2028-11-30T09:00:00+09:00（Example mTLS CA 2026）
    ルート CA: 鍵 ecdsa-p384、署名 ECDSA-SHA384、有効期限 2036-11-28T09:00:00+09:00（Example Internal Root CA）
  ```

- **CA**: 管理画面の概要に、ルート CA・中間 CA の鍵の種類と署名方式、有効な証明書の鍵の種類ごとの枚数が出ます。
  アカウントごと・証明書ごとの方式は `mtls-ca inventory` で一覧できます（[受け付ける方式を狭める](#受け付ける方式を狭めるalgorithms)）。

### 接続ごとの鍵交換（耐量子のハイブリッドか）

通信を保存しておき後で解読する攻撃に備えられているかは、接続ごとの鍵交換の方式で決まります。
Go どうしの接続は、Go 1.27 の既定で耐量子のハイブリッド方式（`X25519MLKEM768`）を使います。相手が対応していなければ、従来の方式（`X25519` など）になります。
Go 1.27.5 以降は、従来の方式の優先順が P-384 → P-521 → X25519 → P-256 になりました。Go がつなぐ側のときは、耐量子に対応していない相手とは `CurveP384` になることがあります（Go 1.27.5 のクライアントと OpenSSL 3.0.22 のサーバで確認。Go 1.27.4 では `X25519`）。Go が受ける側のときは、OpenSSL 3.0 のクライアントとは `X25519` のままでした（Go 1.27.5 のサーバで確認）。

- **Go のアプリ**: ハンドシェイクを終えた接続ごとに、方式を記録できます（相手が証明書の秘密鍵を持つことまで確かめた後に記録する）。
  属性 `category=tls` で絞り込み、`post_quantum_key_exchange=false` の行の `peer` が、まだ従来の方式でつないでいる相手です。
  - 受ける側（サーバ）: `http.Server` の `ConnState` に `mtls.ObserveConnState(mtls.LogConnection(nil))` を渡します。接続ごとに 1 回記録します。
  - つなぐ側（クライアント）: 要求の context に `httptrace.WithClientTrace(ctx, mtls.ClientTrace(mtls.LogConnection(nil)))` を付けます。ハンドシェイクのたびに 1 回記録します（接続を使い回したときは記録しない）。TLS 1.3 では、サーバがこちらの証明書を拒否した接続も記録されます（拒否は要求のエラーで分かります）。記録するのはサーバの証明書と合意した鍵交換なので、サーバの方式の棚卸しには影響しません。

  ```go
  srv := &http.Server{
  	TLSConfig: cfg, // mtls.NewServerTLSConfig(...)
  	ConnState: mtls.ObserveConnState(mtls.LogConnection(nil)),
  	// …
  }
  ```

  ```text
  INFO mtls: 接続した category=tls server=true peer=[app1.internal.example.com] tls_version="TLS 1.3" key_exchange=X25519 hybrid_key_exchange=false post_quantum_key_exchange=false cipher_suite=TLS_AES_128_GCM_SHA256 peer_key=ecdsa-p256 peer_signature=ECDSA-SHA256
  ```

  `LogConnection` は接続（ハンドシェイク）ごとに 1 行出します。毎回つなぎ直す相手（ヘルスチェックなど）が多いサーバでは、ログではなく自分の関数を渡し（`mtls.ConnectionInfo` を受け取る）、相手と方式の組ごとに数えてください。
  `post_quantum_key_exchange`（`PostQuantumKeyExchange`）は、耐量子の方式（ハイブリッド方式と、`key_exchange: cnsa2` で使われ得る ML-KEM 単体の `MLKEM1024`）なら true です。`hybrid_key_exchange`（`HybridKeyExchange`）は従来の方式と ML-KEM を組み合わせた方式のときだけ true です（ML-KEM 単体は false）。
  `cipher_suite` は暗号スイートで、共通鍵暗号が AES-128 か AES-256 かが分かります（CNSA 2.0 は AES-256 を求めます。[セキュリティ設計](security.md#cnsa-20-との対応)）。

- **nginx・curl などの OpenSSL を使うソフト**: ハイブリッド方式を使うかは OpenSSL の版で決まります。
  OpenSSL 3.5 以降は、既定で `X25519MLKEM768` を優先します。3.4 以前は対応していないので、従来の方式になります（Debian 12 の OpenSSL は 3.0 系。playground の nginx・curl は Debian 13 の OpenSSL 3.5 なので、ハイブリッドになる）。
  - 版は `openssl version`（curl は `curl --version`）で確かめます。
  - nginx は、`ssl_ecdh_curve` を指定しなければ（既定の `auto`）OpenSSL の既定に従います。実際の方式は、`log_format` に `$ssl_curve`（nginx 1.21.5 以降）を足すと接続ごとに記録できます。
  - Go のアプリが受ける側なら、上の `LogConnection` のログで相手（curl・nginx）の方式が分かります。

### 鍵交換を耐量子の方式に限る（`key_exchange`）

既定（`default`）では、相手が耐量子の方式に対応していないと従来の方式に落ちます。全相手が対応したことを上の記録で確かめたら、
従来の方式に落ちないように限れます。

| 方針 | 使う方式 | 向いている場面 |
| --- | --- | --- |
| `default`（既定） | Go の既定（`X25519MLKEM768` などを優先し、相手が対応していなければ `X25519` などに落ちる） | 移行中 |
| `hybrid` | 耐量子のハイブリッド方式だけ（`X25519MLKEM768`・`SecP256r1MLKEM768`・`SecP384r1MLKEM1024`） | 全相手がハイブリッドに対応した後。今のブラウザと、OpenSSL 3.5 以降の nginx・curl は設定なしでつながる（OpenSSL 3.5.5 で確認済み） |
| `cnsa2` | ML-KEM-1024 を使う方式だけ（`SecP384r1MLKEM1024`・`MLKEM1024`）。米国の CNSA 2.0 に合わせる | CNSA 2.0 が求められる場合。`X25519MLKEM768` しか使えない相手（今の多くのブラウザ）とはつながらない。**OpenSSL 3.5 以降の nginx・curl も、既定の設定ではつながらない**（OpenSSL の既定のグループの一覧に入っていないため）。nginx は `ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024;`、curl は `--curves SecP384r1MLKEM1024` を指定する（OpenSSL 3.5.5 で確認済み） |

`default` → `hybrid` → `cnsa2` の順に、段階を踏んで移ってください（一度に `cnsa2` にすると、つながらない相手が一度に出る）。

- 設定する場所:
  - **mtls-ca**: `key_exchange`（ACME サーバと管理画面の両方に効く）。変えたら mtls-ca を再起動する。`cnsa2` にすると、管理画面を開けるブラウザが限られる。
  - **mtls-agent**: `key_exchange`（CA への接続に効く）。`sudo systemctl reload mtls-agent` で反映される。
  - **Go のアプリ**: `mtls.Config` の `KeyExchange`（`"hybrid"` / `"cnsa2"`）。
- **CA を `hybrid` / `cnsa2` にする前に**、CA に ACME でつなぐ**すべてのクライアント**が対応していることを確かめます。対応していないクライアントは CA につながらず、
  証明書を更新できないので、末端の証明書（既定 24 時間）が切れて通信が止まります。

  | ACME クライアント | `hybrid` | `cnsa2` |
  | --- | --- | --- |
  | Go 製（mtls-agent・lego・cert-manager など） | Go 1.24 以降でビルドしたもの | Go 1.26 以降でビルドしたもの |
  | OpenSSL を使うもの（certbot・acme.sh〔curl〕など） | OpenSSL 3.5 以降 | OpenSSL 3.5 以降で、上の表のグループの指定も要る |

  ビルドした Go の版は、mtls-agent なら `mtls-agent version`、ほかの Go 製のクライアントは `go version <バイナリのパス>` で確かめます。
- `hybrid` / `cnsa2` は TLS 1.3 だけで使えます。mtls-ca・mtls-agent は TLS 1.3 だけにします。`mtls` ライブラリで `MinVersion` を TLS 1.2 にしているとエラーになります。
- 限った後に対応していない相手からつなぐと、ハンドシェイクが失敗します（従来の方式に落ちない）。相手の方式を確かめてから限り、問題があれば元の方針に戻します。
- **GODEBUG**: `GODEBUG=tlsmlkem=0`（または `tlssecpmlkem=0`）で、Go の既定から耐量子の方式を外せます。`default` のままこれが付いていると、
  mtls-ca・mtls-agent・`mtls` ライブラリは警告を出します（`GODEBUG で耐量子の鍵交換が外されている`）。mtls-ca・`mtls` ライブラリは起動時（設定を作るとき）、
  mtls-agent は起動時と設定を読み直したとき（`systemctl reload`）に確かめます。
  `hybrid` / `cnsa2` は方式を明示するので、`tlsmlkem`・`tlssecpmlkem` の影響を受けません。
- **GODEBUG の `tlskex` / `tlsauth`（Go 1.27.5 以降）**: プロセス全体の TLS で使える方式を限る設定で、`key_exchange`・`KeyExchange` より優先されます（`hybrid` / `cnsa2` にも効きます）。
  値は `all`（既定。限らない）/ `no256ecc` / `pq` です。mtls_manager はこれらを設定しません。鍵交換を限るには、まず `key_exchange` を使ってください（どの接続に効くかを設定ごとに決められます）。
  - `tlskex=pq`: 鍵交換を耐量子の方式（ハイブリッド方式と ML-KEM 単体）だけにします。`key_exchange: hybrid` を全部の接続にかけるのに近い働きです。`tlskex=no256ecc` は、それに P-384・P-521 を加えたものです。
  - `tlsauth=no256ecc`: ECDSA P-256 の鍵の証明書を受け付けません。対象は末端だけでなく、**ルート CA を含むチェーンのすべての証明書**です。付ける前に、次をすべて P-256 以外（`ecdsa-p384` など）にしてください。
    - 各サーバの `key_type`（mtls-agent の既定は `ecdsa-p256`）と、管理者の `key_type`
    - 中間 CA の鍵（`mtlsctl intermediate csr` の `-key-type` の既定は `ecdsa-p256`）。P-256 なら、[中間 CA を更新する](#中間-ca-を更新する有効期限の前)手順で、P-384 などの中間 CA に先に移す。その手順 1 の `mtlsctl intermediate csr` には `-key-type ecdsa-p384` などを付ける（付けないと、また P-256 の中間 CA ができる）。
      切り替えた直後は、古い中間 CA が署名した証明書が残っています（各サーバは次の更新で切り替わる。既定で最長 24 時間）。全サーバと管理者の証明書が新しい中間 CA のものになってから付けてください。急ぐときは各サーバで `sudo mtls-agent renew -force` を実行します。切り替わったことは、各サーバの `mtls-agent check` の「中間 CA:」の行の鍵（`ecdsa-p384` など）で確かめます
    - ルート CA の鍵（`mtlsctl root create` の既定は `ecdsa-p384` なので、既定のままなら対象外）。P-256 なら、[ルート CA を入れ替える](#ルート-ca-を入れ替える)手順で先に移す

    中間 CA が P-256 のまま付けると、mTLS の通信がすべて止まります。mtls-ca の ACME サーバの証明書も同じ中間 CA が署名しているので、mtls-agent は証明書を更新できなくなります（Go 1.27.5 で、中間 CA が P-256 のチェーンは `certificate chain is not allowed by GODEBUG setting tlsauth=no256ecc` で拒否された）。
  - `tlsauth=pq`: 証明書を ML-DSA だけに限ります。ルート CA を含むチェーンのすべての証明書の鍵が ML-DSA である必要があり、TLS 1.3 だけで使えます。Go 1.27 では Go と OpenSSL の間で ML-DSA の証明書が通じないので（[耐量子の署名（ML-DSA）へ移る](#耐量子の署名ml-dsaへ移る)）、Go どうしの構成に限られます。
  - どちらも実行中には変えられません（環境変数 `GODEBUG` か、ビルド時の `//go:debug` で指定します）。値が誤っていると、プロセスは起動時に止まります。

### 受け付ける方式を狭める（`algorithms`）

ある方式を止める（例: RSA の証明書や、P-256 のアカウント鍵を受け付けない）ときは、mtls-ca の `algorithms` で受け付ける方式を狭めます。
既定は狭めません。設定では狭めることだけができます（受け付ける方式を広げるには、コードの変更が要ります）。

| 設定 | 狭めるもの | 狭めたときに起きること |
| --- | --- | --- |
| `algorithms.cert_keys` | 発行する証明書の鍵の種類（`key_type` と同じ表記） | それ以外の `key_type` の mtls-agent は、次の更新で拒否される（`badPublicKey`）。今の証明書は期限まで使える |
| `algorithms.account_algorithms` | ACME のアカウント鍵の署名方式（`ES256` / `ES384` / `RS256` / `EdDSA` / `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`） | それ以外のアカウント鍵の mtls-agent は、すべての要求が拒否される（`badSignatureAlgorithm`。既存のアカウントも） |
| `algorithms.partner_root_keys` | 連携先のルート CA の鍵の種類（連携版） | 今のルートがそれ以外の連携先はトラストバンドルから外れ、各サーバが信頼しなくなる（承認済みの連携先も）。次のルートだけがそれ以外なら、次のルートだけを外す。連携情報・予告の取り込みと、次のルートの承認も拒否される |

止める方式を間違えると、多くのサーバが更新できなくなり、末端の証明書（既定 24 時間）が切れて通信が止まります。次の順に進めてください。

1. **影響を確かめる。** mtls-ca を止めて、狭めた後の値を試します（設定はまだ変えない）。

   ```sh
   sudo systemctl stop mtls-ca
   sudo -u mtls-ca mtls-ca inventory -config /etc/mtls-ca/config.yaml -cert-keys ecdsa-p384,ml-dsa-87 -account-algorithms ES384 -partner-root-keys ecdsa-p384 -affected
   sudo systemctl start mtls-ca
   ```

   有効なアカウントと証明書、連携版を使っていれば連携先のうち、拒否されるもの（`STATUS` が `拒否される`）が出ます。最後の行に件数が出ます。
   `VALID_CERTS` が 0 のアカウントは、使われていない古いアカウントの可能性が高いです。
2. **影響を受けるサーバの mtls-agent を先に移す。**
   - 証明書の鍵: `key_type` を残す方式にして `sudo systemctl reload mtls-agent`（次の更新で入れ替わる。すぐ入れ替えるなら `mtls-agent renew -force`）。
   - アカウント鍵: `account_key_type` を `ecdsa-p384` にして `sudo systemctl reload mtls-agent`。次に CA へつなぐときに、ACME の keyChange で**同じアカウントのまま鍵だけを替え**、`account_key` を置き換えます（ログに `method=keyChange`）。
     EAB の HMAC 鍵は要らず、アカウントの ID も変わらず、古いアカウントも残りません。
     keyChange は今の鍵で署名するので、**CA がまだ古い方式を受け付けているうちに入れ替えます**（このため、4. で狭めるより先に行います）。
     CA が古い方式をもう受け付けていない等で keyChange ができなければ、新しい鍵で EAB を使って登録し直します（ログに `method=eab`）。
     このときは **EAB の HMAC 鍵（`eab.hmac_file` か環境変数）がその間だけ要り**（無ければ今の鍵で続け、警告を出す。EAB 鍵を取り消していれば、新しく発行します）、
     置き換えた後に古い鍵で古いアカウントを無効化します。無効化できなければ、古い鍵を `account_key` の隣の `.old` に残し、警告を出します（次に CA へつなぐときにまた試します）。
   - mtls-agent 以外の ACME クライアント（lego・certbot など）は、それぞれの設定で鍵の種類を変え、keyChange（クライアントが対応していれば）か登録し直しで入れ替えます。
     mtls-ca は新しい鍵の方式も `algorithms.account_algorithms` で判定するので、ML-DSA に対応したクライアントなら、ECDSA のアカウントの鍵を ML-DSA に替えられます。
   - 連携先のルート CA: 連携先にルート CA の入れ替えを頼みます（[連携先のルート CA の入れ替えに追従する](#7-連携先のルート-ca-の入れ替えに追従する)）。予告を取り込んで次のルートを承認し、古いルートを外すまで済ませます。
3. **全サーバの入れ替えが済んだことを確かめます。** 各サーバの `mtls-agent check` で、`アカウント鍵:` の行（と証明書の鍵の種類）を確かめます。
   そのうえで、もう一度 1. を行い、**影響が 0 件**になったことを確かめます（無効化したアカウントは一覧に出ません）。
   残っているアカウントが入れ替え済みのサーバの古いアカウント（無効化に失敗したもの）や、もう使わないアカウントなら、CA の管理者が無効化します。

   ```sh
   sudo systemctl stop mtls-ca
   sudo -u mtls-ca mtls-ca deactivate-account -config /etc/mtls-ca/config.yaml -id <ACCOUNT の値>
   sudo systemctl start mtls-ca
   ```

   無効化した古いアカウントの鍵（`account_key` の隣の `.old`。EAB で登録し直したときだけできる）は、そのサーバで消します（CA が古い方式を受け付けていれば、mtls-agent が自分で消します）。
4. **mtls-ca の `algorithms` を設定して再起動**します（起動時のログに `cert_keys`・`account_algorithms`・`partner_root_keys` が出ます）。問題があれば、設定を戻して再起動すれば元に戻ります。

古いアカウントを無効化しないまま狭めると、設定を戻したときに古い鍵が再び使えるようになります。狭める前に 3. で整理してください。

playground では、アカウント鍵の入れ替えから狭めるまでを `./rotate-account-key.sh` で練習できます（順番を間違えた場合の後始末も含む。[playground](../playground/README.md#5-2-アカウント鍵を入れ替えて受け付ける方式を狭める)）。

## バックアップ

| 対象 | 場所 | 内容 |
| --- | --- | --- |
| ルート CA の鍵 | オフラインの端末 | 暗号化した媒体に 2 部。CA サーバとは別の場所に保管する |
| 中間 CA の鍵・証明書 | `/etc/mtls-ca/` | 失うと中間 CA を作り直すことになる（各サーバ側の作業は不要） |
| EAB 鍵ファイル | `/etc/mtls-ca/eab.json` | 失うと全サーバの EAB 鍵を発行し直すことになる |
| 連携情報のファイル（連携版） | `/etc/mtls-ca/federation.json` | 連携先と承認の記録。失うと照合と承認をやり直すことになる（秘密情報は含まない） |
| データベース | `/var/lib/mtls-ca/` | アカウントと発行履歴。mtls-ca を止めてからコピーする。失うと各サーバの再登録が必要 |

バックアップには秘密鍵が含まれます。暗号化し、アクセスできる人を限ってください。

## 監視

- 管理画面（`admin.listen`）を有効にすると、CA の証明書の期限・更新の遅れ・直近のログをブラウザで確認できます
  （[運用設計ガイド](operations-design.md#9-管理画面)）。
- `mtls-agent check -config ...` は、更新が必要なとき（期限切れ・更新の遅れ・名前の不一致など）に**終了コード 1** を返します。
  監視システムから定期的に実行してください。
- `https://ca.internal.example.com:8443/healthz` で CA の死活を確かめられます。
- ログの主なメッセージ:

  | メッセージ | 意味 |
  | --- | --- |
  | `証明書を発行`（mtls-ca） | 発行の記録（シリアル・名前・EAB 鍵） |
  | `所有確認に失敗`（mtls-ca） | 所有確認が通らなかった（ポート・名前解決・ファイアウォールを確認） |
  | `許可されていない送信元からの接続を拒否`（mtls-ca） | `allowed_client_cidrs` 以外からの接続 |
  | `証明書を取得できない（再試行する）`（mtls-agent） | 取得の失敗。理由がログに続く |
  | `更新後のコマンドが失敗した`（mtls-agent） | 証明書は更新済み。`hooks.post_renew` の設定を確認 |
  | `取得した直後なのに更新が必要と判断された`（mtls-agent） | 設定か CA の状態に問題がある。取得を繰り返さず、間を置いて確かめ直している。理由がログに続く |
  | `中間 CA の有効期限が近い`（mtls-ca） | 中間 CA を更新する（[手順](#中間-ca-を更新する有効期限の前)） |

## トラブルシューティング

| 症状 | 確認すること |
| --- | --- |
| mtls-ca が「権限が緩すぎる」で起動しない | `intermediate.key` / `eab.json` を `chmod 600` し、所有者を mtls-ca にする |
| mtls-ca が「データベースを開けない」 | 別の mtls-ca が動いていないか（`certs` / `revoke` は CA を止めてから実行する） |
| mtls-agent が「EAB 鍵が無効」 | kid の書き間違い、または `mtlsctl eab revoke` で取り消されている |
| 「このアカウント（EAB 鍵）には許可されていない」 | `names` が EAB 鍵の `-names` に含まれていない |
| 「この CA で発行できるドメインの範囲外」 | `policy.allowed_domains` と中間 CA の名前制約を確認 |
| 所有確認で `connection` エラー | CA サーバ → 対象サーバの 80 番（または 443 番）が通るか、CA サーバで名前解決できるか |
| 所有確認で `incorrectResponse` | 80 番で別の Web サーバが応答していないか（その場合は `challenge.webroot` を使う） |
| 「80 を開けない」 | mtls-agent に `CAP_NET_BIND_SERVICE` があるか（同梱の systemd ユニットでは付与済み）、ポートを他のプロセスが使っていないか |
| CA に接続できない（`x509: certificate signed by unknown authority`） | `ca_root` が正しいルート CA か。`ca_url` のホスト名が `hostnames` に含まれているか |
| HTTPS_PROXY がある環境で CA に届かない | mtls-agent は環境変数のプロキシを使わない。lego など他のクライアントは `NO_PROXY` に CA のホスト名を加える |
