#!/usr/bin/env bash
# ルート CA の入れ替えを練習する（暗号の方式が破られた場合を想定し、別の方式へ切り替える）。
# 通信を止めずに入れ替えられることを、各段階の後の check.sh で確かめ、かかった時間を表示する。
#   1. オフラインの端末（ここでは mtls-manager のコンテナ）で、新しいルート CA と中間 CA を別の方式で作る
#   2. 各サーバと管理者に新旧のルート CA を入れる（ca_root を変えて mtls-agent に SIGHUP〔systemctl reload と同じ〕。mtls-agent が更新して ca.pem に新旧を書き出し、Go のアプリは 30 秒以内に読み直す。再起動はしない）
#   3. CA を新しい中間 CA に切り替え、管理者の証明書を新しい方式の鍵ですぐ取り直す（管理画面は新しい系統の証明書だけを受け入れる）
#   4. 各サーバの鍵の種類（key_type）も別の方式にして、SIGHUP ですぐ更新する
#   5. 古いルート CA を外す（ca_root を変えて SIGHUP）
# 使い方: ./rotate-root.sh [ルート CA の鍵の種類]（既定 rsa-4096）。中間 CA・各サーバ・管理者の鍵は、ルート CA に合わせて次のとおり:
#   rsa-* → rsa-3072、ml-dsa-44 → ml-dsa-44、ml-dsa-65 / ml-dsa-87 → ml-dsa-65（耐量子の署名。運用ガイドの「耐量子の署名（ML-DSA）へ移る」）、それ以外 → ecdsa-p256
# ML-DSA に入れ替えると、管理画面は ML-DSA に対応したブラウザ（Chrome 158 で確認）でしか開けず、管理者の鍵も ECDSA に戻す必要がある
# （ブラウザの鍵の保管場所が ML-DSA の鍵を取り込めないため）。curl（OpenSSL）は、Go 1.27 の間は管理者の証明書を送らないので入れない。
# ML-DSA のルート CA は、Linux の Chrome では「証明書の管理」から登録できない（NSS が対応していない）。Chrome のポリシー CACertificates で渡す。
# ルート CA が変わるので、管理画面を開くには、新しい out/root.crt と out/admin.p12 をブラウザに読み込み直す。
set -euo pipefail
cd "$(dirname "$0")"

DOMAIN=playground.internal
ROOT_KEY=${1:-rsa-4096}
case "$ROOT_KEY" in
  rsa-*) KEY=rsa-3072 ;;
  ml-dsa-44) KEY=ml-dsa-44 ;;
  ml-dsa-*) KEY=ml-dsa-65 ;;
  *) KEY=ecdsa-p256 ;;
esac
STAMP=$(date +%Y%m%d%H%M%S)
NEW=/var/lib/mtls-ca/offline-$STAMP

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
# t 日本語 English: MTLS_LANG が en（en_US.UTF-8 なども可）なら英語を、それ以外は日本語を出す（プログラムと同じ決め方）。
t() { case "$(printf '%s' "${MTLS_LANG:-}" | tr 'A-Z' 'a-z')" in en | en[_.@-]*) printf '%s' "$2" ;; *) printf '%s' "$1" ;; esac; }

# docker compose を使う。Compose のプラグイン（docker compose）が無ければ、単体の docker-compose（v2 以降）を使う
# （Homebrew などで docker-compose だけを入れた macOS では、docker compose が使えない）。
if docker compose version >/dev/null 2>&1; then
  DC="docker compose"
elif docker-compose version --short 2>/dev/null | grep -Eq '^v?([2-9]|[1-9][0-9])\.'; then
  DC=docker-compose
else
  fail "$(t "Docker Compose（v2 以降）が見つからない。docker compose version で確かめる（README の「うまくいかないとき」を参照）" "Docker Compose (v2 or later) not found; check with docker compose version (see Troubleshooting in the README)")"
fi
# shellcheck disable=SC2086 # DC は "docker compose" のように 2 語になるので、分けて渡す
dc() { $DC "$@"; }
m() { dc exec -T mtls-manager "$@"; }

for s in mtls-manager server-a server-b; do
  [ -n "$(dc ps -q --status running "$s")" ] || fail "$(t "$s が動いていない。先に $DC up -d を実行する" "$s is not running; run $DC up -d first")"
done
m test -f /etc/mtls-agent-admin/config.yaml || fail "$(t "まだ初期設定をしていない。先に ./setup.sh を実行する" "not set up yet; run ./setup.sh first")"
# Go 1.27 は TLS の signature_algorithms_cert から ML-DSA を外している（go.dev/issue/82536）。このため、ML-DSA の CA が署名した証明書は、
# Go（server-a・mtls-ca）と OpenSSL（server-b の nginx・curl）の間で通じない（どちらの向きも）。進めると 4/5 で server-b ⇔ server-a が止まるので、始める前に止める。
# Go の版では判定しない（初版・rc の表示が違ううえ、Go 1.28 以降で戻るとは限らない）。Go が戻すと test/upstream/tls_mldsa_cert_test.go が
# 失敗するので（#37）、そのときこの case を外す。
case "$KEY" in
  ml-dsa-*)
    fail "$(t "ML-DSA への入れ替えは、この playground ではまだ通しで行えない（README の「playground でできないこと」）。
Go 1.27 は TLS の signature_algorithms_cert から ML-DSA を外している（go.dev/issue/82536）ため、ML-DSA の CA が署名した証明書は、
Go（server-a・mtls-ca）と OpenSSL（server-b の nginx・curl）の間で通じない（どちらの向きも）。進めると 4/5 で server-b ⇔ server-a が止まる。
Go が対応したら、この確認を外す（#37）。" "Rotating to ML-DSA cannot be completed in this playground yet (see \"What the playground cannot do\" in the README).
Go 1.27 omits ML-DSA from the TLS signature_algorithms_cert extension (go.dev/issue/82536), so certificates signed by an ML-DSA CA do not work
between Go (server-a, mtls-ca) and OpenSSL (nginx and curl on server-b), in either direction. Proceeding would stop server-b <-> server-a at 4/5.
This check will be removed once Go supports it (#37).")"
    ;;
esac

START=$(date +%s)
elapsed() { echo "$(( $(date +%s) - START ))"; }
# verify: check.sh で通信を確かめ、経過時間を出す（不合格なら止める）
verify() {
  ./check.sh >/dev/null 2>&1 || { ./check.sh || true; fail "$(t "check.sh が不合格になった（通信が止まった）" "check.sh failed (communication stopped)")"; }
  printf '   %s\n' "$(t "check.sh: すべて合格（開始から $(elapsed) 秒）" "check.sh: all passed ($(elapsed) seconds since start)")"
}
# put_root SERVICE FILE: mtls-manager の FILE を、SERVICE の mtls-agent の ca_root にする
put_root() { m cat "$2" | dc exec -T "$1" sh -c 'cat > /etc/mtls-agent/root.crt'; }
# reload SERVICE: SERVICE の常駐の mtls-agent に SIGHUP を送る（systemctl reload と同じ。設定を読み直して、すぐ更新する）
reload() {
  dc exec -T "$1" sh -c 'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = mtls-agent ] && kill -HUP "${p#/proc/}"; done; true'
}
# wait_until 説明 コマンド...: コマンドが成功するまで（30 秒まで）待つ
wait_until() {
  local what=$1; shift
  for _ in $(seq 30); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "$(t "$what を待ったが、30 秒たっても終わらない" "gave up waiting for $what after 30 seconds")"
}
# ca_count SERVICE N: SERVICE の ca.pem（アプリが読むルート CA）が N 枚になったか
ca_count() { [ "$(dc exec -T "$1" grep -c 'BEGIN CERTIFICATE' /etc/mtls-agent/tls/ca.pem)" = "$2" ]; }
# leaf_key SERVICE KEY: SERVICE の証明書の鍵の種類が KEY になったか（mtls-agent check の「暗号の方式」の 1 行目）
leaf_key() { dc exec -T "$1" mtls-agent check -config /etc/mtls-agent/config.yaml | sed -n '/^  /{p;q;}' | grep -q " $2"; }
# app_reload: Go のアプリ（mtls ライブラリ）は、証明書とルート CA のファイルを 30 秒ごとに確かめて読み直す
app_reload() {
  printf '   %s\n' "$(t "Go のアプリが読み直すのを待つ（30 秒）" "waiting for the Go application to reload (30 seconds)")"
  sleep 31
}

step "$(t "1/5 新しいルート CA（$ROOT_KEY）と中間 CA（$KEY）を作る" "1/5 Create a new root CA ($ROOT_KEY) and intermediate CA ($KEY)")"
m mtlsctl root create -out-dir "$NEW" -cn "Playground Root CA $STAMP" -org mtls-playground -key-type "$ROOT_KEY" -validity 2y >/dev/null
m mtlsctl intermediate csr -out-dir "$NEW" -cn "Playground mTLS CA $STAMP" -org mtls-playground -key-type "$KEY" >/dev/null
m mtlsctl intermediate sign -root-cert "$NEW/root.crt" -root-key "$NEW/root.key" \
  -csr "$NEW/intermediate.csr" -out "$NEW/intermediate.crt" -permitted-domain "$DOMAIN" -validity 1y >/dev/null
m sh -c "cat /etc/mtls-ca/root.crt $NEW/root.crt > $NEW/both.crt"
printf '   %s\n' "$(t "開始から $(elapsed) 秒" "$(elapsed) seconds since start")"

step "$(t "2/5 各サーバと管理者に新旧のルート CA を入れる（ca_root を変えて reload。再起動はしない）" "2/5 Add the new root CA alongside the old one on every server and for the administrator (change ca_root and reload; no restart)")"
for s in server-a server-b; do
  put_root "$s" "$NEW/both.crt"
  reload "$s"
done
# mtls-agent は設定を読み直して更新し、ca.pem に新旧を書き出す（server-b の nginx は、更新後のコマンドで reload される）
for s in server-a server-b; do wait_until "$(t "$s の ca.pem が新旧の 2 枚になる" "$s ca.pem to contain both roots")" ca_count "$s" 2; done
m cp "$NEW/both.crt" /etc/mtls-agent-admin/root.crt
./renew-admin.sh --quiet >/dev/null
app_reload
verify

step "$(t "3/5 CA を新しい中間 CA に切り替え、管理者の証明書を $KEY の鍵で取り直す" "3/5 Switch the CA to the new intermediate CA and re-obtain the administrator certificate with a $KEY key")"
m sh -c "cp $NEW/intermediate.crt /etc/mtls-ca/intermediate.crt && cp $NEW/intermediate.key /etc/mtls-ca/intermediate.key && chmod 600 /etc/mtls-ca/intermediate.key && cp $NEW/root.crt /etc/mtls-ca/root.crt"
dc restart mtls-manager >/dev/null 2>&1
for _ in $(seq 30); do
  m curl -fsS --cacert /etc/mtls-ca/root.crt "https://ca.$DOMAIN:8443/acme/directory" >/dev/null 2>&1 && break
  sleep 1
done
# 管理画面は、切り替えた時点から新しいルート CA の系統の証明書だけを受け入れるので、管理者の証明書はすぐ取り直す。
# 管理者の鍵の種類も新しい方式にする（方式が破られると、公開鍵から秘密鍵を求められ、古い方式の鍵の証明書でなりすませるため）
m sh -c "sed -i '/^key_type:/d' /etc/mtls-agent-admin/config.yaml && echo 'key_type: \"$KEY\"' >> /etc/mtls-agent-admin/config.yaml"
./renew-admin.sh --quiet >/dev/null
verify

step "$(t "4/5 各サーバの鍵の種類を $KEY にして、reload ですぐ更新する" "4/5 Change the key type of every server to $KEY and renew now with a reload")"
for s in server-a server-b; do
  dc exec -T "$s" sh -c "sed -i '/^key_type:/d' /etc/mtls-agent/config.yaml && echo 'key_type: \"$KEY\"' >> /etc/mtls-agent/config.yaml"
  reload "$s"
done
for s in server-a server-b; do wait_until "$(t "$s の証明書の鍵が $KEY になる" "$s certificate key to become $KEY")" leaf_key "$s" "$KEY"; done
# 読み直すまでは古い系統の証明書を使うが、相手は新旧の両方を信頼しているので通じる
app_reload
verify

step "$(t "5/5 古いルート CA を外す（ca_root を変えて reload）" "5/5 Remove the old root CA (change ca_root and reload)")"
for s in server-a server-b; do
  put_root "$s" "$NEW/root.crt"
  reload "$s"
done
for s in server-a server-b; do wait_until "$(t "$s の ca.pem が新しい 1 枚になる" "$s ca.pem to contain only the new root")" ca_count "$s" 1; done
m cp "$NEW/root.crt" /etc/mtls-agent-admin/root.crt
./renew-admin.sh --quiet >/dev/null
app_reload
verify

printf '\n%s\n' "$(t "ルート CA を入れ替えた（$(elapsed) 秒）。方式は次のとおり:" "Rotated the root CA ($(elapsed) seconds). Algorithms in use:")"
printf '%s\n' "server-a:"
dc exec -T server-a mtls-agent check -config /etc/mtls-agent/config.yaml | sed -n '/^  /p'
printf '%s\n' "$(t "管理者:" "administrator:")"
m mtls-agent check -config /etc/mtls-agent-admin/config.yaml | sed -n '/^  /p'
case "$KEY" in
  ml-dsa-*)
    # 管理画面のサーバ証明書も ML-DSA の中間 CA が署名するので、ML-DSA に対応していないブラウザでは開けない。
    # Chrome 158 では開けるが、ブラウザの鍵の保管場所（NSS 3.98）が ML-DSA の鍵を取り込めないので、管理者の鍵は ECDSA に戻す
    printf '%s\n' "$(t "管理画面は、ML-DSA に対応したブラウザ（Chrome 158 で確認）でしか開けない。管理者の鍵は ML-DSA なので、ブラウザに取り込めない。ブラウザで使うには、管理者の鍵を ECDSA に戻して取り直す:" "The admin UI can only be opened in a browser that supports ML-DSA (confirmed with Chrome 158). The administrator key is ML-DSA, which browsers cannot import. To use the admin UI in a browser, switch the administrator key back to ECDSA and re-obtain the certificate:")"
    printf '  %s\n' "$DC exec mtls-manager sh -c \"sed -i '/^key_type:/d' /etc/mtls-agent-admin/config.yaml && echo 'key_type: \\\"ecdsa-p256\\\"' >> /etc/mtls-agent-admin/config.yaml\" && ./renew-admin.sh"
    printf '%s\n' "$(t "そのあと、新しい out/admin.p12 をブラウザに読み込み直す。ML-DSA に対応していないブラウザで使うには、もう一度入れ替える（./rotate-root.sh ecdsa-p384）。" "Then import the new out/admin.p12 into your browser again. To use a browser without ML-DSA support, rotate again (./rotate-root.sh ecdsa-p384).")"
    # NSS 3.98（Linux の Chrome が使う）は ML-DSA のルート CA を登録できない（certutil -A が SEC_ERROR_ADDING_CERT）
    printf '%s\n' "$(t "新しい out/root.crt（ML-DSA のルート CA）は、Linux の Chrome では「証明書の管理」から登録できない（NSS が対応していない）。Chrome のポリシー CACertificates で渡すか、out/root.crt の読み込みを省いて、ブラウザの警告画面から進む（README の「4-2」の注記）。" "The new out/root.crt (an ML-DSA root CA) cannot be added through \"Manage certificates\" in Chrome on Linux (NSS does not support it). Give it through the Chrome policy CACertificates, or skip importing out/root.crt and proceed from the browser's warning page (see the note in 4-2 of the README).")"
    ;;
  *)
    printf '%s\n' "$(t "管理画面を開くには、新しい out/root.crt と out/admin.p12 をブラウザに読み込み直す。" "To open the admin UI, import the new out/root.crt and out/admin.p12 into your browser again.")"
    ;;
esac
