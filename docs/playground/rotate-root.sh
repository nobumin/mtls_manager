#!/usr/bin/env bash
# ルート CA の入れ替えを練習する（暗号の方式が破られた場合を想定し、別の方式へ切り替える）。
# 通信を止めずに入れ替えられることを、各段階の後の check.sh で確かめ、かかった時間を表示する。
#   1. オフラインの端末（ここでは mtls-manager のコンテナ）で、新しいルート CA と中間 CA を別の方式で作る
#   2. 各サーバと管理者に新旧のルート CA を入れる（ca_root を変え、更新して ca.pem に新旧を書き出し、アプリを再起動する）
#   3. CA を新しい中間 CA に切り替え、管理者の証明書を新しい方式の鍵ですぐ取り直す（管理画面は新しい系統の証明書だけを受け入れる）
#   4. 各サーバの鍵の種類（key_type）も別の方式にして、すぐ更新する
#   5. 古いルート CA を外す
# 使い方: ./rotate-root.sh [ルート CA の鍵の種類]（既定 rsa-4096。中間 CA・各サーバ・管理者の鍵は、RSA なら rsa-3072、それ以外は ecdsa-p256）
# ルート CA が変わるので、管理画面を開くには、新しい out/root.crt と out/admin.p12 をブラウザに読み込み直す。
set -euo pipefail
cd "$(dirname "$0")"

DOMAIN=playground.internal
ROOT_KEY=${1:-rsa-4096}
case "$ROOT_KEY" in rsa-*) KEY=rsa-3072 ;; *) KEY=ecdsa-p256 ;; esac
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

START=$(date +%s)
elapsed() { echo "$(( $(date +%s) - START ))"; }
# verify: check.sh で通信を確かめ、経過時間を出す（不合格なら止める）
verify() {
  ./check.sh >/dev/null 2>&1 || { ./check.sh || true; fail "$(t "check.sh が不合格になった（通信が止まった）" "check.sh failed (communication stopped)")"; }
  printf '   %s\n' "$(t "check.sh: すべて合格（開始から $(elapsed) 秒）" "check.sh: all passed ($(elapsed) seconds since start)")"
}
# put_root SERVICE FILE: mtls-manager の FILE を、SERVICE の mtls-agent の ca_root にする
put_root() { m cat "$2" | dc exec -T "$1" sh -c 'cat > /etc/mtls-agent/root.crt'; }
# renew SERVICE: SERVICE の証明書をすぐ更新する（ca_root を読み直し、ca.pem も書き出し直す）
renew() { dc exec -T "$1" mtls-agent renew -force -config /etc/mtls-agent/config.yaml >/dev/null; }

step "$(t "1/5 新しいルート CA（$ROOT_KEY）と中間 CA（$KEY）を作る" "1/5 Create a new root CA ($ROOT_KEY) and intermediate CA ($KEY)")"
m mtlsctl root create -out-dir "$NEW" -cn "Playground Root CA $STAMP" -org mtls-playground -key-type "$ROOT_KEY" -validity 2y >/dev/null
m mtlsctl intermediate csr -out-dir "$NEW" -cn "Playground mTLS CA $STAMP" -org mtls-playground -key-type "$KEY" >/dev/null
m mtlsctl intermediate sign -root-cert "$NEW/root.crt" -root-key "$NEW/root.key" \
  -csr "$NEW/intermediate.csr" -out "$NEW/intermediate.crt" -permitted-domain "$DOMAIN" -validity 1y >/dev/null
m sh -c "cat /etc/mtls-ca/root.crt $NEW/root.crt > $NEW/both.crt"
printf '   %s\n' "$(t "開始から $(elapsed) 秒" "$(elapsed) seconds since start")"

step "$(t "2/5 各サーバと管理者に新旧のルート CA を入れる（更新して ca.pem に新旧を書き出し、アプリを再起動する）" "2/5 Add the new root CA alongside the old one on every server and for the administrator (renew to write both into ca.pem, then restart the applications)")"
for s in server-a server-b; do
  put_root "$s" "$NEW/both.crt"
  renew "$s"
done
# mtls-agent は ca_root を、Go のアプリ（mtls ライブラリ）は ca.pem を、起動時に読む。再起動して読み直させる
# （server-b の nginx は、更新後のコマンドで reload 済み）
dc restart server-a server-b >/dev/null 2>&1
m cp "$NEW/both.crt" /etc/mtls-agent-admin/root.crt
./renew-admin.sh --quiet >/dev/null
sleep 3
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

step "$(t "4/5 各サーバの鍵の種類を $KEY にして、すぐ更新する" "4/5 Change the key type of every server to $KEY and renew now")"
for s in server-a server-b; do
  dc exec -T "$s" sh -c "sed -i '/^key_type:/d' /etc/mtls-agent/config.yaml && echo 'key_type: \"$KEY\"' >> /etc/mtls-agent/config.yaml"
  renew "$s"
done
# Go のアプリは証明書のファイルを 30 秒ごとに読み直す（読み直すまでは、古い系統の証明書でも新旧の両方を信頼する相手に通じる）
sleep 31
verify

step "$(t "5/5 古いルート CA を外す" "5/5 Remove the old root CA")"
for s in server-a server-b; do
  put_root "$s" "$NEW/root.crt"
  renew "$s"
done
dc restart server-a server-b >/dev/null 2>&1
m cp "$NEW/root.crt" /etc/mtls-agent-admin/root.crt
./renew-admin.sh --quiet >/dev/null
sleep 3
verify

printf '\n%s\n' "$(t "ルート CA を入れ替えた（$(elapsed) 秒）。方式は次のとおり:" "Rotated the root CA ($(elapsed) seconds). Algorithms in use:")"
printf '%s\n' "server-a:"
dc exec -T server-a mtls-agent check -config /etc/mtls-agent/config.yaml | sed -n '/^  /p'
printf '%s\n' "$(t "管理者:" "administrator:")"
m mtls-agent check -config /etc/mtls-agent-admin/config.yaml | sed -n '/^  /p'
printf '%s\n' "$(t "管理画面を開くには、新しい out/root.crt と out/admin.p12 をブラウザに読み込み直す。" "To open the admin UI, import the new out/root.crt and out/admin.p12 into your browser again.")"
