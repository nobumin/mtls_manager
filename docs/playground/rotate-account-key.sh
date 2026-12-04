#!/usr/bin/env bash
# ACME のアカウント鍵の入れ替えと、CA で受け付ける方式を狭める流れを練習する（運用ガイドの「受け付ける方式を狭める（algorithms）」）。
# アカウント鍵を ECDSA P-256（ES256）から P-384（ES384）に替え、CA で ES256 を受け付けないようにする。各段階の後に check.sh で通信を確かめる。
#   1. 棚卸し: 各 mtls-agent のアカウント鍵と、狭めたときに拒否されるアカウント（mtls-ca inventory -affected）を確かめる
#   2. server-a・server-b のアカウント鍵を、ACME の keyChange で入れ替える（アカウントはそのまま。server-b は EAB の HMAC 鍵を消してから行い、要らないことを確かめる）
#   3. CA で ES384 だけを受け付けるように狭める（algorithms.account_algorithms）
#   4. 管理者は、わざと入れ替える前に狭めた場合を見せる: 今の鍵では拒否され、keyChange もできないので、EAB で登録し直す（古いアカウントが残る）
#   5. 残った古いアカウントを、CA の管理者が無効化し（mtls-ca deactivate-account）、退避された古い鍵（.old）を消す
# 使い方: ./rotate-account-key.sh（setup.sh の後に 1 回だけ。やり直すときは docker compose down -v から）
# 狭めた設定を戻すには、mtls-manager の /etc/mtls-ca/config.yaml から algorithms の 2 行を消して、docker compose restart mtls-manager を実行する。
set -euo pipefail
cd "$(dirname "$0")"

DOMAIN=playground.internal
CA_CONFIG=/etc/mtls-ca/config.yaml
ADMIN_CONFIG=/etc/mtls-agent-admin/config.yaml
NEW_TYPE=ecdsa-p384
NEW_ALG=ES384

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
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
m test -f "$ADMIN_CONFIG" || fail "$(t "まだ初期設定をしていない。先に ./setup.sh を実行する" "not set up yet; run ./setup.sh first")"
if m grep -q '^algorithms:' "$CA_CONFIG"; then
  fail "$(t "CA の受け付ける方式はもう狭めてある（このスクリプトは 1 回だけ）。やり直すときは $DC down -v の後、$DC up -d と ./setup.sh を実行する" "the CA's accepted algorithms are already narrowed (this script runs once); to start over, run $DC down -v, then $DC up -d and ./setup.sh")"
fi

# verify: check.sh で通信を確かめる（不合格なら止める）
verify() {
  ./check.sh >/dev/null 2>&1 || { ./check.sh || true; fail "$(t "check.sh が不合格になった（通信が止まった）" "check.sh failed (communication stopped)")"; }
  note "$(t "check.sh: すべて合格（通信は止まっていない）" "check.sh: all passed (communication did not stop)")"
}
# agent_config SERVICE: SERVICE の mtls-agent の設定ファイル（mtls-manager なら管理者の証明書の取得用）
agent_config() { [ "$1" = mtls-manager ] && echo "$ADMIN_CONFIG" || echo /etc/mtls-agent/config.yaml; }
# account_line SERVICE: mtls-agent check の「アカウント鍵:」の行
account_line() { { dc exec -T "$1" mtls-agent check -config "$(agent_config "$1")" 2>/dev/null || true; } | grep -E '^(アカウント鍵|Account key):' || true; }
# set_account_key_type SERVICE TYPE: SERVICE の mtls-agent の account_key_type を TYPE にする
set_account_key_type() {
  dc exec -T "$1" sh -c "sed -i '/^account_key_type:/d' '$(agent_config "$1")' && echo 'account_key_type: \"$2\"' >> '$(agent_config "$1")'"
}
# reload SERVICE: SERVICE の常駐の mtls-agent に SIGHUP を送る（systemctl reload と同じ。設定を読み直して、すぐ CA へつなぐ）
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
has_account_key() { account_line "$1" | grep -q " $2"; }
ca_up() { m curl -fsS --cacert /etc/mtls-ca/root.crt "https://ca.$DOMAIN:8443/acme/directory"; }
# ca_offline コマンド...: CA を止めて、同じボリュームを使う使い捨てのコンテナで mtls-ca のコマンドを実行し、CA を起動し直す
# （inventory・deactivate-account はデータベースを開くので、CA を止めて実行する。止めている間も、サーバ間の通信は続く）
ca_offline() {
  dc stop mtls-manager >/dev/null 2>&1
  local err rc=0
  err=$(mktemp)
  # compose の進み具合の表示（Container … Creating など）は出さない。失敗したときだけ、エラーの出力を見せる
  dc run --rm --no-deps -T --entrypoint mtls-ca mtls-manager "$@" 2>"$err" || rc=$?
  [ $rc -eq 0 ] || grep -v '^ *Container ' "$err" >&2
  rm -f "$err"
  [ $rc -eq 0 ] || { dc start mtls-manager >/dev/null 2>&1; return 1; }
  dc start mtls-manager >/dev/null 2>&1
  wait_until "$(t "CA の起動" "the CA to start")" ca_up
}
# show_logs SERVICE SINCE: SERVICE の SINCE 以降のログから、アカウント鍵の入れ替えの行を出す
show_logs() { dc logs --no-log-prefix --since "$2" "$1" 2>/dev/null | grep -E 'method=|keyChange' | sed 's/^/     /' || true; }

step "$(t "1/5 棚卸し: アカウント鍵と、$NEW_ALG だけにしたときに拒否されるアカウントを確かめる" "1/5 Inventory: check the account keys and the accounts that would be rejected with only $NEW_ALG")"
for s in server-a server-b mtls-manager; do
  name=$s; [ "$s" = mtls-manager ] && name=$(t "管理者" "administrator")
  note "$name: $(account_line "$s")"
done
note "$(t "CA を止めて、狭めた後の値を試す（mtls-ca inventory -account-algorithms $NEW_ALG -affected）:" "Stop the CA and try the narrowed value (mtls-ca inventory -account-algorithms $NEW_ALG -affected):")"
ca_offline inventory -config "$CA_CONFIG" -account-algorithms "$NEW_ALG" -affected | sed 's/^/     /'
verify

step "$(t "2/5 server-a・server-b のアカウント鍵を、keyChange で $NEW_TYPE に入れ替える（CA がまだ ES256 を受け付けているうちに）" "2/5 Replace the account keys of server-a and server-b with $NEW_TYPE using keyChange (while the CA still accepts ES256)")"
# keyChange には EAB の HMAC 鍵が要らないことを確かめるため、server-b は消してから入れ替える
dc exec -T server-b rm -f /etc/mtls-agent/eab.hmac
note "$(t "server-b: EAB の HMAC 鍵（/etc/mtls-agent/eab.hmac）を消した" "server-b: removed the EAB HMAC key (/etc/mtls-agent/eab.hmac)")"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for s in server-a server-b; do
  set_account_key_type "$s" "$NEW_TYPE"
  reload "$s"
done
for s in server-a server-b; do
  wait_until "$(t "$s のアカウント鍵が $NEW_TYPE になる" "$s account key to become $NEW_TYPE")" has_account_key "$s" "$NEW_TYPE"
  note "$s: $(account_line "$s")"
  show_logs "$s" "$since"
done
verify

step "$(t "3/5 CA で $NEW_ALG のアカウント鍵だけを受け付けるように狭める（algorithms.account_algorithms）" "3/5 Narrow the CA to accept only $NEW_ALG account keys (algorithms.account_algorithms)")"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
m sh -c "printf 'algorithms:\n  account_algorithms: [\"$NEW_ALG\"]\n' >> $CA_CONFIG"
dc restart mtls-manager >/dev/null 2>&1
wait_until "$(t "CA の起動" "the CA to start")" ca_up
# 起動時のログに、受け付ける方式（account_algorithms=[ES384]）が出る
dc logs --no-log-prefix --since "$since" mtls-manager 2>/dev/null | grep -m 1 'account_algorithms=' | sed 's/^/     /' || true
for s in server-a server-b; do
  dc exec -T "$s" mtls-agent renew -force -config /etc/mtls-agent/config.yaml >/dev/null 2>&1 ||
    fail "$(t "$s が証明書を更新できない（$DC logs $s で確かめる）" "$s cannot renew its certificate (check with $DC logs $s)")"
  note "$(t "$s: 証明書を更新できた（入れ替え済みの $NEW_TYPE のアカウント鍵）" "$s: renewed its certificate (with the replaced $NEW_TYPE account key)")"
done
verify

step "$(t "4/5 管理者: 入れ替える前に狭めた場合（わざと順番を間違える）" "4/5 Administrator: narrowing before replacing the key (the wrong order, on purpose)")"
note "$(t "管理者のアカウント鍵は ES256 のまま。証明書を取り直そうとすると、すべての要求が拒否される:" "The administrator's account key is still ES256. Re-obtaining the certificate is refused for every request:")"
if out=$(m mtls-agent renew -force -config "$ADMIN_CONFIG" 2>&1); then
  fail "$(t "ES256 のアカウント鍵が拒否されなかった" "the ES256 account key was not refused")"
fi
printf '%s\n' "$out" | grep -m 1 -E 'badSignatureAlgorithm|error' | sed 's/^/     /' || true
note "$(t "account_key_type を $NEW_TYPE にして取り直す。今の鍵では keyChange もできないので、EAB で登録し直す:" "Set account_key_type to $NEW_TYPE and re-obtain. keyChange is also refused with the current key, so the agent registers again with EAB:")"
set_account_key_type mtls-manager "$NEW_TYPE"
out=$(./renew-admin.sh --quiet 2>&1) || { printf '%s\n' "$out"; fail "$(t "管理者の証明書を取り直せない" "cannot re-obtain the administrator certificate")"; }
printf '%s\n' "$out" | grep -E 'method=|keyChange|\.old' | sed 's/^/     /' || true
note "$(t "（keyChange の失敗の理由が account does not exist と出るのは、今の鍵の要求が拒否され、アカウントを引けないため）" "(keyChange fails with \"account does not exist\" because requests with the current key are refused, so the account cannot be looked up)")"
note "$(t "管理者: $(account_line mtls-manager)" "administrator: $(account_line mtls-manager)")"
verify

step "$(t "5/5 残った古いアカウントを無効化し、退避された古い鍵（.old）を消す" "5/5 Deactivate the remaining old account and remove the saved old key (.old)")"
note "$(t "もう一度棚卸しをする（拒否されるアカウントが残っている）:" "Take the inventory again (a rejected account remains):")"
inv=$(ca_offline inventory -config "$CA_CONFIG" -affected)
printf '%s\n' "$inv" | sed 's/^/     /'
ids=$(printf '%s\n' "$inv" | awk '/^ACCOUNT[[:space:]]/ {f = 1; next} /^[[:space:]]*$/ {f = 0} f {print $1}')
[ -n "$ids" ] || fail "$(t "無効化するアカウントが見つからない" "no account to deactivate")"
for id in $ids; do
  ca_offline deactivate-account -config "$CA_CONFIG" -id "$id" | sed 's/^/     /'
done
# CA が古い方式（ES256）を受け付けないので、mtls-agent は古いアカウントを確かめられず、.old を自分では消せない
m rm -f /etc/mtls-agent-admin/account.key.old
note "$(t "管理者: 古い鍵（/etc/mtls-agent-admin/account.key.old）を消した" "administrator: removed the old key (/etc/mtls-agent-admin/account.key.old)")"
note "$(t "最後の棚卸し（拒否されるものが 0 件になる）:" "Final inventory (nothing is rejected):")"
ca_offline inventory -config "$CA_CONFIG" -affected | sed 's/^/     /'
verify

printf '\n%s\n' "$(t "アカウント鍵を $NEW_TYPE に入れ替え、CA で $NEW_ALG だけを受け付けるようにした。" "Replaced the account keys with $NEW_TYPE and narrowed the CA to $NEW_ALG.")"
printf '%s\n' "$(t "管理者の証明書を取り直したので、管理画面を開くには、新しい out/admin.p12 をブラウザに読み込み直す（ルート CA は変わらない）。" "The administrator certificate was re-obtained; to open the admin UI, import the new out/admin.p12 into your browser again (the root CA is unchanged).")"
