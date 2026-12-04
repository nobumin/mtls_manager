package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

const web1 = "web1." + testca.Domain

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func newConfig(t *testing.T, ca *testca.CA, kid, hmacB64 string) *config.Agent {
	t.Helper()
	dir := t.TempDir()
	hmacFile := filepath.Join(dir, "eab.hmac")
	if err := os.WriteFile(hmacFile, []byte(hmacB64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Agent{
		CAURL:      ca.DirectoryURL,
		CARoot:     ca.RootFile,
		AccountKey: filepath.Join(dir, "state", "account.key"),
		EAB:        config.AgentEAB{KID: kid, HMACFile: hmacFile},
		Names:      []string{web1},
		Output: config.AgentOutput{
			Cert: filepath.Join(dir, "tls", "cert.pem"), Key: filepath.Join(dir, "tls", "key.pem"),
			Chain: filepath.Join(dir, "tls", "chain.pem"), Fullchain: filepath.Join(dir, "tls", "fullchain.pem"),
			CA: filepath.Join(dir, "tls", "ca.pem"),
		},
	}
	return cfg
}

func newAgent(t *testing.T, cfg *config.Agent, ca *testca.CA) *Agent {
	t.Helper()
	if err := cfg.Complete(); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// テストでは CA のホスト名を 127.0.0.1 に向ける。
	a.http.Transport.(*http.Transport).DialContext = ca.DialContext
	return a
}

func TestObtainHTTP01AndCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	marker := filepath.Join(t.TempDir(), "hook-ran")
	cfg.Hooks.PostRenew = []string{"touch", marker}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)

	if st := a.Check(time.Now()); !st.NeedsRenewal() {
		t.Fatal("証明書が無いのに更新不要と判断した")
	}
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
	st := a.Check(time.Now())
	if st.NeedsRenewal() {
		t.Fatalf("取得直後なのに更新が必要: %s", st.Reason)
	}
	// 末端・中間 CA・ルート CA の方式が並ぶ（クリプト・アジリティの棚卸し）。
	if len(st.Algorithms) != 3 {
		t.Fatalf("Algorithms %d 件、末端・中間 CA・ルート CA の 3 件のはず: %+v", len(st.Algorithms), st.Algorithms)
	}
	if got := st.Algorithms[0].KeyType; got != cfg.KeyType {
		t.Errorf("末端の鍵の種類 %q、設定の %q のはず", got, cfg.KeyType)
	}
	for _, c := range st.Algorithms {
		if c.KeyType == "" || c.KeyType == "unknown" || c.Signature == "" || c.NotAfter.IsZero() {
			t.Errorf("方式が埋まっていない: %+v", c)
		}
	}
	// 有効期間の 2/3 を過ぎたら更新が必要になる。
	if later := a.Check(st.RenewAt.Add(time.Second)); !later.NeedsRenewal() {
		t.Fatal("更新時期を過ぎても更新不要と判断した")
	}

	fi, err := os.Stat(cfg.Output.Key)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("秘密鍵の権限 = %04o", fi.Mode().Perm())
	}
	if fi, err := os.Stat(cfg.AccountKey); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("アカウント鍵: %v", err)
	}
	full, err := pki.LoadCerts(cfg.Output.Fullchain)
	if err != nil || len(full) != 2 {
		t.Fatalf("fullchain: %d 枚, %v", len(full), err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("更新後のコマンドが実行されていない")
	}

	// 2 回目は登録済みのアカウントで取得する（EAB の HMAC が無くてもよい）。
	cfg.EAB.HMACFile = ""
	b := newAgent(t, cfg, ca)
	if err := b.Obtain(ctx); err != nil {
		t.Fatalf("2 回目の Obtain: %v", err)
	}
}

func TestObtainTLSALPN01(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	// ルート CA の入れ替え中を模して、無関係な新しいルートを先頭に並べる。
	other := testca.NewIssuer(t)
	bundle := append(pki.EncodeCertsPEM(other.Root), pki.EncodeCertsPEM(ca.Issuer.Root)...)
	cfg.CARoot = filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(cfg.CARoot, bundle, 0o644); err != nil {
		t.Fatal(err)
	}
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeTLSALPN01, Listen: listen}
	ca.SetTarget(config.ChallengeTLSALPN01, listen)
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
	if roots, err := pki.LoadCerts(cfg.Output.CA); err != nil || len(roots) != 2 {
		t.Errorf("output.ca に新旧のルートが書かれていない: %d 枚, %v", len(roots), err)
	}
}

func TestObtainWebroot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	webroot := t.TempDir()
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Webroot: webroot}

	// 既存の Web サーバを模す。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.FileServer(http.Dir(webroot))}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	ca.SetTarget(config.ChallengeHTTP01, ln.Addr().String())

	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge"))
	if len(entries) != 0 {
		t.Errorf("webroot の応答ファイルが残っている: %d 個", len(entries))
	}
}

func TestObtainFailsWithoutEAB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	cfg := newConfig(t, ca, "", "")
	cfg.EAB = config.AgentEAB{}
	cfg.Challenge = config.AgentChallenge{Listen: freeAddr(t)}
	a := newAgent(t, cfg, ca)
	err := a.Obtain(ctx)
	if err == nil || !strings.Contains(err.Error(), "eab.kid") {
		t.Fatalf("EAB なしの初回登録のエラーが分かりにくい: %v", err)
	}
}

func TestRunRenewsOnRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	cfg.Renew.CheckInterval = config.Duration(time.Second)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)

	renew := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { a.Run(ctx, renew); close(done) }()

	first := waitSerial(t, ctx, a, "")
	renew <- struct{}{}
	waitSerial(t, ctx, a, first)
	cancel()
	<-done
}

// waitSerial はシリアルが prev 以外になるまで待つ。
func waitSerial(t *testing.T, ctx context.Context, a *Agent, prev string) string {
	t.Helper()
	for {
		if st := a.Check(time.Now()); st.Exists && st.Serial != prev && !st.NeedsRenewal() {
			return st.Serial
		}
		select {
		case <-ctx.Done():
			t.Fatal("証明書が更新されない")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// chain / fullchain を出力しない設定でも、取得直後に「更新が必要」と判断しない（再発行の繰り返しを防ぐ）。
func TestCheckWithoutChainOutputs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Output.Chain, cfg.Output.Fullchain, cfg.Output.CA = "", "", ""
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	if st := a.Check(time.Now()); st.NeedsRenewal() {
		t.Fatalf("取得直後なのに更新が必要: %s", st.Reason)
	}
}

// 有効期間が短く fraction が小さくても、更新時期は取得した時刻から数える。
func TestRenewAtCountsFromObtainedTime(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42), NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(10 * time.Minute)}
	saved := &state{Serial: serialHex(leaf), ObtainedAt: now}
	if got := renewAt(leaf, saved, 0.1); !got.After(now) {
		t.Fatalf("更新時期 %v が取得時刻 %v より前", got, now)
	}
	// 別の証明書の記録なら NotBefore から数える。
	other := &state{Serial: "ff", ObtainedAt: now}
	if got := renewAt(leaf, other, 0.1); !got.Equal(leaf.NotBefore.Add(90 * time.Second)) {
		t.Fatalf("NotBefore から数えていない: %v", got)
	}
}

// CA がアカウントを受け付けなくなったら、使い回しのクライアントを捨てる（次の試行で確認し直す）。
func TestObtainResetsClientWhenAccountRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.client.DeactivateReg(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.Obtain(ctx); err == nil {
		t.Fatal("無効にしたアカウントで取得できた")
	}
	if a.client != nil {
		t.Fatal("アカウントを拒否されても、クライアントを使い回している")
	}
}

// 安全弁・失敗時の待ち時間は、続けて呼ぶたびに倍になり、上限で止まり、reset で最初に戻る。
func TestBackoffGrowsAndResets(t *testing.T) {
	b := &backoff{min: minBackoff, max: maxBackoff}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := b.next(); got != w {
			t.Fatalf("%d 回目 = %v、want %v", i+1, got, w)
		}
	}
	b.reset()
	if got := b.next(); got != minBackoff {
		t.Fatalf("reset 後 = %v、want %v", got, minBackoff)
	}
}

// アカウント鍵ごとに内部状態のファイルが分かれる（同じディレクトリの複数のエージェントで取り合わない）。
func TestStatePathPerAccountKey(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{cfg: &config.Agent{AccountKey: filepath.Join(dir, "a.key")}}
	b := &Agent{cfg: &config.Agent{AccountKey: filepath.Join(dir, "b.key")}}
	if a.statePath() == b.statePath() {
		t.Fatalf("内部状態のファイルが同じ: %s", a.statePath())
	}
	if got := a.statePath(); got != filepath.Join(dir, "a.key.state.json") {
		t.Fatalf("statePath = %s", got)
	}
}

// 耐量子の署名（ML-DSA）: ML-DSA のルート CA・中間 CA の CA から、key_type に ML-DSA を指定して ACME で取得できる。
func TestObtainMLDSA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	iss, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyMLDSA87, pki.KeyMLDSA65, testca.Domain)
	ca := testca.StartWithIssuer(t, iss, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	leaf := pki.KeyMLDSA65 // 末端の証明書の鍵の種類
	cfg.KeyType = leaf
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
	st := a.Check(time.Now())
	if st.NeedsRenewal() {
		t.Fatalf("取得直後なのに更新が必要: %s", st.Reason)
	}
	want := []string{leaf, pki.KeyMLDSA65, pki.KeyMLDSA87} // 末端・中間 CA・ルート CA
	if len(st.Algorithms) != len(want) {
		t.Fatalf("Algorithms: %+v", st.Algorithms)
	}
	for i, c := range st.Algorithms {
		if c.KeyType != want[i] || !strings.HasPrefix(c.Signature, "ML-DSA") {
			t.Errorf("%s: 鍵 %s・署名 %s（鍵 %s・署名 ML-DSA のはず）", c.Role, c.KeyType, c.Signature, want[i])
		}
	}
}

// key_exchange の方針が CA（ACME サーバ）への接続に効く。cnsa2 でも取得でき、CA への接続は TLS 1.3 と ML-KEM-1024 の方式だけになる。
func TestObtainKeyExchangeCNSA2(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.KeyExchange = pki.KeyExchangeCNSA2
	_, _, hc, err := trust(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc := hc.Transport.(*http.Transport).TLSClientConfig
	if tc.MinVersion != tls.VersionTLS13 || !slices.Equal(tc.CurvePreferences, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}) {
		t.Fatalf("CA への接続: MinVersion %x・方式 %v", tc.MinVersion, tc.CurvePreferences)
	}
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
}

// WarnKeyExchange は、既定の方針で GODEBUG が耐量子の鍵交換を外しているときだけ警告する。
func TestWarnKeyExchange(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	for _, tc := range []struct {
		policy string
		warn   bool
	}{{pki.KeyExchangeDefault, true}, {pki.KeyExchangeHybrid, false}, {pki.KeyExchangeCNSA2, false}} {
		var buf strings.Builder
		WarnKeyExchange(slog.New(slog.NewTextHandler(&buf, nil)), &config.Agent{KeyExchange: tc.policy})
		if got := strings.Contains(buf.String(), "tlsmlkem=0"); got != tc.warn {
			t.Errorf("%s: 警告 %v（%v のはず）: %s", tc.policy, got, tc.warn, buf.String())
		}
	}
}

// CA が受け付けるアカウント鍵の方式を ES384 に狭めると、P-256 のアカウント鍵では要求が拒否される。
// account_key_type を ecdsa-p384 にすると、新しい鍵で登録し直して取得でき、account_key が置き換わる。
func TestAccountKeyTypeReplacesNarrowedAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, func(c *config.CA) { c.Algorithms.AccountAlgorithms = []string{pki.AccountES384} })
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)

	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err == nil || !strings.Contains(err.Error(), "badSignatureAlgorithm") {
		t.Fatalf("P-256 のアカウント鍵で取得できた、または別のエラー（ES384 だけに狭めたはず）: %v", err)
	}
	old, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil || pki.KeyTypeOf(old.Public()) != pki.KeyECDSAP256 {
		t.Fatalf("最初のアカウント鍵: %v %v", old, err)
	}

	cfg.AccountKeyType = pki.KeyECDSAP384
	a := newAgent(t, cfg, ca)
	var logs strings.Builder
	a.log = slog.New(slog.NewTextHandler(&logs, nil))
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("account_key_type を ecdsa-p384 にしても取得できない: %v", err)
	}
	// keyChange ができなかった理由は、CA が今の鍵の方式を受け付けないこと（"account does not exist" ではない）。
	if !strings.Contains(logs.String(), "badSignatureAlgorithm") || strings.Contains(logs.String(), "account does not exist") {
		t.Fatalf("keyChange の失敗の理由が badSignatureAlgorithm になっていない: %s", logs.String())
	}
	if kt, alg, err := a.AccountKeyInfo(); err != nil || kt != pki.KeyECDSAP384 || alg != pki.AccountES384 {
		t.Fatalf("置き換えた後のアカウント鍵: %s %s %v", kt, alg, err)
	}
	// CA が ES256 をもう受け付けないので、古いアカウントは無効化できない。古い鍵を .old に残す（CA の管理者が無効化する）。
	if saved, err := pki.LoadPrivateKey(cfg.AccountKey + oldKeySuffix); err != nil || !pki.PublicKeyEqual(saved.Public(), old.Public()) {
		t.Fatalf("古い鍵が .old に残っていない: %v", err)
	}
}

// keyChange も EAB での登録もできない（CA が新しい鍵の方式を受け付けず、EAB の HMAC 鍵も無い）ときは、
// 今のアカウント鍵で続け、鍵ファイルを変えない。
func TestAccountKeyTypeKeepsKeyWhenReplaceFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, func(c *config.CA) { c.Algorithms.AccountAlgorithms = []string{pki.AccountES256} })
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(cfg.EAB.HMACFile); err != nil {
		t.Fatal(err)
	}
	cfg.AccountKeyType = pki.KeyECDSAP384
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatalf("今のアカウント鍵で続けられない: %v", err)
	}
	if after, _ := os.ReadFile(cfg.AccountKey); !bytes.Equal(before, after) {
		t.Fatal("登録し直せないのに、アカウント鍵が変わった")
	}
}

// CA が受け付ける証明書の鍵を狭めると、それ以外の key_type では取得できない。
func TestCertKeysNarrowed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, func(c *config.CA) { c.Algorithms.CertKeys = []string{pki.KeyECDSAP384} })
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	err := newAgent(t, cfg, ca).Obtain(ctx)
	if err == nil || !strings.Contains(err.Error(), "badPublicKey") {
		t.Fatalf("ecdsa-p256 で取得できた、または別のエラー: %v", err)
	}
	cfg.KeyType = pki.KeyECDSAP384
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatalf("ecdsa-p384 で取得できない: %v", err)
	}
}

// 前回、.new を EAB で登録した後に止まっていれば、その .new を使い直し（失敗のたびにアカウントが増えない）、
// 古い鍵で古いアカウントを無効化して、退避した古い鍵（.old）と途中の鍵（.new）を消す。
func TestAccountKeyTypeDeactivatesOldAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := pki.GenerateKey(pki.KeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+newKeySuffix, pending); err != nil {
		t.Fatal(err)
	}
	registerWithEAB(t, ctx, ca, pending, kid, hmacB64)

	cfg.AccountKeyType = pki.KeyECDSAP384
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("入れ替えて取得できない: %v", err)
	}
	cur, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil || !pki.PublicKeyEqual(cur.Public(), pending.Public()) {
		t.Fatalf("残っていた .new を使い直していない: %v", err)
	}
	for _, suffix := range []string{newKeySuffix, oldKeySuffix} {
		if _, err := os.Stat(cfg.AccountKey + suffix); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s が残っている: %v", suffix, err)
		}
	}
	acct, err := (&acme.Client{Key: old, DirectoryURL: cfg.CAURL, HTTPClient: a.http}).GetReg(ctx, "")
	if err != nil || acct.Status != acme.StatusDeactivated {
		t.Fatalf("古いアカウントが無効になっていない: %+v %v", acct, err)
	}
}

// 前の入れ替えの古い鍵（別の鍵）が .old に残っていれば、それを失わないよう、古い鍵の退避が要る入れ替え
// （EAB で登録したアカウントへの切り替え。ここでは前回 EAB で登録した .new）はしない（今の鍵で続ける）。
func TestAccountKeyTypeKeepsPreviousOldKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+oldKeySuffix, prev); err != nil {
		t.Fatal(err)
	}
	prevPEM, _ := os.ReadFile(cfg.AccountKey + oldKeySuffix)
	pending, err := pki.GenerateKey(pki.KeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+newKeySuffix, pending); err != nil {
		t.Fatal(err)
	}
	registerWithEAB(t, ctx, ca, pending, kid, hmacB64)

	cfg.AccountKeyType = pki.KeyECDSAP384
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatalf("今のアカウント鍵で続けられない: %v", err)
	}
	if after, _ := os.ReadFile(cfg.AccountKey); !bytes.Equal(before, after) {
		t.Fatal("前の古い鍵が残っているのに、アカウント鍵が変わった")
	}
	// 前の古い鍵は CA に登録されていない（ErrNoAccount）ので、無効化するものが無いとして消える。上書きはされない。
	if got, err := os.ReadFile(cfg.AccountKey + oldKeySuffix); err == nil && !bytes.Equal(got, prevPEM) {
		t.Fatal("前の古い鍵が上書きされた")
	}
}

// .old が今の鍵と同じ（.old を書いた後、account_key を置き換える前に止まった）ときは、今のアカウントを無効化しない。
// 今のアカウントのまま取得でき、.old は消える。
func TestRetireOldAccountKeepsCurrentAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	cur, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+oldKeySuffix, cur); err != nil {
		t.Fatal(err)
	}

	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("今のアカウントで取得できない: %v", err)
	}
	if _, err := os.Stat(cfg.AccountKey + oldKeySuffix); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf(".old が残っている: %v", err)
	}
	acct, err := (&acme.Client{Key: cur, DirectoryURL: cfg.CAURL, HTTPClient: a.http}).GetReg(ctx, "")
	if err != nil || acct.Status != acme.StatusValid {
		t.Fatalf("今のアカウントが有効でない: %+v %v", acct, err)
	}
}

// registerWithEAB は key を EAB で CA に登録する（入れ替えの途中で止まった状態を作る）。
func registerWithEAB(t *testing.T, ctx context.Context, ca *testca.CA, key crypto.Signer, kid, hmacB64 string) {
	t.Helper()
	hmacKey, err := base64.RawURLEncoding.DecodeString(hmacB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&acme.Client{Key: key, DirectoryURL: ca.DirectoryURL, HTTPClient: ca.HTTPClient()}).Register(ctx,
		&acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: kid, Key: hmacKey}}, acme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
}

// account_key_type を変えると、keyChange で同じアカウントのまま鍵を替える（EAB の HMAC 鍵は要らない）。
// 前回の失敗で残った .new（未登録）は使い直す。.old・.new は残らない。
func TestAccountKeyTypeKeyChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	before, err := (&acme.Client{Key: old, DirectoryURL: cfg.CAURL, HTTPClient: ca.HTTPClient()}).GetReg(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := pki.GenerateKey(pki.KeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+newKeySuffix, pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.EAB.HMACFile); err != nil {
		t.Fatal(err)
	}

	cfg.AccountKeyType = pki.KeyECDSAP384
	a := newAgent(t, cfg, ca)
	if err := a.Obtain(ctx); err != nil {
		t.Fatalf("keyChange で入れ替えて取得できない: %v", err)
	}
	cur, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil || !pki.PublicKeyEqual(cur.Public(), pending.Public()) {
		t.Fatalf("残っていた .new を使い直していない: %v", err)
	}
	for _, suffix := range []string{newKeySuffix, oldKeySuffix} {
		if _, err := os.Stat(cfg.AccountKey + suffix); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s が残っている: %v", suffix, err)
		}
	}
	after, err := (&acme.Client{Key: cur, DirectoryURL: cfg.CAURL, HTTPClient: ca.HTTPClient()}).GetReg(ctx, "")
	if err != nil || after.URI != before.URI || after.Status != acme.StatusValid {
		t.Fatalf("同じアカウントのまま鍵が替わっていない: %+v %v（前: %s）", after, err, before.URI)
	}
	if _, err := (&acme.Client{Key: old, DirectoryURL: cfg.CAURL, HTTPClient: ca.HTTPClient()}).GetReg(ctx, ""); !errors.Is(err, acme.ErrNoAccount) {
		t.Fatalf("古い鍵でまだアカウントを引ける: %v", err)
	}
}

// CA で keyChange が済んだ後、account_key を置き換える前に止まっていても、次の起動で .new に切り替えて続けられる。
func TestAccountKeyTypeResumesAfterKeyChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	listen := freeAddr(t)
	ca.SetTarget(config.ChallengeHTTP01, listen)
	cfg := newConfig(t, ca, kid, hmacB64)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := pki.GenerateKey(pki.KeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(cfg.AccountKey+newKeySuffix, pending); err != nil {
		t.Fatal(err)
	}
	if err := (&acme.Client{Key: old, DirectoryURL: cfg.CAURL, HTTPClient: ca.HTTPClient()}).AccountKeyRollover(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.EAB.HMACFile); err != nil {
		t.Fatal(err)
	}

	cfg.AccountKeyType = pki.KeyECDSAP384
	if err := newAgent(t, cfg, ca).Obtain(ctx); err != nil {
		t.Fatalf("続けられない: %v", err)
	}
	cur, err := pki.LoadPrivateKey(cfg.AccountKey)
	if err != nil || !pki.PublicKeyEqual(cur.Public(), pending.Public()) {
		t.Fatalf(".new に切り替わっていない: %v", err)
	}
	for _, suffix := range []string{newKeySuffix, oldKeySuffix} {
		if _, err := os.Stat(cfg.AccountKey + suffix); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s が残っている: %v", suffix, err)
		}
	}
}
