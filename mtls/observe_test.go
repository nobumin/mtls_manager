package mtls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// recorder は ConnectionInfo を集める。
type recorder struct {
	mu  sync.Mutex
	got []mtls.ConnectionInfo
}

func (r *recorder) add(c mtls.ConnectionInfo) { r.mu.Lock(); r.got = append(r.got, c); r.mu.Unlock() }
func (r *recorder) all() []mtls.ConnectionInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// observedServer は、ハンドシェイクを終えた接続を rec に記録する mTLS のサーバを起動する（app1 だけを許可する）。
func observedServer(t *testing.T, iss *pki.Issuer, dir string, rec *recorder) string {
	t.Helper()
	f := writeLeaf(t, iss, dir, "api."+testca.Domain)
	cfg, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: f.cert, KeyFile: f.key, CAFile: f.ca, AllowedPeers: []string{"app1." + testca.Domain}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }),
		ConnState: mtls.ObserveConnState(rec.add),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func getTraced(hc *http.Client, url string, trace *httptrace.ClientTrace) error {
	ctx := context.Background()
	if trace != nil {
		ctx = httptrace.WithClientTrace(ctx, trace)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, res.Body)
	return res.Body.Close()
}

// ハンドシェイクを終えた接続ごとに 1 回、サーバ側（ObserveConnState）とクライアント側（ClientTrace）で方式が記録される。
// 同じ接続で要求を重ねても、記録は 1 回。
func TestObserveConnStateAndClientTrace(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	var srvRec, cliRec recorder
	addr := observedServer(t, iss, dir, &srvRec)

	f := writeLeaf(t, iss, dir, "app1."+testca.Domain)
	hc := client(t, f, "api."+testca.Domain)
	for range 3 { // keep-alive で同じ接続を使い回す
		if err := getTraced(hc, "https://"+addr+"/", mtls.ClientTrace(cliRec.add)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name   string
		got    []mtls.ConnectionInfo
		server bool
		peer   string
	}{
		{"サーバ側", srvRec.all(), true, "app1." + testca.Domain},
		{"クライアント側", cliRec.all(), false, "api." + testca.Domain},
	} {
		if len(tc.got) != 1 {
			t.Fatalf("%s: 記録 %d 件、接続ごとに 1 件のはず: %+v", tc.name, len(tc.got), tc.got)
		}
		c := tc.got[0]
		if c.Server != tc.server || !slices.Equal(c.PeerNames, []string{tc.peer}) {
			t.Errorf("%s: server=%v peer=%v", tc.name, c.Server, c.PeerNames)
		}
		if c.Version != "TLS 1.3" || c.KeyExchange != tls.X25519MLKEM768.String() || !c.HybridKeyExchange || !c.PostQuantumKeyExchange || c.CipherSuite == "" {
			t.Errorf("%s: 方式 %+v、TLS 1.3 / X25519MLKEM768 のはず（Go の既定）", tc.name, c)
		}
		if c.PeerKeyType != pki.KeyECDSAP256 || c.PeerSignature == "" {
			t.Errorf("%s: 相手の鍵 %q / 署名 %q", tc.name, c.PeerKeyType, c.PeerSignature)
		}
	}
}

// 鍵交換を従来の方式に限ると、HybridKeyExchange が false になる。
func TestObserveClassicalKeyExchange(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	var rec recorder
	addr := observedServer(t, iss, dir, &rec)

	hc := client(t, writeLeaf(t, iss, dir, "app1."+testca.Domain), "api."+testca.Domain)
	hc.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519} // 耐量子に対応していない相手を模す
	if err := getTraced(hc, "https://"+addr+"/", nil); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 || got[0].KeyExchange != "X25519" || got[0].HybridKeyExchange || got[0].PostQuantumKeyExchange {
		t.Fatalf("記録 %+v、X25519（ハイブリッドではない）の 1 件のはず", got)
	}
}

// ハンドシェイクが成功しなかった接続は記録しない。
//   - 許可していない相手
//   - 許可した相手の証明書を、その秘密鍵を持たずに出した相手（証明書は秘密ではないので、第三者も手に入れられる）
func TestObserveSkipsFailedHandshakes(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	var rec recorder
	addr := observedServer(t, iss, dir, &rec)

	denied := client(t, writeLeaf(t, iss, dir, "other."+testca.Domain), "api."+testca.Domain)
	if err := getTraced(denied, "https://"+addr+"/", nil); err == nil {
		t.Fatal("許可していない相手が通った")
	}

	// app1 の証明書と、別の鍵を組にする。
	app1 := writeLeaf(t, iss, dir, "app1."+testca.Domain)
	certs, err := pki.LoadCerts(app1.cert)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	stolen := tls.Certificate{PrivateKey: otherKey}
	for _, c := range certs {
		stolen.Certificate = append(stolen.Certificate, c.Raw)
	}
	caPEM, err := os.ReadFile(app1.ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	imposter := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "api." + testca.Domain, MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &stolen, nil },
	}}}
	if err := getTraced(imposter, "https://"+addr+"/", nil); err == nil {
		t.Fatal("秘密鍵を持たない相手が通った")
	}

	if got := rec.all(); len(got) != 0 {
		t.Fatalf("ハンドシェイクが成功しなかった接続を記録した: %+v", got)
	}
}

// LogConnection は category=tls と方式の属性を記録する。
func TestLogConnection(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	// 方式名は定数から作る（鍵の名前に見える項目へ文字列を直書きすると、gitleaks が秘密情報と誤認する）。
	kex := tls.X25519MLKEM768.String()
	mtls.LogConnection(log)(mtls.ConnectionInfo{
		Server: true, Version: "TLS 1.3", KeyExchange: kex, HybridKeyExchange: true, PostQuantumKeyExchange: true, CipherSuite: "TLS_AES_256_GCM_SHA384",
		PeerNames: []string{"app1." + testca.Domain}, PeerKeyType: "ecdsa-p256", PeerSignature: "ECDSA-SHA256",
	})
	out := buf.String()
	for _, want := range []string{"category=tls", "tls_version=\"TLS 1.3\"", "key_exchange=" + kex, "hybrid_key_exchange=true", "post_quantum_key_exchange=true", "cipher_suite=TLS_AES_256_GCM_SHA384", "peer_key=ecdsa-p256", "peer_signature=ECDSA-SHA256"} {
		if !strings.Contains(out, want) {
			t.Errorf("ログに %s が無い: %s", want, out)
		}
	}
}

// ML-KEM 単体（key_exchange: cnsa2 で使われ得る）は、ハイブリッドではないが耐量子として記録する。暗号スイートも記録する。
func TestConnectionInfoMLKEM(t *testing.T) {
	c := mtls.ConnectionInfoOf(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024, CipherSuite: tls.TLS_AES_256_GCM_SHA384}, true)
	if c.KeyExchange != tls.MLKEM1024.String() || c.HybridKeyExchange || !c.PostQuantumKeyExchange || c.CipherSuite != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("%+v", c)
	}
}
