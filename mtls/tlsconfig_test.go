package mtls_test

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// 返り値の tls.Config を、そのまま http.Server に渡せる（ServeTLS が NextProtos に h2 を足し、HTTP/2 で通じる）。
// 返り値に加えた変更（CurvePreferences など）も効く。
func TestServerConfigWorksWithHTTP2AndTweaks(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	srvFiles := writeLeaf(t, iss, dir, "api."+testca.Domain)
	cliFiles := writeLeaf(t, iss, dir, "app1."+testca.Domain)
	srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
		CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca,
		AllowedPeers: []string{"app1." + testca.Domain},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvCfg.CurvePreferences = []tls.CurveID{tls.X25519}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{TLSConfig: srvCfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Join(mtls.PeerNames(r.TLS), ","))
	})}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })

	cliCfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca})
	if err != nil {
		t.Fatal(err)
	}
	cliCfg.ServerName = "api." + testca.Domain
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliCfg, ForceAttemptHTTP2: true}}
	res, err := hc.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "app1."+testca.Domain {
		t.Errorf("PeerNames = %q", body)
	}
	if res.ProtoMajor != 2 {
		t.Errorf("HTTP/2 で通じない: %s", res.Proto)
	}
	if res.TLS.CurveID != tls.X25519 {
		t.Errorf("返り値に設定した CurvePreferences が効かない: %v", res.TLS.CurveID)
	}
}

// 返り値の VerifyConnection を利用者が差し替えても、チェーンの検証（VerifyPeerCertificate）は残り、
// 信頼しないルート CA の系統の相手は受け入れない。
func TestReplacedVerifyConnectionStillVerifiesChain(t *testing.T) {
	trusted := testca.NewIssuer(t, testca.Domain)
	other := testca.NewIssuer(t, testca.Domain)
	dir, otherDir := t.TempDir(), t.TempDir()
	noCheck := func(tls.ConnectionState) error { return nil }

	t.Run("client", func(t *testing.T) {
		cliFiles := writeLeaf(t, trusted, dir, "app1."+testca.Domain)
		srvFiles := writeLeaf(t, other, otherDir, "api."+testca.Domain) // 信頼しないルート CA の系統のサーバ
		// サーバはクライアントのルート CA を信頼する（拒否するのがクライアント側であることを確かめるため）
		srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: cliFiles.ca, AllowAnyPeer: true})
		if err != nil {
			t.Fatal(err)
		}
		addr := startServer(t, srvCfg)
		cliCfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca})
		if err != nil {
			t.Fatal(err)
		}
		cliCfg.ServerName = "api." + testca.Domain
		cliCfg.VerifyConnection = noCheck
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliCfg}}
		if res, err := hc.Get("https://" + addr + "/"); err == nil {
			_ = res.Body.Close()
			t.Fatal("VerifyConnection を差し替えたクライアントが、信頼しないルート CA の系統のサーバにつながった")
		}
	})

	t.Run("server", func(t *testing.T) {
		srvFiles := writeLeaf(t, trusted, dir, "api."+testca.Domain)
		srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca, AllowAnyPeer: true})
		if err != nil {
			t.Fatal(err)
		}
		srvCfg.VerifyConnection = noCheck
		addr := startServer(t, srvCfg)
		// クライアントは、サーバのルート CA を信頼するが、自分の証明書は信頼されないルート CA の系統
		cliFiles := writeLeaf(t, other, otherDir, "app1."+testca.Domain)
		cliFiles.ca = srvFiles.ca
		if res, err := client(t, cliFiles, "api."+testca.Domain).Get("https://" + addr + "/"); err == nil {
			_ = res.Body.Close()
			t.Fatal("VerifyConnection を差し替えたサーバが、信頼しないルート CA の系統のクライアントを受け入れた")
		}
	})
}

// PeerNames は、検証していない証明書の名前を返さない（VerifiedChains が無く、このパッケージの検証も通っていない）。
func TestPeerNamesIgnoresUnverified(t *testing.T) {
	iss := testca.NewIssuer(t, testca.Domain)
	f := writeLeaf(t, iss, t.TempDir(), "unverified."+testca.Domain)
	pair, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	if got := mtls.PeerNames(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{pair.Leaf}}); got != nil {
		t.Errorf("検証していない証明書の名前を返した: %v", got)
	}
}

// ルート CA を読み直しても、確立済みの接続（HTTP/2）で PeerNames は名前を返し続ける（ルート CA を足したとき・外したとき）。
// 外したルートの系統の相手の新しい接続は拒否する。
func TestPeerNamesAcrossRootReload(t *testing.T) {
	oldIss := testca.NewIssuer(t, testca.Domain)
	newIss := testca.NewIssuer(t, testca.Domain)
	srvFiles := writeLeaf(t, oldIss, t.TempDir(), "api."+testca.Domain)
	app1 := writeLeaf(t, oldIss, t.TempDir(), "app1."+testca.Domain)
	app2 := writeLeaf(t, newIss, t.TempDir(), "app2."+testca.Domain)
	both := append(pki.EncodeCertsPEM(oldIss.Root), pki.EncodeCertsPEM(newIss.Root)...)
	setCA := func(data []byte, shift time.Duration) {
		t.Helper()
		if err := pki.WriteFileAtomic(srvFiles.ca, data, 0o644); err != nil {
			t.Fatal(err)
		}
		later := time.Now().Add(shift)
		_ = os.Chtimes(srvFiles.ca, later, later)
	}
	const interval = 50 * time.Millisecond
	srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca, AllowAnyPeer: true, ReloadInterval: interval})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{TLSConfig: srvCfg, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Join(mtls.PeerNames(r.TLS), ","))
	})}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	url := "https://" + ln.Addr().String() + "/"

	// クライアントはどちらも新旧のルート CA を信頼する（サーバ証明書は古い系統）。
	h2Client := func(f files) *http.Client {
		t.Helper()
		if err := pki.WriteFileAtomic(f.ca, both, 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: f.cert, KeyFile: f.key, CAFile: f.ca})
		if err != nil {
			t.Fatal(err)
		}
		cfg.ServerName = "api." + testca.Domain
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	}
	getName := func(hc *http.Client) (string, error) {
		res, err := hc.Get(url)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		if res.ProtoMajor != 2 {
			t.Fatalf("HTTP/2 で通じない: %s", res.Proto)
		}
		body, err := io.ReadAll(res.Body)
		return string(body), err
	}
	c1, c2 := h2Client(app1), h2Client(app2)
	if got, err := getName(c1); err != nil || got != "app1."+testca.Domain {
		t.Fatalf("app1: %q %v", got, err)
	}

	// 手順 2: 新しいルート CA を足す。app2 の新しい接続で読み直しが起き、app1 の確立済みの接続でも名前は返る。
	setCA(both, time.Second)
	time.Sleep(2 * interval)
	if got, err := getName(c2); err != nil || got != "app2."+testca.Domain {
		t.Fatalf("新しいルート CA の系統の app2: %q %v", got, err)
	}
	if got, err := getName(c1); err != nil || got != "app1."+testca.Domain {
		t.Fatalf("ルート CA を足した後、確立済みの接続で名前が返らない: %q %v", got, err)
	}

	// 手順 5: 古いルート CA を外す。古い系統の app1 の新しい接続は拒否する（確立済みの接続は、アプリを再起動するまで続く）。
	setCA(pki.EncodeCertsPEM(newIss.Root), 2*time.Second)
	time.Sleep(2 * interval)
	if got, err := getName(c2); err != nil || got != "app2."+testca.Domain {
		t.Fatalf("古いルート CA を外した後の app2: %q %v", got, err)
	}
	if got, err := getName(c1); err != nil || got != "app1."+testca.Domain {
		t.Fatalf("古いルート CA を外した後、確立済みの接続で名前が返らない: %q %v", got, err)
	}
	if _, err := getName(h2Client(app1)); err == nil {
		t.Fatal("外したルート CA の系統のクライアントの新しい接続を受け入れた")
	}
}
