package mtls_test

import (
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// CAFile（ルート CA）を書き換えると、再起動なしで読み直す（ルート CA の入れ替え）。
//   - サーバ側: 新しいルート CA の系統のクライアント証明書を、CAFile に足すと受け入れ、外すと拒否する
//   - クライアント側: 新しいルート CA の系統のサーバ証明書を、CAFile に足すと受け入れる
func TestCAFileReload(t *testing.T) {
	oldIss := testca.NewIssuer(t, testca.Domain)
	newIss := testca.NewIssuer(t, testca.Domain)
	srvDir, cliDir := t.TempDir(), t.TempDir()
	srvFiles := writeLeaf(t, oldIss, srvDir, "api."+testca.Domain)
	cliFiles := writeLeaf(t, newIss, cliDir, "app1."+testca.Domain) // クライアントは新しいルート CA の系統
	both := append(pki.EncodeCertsPEM(oldIss.Root), pki.EncodeCertsPEM(newIss.Root)...)
	setCA := func(path string, data []byte) {
		t.Helper()
		if err := pki.WriteFileAtomic(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		// 更新時刻が同じでも変化に気づけるよう、時刻をずらす
		later := time.Now().Add(time.Duration(len(data)) * time.Millisecond)
		_ = os.Chtimes(path, later, later)
	}
	const interval = 50 * time.Millisecond

	srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
		CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca, // 古いルート CA だけ
		AllowedPeers: []string{"app1." + testca.Domain}, ReloadInterval: interval,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := startServer(t, srvCfg)

	// クライアントは、サーバの古いルート CA と自分の新しいルート CA の両方を信頼する。
	setCA(cliFiles.ca, both)
	cliCfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca, ReloadInterval: interval})
	if err != nil {
		t.Fatal(err)
	}
	cliCfg.ServerName = "api." + testca.Domain
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliCfg, DisableKeepAlives: true}}
	get := func() error {
		res, err := hc.Get("https://" + addr + "/")
		if err != nil {
			return err
		}
		return res.Body.Close()
	}

	if err := get(); err == nil {
		t.Fatal("サーバが、信頼していないルート CA の系統のクライアントを受け入れた")
	}
	setCA(srvFiles.ca, both)
	time.Sleep(2 * interval)
	if err := get(); err != nil {
		t.Fatalf("CAFile に新しいルート CA を足したのに、再起動なしで受け入れない: %v", err)
	}
	setCA(srvFiles.ca, pki.EncodeCertsPEM(oldIss.Root))
	time.Sleep(2 * interval)
	if err := get(); err == nil {
		t.Fatal("CAFile から外したルート CA の系統のクライアントを、まだ受け入れている")
	}

	// クライアント側: サーバの証明書を新しいルート CA の系統にしても、クライアントが古いルート CA だけなら拒否し、足すと受け入れる。
	srv2Dir := t.TempDir()
	srv2 := writeLeaf(t, newIss, srv2Dir, "api."+testca.Domain)
	setCA(srv2.ca, both)
	srv2Cfg, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: srv2.cert, KeyFile: srv2.key, CAFile: srv2.ca, AllowedPeers: []string{"app1." + testca.Domain}})
	if err != nil {
		t.Fatal(err)
	}
	addr = startServer(t, srv2Cfg)
	setCA(cliFiles.ca, pki.EncodeCertsPEM(oldIss.Root))
	time.Sleep(2 * interval)
	if err := get(); err == nil {
		t.Fatal("クライアントが、信頼していないルート CA の系統のサーバを受け入れた")
	}
	setCA(cliFiles.ca, both)
	time.Sleep(2 * interval)
	if err := get(); err != nil {
		t.Fatalf("クライアントの CAFile に新しいルート CA を足したのに、再起動なしで受け入れない: %v", err)
	}
}
