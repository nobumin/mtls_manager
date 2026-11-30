package mtls_test

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// OnConnection に、相手の検証に成功した接続の方式が渡ること（サーバ側・クライアント側とも）。
func TestOnConnection(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	srvFiles := writeLeaf(t, iss, dir, "api."+testca.Domain)
	cliFiles := writeLeaf(t, iss, dir, "app1."+testca.Domain)

	var mu sync.Mutex
	var got []mtls.ConnectionInfo
	record := func(c mtls.ConnectionInfo) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, c)
	}

	srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
		CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca,
		AllowedPeers: []string{"app1." + testca.Domain}, OnConnection: record,
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := startServer(t, srvCfg)

	// クライアント側は AllowedPeers を指定しない（VerifyConnection が無い設定でも呼ばれること）。
	cliCfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca, OnConnection: record})
	if err != nil {
		t.Fatal(err)
	}
	cliCfg.ServerName = "api." + testca.Domain
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cliCfg}, Timeout: 5 * time.Second}
	res, err := hc.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("OnConnection の呼び出し %d 回、2 回のはず: %+v", len(got), got)
	}
	for _, c := range got {
		want := "app1." + testca.Domain
		if !c.Server {
			want = "api." + testca.Domain
		}
		if !slices.Equal(c.PeerNames, []string{want}) {
			t.Errorf("server=%v: PeerNames = %v、%s のはず", c.Server, c.PeerNames, want)
		}
		if c.Version != "TLS 1.3" || c.KeyExchange != "X25519MLKEM768" || !c.HybridKeyExchange {
			t.Errorf("server=%v: 方式 %+v、TLS 1.3 / X25519MLKEM768 のはず（Go の既定）", c.Server, c)
		}
		if c.PeerKeyType != "ecdsa-p256" || c.PeerSignature == "" {
			t.Errorf("server=%v: 相手の鍵 %q / 署名 %q", c.Server, c.PeerKeyType, c.PeerSignature)
		}
	}
	if got[0].Server == got[1].Server {
		t.Errorf("サーバ側とクライアント側で 1 回ずつ呼ばれるはず: %+v", got)
	}
}

// 鍵交換を従来の方式に限ると、HybridKeyExchange が false になること。
// 拒否した接続では OnConnection を呼ばないこと。
func TestOnConnectionClassicalAndRejected(t *testing.T) {
	dir := t.TempDir()
	iss := testca.NewIssuer(t, testca.Domain)
	srvFiles := writeLeaf(t, iss, dir, "api."+testca.Domain)
	allowed := writeLeaf(t, iss, dir, "app1."+testca.Domain)
	denied := writeLeaf(t, iss, dir, "other."+testca.Domain)

	var mu sync.Mutex
	var got []mtls.ConnectionInfo
	srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
		CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca,
		AllowedPeers: []string{"app1." + testca.Domain},
		OnConnection: func(c mtls.ConnectionInfo) { mu.Lock(); got = append(got, c); mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := startServer(t, srvCfg)

	dial := func(f files) error {
		cfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: f.cert, KeyFile: f.key, CAFile: f.ca})
		if err != nil {
			t.Fatal(err)
		}
		cfg.ServerName = "api." + testca.Domain
		cfg.CurvePreferences = []tls.CurveID{tls.X25519} // 耐量子に対応していない相手を模す
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
		res, err := hc.Get("https://" + addr + "/")
		if err != nil {
			return err
		}
		return res.Body.Close()
	}
	if err := dial(allowed); err != nil {
		t.Fatal(err)
	}
	if err := dial(denied); err == nil {
		t.Fatal("許可していない相手が通った")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("OnConnection の呼び出し %d 回、許可した 1 件だけのはず: %+v", len(got), got)
	}
	if got[0].KeyExchange != "X25519" || got[0].HybridKeyExchange {
		t.Errorf("方式 %+v、X25519（ハイブリッドではない）のはず", got[0])
	}
}

// LogConnection は category=tls と方式の属性を記録する。
func TestLogConnection(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	// 方式名は定数から作る（鍵の名前に見える項目へ文字列を直書きすると、gitleaks が秘密情報と誤認する）。
	kex := tls.X25519MLKEM768.String()
	mtls.LogConnection(log)(mtls.ConnectionInfo{
		Server: true, Version: "TLS 1.3", KeyExchange: kex, HybridKeyExchange: true,
		PeerNames: []string{"app1." + testca.Domain}, PeerKeyType: "ecdsa-p256", PeerSignature: "ECDSA-SHA256",
	})
	out := buf.String()
	for _, want := range []string{"category=tls", "tls_version=\"TLS 1.3\"", "key_exchange=" + kex, "hybrid_key_exchange=true", "peer_key=ecdsa-p256", "peer_signature=ECDSA-SHA256"} {
		if !strings.Contains(out, want) {
			t.Errorf("ログに %s が無い: %s", want, out)
		}
	}
}
