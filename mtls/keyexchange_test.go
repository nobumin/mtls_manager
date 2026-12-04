package mtls_test

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// KeyExchange の方針が、サーバ・クライアントの両方の tls.Config に効く。
// 方針どうしが合えば、その方式でつながる。従来の方式しか使えない相手とはつながらない（落ちない）。
func TestKeyExchangePolicy(t *testing.T) {
	iss := testca.NewIssuer(t, testca.Domain)
	dir := t.TempDir()
	srvFiles := writeLeaf(t, iss, dir, "api."+testca.Domain)
	cliFiles := writeLeaf(t, iss, dir, "app1."+testca.Domain)
	newClient := func(policy string, curves []tls.CurveID) *http.Client {
		t.Helper()
		cfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca, KeyExchange: policy})
		if err != nil {
			t.Fatal(err)
		}
		cfg.ServerName = "api." + testca.Domain
		if curves != nil {
			cfg.CurvePreferences = curves // 従来の方式しか使えない相手を真似る
		}
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	for _, tc := range []struct {
		name, server, client string
		clientCurves         []tls.CurveID
		want                 tls.CurveID // 0 ならつながらない
	}{
		{"既定どうし", "", "", nil, tls.X25519MLKEM768},
		{"hybrid と既定", pki.KeyExchangeHybrid, "", nil, tls.X25519MLKEM768},
		{"cnsa2 と既定", pki.KeyExchangeCNSA2, "", nil, tls.SecP384r1MLKEM1024},
		{"cnsa2 どうし", pki.KeyExchangeCNSA2, pki.KeyExchangeCNSA2, nil, tls.SecP384r1MLKEM1024},
		{"既定と cnsa2", "", pki.KeyExchangeCNSA2, nil, tls.SecP384r1MLKEM1024},
		{"既定と従来の方式だけの相手", "", "", []tls.CurveID{tls.X25519}, tls.X25519},
		{"hybrid と従来の方式だけの相手", pki.KeyExchangeHybrid, "", []tls.CurveID{tls.X25519}, 0},
		{"cnsa2 と X25519MLKEM768 だけの相手", pki.KeyExchangeCNSA2, "", []tls.CurveID{tls.X25519MLKEM768}, 0},
		{"従来の方式だけのサーバと hybrid", "", pki.KeyExchangeHybrid, nil, 0}, // サーバ側を下で X25519 に絞る
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
				CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca,
				AllowedPeers: []string{"app1." + testca.Domain}, KeyExchange: tc.server,
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(tc.name, "従来の方式だけのサーバ") {
				srvCfg.CurvePreferences = []tls.CurveID{tls.X25519}
			}
			addr := startServer(t, srvCfg)
			res, err := newClient(tc.client, tc.clientCurves).Get("https://" + addr + "/")
			if tc.want == 0 {
				if err == nil {
					_ = res.Body.Close()
					t.Fatalf("つながった（鍵交換 %v）", res.TLS.CurveID)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.TLS.CurveID != tc.want {
				t.Errorf("鍵交換 = %v（%v のはず）", res.TLS.CurveID, tc.want)
			}
		})
	}
}

// 未知の方針と、TLS 1.3 だけの方針で TLS 1.2 を許す設定はエラーにする。
func TestKeyExchangePolicyErrors(t *testing.T) {
	iss := testca.NewIssuer(t, testca.Domain)
	f := writeLeaf(t, iss, t.TempDir(), "api."+testca.Domain)
	for _, c := range []mtls.Config{
		{KeyExchange: "x25519"},
		{KeyExchange: pki.KeyExchangeHybrid, MinVersion: tls.VersionTLS12},
		{KeyExchange: pki.KeyExchangeCNSA2, MinVersion: tls.VersionTLS12},
	} {
		c.CertFile, c.KeyFile, c.CAFile, c.AllowAnyPeer = f.cert, f.key, f.ca, true
		if _, err := mtls.NewServerTLSConfig(c); err == nil {
			t.Errorf("サーバ: %q / MinVersion %x を受け入れた", c.KeyExchange, c.MinVersion)
		}
		if _, err := mtls.NewClientTLSConfig(c); err == nil {
			t.Errorf("クライアント: %q / MinVersion %x を受け入れた", c.KeyExchange, c.MinVersion)
		}
	}
	// 既定の方針なら TLS 1.2 を許せる（従来どおり）。
	if _, err := mtls.NewServerTLSConfig(mtls.Config{CertFile: f.cert, KeyFile: f.key, CAFile: f.ca, AllowAnyPeer: true, MinVersion: tls.VersionTLS12}); err != nil {
		t.Error(err)
	}
}
