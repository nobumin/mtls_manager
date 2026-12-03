package mtls_test

import (
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
	"github.com/nobumin/mtls_manager/mtls"
)

// 耐量子の署名（ML-DSA）のルート CA・中間 CA・末端の証明書で、mtls ライブラリどうしの mTLS が通る。
// 鍵交換も CNSA 2.0 の方式（ML-KEM-1024）に限っても通る。
func TestMutualTLSWithMLDSA(t *testing.T) {
	for _, tc := range []struct{ root, inter, leaf string }{
		{pki.KeyMLDSA87, pki.KeyMLDSA65, pki.KeyMLDSA44},
		{pki.KeyMLDSA87, pki.KeyMLDSA87, pki.KeyMLDSA87},
		{pki.KeyECDSAP384, pki.KeyECDSAP256, pki.KeyMLDSA65}, // 従来の方式の CA から、末端だけ ML-DSA
	} {
		t.Run(tc.root+"/"+tc.inter+"/"+tc.leaf, func(t *testing.T) {
			iss, _ := testca.NewIssuerWithKeyTypes(t, tc.root, tc.inter, testca.Domain)
			dir := t.TempDir()
			srvFiles := writeLeafWithKey(t, iss, dir, "api."+testca.Domain, tc.leaf)
			cliFiles := writeLeafWithKey(t, iss, dir, "app1."+testca.Domain, tc.leaf)
			srvCfg, err := mtls.NewServerTLSConfig(mtls.Config{
				CertFile: srvFiles.cert, KeyFile: srvFiles.key, CAFile: srvFiles.ca,
				AllowedPeers: []string{"app1." + testca.Domain},
			})
			if err != nil {
				t.Fatal(err)
			}
			srvCfg.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
			addr := startServer(t, srvCfg)
			cliCfg, err := mtls.NewClientTLSConfig(mtls.Config{CertFile: cliFiles.cert, KeyFile: cliFiles.key, CAFile: cliFiles.ca})
			if err != nil {
				t.Fatal(err)
			}
			cliCfg.ServerName = "api." + testca.Domain
			cliCfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
			hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cliCfg}}
			res, err := hc.Get("https://" + addr + "/")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if string(body) != "app1."+testca.Domain {
				t.Errorf("PeerNames = %q", body)
			}
			if res.TLS.CurveID != tls.MLKEM1024 {
				t.Errorf("鍵交換 = %v", res.TLS.CurveID)
			}
			if got := pki.KeyTypeOf(res.TLS.PeerCertificates[0].PublicKey); got != tc.leaf {
				t.Errorf("サーバ証明書の鍵 = %s", got)
			}
		})
	}
}
