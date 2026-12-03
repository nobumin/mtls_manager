package admin_test

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// key_exchange の方針が管理画面にも効く。cnsa2 なら ML-KEM-1024 を使う方式でつながり、それ以外の方式だけの相手とはつながらない。
func TestAdminKeyExchangePolicy(t *testing.T) {
	e := start(t, func(c *config.CA) { c.KeyExchange = pki.KeyExchangeCNSA2 })
	c := e.client(t, e.issuer, adminName)
	res, err := c.Get("https://" + e.addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || res.TLS.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("状態 %d・鍵交換 %v", res.StatusCode, res.TLS.CurveID)
	}
	// X25519MLKEM768 だけのブラウザ（今の多くのブラウザ）はつながらない。
	c = e.client(t, e.issuer, adminName)
	c.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if res, err := c.Get("https://" + e.addr + "/"); err == nil {
		_ = res.Body.Close()
		t.Fatalf("cnsa2 の管理画面に X25519MLKEM768 でつながった")
	}
}
