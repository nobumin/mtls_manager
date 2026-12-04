package config

import (
	"strings"
	"testing"
	"time"
)

func baseCA() *CA {
	return &CA{ExternalURL: "https://ca.example.com:8443", DataDir: "d", RootCert: "r", IntermediateCert: "i", EABFile: "e",
		Policy: CAPolicy{AllowedDomains: []string{"example.com"}}}
}

// 中間 CA の鍵は intermediate_key（ファイル）か intermediate_signer（外部の署名プロセス）のどちらか一方。
func TestIntermediateSigner(t *testing.T) {
	c := baseCA()
	if err := c.Complete(); err == nil || !strings.Contains(err.Error(), "intermediate_signer") {
		t.Errorf("どちらも無い設定が通った: %v", err)
	}
	c = baseCA()
	c.IntermediateKey = "k"
	c.IntermediateSigner = &ExternalSigner{Command: []string{"/usr/local/bin/sign"}}
	if err := c.Complete(); err == nil {
		t.Error("両方を指定した設定が通った")
	}
	c = baseCA()
	c.IntermediateSigner = &ExternalSigner{Command: []string{"/usr/local/bin/sign", "--slot", "1"}}
	if err := c.Complete(); err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.IntermediateSigner.Timeout) != externalSignerDefaultTimeout {
		t.Errorf("既定の待ち時間 %v", c.IntermediateSigner.Timeout)
	}
	for name, s := range map[string]*ExternalSigner{
		"コマンドなし":   {},
		"相対パス":     {Command: []string{"sign"}},
		"長すぎる待ち時間": {Command: []string{"/usr/local/bin/sign"}, Timeout: Duration(6 * time.Minute)},
		"負の待ち時間":   {Command: []string{"/usr/local/bin/sign"}, Timeout: Duration(-time.Second)},
	} {
		c := baseCA()
		c.IntermediateSigner = s
		if err := c.Complete(); err == nil || !strings.Contains(err.Error(), "intermediate_signer") {
			t.Errorf("%s: 通った: %v", name, err)
		}
	}
}
