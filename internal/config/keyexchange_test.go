package config

import (
	"strings"
	"testing"

	"github.com/nobumin/mtls_manager/internal/pki"
)

// key_exchange: 既定は "default"。選べるのは pki.KeyExchangePolicies だけ。
func TestKeyExchangeSetting(t *testing.T) {
	ca := func(p string) *CA {
		return &CA{
			ExternalURL: "https://ca.example.com:8443", DataDir: "d", RootCert: "r", IntermediateCert: "i", IntermediateKey: "k", EABFile: "e",
			Policy: CAPolicy{AllowedDomains: []string{"example.com"}}, KeyExchange: p,
		}
	}
	agent := func(p string) *Agent {
		return &Agent{CAURL: "https://ca.example.com:8443/acme/directory", CARoot: "r", AccountKey: "a", Names: []string{"web1.example.com"},
			Output: AgentOutput{Cert: "c", Key: "k"}, KeyExchange: p}
	}
	c := ca("")
	if err := c.Complete(); err != nil || c.KeyExchange != pki.KeyExchangeDefault {
		t.Fatalf("CA の既定値: %q %v", c.KeyExchange, err)
	}
	a := agent("")
	if err := a.Complete(); err != nil || a.KeyExchange != pki.KeyExchangeDefault {
		t.Fatalf("agent の既定値: %q %v", a.KeyExchange, err)
	}
	for _, p := range pki.KeyExchangePolicies {
		if err := ca(p).Complete(); err != nil {
			t.Errorf("CA %q: %v", p, err)
		}
		if err := agent(p).Complete(); err != nil {
			t.Errorf("agent %q: %v", p, err)
		}
	}
	if err := ca("x25519").Complete(); err == nil || !strings.Contains(err.Error(), "key_exchange") {
		t.Errorf("CA の未知の方針: %v", err)
	}
	if err := agent("x25519").Complete(); err == nil || !strings.Contains(err.Error(), "key_exchange") {
		t.Errorf("agent の未知の方針: %v", err)
	}
}
