package config

import (
	"strings"
	"testing"

	"github.com/nobumin/mtls_manager/internal/pki"
)

// algorithms: 空なら狭めない。値は既定の一覧の部分集合だけ（広げる指定・重複はエラー）。
func TestAlgorithmsSetting(t *testing.T) {
	ca := func(a CAAlgorithms) *CA {
		return &CA{
			ExternalURL: "https://ca.example.com:8443", DataDir: "d", RootCert: "r", IntermediateCert: "i", IntermediateKey: "k", EABFile: "e",
			Policy: CAPolicy{AllowedDomains: []string{"example.com"}}, Algorithms: a,
		}
	}
	for _, a := range []CAAlgorithms{
		{},
		{CertKeys: []string{pki.KeyECDSAP384, pki.KeyMLDSA87}, AccountAlgorithms: []string{pki.AccountES384}},
		{CertKeys: pki.KeyTypes, AccountAlgorithms: pki.AccountAlgorithms},
		{PartnerRootKeys: []string{pki.KeyECDSAP384}},
	} {
		if err := ca(a).Complete(); err != nil {
			t.Errorf("%+v: %v", a, err)
		}
	}
	for _, tc := range []struct {
		a    CAAlgorithms
		want string
	}{
		{CAAlgorithms{CertKeys: []string{"ecdsa-p521"}}, "algorithms.cert_keys"},
		{CAAlgorithms{CertKeys: []string{pki.KeyECDSAP384, pki.KeyECDSAP384}}, "algorithms.cert_keys"},
		{CAAlgorithms{AccountAlgorithms: []string{"HS256"}}, "algorithms.account_algorithms"},
		{CAAlgorithms{AccountAlgorithms: []string{"es384"}}, "algorithms.account_algorithms"},
		{CAAlgorithms{PartnerRootKeys: []string{"ed448"}}, "algorithms.partner_root_keys"},
	} {
		if err := ca(tc.a).Complete(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v（%s のエラーのはず）", tc.a, err, tc.want)
		}
	}
}

// account_key_type: 既定は ecdsa-p256。選べるのは pki.AccountKeyTypes だけ。
func TestAccountKeyTypeSetting(t *testing.T) {
	agent := func(k string) *Agent {
		return &Agent{CAURL: "https://ca.example.com:8443/acme/directory", CARoot: "r", AccountKey: "a", Names: []string{"web1.example.com"},
			Output: AgentOutput{Cert: "c", Key: "k"}, AccountKeyType: k}
	}
	a := agent("")
	if err := a.Complete(); err != nil || a.AccountKeyType != pki.KeyECDSAP256 {
		t.Fatalf("既定値: %q %v", a.AccountKeyType, err)
	}
	for _, k := range pki.AccountKeyTypes {
		if err := agent(k).Complete(); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	for _, k := range []string{pki.KeyEd25519, pki.KeyMLDSA87, pki.KeyRSA2048} {
		if err := agent(k).Complete(); err == nil || !strings.Contains(err.Error(), "account_key_type") {
			t.Errorf("%q を受け入れた: %v", k, err)
		}
	}
}
