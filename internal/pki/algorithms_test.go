package pki

import (
	"slices"
	"strings"
	"testing"
)

func TestCheckAllowedKey(t *testing.T) {
	p256, _ := GenerateKey(KeyECDSAP256)
	p384, _ := GenerateKey(KeyECDSAP384)
	if err := CheckAllowedKey(p256.Public(), nil, "algorithms.cert_keys"); err != nil {
		t.Errorf("狭めていないのに拒否した: %v", err)
	}
	if err := CheckAllowedKey(p384.Public(), []string{KeyECDSAP384}, "algorithms.cert_keys"); err != nil {
		t.Errorf("許した種類を拒否した: %v", err)
	}
	if err := CheckAllowedKey(p256.Public(), []string{KeyECDSAP384}, "algorithms.cert_keys"); err == nil || !strings.Contains(err.Error(), KeyECDSAP256) {
		t.Errorf("許していない種類を受け入れた: %v", err)
	}
}

func TestAccountAlgorithmOf(t *testing.T) {
	for kt, want := range map[string]string{KeyECDSAP256: AccountES256, KeyECDSAP384: AccountES384, KeyRSA2048: AccountRS256, KeyEd25519: AccountEdDSA, KeyMLDSA44: AccountMLDSA44, KeyMLDSA65: AccountMLDSA65, KeyMLDSA87: AccountMLDSA87} {
		k, err := GenerateKey(kt)
		if err != nil {
			t.Fatal(err)
		}
		if got := AccountAlgorithmOf(k.Public()); got != want {
			t.Errorf("%s: %q（%q のはず）", kt, got, want)
		}
	}
	// mtls-agent が作れるアカウント鍵は、どれも CA が既定で受け付ける方式になる。
	for _, kt := range AccountKeyTypes {
		k, _ := GenerateKey(kt)
		if alg := AccountAlgorithmOf(k.Public()); alg == "" || !slices.Contains(AccountAlgorithms, alg) {
			t.Errorf("%s の方式 %q を CA が受け付けない", kt, alg)
		}
	}
}

func TestValidateSubset(t *testing.T) {
	all := []string{"a", "b", "c"}
	if err := ValidateSubset("x", nil, all); err != nil {
		t.Error(err)
	}
	if err := ValidateSubset("x", []string{"c", "a"}, all); err != nil {
		t.Error(err)
	}
	if err := ValidateSubset("x", []string{"d"}, all); err == nil {
		t.Error("一覧に無い値（広げる指定）を受け入れた")
	}
	if err := ValidateSubset("x", []string{"a", "a"}, all); err == nil {
		t.Error("重複を受け入れた")
	}
}
