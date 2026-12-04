package pki

import (
	"crypto/tls"
	"slices"
	"testing"
)

func TestKeyExchangeCurves(t *testing.T) {
	for _, p := range []string{"", KeyExchangeDefault} {
		if c, err := KeyExchangeCurves(p); err != nil || c != nil {
			t.Errorf("%q: %v %v（Go の既定に任せるはず）", p, c, err)
		}
	}
	hybrid, err := KeyExchangeCurves(KeyExchangeHybrid)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range hybrid {
		if !IsHybridKeyExchange(c) {
			t.Errorf("hybrid にハイブリッドではない方式 %v", c)
		}
	}
	cnsa2, err := KeyExchangeCurves(KeyExchangeCNSA2)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cnsa2, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}) {
		t.Errorf("cnsa2: %v", cnsa2)
	}
	if _, err := KeyExchangeCurves("x25519"); err == nil {
		t.Error("未知の方針を受け入れた")
	}
	if RequiresTLS13(KeyExchangeDefault) || !RequiresTLS13(KeyExchangeHybrid) || !RequiresTLS13(KeyExchangeCNSA2) {
		t.Error("RequiresTLS13 の値が違う")
	}
}

func TestMLKEMDisabled(t *testing.T) {
	cases := []struct {
		build, env string
		want       []string
	}{
		{"", "", nil},
		{"", "tlsmlkem=0", []string{"tlsmlkem=0"}},
		{"", "http2client=0, tlssecpmlkem=0", []string{"tlssecpmlkem=0"}},
		{"tlsmlkem=0", "", []string{"tlsmlkem=0"}},
		{"tlsmlkem=0", "tlsmlkem=1", nil},  // 環境変数がビルド時の既定を上書きする
		{"", "tlsmlkem=0,tlsmlkem=1", nil}, // 後に書いたものが効く
		{"", "tlsmlkem=0,tlssecpmlkem=0", []string{"tlsmlkem=0", "tlssecpmlkem=0"}},
	}
	for _, c := range cases {
		if got := mlkemDisabled(c.build, c.env); !slices.Equal(got, c.want) {
			t.Errorf("build=%q env=%q: %v（%v のはず）", c.build, c.env, got, c.want)
		}
	}
}

// ApplyKeyExchange は方式を設定し、TLS 1.3 だけの方針なら MinVersion を上げる（既定の方針では変えない）。
func TestApplyKeyExchange(t *testing.T) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if err := ApplyKeyExchange(c, KeyExchangeDefault); err != nil || c.CurvePreferences != nil || c.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default: %v %x %v", c.CurvePreferences, c.MinVersion, err)
	}
	if err := ApplyKeyExchange(c, KeyExchangeCNSA2); err != nil || len(c.CurvePreferences) != 2 || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("cnsa2: %v %x %v", c.CurvePreferences, c.MinVersion, err)
	}
	if err := ApplyKeyExchange(&tls.Config{}, "x25519"); err == nil {
		t.Fatal("未知の方針を受け入れた")
	}
}
