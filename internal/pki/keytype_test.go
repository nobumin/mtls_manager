package pki

import (
	"crypto/tls"
	"testing"
)

// KeyTypeOf は KeyTypes と同じ表記を返す（生成した鍵の種類がそのまま戻る）。
func TestKeyTypeOf(t *testing.T) {
	for _, kt := range KeyTypes {
		k, err := GenerateKey(kt)
		if err != nil {
			t.Fatal(err)
		}
		if got := KeyTypeOf(k.Public()); got != kt {
			t.Errorf("%s の鍵を %q と判定した", kt, got)
		}
	}
	if got := KeyTypeOf("not a key"); got != "unknown" {
		t.Errorf("扱えない鍵を %q と判定した", got)
	}
}

func TestIsHybridKeyExchange(t *testing.T) {
	for id, want := range map[tls.CurveID]bool{
		tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true, tls.MLKEM1024: false,
		tls.X25519: false, tls.CurveP256: false, 0: false,
	} {
		if got := IsHybridKeyExchange(id); got != want {
			t.Errorf("%v: %v、%v のはず", id, got, want)
		}
	}
}

func TestIsPostQuantumKeyExchange(t *testing.T) {
	for id, want := range map[tls.CurveID]bool{
		tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true, tls.MLKEM1024: true,
		tls.X25519: false, tls.CurveP256: false, tls.CurveP384: false, 0: false,
	} {
		if got := IsPostQuantumKeyExchange(id); got != want {
			t.Errorf("%v: %v、%v のはず", id, got, want)
		}
	}
}
