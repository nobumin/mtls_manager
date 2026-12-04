package pki

import (
	"crypto/tls"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/nobumin/mtls_manager/internal/i18n"
)

// TLS の鍵交換の方針。設定ファイル（key_exchange）と mtls ライブラリ（Config.KeyExchange）で使う。
// 方針と、それぞれが使う方式の定義はここにまとめる（クリプト・アジリティ）。
const (
	// KeyExchangeDefault は Go の既定。耐量子のハイブリッド方式（X25519MLKEM768 など）を優先し、
	// 相手が対応していなければ従来の方式（X25519 など）に落ちる。
	KeyExchangeDefault = "default"
	// KeyExchangeHybrid は耐量子のハイブリッド方式だけを使う（従来の方式に落ちない）。TLS 1.3 だけ。
	KeyExchangeHybrid = "hybrid"
	// KeyExchangeCNSA2 は CNSA 2.0 に合わせ、ML-KEM-1024 を使う方式だけにする（SecP384r1MLKEM1024 と MLKEM1024）。TLS 1.3 だけ。
	KeyExchangeCNSA2 = "cnsa2"
)

// KeyExchangePolicies は設定で選べる鍵交換の方針。
var KeyExchangePolicies = []string{KeyExchangeDefault, KeyExchangeHybrid, KeyExchangeCNSA2}

// KeyExchangeCurves は、方針が使う鍵交換の方式を返す（tls.Config.CurvePreferences に渡す）。
// 既定（空または "default"）は nil（Go の既定に任せる）。未知の方針はエラー。
// 明示した方式は GODEBUG（tlsmlkem=0 など）の影響を受けない（GODEBUG が変えるのは Go の既定の方式だけ）。
func KeyExchangeCurves(policy string) ([]tls.CurveID, error) {
	switch policy {
	case "", KeyExchangeDefault:
		return nil, nil
	case KeyExchangeHybrid:
		return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}, nil
	case KeyExchangeCNSA2:
		return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}, nil
	}
	return nil, fmt.Errorf(i18n.T("key_exchange: 未対応の %q（%v）", "key_exchange: unsupported %q (%v)"), policy, KeyExchangePolicies)
}

// RequiresTLS13 は、方針が TLS 1.3 を要るか（ML-KEM の方式は TLS 1.3 でしか使えない）を返す。
func RequiresTLS13(policy string) bool {
	return policy == KeyExchangeHybrid || policy == KeyExchangeCNSA2
}

// mlkemGODEBUG は、耐量子の鍵交換を Go の既定から外す GODEBUG の設定。
var mlkemGODEBUG = []string{"tlsmlkem", "tlssecpmlkem"}

// MLKEMDisabledByGODEBUG は、耐量子の鍵交換を Go の既定から外している GODEBUG の設定（例: "tlsmlkem=0"）を返す。
// ビルド時の既定（go.mod の godebug の行など）と、実行時の環境変数 GODEBUG の両方を見る（後に書いたものが効く）。
// 既定の方針（KeyExchangeDefault）では、これがあると従来の方式に落ちる。
func MLKEMDisabledByGODEBUG() []string {
	var build string
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "DefaultGODEBUG" {
				build = s.Value
			}
		}
	}
	return mlkemDisabled(build, os.Getenv("GODEBUG"))
}

func mlkemDisabled(settings ...string) []string {
	values := map[string]string{}
	for _, s := range settings {
		for kv := range strings.SplitSeq(s, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if ok && slices.Contains(mlkemGODEBUG, k) {
				values[k] = v
			}
		}
	}
	var out []string
	for _, k := range mlkemGODEBUG {
		if values[k] == "0" {
			out = append(out, k+"=0")
		}
	}
	return out
}

// ApplyKeyExchange は、方針の鍵交換の方式を tls.Config に設定する。TLS 1.3 だけの方針なら、MinVersion も TLS 1.3 に上げる。
// mtls-ca（ACME サーバ・管理画面）と mtls-agent（CA への接続）で使う。
func ApplyKeyExchange(c *tls.Config, policy string) error {
	curves, err := KeyExchangeCurves(policy)
	if err != nil {
		return err
	}
	c.CurvePreferences = curves
	if RequiresTLS13(policy) && c.MinVersion < tls.VersionTLS13 {
		c.MinVersion = tls.VersionTLS13
	}
	return nil
}
