package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"
	"slices"

	"github.com/nobumin/mtls_manager/internal/i18n"
)

// ACME のアカウント鍵の署名方式（JWS の alg）。CA が受け付けるのはこの 7 つ（HMAC と "none" は受け付けない）。
const (
	AccountES256 = "ES256" // ECDSA P-256
	AccountES384 = "ES384" // ECDSA P-384
	AccountRS256 = "RS256" // RSA
	AccountEdDSA = "EdDSA" // Ed25519
	// ML-DSA（FIPS 204、RFC 9964）。耐量子の署名。mtls-agent は使えない（ACME のクライアント x/crypto/acme が未対応）が、
	// ML-DSA に対応した別の ACME クライアントのために受け付ける。
	AccountMLDSA44 = "ML-DSA-44"
	AccountMLDSA65 = "ML-DSA-65"
	AccountMLDSA87 = "ML-DSA-87"
)

// AccountAlgorithms は CA が受け付けるアカウント鍵の署名方式の一覧（既定。設定 algorithms.account_algorithms で狭められる）。
var AccountAlgorithms = []string{AccountES256, AccountES384, AccountRS256, AccountEdDSA, AccountMLDSA44, AccountMLDSA65, AccountMLDSA87}

// AccountKeyTypes は mtls-agent がアカウント鍵に使える鍵の種類（ACME のクライアントが JWS に対応しているもの）。
var AccountKeyTypes = []string{KeyECDSAP256, KeyECDSAP384}

// AccountAlgorithmOf は公開鍵で署名したときの JWS の alg を返す。アカウント鍵に使えない鍵なら空。
func AccountAlgorithmOf(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return AccountES256
		case elliptic.P384():
			return AccountES384
		}
	case *rsa.PublicKey:
		return AccountRS256
	case ed25519.PublicKey:
		return AccountEdDSA
	case *mldsa.PublicKey:
		switch KeyTypeOf(k) {
		case KeyMLDSA44:
			return AccountMLDSA44
		case KeyMLDSA65:
			return AccountMLDSA65
		case KeyMLDSA87:
			return AccountMLDSA87
		}
	}
	return ""
}

// CheckAllowedKey は、CheckPublicKey に加えて、鍵の種類（KeyTypeOf の表記）が allowed に含まれるかを確かめる。
// allowed が空なら狭めない（CheckPublicKey だけ）。RSA は KeyTypes の長さ（2048 / 3072 / 4096）と一致するものだけが含まれ得る。
// setting は狭めている設定の項目名（エラーの表示用。"algorithms.cert_keys" など）。
func CheckAllowedKey(pub crypto.PublicKey, allowed []string, setting string) error {
	if err := CheckPublicKey(pub); err != nil {
		return err
	}
	if len(allowed) == 0 {
		return nil
	}
	if t := KeyTypeOf(pub); !slices.Contains(allowed, t) {
		return fmt.Errorf(i18n.T("鍵の種類 %s は、この CA の設定（%s: %v）で受け付けていない", "key type %s is not accepted by this CA's configuration (%s: %v)"), t, setting, allowed)
	}
	return nil
}

// ValidateSubset は、list が all の部分集合で、重複が無いかを確かめる（設定で受け付ける方式を狭めるときの検査）。
// 広げる指定（all に無い値）は受け付けない。name は設定の項目名（エラーの表示用）。
func ValidateSubset(name string, list, all []string) error {
	for i, v := range list {
		if !slices.Contains(all, v) {
			return fmt.Errorf(i18n.T("%s: 未対応の %q（%v のいずれか。設定では狭めることだけができる）", "%s: unsupported %q (one of %v; the configuration can only narrow them)"), name, v, all)
		}
		if slices.Contains(list[:i], v) {
			return fmt.Errorf(i18n.T("%s: %q が重複している", "%s: %q is duplicated"), name, v)
		}
	}
	return nil
}
