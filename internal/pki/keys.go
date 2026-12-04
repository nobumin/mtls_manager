// Package pki は鍵・証明書の生成、署名、読み書きを行う。
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/nobumin/mtls_manager/internal/i18n"
)

// 鍵の種類。設定ファイル・CLI のフラグで使う。
const (
	KeyECDSAP256 = "ecdsa-p256"
	KeyECDSAP384 = "ecdsa-p384"
	KeyRSA2048   = "rsa-2048"
	KeyRSA3072   = "rsa-3072"
	KeyRSA4096   = "rsa-4096"
	KeyEd25519   = "ed25519"
	// ML-DSA（FIPS 204）は耐量子の署名。数字が大きいほど強く、署名と公開鍵が大きい（ML-DSA-65 で証明書 1 枚が約 7 KB）。
	// CNSA 2.0 は ML-DSA-87 を求める。
	KeyMLDSA44 = "ml-dsa-44"
	KeyMLDSA65 = "ml-dsa-65"
	KeyMLDSA87 = "ml-dsa-87"
)

// KeyTypes は指定可能な鍵の種類の一覧。
var KeyTypes = []string{KeyECDSAP256, KeyECDSAP384, KeyRSA2048, KeyRSA3072, KeyRSA4096, KeyEd25519, KeyMLDSA44, KeyMLDSA65, KeyMLDSA87}

// mldsaParams は ML-DSA の鍵の種類とパラメータの対応。
var mldsaParams = map[string]mldsa.Parameters{KeyMLDSA44: mldsa.MLDSA44(), KeyMLDSA65: mldsa.MLDSA65(), KeyMLDSA87: mldsa.MLDSA87()}

// GenerateKey は指定の種類の鍵を生成する。
func GenerateKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case KeyECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case KeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case KeyEd25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case KeyMLDSA44, KeyMLDSA65, KeyMLDSA87:
		return mldsa.GenerateKey(mldsaParams[keyType])
	default:
		return nil, fmt.Errorf(i18n.T("未対応の鍵の種類 %q（%v のいずれか）", "unsupported key type %q (one of %v)"), keyType, KeyTypes)
	}
}

// KeyTypeOf は公開鍵の種類を、KeyTypes と同じ表記（"ecdsa-p256" など）で返す。
// KeyTypes に無い強度の RSA は "rsa-<bit 数>"、扱えない鍵は "unknown" を返す（表示・記録用）。
func KeyTypeOf(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return KeyECDSAP256
		case elliptic.P384():
			return KeyECDSAP384
		case elliptic.P521():
			return "ecdsa-p521"
		}
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", k.N.BitLen())
	case ed25519.PublicKey:
		return KeyEd25519
	case *mldsa.PublicKey:
		for t, p := range mldsaParams {
			if k.Parameters() == p {
				return t
			}
		}
	}
	return "unknown"
}

// IsHybridKeyExchange は、TLS の鍵交換が耐量子のハイブリッド方式（従来の方式と ML-KEM の組み合わせ）かを返す。
// ML-KEM 単体（tls.MLKEM1024）は、ハイブリッドではないので false。
// 通信を保存しておき後で解読する攻撃に備えられているかの判断に使う（表示・記録用）。
func IsHybridKeyExchange(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

// IsPostQuantumKeyExchange は、TLS の鍵交換が耐量子の方式（ハイブリッド方式と ML-KEM 単体）かを返す。
// 通信を保存しておき後で解読する攻撃に備えられているかの棚卸しに使う（表示・記録用）。
func IsPostQuantumKeyExchange(id tls.CurveID) bool {
	return IsHybridKeyExchange(id) || id == tls.MLKEM1024
}

// CheckPublicKey は証明書に載せてよい公開鍵か（種類と強度）を確かめる。
func CheckPublicKey(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384():
			return nil
		}
		return errors.New(i18n.T("ECDSA は P-256 / P-384 のみ", "ECDSA supports only P-256 / P-384"))
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 || n > 8192 {
			return fmt.Errorf(i18n.T("RSA は 2048〜8192 bit（%d bit）", "RSA must be 2048 to 8192 bits (%d bits)"), n)
		}
		return nil
	case ed25519.PublicKey:
		return nil
	case *mldsa.PublicKey:
		return nil
	default:
		return fmt.Errorf(i18n.T("未対応の鍵 %T", "unsupported key %T"), pub)
	}
}

// MarshalPrivateKeyPEM は PKCS#8 の PEM にする。
func MarshalPrivateKeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM は PKCS#8 / SEC1 (EC) / PKCS#1 (RSA) の PEM を読む。
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New(i18n.T("秘密鍵の PEM ブロックが見つからない", "no private key PEM block found"))
		}
		var (
			k   any
			err error
		)
		switch block.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New(i18n.T("暗号化された秘密鍵は未対応（復号してから指定する）", "encrypted private keys are not supported (decrypt the key first)"))
		default:
			continue
		}
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf(i18n.T("署名に使えない鍵 %T", "key %T cannot be used for signing"), k)
		}
		return s, nil
	}
}

// LoadPrivateKey は権限を確かめてから秘密鍵ファイルを読む。
func LoadPrivateKey(path string) (crypto.Signer, error) {
	data, err := ReadPrivateFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// SavePrivateKey は秘密鍵を 0600 で新規作成する（既存ファイルは上書きしない）。
func SavePrivateKey(path string, key crypto.Signer) error {
	data, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	return WriteNewFile(path, data, 0o600)
}

// PublicKeyEqual は 2 つの公開鍵が同じかを返す。
func PublicKeyEqual(a, b crypto.PublicKey) bool {
	ea, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && ea.Equal(b)
}
