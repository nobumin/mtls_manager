package acmeserver

import (
	"crypto"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/nobumin/mtls_manager/internal/eab"
	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/store"
)

// accountAlgs は、アカウント鍵の署名に使える方式（pki.AccountAlgorithms のうち、設定 algorithms.account_algorithms で狭めたもの）。
// HMAC と "none" は受け付けない。
func accountAlgs(allowed []string) []jose.SignatureAlgorithm {
	if len(allowed) == 0 {
		allowed = pki.AccountAlgorithms
	}
	out := make([]jose.SignatureAlgorithm, len(allowed))
	for i, a := range allowed {
		out[i] = jose.SignatureAlgorithm(a)
	}
	return out
}

// EAB の内側の JWS に使える方式。
var eabAlgs = []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512}

const maxBodyBytes = 64 << 10

// request は検証済みの ACME リクエスト。
type request struct {
	payload   []byte
	postAsGet bool
	jwk       *jose.JSONWebKey // newAccount のとき
	account   *store.Account   // kid のとき
}

// verify はリクエストの JWS を検証する（RFC 8555 §6.2〜6.5）。
// wantJWK が true なら jwk ヘッダ（newAccount）、false なら kid ヘッダ（既存アカウント）を要求する。
func (s *Server) verify(r *http.Request, wantJWK bool) (*request, *problem) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/jose+json" {
		return nil, newProblem(http.StatusUnsupportedMediaType, "malformed", "%s", i18n.T("Content-Type は application/jose+json", "Content-Type must be application/jose+json"))
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBodyBytes))
	if err != nil {
		return nil, malformed(i18n.T("リクエストを読めない: %v", "cannot read the request: %v"), err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		return nil, malformed("%s", i18n.T("JWS は Flattened JSON 形式にする", "the JWS must use the Flattened JSON serialization"))
	}
	obj, err := jose.ParseSignedJSON(string(body), s.accountAlgs)
	if err != nil {
		return nil, newProblem(http.StatusBadRequest, "badSignatureAlgorithm", i18n.T("JWS を解釈できない: %v", "cannot parse the JWS: %v"), err)
	}
	if len(obj.Signatures) != 1 {
		return nil, malformed("%s", i18n.T("署名は 1 つだけにする", "exactly one signature is required"))
	}
	sig := obj.Signatures[0]
	if !emptyHeader(sig.Unprotected) {
		return nil, malformed("%s", i18n.T("保護されていないヘッダは使えない", "unprotected headers are not allowed"))
	}
	h := sig.Protected

	if h.Nonce == "" || !s.nonces.consume(h.Nonce) {
		return nil, newProblem(http.StatusBadRequest, "badNonce", "%s", i18n.T("nonce が無効", "invalid nonce"))
	}
	if u, _ := h.ExtraHeaders["url"].(string); u != s.url(r.URL.Path) {
		return nil, unauthorized("%s", i18n.T("url ヘッダがリクエスト先と一致しない", "the url header does not match the request URL"))
	}

	req := &request{}
	var key *jose.JSONWebKey
	switch {
	case h.JSONWebKey != nil && h.KeyID != "":
		return nil, malformed("%s", i18n.T("jwk と kid は同時に使えない", "jwk and kid cannot be used together"))
	case wantJWK:
		if h.JSONWebKey == nil {
			return nil, malformed("%s", i18n.T("このリクエストには jwk ヘッダが必要", "this request requires a jwk header"))
		}
		if err := checkAccountKey(h.JSONWebKey); err != nil {
			return nil, newProblem(http.StatusBadRequest, "badPublicKey", "%v", err)
		}
		key, req.jwk = h.JSONWebKey, h.JSONWebKey
	default:
		if h.KeyID == "" {
			return nil, malformed("%s", i18n.T("このリクエストには kid ヘッダが必要", "this request requires a kid header"))
		}
		id, ok := strings.CutPrefix(h.KeyID, s.url(pathAccount))
		if !ok || id == "" || strings.Contains(id, "/") {
			return nil, newProblem(http.StatusBadRequest, "accountDoesNotExist", "%s", i18n.T("kid が不正", "invalid kid"))
		}
		acct, err := s.db.Account(id)
		if errors.Is(err, store.ErrNotFound) {
			return nil, newProblem(http.StatusBadRequest, "accountDoesNotExist", "%s", i18n.T("アカウントが存在しない", "account does not exist"))
		}
		if err != nil {
			return nil, serverInternal("%s", i18n.T("アカウントを読めない", "cannot read the account"))
		}
		if acct.Status != store.StatusValid {
			return nil, unauthorized("%s", i18n.T("アカウントが無効", "the account is not valid"))
		}
		key = &jose.JSONWebKey{}
		if err := key.UnmarshalJSON(acct.JWK); err != nil {
			return nil, serverInternal("%s", i18n.T("アカウント鍵を読めない", "cannot read the account key"))
		}
		req.account = acct
	}

	payload, err := obj.Verify(key)
	if err != nil {
		return nil, malformed("%s", i18n.T("署名の検証に失敗した", "signature verification failed"))
	}
	req.payload = payload
	req.postAsGet = len(payload) == 0
	return req, nil
}

func emptyHeader(h jose.Header) bool {
	return h.KeyID == "" && h.JSONWebKey == nil && h.Algorithm == "" && h.Nonce == "" && len(h.ExtraHeaders) == 0
}

func checkAccountKey(k *jose.JSONWebKey) error {
	if !k.Valid() || !k.IsPublic() {
		return errors.New(i18n.T("jwk は有効な公開鍵にする", "jwk must be a valid public key"))
	}
	if rk, ok := k.Key.(*rsa.PublicKey); ok && rk.N.BitLen() < 2048 {
		return errors.New(i18n.T("RSA のアカウント鍵は 2048 bit 以上", "RSA account keys must be at least 2048 bits"))
	}
	return nil
}

func thumbprint(k *jose.JSONWebKey) (string, error) {
	tp, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// verifyEAB は newAccount の externalAccountBinding（RFC 8555 §7.3.4）を検証し、使われた EAB 鍵を返す。
func (s *Server) verifyEAB(raw json.RawMessage, accountKey *jose.JSONWebKey) (eab.Key, *problem) {
	if len(raw) == 0 || string(raw) == "null" {
		return eab.Key{}, newProblem(http.StatusUnauthorized, "externalAccountRequired", "%s", i18n.T("この CA は External Account Binding が必須", "this CA requires External Account Binding"))
	}
	obj, err := jose.ParseSignedJSON(string(raw), eabAlgs)
	if err != nil {
		return eab.Key{}, malformed(i18n.T("externalAccountBinding を解釈できない: %v", "cannot parse externalAccountBinding: %v"), err)
	}
	if len(obj.Signatures) != 1 || !emptyHeader(obj.Signatures[0].Unprotected) {
		return eab.Key{}, malformed("%s", i18n.T("externalAccountBinding の形式が不正", "malformed externalAccountBinding"))
	}
	h := obj.Signatures[0].Protected
	if h.Nonce != "" {
		return eab.Key{}, malformed("%s", i18n.T("externalAccountBinding に nonce は含めない", "externalAccountBinding must not contain a nonce"))
	}
	if u, _ := h.ExtraHeaders["url"].(string); u != s.url(pathNewAccount) {
		return eab.Key{}, unauthorized("%s", i18n.T("externalAccountBinding の url が不正", "invalid url in externalAccountBinding"))
	}
	k, ok, err := s.eab.Lookup(h.KeyID)
	if err != nil {
		s.log.Error(i18n.T("EAB 鍵ファイルを読めない", "cannot read the EAB key file"), "err", err)
		return eab.Key{}, serverInternal("%s", i18n.T("EAB 鍵を確認できない", "cannot check the EAB key"))
	}
	if !ok {
		return eab.Key{}, unauthorized("%s", i18n.T("EAB 鍵が無効", "invalid EAB key"))
	}
	hmacKey, err := k.HMACKey()
	if err != nil {
		return eab.Key{}, serverInternal("%s", i18n.T("EAB 鍵を確認できない", "cannot check the EAB key"))
	}
	payload, err := obj.Verify(hmacKey)
	if err != nil {
		return eab.Key{}, unauthorized("%s", i18n.T("EAB の署名の検証に失敗した", "EAB signature verification failed"))
	}
	var bound jose.JSONWebKey
	if err := bound.UnmarshalJSON(payload); err != nil {
		return eab.Key{}, malformed("%s", i18n.T("EAB の内容が JWK ではない", "the EAB payload is not a JWK"))
	}
	got, err1 := thumbprint(&bound)
	want, err2 := thumbprint(accountKey)
	if err1 != nil || err2 != nil || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return eab.Key{}, unauthorized("%s", i18n.T("EAB がアカウント鍵と一致しない", "the EAB does not match the account key"))
	}
	return k, nil
}
