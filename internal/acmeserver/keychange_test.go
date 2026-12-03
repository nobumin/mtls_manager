package acmeserver_test

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"golang.org/x/crypto/acme"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// innerJWS は keyChange の内側の JWS（新しい鍵で署名し、jwk ヘッダを付ける）を作る。
func innerJWS(t *testing.T, key crypto.Signer, alg jose.SignatureAlgorithm, url string, payload any, useKID string) []byte {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("url", url)
	if useKID != "" {
		opts = opts.WithHeader("kid", useKID)
	} else {
		opts.EmbedJWK = true
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(jws.FullSerialize())
}

// newJoseAccount は EAB で登録した joseClient を返す。
func newJoseAccount(t *testing.T, ca *testca.CA, keyType string, alg jose.SignatureAlgorithm) *joseClient {
	t.Helper()
	kid, hmacKey, _ := ca.AddEAB(t, web1)
	key, err := pki.GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}
	c := &joseClient{t: t, ca: ca, hc: ca.HTTPClient(), key: key, alg: alg}
	res, body := c.register(kid, hmacKey)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("newAccount: %d %s", res.StatusCode, body)
	}
	c.kid = res.Header.Get("Location")
	return c
}

// keyChangePayload は keyChange の内容（account と今の鍵の oldKey）。
func keyChangePayload(t *testing.T, account string, old crypto.PublicKey) map[string]any {
	t.Helper()
	jwk, err := (&jose.JSONWebKey{Key: old}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"account": account, "oldKey": json.RawMessage(jwk)}
}

// x/crypto/acme（mtls-agent の ACME クライアント）の AccountKeyRollover で、同じアカウントのまま鍵を替えられる。
func TestKeyChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, hmacKey, _ := ca.AddEAB(t, web1)
	c := newClient(t, ca)
	register(t, ctx, c, kid, hmacKey)
	before, err := c.GetReg(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	old := c.Key
	newKey, err := pki.GenerateKey(pki.KeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AccountKeyRollover(ctx, newKey); err != nil {
		t.Fatalf("AccountKeyRollover: %v", err)
	}
	after, err := (&acme.Client{Key: newKey, DirectoryURL: ca.DirectoryURL, HTTPClient: ca.HTTPClient()}).GetReg(ctx, "")
	if err != nil || after.URI != before.URI || after.Status != acme.StatusValid {
		t.Fatalf("新しい鍵で同じアカウントを引けない: %+v %v（前: %s）", after, err, before.URI)
	}
	if _, err := (&acme.Client{Key: old, DirectoryURL: ca.DirectoryURL, HTTPClient: ca.HTTPClient()}).GetReg(ctx, ""); !errors.Is(err, acme.ErrNoAccount) {
		t.Fatalf("古い鍵でまだアカウントを引ける: %v", err)
	}
}

// ECDSA のアカウントの鍵を ML-DSA に替えられる（ML-DSA に対応した ACME クライアント向け）。
func TestKeyChangeToMLDSA(t *testing.T) {
	ca := testca.Start(t, nil)
	c := newJoseAccount(t, ca, pki.KeyECDSAP256, jose.ES256)
	newKey, err := pki.GenerateKey(pki.KeyMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	url := ca.URL + "/acme/key-change"
	res, body := c.post(url, innerJWS(t, newKey, jose.MLDSA87, url, keyChangePayload(t, c.kid, c.key.Public()), ""))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("keyChange: %d %s", res.StatusCode, body)
	}
	c.alg = jose.MLDSA87
	c.key = newKey
	if res, body := c.post(c.kid, []byte(`{}`)); res.StatusCode != http.StatusOK {
		t.Fatalf("新しい鍵での要求: %d %s", res.StatusCode, body)
	}
}

// 不正な keyChange は拒否し、アカウントの鍵は変えない。
func TestKeyChangeRejected(t *testing.T) {
	ca := testca.Start(t, func(c *config.CA) {
		c.Algorithms.AccountAlgorithms = []string{pki.AccountES256, pki.AccountMLDSA65}
	})
	url := ca.URL + "/acme/key-change"
	other := newJoseAccount(t, ca, pki.KeyECDSAP256, jose.ES256)
	gen := func(kt string) crypto.Signer {
		k, err := pki.GenerateKey(kt)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for _, tc := range []struct {
		name   string
		inner  func(c *joseClient) []byte
		status int
		typ    string
	}{
		{"新しい鍵の方式が許可されていない", func(c *joseClient) []byte {
			return innerJWS(t, gen(pki.KeyECDSAP384), jose.ES384, url, keyChangePayload(t, c.kid, c.key.Public()), "")
		}, http.StatusBadRequest, "badSignatureAlgorithm"},
		{"oldKey が今の鍵と違う", func(c *joseClient) []byte {
			return innerJWS(t, gen(pki.KeyECDSAP256), jose.ES256, url, keyChangePayload(t, c.kid, gen(pki.KeyECDSAP256).Public()), "")
		}, http.StatusForbidden, "unauthorized"},
		{"account が外側の kid と違う", func(c *joseClient) []byte {
			return innerJWS(t, gen(pki.KeyECDSAP256), jose.ES256, url, keyChangePayload(t, other.kid, c.key.Public()), "")
		}, http.StatusForbidden, "unauthorized"},
		{"内側の url が違う", func(c *joseClient) []byte {
			return innerJWS(t, gen(pki.KeyECDSAP256), jose.ES256, ca.URL+"/acme/new-account", keyChangePayload(t, c.kid, c.key.Public()), "")
		}, http.StatusBadRequest, "malformed"},
		{"内側が kid", func(c *joseClient) []byte {
			return innerJWS(t, gen(pki.KeyECDSAP256), jose.ES256, url, keyChangePayload(t, c.kid, c.key.Public()), c.kid)
		}, http.StatusBadRequest, "malformed"},
		{"新しい鍵が別のアカウントの鍵", func(c *joseClient) []byte {
			return innerJWS(t, other.key, jose.ES256, url, keyChangePayload(t, c.kid, c.key.Public()), "")
		}, http.StatusConflict, "malformed"},
		{"新しい鍵が今の鍵と同じ", func(c *joseClient) []byte {
			return innerJWS(t, c.key, jose.ES256, url, keyChangePayload(t, c.kid, c.key.Public()), "")
		}, http.StatusConflict, "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newJoseAccount(t, ca, pki.KeyECDSAP256, jose.ES256)
			res, body := c.post(url, tc.inner(c))
			if res.StatusCode != tc.status || !strings.Contains(string(body), "urn:ietf:params:acme:error:"+tc.typ) {
				t.Fatalf("keyChange: %d %s", res.StatusCode, body)
			}
			if tc.status == http.StatusConflict && res.Header.Get("Location") == "" {
				t.Error("409 に Location が無い")
			}
			// 鍵は変わっていない（今の鍵で要求できる）。
			if res, body := c.post(c.kid, []byte(`{}`)); res.StatusCode != http.StatusOK {
				t.Fatalf("今の鍵で要求できない: %d %s", res.StatusCode, body)
			}
		})
	}
}
