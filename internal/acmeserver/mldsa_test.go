package acmeserver_test

import (
	"crypto"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// joseClient は go-jose で JWS を作る最小の ACME クライアント（mtls-agent の x/crypto/acme は ML-DSA に対応していないため、
// ML-DSA のアカウント鍵を使う別のクライアントを模す）。
type joseClient struct {
	t   *testing.T
	ca  *testca.CA
	hc  *http.Client
	key crypto.Signer
	alg jose.SignatureAlgorithm
	kid string
}

func (c *joseClient) nonce() string {
	c.t.Helper()
	res, err := c.hc.Head(c.ca.URL + "/acme/new-nonce")
	if err != nil {
		c.t.Fatal(err)
	}
	res.Body.Close()
	return res.Header.Get("Replay-Nonce")
}

// post は JWS（Flattened JSON）で POST する。kid が空なら jwk ヘッダを付ける（newAccount）。
func (c *joseClient) post(url string, payload []byte) (*http.Response, []byte) {
	c.t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("url", url).WithHeader(jose.HeaderKey("nonce"), c.nonce())
	if c.kid == "" {
		opts.EmbedJWK = true
	} else {
		opts = opts.WithHeader("kid", c.kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: c.alg, Key: c.key}, opts)
	if err != nil {
		c.t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		c.t.Fatal(err)
	}
	res, err := c.hc.Post(url, "application/jose+json", strings.NewReader(jws.FullSerialize()))
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, body
}

// register は EAB 付きで newAccount を送る。
func (c *joseClient) register(kid string, hmacKey []byte) (*http.Response, []byte) {
	c.t.Helper()
	url := c.ca.URL + "/acme/new-account"
	jwk, err := (&jose.JSONWebKey{Key: c.key.Public()}).MarshalJSON()
	if err != nil {
		c.t.Fatal(err)
	}
	eabSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: hmacKey}, (&jose.SignerOptions{}).WithHeader("kid", kid).WithHeader("url", url))
	if err != nil {
		c.t.Fatal(err)
	}
	eab, err := eabSigner.Sign(jwk)
	if err != nil {
		c.t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"termsOfServiceAgreed": true, "externalAccountBinding": json.RawMessage(eab.FullSerialize())})
	return c.post(url, payload)
}

// ML-DSA のアカウント鍵で登録し、kid で要求できる。
func TestRegisterWithMLDSAAccountKey(t *testing.T) {
	for _, tc := range []struct {
		keyType string
		alg     jose.SignatureAlgorithm
	}{{pki.KeyMLDSA44, jose.MLDSA44}, {pki.KeyMLDSA65, jose.MLDSA65}, {pki.KeyMLDSA87, jose.MLDSA87}} {
		t.Run(tc.keyType, func(t *testing.T) {
			ca := testca.Start(t, nil)
			kid, hmacKey, _ := ca.AddEAB(t, web1)
			key, err := pki.GenerateKey(tc.keyType)
			if err != nil {
				t.Fatal(err)
			}
			if got := pki.AccountAlgorithmOf(key.Public()); got != string(tc.alg) {
				t.Fatalf("AccountAlgorithmOf = %q", got)
			}
			c := &joseClient{t: t, ca: ca, hc: ca.HTTPClient(), key: key, alg: tc.alg}
			res, body := c.register(kid, hmacKey)
			if res.StatusCode != http.StatusCreated {
				t.Fatalf("newAccount: %d %s", res.StatusCode, body)
			}
			c.kid = res.Header.Get("Location")
			res, body = c.post(c.kid, []byte(`{}`))
			if res.StatusCode != http.StatusOK {
				t.Fatalf("kid での要求: %d %s", res.StatusCode, body)
			}
		})
	}
}

// algorithms.account_algorithms で外した ML-DSA は受け付けない。
func TestMLDSAAccountKeyRejected(t *testing.T) {
	ca := testca.Start(t, func(c *config.CA) { c.Algorithms.AccountAlgorithms = []string{pki.AccountES256} })
	kid, hmacKey, _ := ca.AddEAB(t, web1)
	key, err := pki.GenerateKey(pki.KeyMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	c := &joseClient{t: t, ca: ca, hc: ca.HTTPClient(), key: key, alg: jose.MLDSA65}
	if res, body := c.register(kid, hmacKey); res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "badSignatureAlgorithm") {
		t.Errorf("狭めた CA への登録: %d %s", res.StatusCode, body)
	}
}
