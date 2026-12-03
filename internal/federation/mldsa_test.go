package federation_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/federation"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// jwsAlg はコンパクト形式の JWS の alg を返す。
func jwsAlg(t *testing.T, compact string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.SplitN(compact, ".", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct{ Alg string }
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	return h.Alg
}

// ML-DSA の中間 CA で署名したトラストバンドルを作り、検証できる。
func TestBundleSignedWithMLDSA(t *testing.T) {
	for _, tc := range []struct{ root, inter, alg string }{
		{pki.KeyMLDSA87, pki.KeyMLDSA44, "ML-DSA-44"},
		{pki.KeyMLDSA87, pki.KeyMLDSA65, "ML-DSA-65"},
		{pki.KeyMLDSA87, pki.KeyMLDSA87, "ML-DSA-87"},
		{pki.KeyECDSAP384, pki.KeyMLDSA65, "ML-DSA-65"}, // ルートは従来の方式のまま、中間 CA だけ移した途中の状態
	} {
		t.Run(tc.root+"/"+tc.inter, func(t *testing.T) {
			a, _ := testca.NewIssuerWithKeyTypes(t, tc.root, tc.inter, domainA)
			b := testca.NewIssuer(t, domainB)
			v := buildAndVerify(t, activePartner(t, b.Root), a)
			if !v.Partners[0].Root.Equal(b.Root) {
				t.Error("連携先のルートが違う")
			}
			sig, err := federation.Sign(&federation.Bundle{}, a.Cert, a.Key)
			if err != nil {
				t.Fatal(err)
			}
			if got := jwsAlg(t, sig); got != tc.alg {
				t.Errorf("alg = %q", got)
			}
		})
	}
}

// ML-DSA のルート CA でも、入れ替えの予告に署名し、取り込める（従来の方式 → ML-DSA、ML-DSA → ML-DSA）。
func TestRootRotationWithMLDSA(t *testing.T) {
	for _, tc := range []struct{ oldRoot, newRoot string }{
		{pki.KeyECDSAP256, pki.KeyMLDSA87},
		{pki.KeyMLDSA87, pki.KeyMLDSA87},
	} {
		t.Run(tc.oldRoot+"->"+tc.newRoot, func(t *testing.T) {
			own := ownRoots(t)
			oldB, oldKey := testca.NewIssuerWithKeyTypes(t, tc.oldRoot, pki.KeyECDSAP256, domainB)
			newB, _ := testca.NewIssuerWithKeyTypes(t, tc.newRoot, pki.KeyECDSAP256, domainB)
			f := activePartner(t, oldB.Root)
			now := time.Now()
			a, err := federation.NewAnnouncement(oldB.Root, newB.Root, []string{domainB}, now.Add(7*24*time.Hour), 90*24*time.Hour, now)
			if err != nil {
				t.Fatal(err)
			}
			compact, err := federation.SignAnnouncement(a, oldB.Root, oldKey)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := jwsAlg(t, compact), pki.AccountAlgorithmOf(oldKey.Public()); tc.oldRoot == pki.KeyMLDSA87 && got != want {
				t.Errorf("alg = %q, want %q", got, want)
			}
			if err := f.ImportAnnouncement("b-corp", compact, own, nil, federation.ByCLI("carol"), now); err != nil {
				t.Fatal(err)
			}
			if err := f.ApproveNext("b-corp", nil, federation.ByCLI("carol"), now); err != nil {
				t.Fatal(err)
			}
			a1, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyMLDSA87, pki.KeyMLDSA65, domainA)
			if v := buildAndVerify(t, f, a1); len(v.Partners[0].Roots) != 2 {
				t.Fatalf("新旧の両方のルートがバンドルに入っていない: %d", len(v.Partners[0].Roots))
			}
		})
	}
}

// ML-DSA のルート CA が署名した予告でも、別のルートの鍵による署名は受け付けない。
func TestMLDSAAnnouncementWrongKey(t *testing.T) {
	own := ownRoots(t)
	oldB, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyMLDSA65, pki.KeyECDSAP256, domainB)
	other, otherKey := testca.NewIssuerWithKeyTypes(t, pki.KeyMLDSA65, pki.KeyECDSAP256, domainB)
	newB, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyMLDSA65, pki.KeyECDSAP256, domainB)
	f := activePartner(t, oldB.Root)
	now := time.Now()
	// other のルートで署名し、古いルートの指紋だけを oldB にした予告（署名者が古いルートでない）。
	a, err := federation.NewAnnouncement(oldB.Root, newB.Root, []string{domainB}, now.Add(7*24*time.Hour), 90*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := federation.SignAnnouncement(a, other.Root, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ImportAnnouncement("b-corp", compact, own, nil, federation.ByCLI("carol"), now); err == nil {
		t.Fatal("別のルートの鍵で署名した予告を取り込めた")
	}
}
