package federation_test

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/federation"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// 受け付ける連携先のルート CA の鍵の種類（partner_root_keys）を狭めると、それ以外の連携先はトラストバンドルに入らない。
func TestBuilderRootKeys(t *testing.T) {
	a := testca.NewIssuer(t, domainA)
	b := testca.NewIssuer(t, domainB) // ルート CA は ecdsa-p256
	path := filepath.Join(t.TempDir(), "federation.json")
	approve(t, path, "b-corp", b.Root, []string{domainB}, []string{domainA})
	store, err := federation.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	opts := federation.VerifyOptions{OwnRoots: []*x509.Certificate{a.Root}, OwnScope: []string{domainA}, SignerConstraints: a.Cert.PermittedDNSDomains, Now: now}
	for _, tc := range []struct {
		keys []string
		want int
	}{{nil, 1}, {[]string{pki.KeyECDSAP256, pki.KeyECDSAP384}, 1}, {[]string{pki.KeyECDSAP384}, 0}} {
		builder, err := federation.NewBuilder(store, a.Cert, a.Key, []*x509.Certificate{a.Root}, 0, tc.keys, nil)
		if err != nil {
			t.Fatal(err)
		}
		compact, _, err := builder.Current(now)
		if err != nil {
			t.Fatal(err)
		}
		v, err := federation.Verify(compact, opts)
		if err != nil || len(v.Partners) != tc.want {
			t.Errorf("%v: 連携先 %d 件（%d 件のはず） %v", tc.keys, len(v.Partners), tc.want, err)
		}
	}
}

// 次のルート（予告）の鍵の種類が受け付けないものなら、予告を取り込まない。
func TestImportAnnouncementRootKeys(t *testing.T) {
	own := ownRoots(t)
	oldB, oldKey := testca.NewIssuerWithRootKey(t, domainB)
	newB, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, pki.KeyECDSAP384, domainB)
	now := time.Now()
	a, err := federation.NewAnnouncement(oldB.Root, newB.Root, []string{domainB}, now.Add(7*24*time.Hour), 90*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := federation.SignAnnouncement(a, oldB.Root, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	f := activePartner(t, oldB.Root)
	if err := f.ImportAnnouncement("b-corp", compact, own, []string{pki.KeyECDSAP256}, federation.ByCLI("carol"), now); err == nil || !strings.Contains(err.Error(), "partner_root_keys") {
		t.Fatalf("受け付けない鍵の種類の次のルートを取り込んだ、または別のエラー: %v", err)
	}
	if err := f.ImportAnnouncement("b-corp", compact, own, []string{pki.KeyECDSAP256, pki.KeyECDSAP384}, federation.ByCLI("carol"), now); err != nil {
		t.Fatalf("P-384 への入れ替えの予告を取り込めない: %v", err)
	}
}

func TestCheckRootKey(t *testing.T) {
	b := testca.NewIssuer(t, domainB)
	if err := federation.CheckRootKey(b.Root, nil); err != nil {
		t.Error(err)
	}
	if err := federation.CheckRootKey(b.Root, []string{pki.KeyECDSAP384}); err == nil || !strings.Contains(err.Error(), pki.KeyECDSAP256) {
		t.Errorf("狭めた鍵の種類を受け付けた、またはエラーに鍵の種類が無い: %v", err)
	}
}

// 狭めた後は、範囲外の今のルートが署名した予告を取り込まない（その方式の署名を根拠に新しいルートを信頼しない）。
// 狭める前に取り込んだ予告の承認も同じ。
func TestRotationRejectsOutOfRangeCurrentRoot(t *testing.T) {
	own := ownRoots(t)
	oldB, oldKey := testca.NewIssuerWithRootKey(t, domainB) // P-256
	newB, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, pki.KeyECDSAP384, domainB)
	now := time.Now()
	a, err := federation.NewAnnouncement(oldB.Root, newB.Root, []string{domainB}, now.Add(7*24*time.Hour), 90*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := federation.SignAnnouncement(a, oldB.Root, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	p384 := []string{pki.KeyECDSAP384}
	f := activePartner(t, oldB.Root)
	if err := f.ImportAnnouncement("b-corp", compact, own, p384, federation.ByCLI("carol"), now); err == nil || !strings.Contains(err.Error(), "partner_root_keys") {
		t.Fatalf("範囲外の今のルートが署名した予告を取り込んだ、または別のエラー: %v", err)
	}
	// 狭める前に取り込んだ予告は、狭めた後に承認できない。
	if err := f.ImportAnnouncement("b-corp", compact, own, nil, federation.ByCLI("carol"), now); err != nil {
		t.Fatal(err)
	}
	if err := f.ApproveNext("b-corp", p384, federation.ByCLI("carol"), now); err == nil || !strings.Contains(err.Error(), "partner_root_keys") {
		t.Fatalf("範囲外の今のルートが保証する次のルートを承認できた: %v", err)
	}
}

// 範囲外の次のルートは承認できず、古いルートを外して次のルートにすることもできない。
// 承認済みのものは、バンドルから次のルートだけを外す（範囲内の今のルートで続ける）。
func TestRotationRejectsOutOfRangeNextRoot(t *testing.T) {
	own := ownRoots(t)
	a := testca.NewIssuer(t, domainA)
	oldB, oldKey := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, pki.KeyECDSAP384, domainB)
	newB := testca.NewIssuer(t, domainB) // P-256
	now := time.Now()
	ann, err := federation.NewAnnouncement(oldB.Root, newB.Root, []string{domainB}, now.Add(7*24*time.Hour), 90*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := federation.SignAnnouncement(ann, oldB.Root, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	p384 := []string{pki.KeyECDSAP384}
	f := activePartner(t, oldB.Root)
	if err := f.ImportAnnouncement("b-corp", compact, own, nil, federation.ByCLI("carol"), now); err != nil {
		t.Fatal(err)
	}
	if err := f.ApproveNext("b-corp", p384, federation.ByCLI("carol"), now); err == nil || !strings.Contains(err.Error(), "cancel-next") {
		t.Fatalf("範囲外の次のルートを承認できた、または案内が無い: %v", err)
	}
	if err := f.ApproveNext("b-corp", nil, federation.ByCLI("carol"), now); err != nil {
		t.Fatal(err)
	}
	if err := f.RetireRoot("b-corp", p384, federation.ByCLI("carol"), now); err == nil || !strings.Contains(err.Error(), "cancel-next") {
		t.Fatalf("範囲外の次のルートを今のルートにできた: %v", err)
	}

	path := filepath.Join(t.TempDir(), "federation.json")
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	store, err := federation.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	builder, err := federation.NewBuilder(store, a.Cert, a.Key, []*x509.Certificate{a.Root}, 0, p384, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := builder.Current(now)
	if err != nil {
		t.Fatal(err)
	}
	v, err := federation.Verify(c, federation.VerifyOptions{OwnRoots: []*x509.Certificate{a.Root}, OwnScope: []string{domainA}, SignerConstraints: a.Cert.PermittedDNSDomains, Now: now})
	if err != nil || len(v.Partners) != 1 || len(v.Partners[0].Roots) != 1 || !v.Partners[0].Roots[0].Equal(oldB.Root) {
		t.Fatalf("今のルートだけで残るはず: %+v %v", v, err)
	}
}
