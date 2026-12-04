package inventory

import (
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/nobumin/mtls_manager/internal/federation"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/store"
	"github.com/nobumin/mtls_manager/internal/testca"
)

func jwk(t *testing.T, keyType string) json.RawMessage {
	t.Helper()
	k, err := pki.GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(jose.JSONWebKey{Key: k.Public()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cert(t *testing.T, iss *pki.Issuer, serial, account, keyType, name string, notAfter time.Time) store.Cert {
	t.Helper()
	k, err := pki.GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := iss.IssueLeaf(k.Public(), []string{name}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return store.Cert{Serial: serial, AccountID: account, Names: []string{name}, NotAfter: notAfter, ChainPEM: pki.EncodeCertsPEM(leaf, iss.Cert)}
}

// 有効なアカウント・証明書だけを数え、狭めた方式の下で影響を受けるものに印を付ける。
func TestBuild(t *testing.T) {
	iss := testca.NewIssuer(t, testca.Domain)
	now := time.Now()
	later := now.Add(time.Hour)
	accounts := []store.Account{
		{ID: "a1", Status: store.StatusValid, JWK: jwk(t, pki.KeyECDSAP256), CreatedAt: now.Add(-2 * time.Hour)},
		{ID: "a2", Status: store.StatusValid, JWK: jwk(t, pki.KeyECDSAP384), CreatedAt: now.Add(-time.Hour)},
		{ID: "a3", Status: store.StatusDeactivated, JWK: jwk(t, pki.KeyECDSAP256)},
	}
	certs := []store.Cert{
		cert(t, iss, "01", "a1", pki.KeyECDSAP256, "web1."+testca.Domain, later),
		cert(t, iss, "02", "a2", pki.KeyECDSAP384, "web2."+testca.Domain, later),
		cert(t, iss, "03", "a1", pki.KeyECDSAP256, "old."+testca.Domain, now.Add(-time.Minute)), // 期限切れ
	}
	revoked := cert(t, iss, "04", "a1", pki.KeyECDSAP256, "rev."+testca.Domain, later)
	revoked.Revoked = true
	pending := cert(t, iss, "05", "a1", pki.KeyECDSAP256, "pend."+testca.Domain, later)
	pending.Pending = true
	certs = append(certs, revoked, pending)

	// 狭めていなければ、影響は無い。
	r := Build(accounts, certs, Policy{}, now)
	if len(r.Accounts) != 2 || len(r.Certs) != 2 || r.RejectedAccounts() != 0 || r.RejectedCerts() != 0 {
		t.Fatalf("狭めていないとき: %+v", r)
	}
	if a := r.Accounts[0]; a.ID != "a1" || a.KeyType != pki.KeyECDSAP256 || a.Algorithm != pki.AccountES256 || a.ValidCerts != 1 {
		t.Errorf("a1: %+v", a)
	}

	// ES384・ecdsa-p384 に狭めると、a1 とその証明書が影響を受ける。
	r = Build(accounts, certs, Policy{CertKeys: []string{pki.KeyECDSAP384}, AccountAlgorithms: []string{pki.AccountES384}}, now)
	if r.RejectedAccounts() != 1 || r.RejectedCerts() != 1 {
		t.Fatalf("狭めたとき: %+v", r)
	}
	for _, a := range r.Accounts {
		if a.Rejected != (a.ID == "a1") {
			t.Errorf("アカウント %s: Rejected=%v", a.ID, a.Rejected)
		}
	}
	for _, c := range r.Certs {
		if c.Rejected != (c.Serial == "01") {
			t.Errorf("証明書 %s: Rejected=%v", c.Serial, c.Rejected)
		}
	}
}

// 連携先: 今のルート・次のルートのどちらかが受け付けない鍵の種類なら拒否される。停止中は数えない。
func TestBuildPartners(t *testing.T) {
	p256 := string(pki.EncodeCertsPEM(testca.NewIssuer(t, "b.example.net").Root))
	p384Iss, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, pki.KeyECDSAP384, "c.example.net")
	p384 := string(pki.EncodeCertsPEM(p384Iss.Root))
	partners := []federation.Partner{
		{ID: "d-old", State: federation.StateActive, RootCert: p256},
		{ID: "a-new", State: federation.StateActive, RootCert: p384},
		{ID: "b-rotating", State: federation.StateActive, RootCert: p256, NextRootCert: p384},
		{ID: "c-stopped", State: federation.StateSuspended, RootCert: p256},
		{ID: "e-next-bad", State: federation.StateActive, RootCert: p384, NextRootCert: p256},
	}
	rows := BuildPartners(partners, Policy{PartnerRootKeys: []string{pki.KeyECDSAP384}})
	want := map[string]bool{"a-new": false, "b-rotating": true, "c-stopped": false, "d-old": true, "e-next-bad": false}
	if len(rows) != len(want) || rows[0].ID != "a-new" {
		t.Fatalf("行: %+v", rows)
	}
	for _, r := range rows {
		if r.Rejected != want[r.ID] {
			t.Errorf("%s: Rejected=%v", r.ID, r.Rejected)
		}
	}
	if rows[1].KeyType != pki.KeyECDSAP256 || rows[1].NextKeyType != pki.KeyECDSAP384 {
		t.Errorf("鍵の種類: %+v", rows[1])
	}
	if n := (Report{Partners: rows}).RejectedPartners(); n != 2 {
		t.Errorf("拒否される連携先 %d 件", n)
	}
	for _, r := range BuildPartners(partners, Policy{}) {
		if r.Rejected {
			t.Errorf("狭めていないのに拒否: %+v", r)
		}
	}
}

// 次のルートだけが範囲外なら、連携先は拒否せず、次のルートだけを外す。
func TestBuildPartnersNextOnly(t *testing.T) {
	p256 := string(pki.EncodeCertsPEM(testca.NewIssuer(t, "b.example.net").Root))
	p384Iss, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, pki.KeyECDSAP384, "c.example.net")
	p384 := string(pki.EncodeCertsPEM(p384Iss.Root))
	rows := BuildPartners([]federation.Partner{
		{ID: "e-next-bad", State: federation.StateActive, RootCert: p384, NextRootCert: p256},
		{ID: "f-stopped", State: federation.StateSuspended, RootCert: p384, NextRootCert: p256},
	}, Policy{PartnerRootKeys: []string{pki.KeyECDSAP384}})
	if rows[0].Rejected || !rows[0].NextRejected || rows[1].NextRejected {
		t.Fatalf("%+v", rows)
	}
	if r := (Report{Partners: rows}); r.RejectedPartners() != 0 || r.NextRejectedPartners() != 1 {
		t.Errorf("件数: %d %d", r.RejectedPartners(), r.NextRejectedPartners())
	}
}
