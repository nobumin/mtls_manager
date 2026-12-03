package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/inventory"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// 一覧は影響を受ける行に印を付け、-affected ではそれだけを出す。
func TestPrintInventory(t *testing.T) {
	r := inventory.Report{
		Accounts: []inventory.Account{
			{ID: "acct-ok", KeyType: pki.KeyECDSAP384, Algorithm: pki.AccountES384, ValidCerts: 1},
			{ID: "acct-ng", KeyType: pki.KeyECDSAP256, Algorithm: pki.AccountES256, ValidCerts: 1, Rejected: true},
		},
		Certs: []inventory.Cert{
			{Serial: "0a", AccountID: "acct-ok", Names: []string{"web1.example.com"}, KeyType: pki.KeyECDSAP384, NotAfter: time.Now()},
			{Serial: "0b", AccountID: "acct-ng", Names: []string{"web2.example.com"}, KeyType: pki.KeyRSA2048, NotAfter: time.Now(), Rejected: true},
		},
	}
	p := inventory.Policy{CertKeys: []string{pki.KeyECDSAP384}, AccountAlgorithms: []string{pki.AccountES384}}
	var all, affected bytes.Buffer
	printInventory(&all, r, p, false, false)
	printInventory(&affected, r, p, false, true)
	for _, want := range []string{"acct-ok", "acct-ng", "web1.example.com", "web2.example.com", "cert_keys=ecdsa-p384", "account_algorithms=ES384"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("一覧に %s が無い:\n%s", want, all.String())
		}
	}
	if strings.Contains(affected.String(), "acct-ok") || strings.Contains(affected.String(), "web1.example.com") ||
		!strings.Contains(affected.String(), "acct-ng") || !strings.Contains(affected.String(), "web2.example.com") {
		t.Errorf("-affected の一覧:\n%s", affected.String())
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" ES384, ,EdDSA "); !slices.Equal(got, []string{"ES384", "EdDSA"}) {
		t.Errorf("%v", got)
	}
}

// 連携版を使っていれば、連携先の一覧と partner_root_keys を出す。使っていなければ出さない。
func TestPrintInventoryPartners(t *testing.T) {
	r := inventory.Report{Partners: []inventory.Partner{
		{ID: "b-corp", State: "active", KeyType: pki.KeyECDSAP256, Rejected: true},
		{ID: "c-corp", State: "active", KeyType: pki.KeyECDSAP384, NextKeyType: pki.KeyECDSAP384},
	}}
	p := inventory.Policy{PartnerRootKeys: []string{pki.KeyECDSAP384}}
	var fed, affected, plain bytes.Buffer
	printInventory(&fed, r, p, true, false)
	printInventory(&affected, r, p, true, true)
	printInventory(&plain, r, p, false, false)
	for _, want := range []string{"partner_root_keys=ecdsa-p384", "b-corp", "c-corp", "1 / 2"} {
		if !strings.Contains(fed.String(), want) {
			t.Errorf("一覧に %s が無い:\n%s", want, fed.String())
		}
	}
	if strings.Contains(affected.String(), "c-corp") || !strings.Contains(affected.String(), "b-corp") {
		t.Errorf("-affected の一覧:\n%s", affected.String())
	}
	if strings.Contains(plain.String(), "b-corp") || strings.Contains(plain.String(), "partner_root_keys") {
		t.Errorf("連携版を使っていないのに連携先を出した:\n%s", plain.String())
	}
}
