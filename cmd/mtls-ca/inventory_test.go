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
	printInventory(&all, r, p, false)
	printInventory(&affected, r, p, true)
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
