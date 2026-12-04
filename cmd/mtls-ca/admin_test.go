package main

import (
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/store"
)

// deactivate はアカウントを無効にし、2 回目はすでに無効と返す。無いアカウントはエラー。
func TestDeactivate(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := db.CreateAccount(&store.Account{ID: "acct1", Status: store.StatusValid, Thumbprint: "tp1", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if already, err := deactivate(db, "acct1"); err != nil || already {
		t.Fatalf("1 回目: already=%v err=%v", already, err)
	}
	if a, err := db.Account("acct1"); err != nil || a.Status != store.StatusDeactivated {
		t.Fatalf("無効になっていない: %+v %v", a, err)
	}
	if already, err := deactivate(db, "acct1"); err != nil || !already {
		t.Fatalf("2 回目: already=%v err=%v", already, err)
	}
	if _, err := deactivate(db, "missing"); err == nil {
		t.Fatal("無いアカウントでエラーにならない")
	}
}
