package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// 手動の更新要求（SIGHUP）で設定を読み直し、ca_root（ルート CA の入れ替え）と key_type を再起動なしで反映する。
func TestRunReloadsConfigOnRenewRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ca := testca.Start(t, nil)
	kid, _, hmacB64 := ca.AddEAB(t, web1)
	cfg := newConfig(t, ca, kid, hmacB64)
	listen := freeAddr(t)
	cfg.Challenge = config.AgentChallenge{Type: config.ChallengeHTTP01, Listen: listen}
	ca.SetTarget(config.ChallengeHTTP01, listen)
	a := newAgent(t, cfg, ca)

	// 新しいルート CA（入れ替え先）を、今のルート CA と並べたファイルを用意する。
	other := testca.NewIssuer(t)
	rootData, err := os.ReadFile(ca.RootFile)
	if err != nil {
		t.Fatal(err)
	}
	both := filepath.Join(t.TempDir(), "both.crt")
	if err := os.WriteFile(both, append(rootData, pki.EncodeCertsPEM(other.Root)...), 0o644); err != nil {
		t.Fatal(err)
	}
	next := *cfg
	next.CARoot = both
	next.KeyType = pki.KeyECDSAP384
	reloaded := make(chan struct{}, 1)
	a.SetReloader(func() (*config.Agent, error) {
		c := next
		if err := c.Complete(); err != nil {
			return nil, err
		}
		reloaded <- struct{}{}
		return &c, nil
	})

	renewNow := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { a.Run(ctx, renewNow); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			if ok() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s を待ったが、そうならなかった", what)
	}
	keyType := func() string {
		certs, err := pki.LoadCerts(cfg.Output.Cert)
		if err != nil {
			return ""
		}
		return pki.KeyTypeOf(certs[0].PublicKey)
	}
	caCount := func() int {
		certs, err := pki.LoadCerts(cfg.Output.CA)
		if err != nil {
			return 0
		}
		return len(certs)
	}

	waitFor("最初の取得", func() bool { return keyType() == pki.KeyECDSAP256 })
	if n := caCount(); n != 1 {
		t.Fatalf("output.ca のルート CA %d 枚、1 枚のはず", n)
	}

	renewNow <- struct{}{}
	select {
	case <-reloaded:
	case <-ctx.Done():
		t.Fatal("更新要求で設定を読み直さなかった")
	}
	waitFor("読み直した設定での更新", func() bool { return keyType() == pki.KeyECDSAP384 && caCount() == 2 })
}
