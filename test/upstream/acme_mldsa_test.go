//go:build upstream

// Package upstream は、依存ライブラリ・Go の標準ライブラリの新しい版が、こちらの待っている機能に対応したかを確かめる。
// 普段の CI では動かさず、.github/workflows/weekly.yml が最新の Go で、依存を最新の版に上げてから実行する。
//
//	go get golang.org/x/crypto@latest && go test -tags upstream ./test/upstream/
//
// 「まだ対応していない」ことを確かめる試験で、対応した週に失敗して知らせる。
// 失敗したら、失敗の文言に書かれた作業を始め、その試験を消す。
package upstream

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// TestACMEClientMLDSA は、mtls-agent の ACME のクライアント golang.org/x/crypto/acme が
// ML-DSA のアカウント鍵に対応したかを確かめる（#37）。CA（mtls-ca）は ML-DSA のアカウント鍵を受け付ける。
func TestACMEClientMLDSA(t *testing.T) {
	for _, kt := range []string{pki.KeyMLDSA44, pki.KeyMLDSA65, pki.KeyMLDSA87} {
		t.Run(kt, func(t *testing.T) {
			ca := testca.Start(t, nil)
			kid, hmacKey, _ := ca.AddEAB(t, testca.Domain)
			key, err := pki.GenerateKey(kt)
			if err != nil {
				t.Fatal(err)
			}
			c := &acme.Client{Key: key, DirectoryURL: ca.DirectoryURL, HTTPClient: ca.HTTPClient()}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_, err = c.Register(ctx, &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: kid, Key: hmacKey}}, acme.AcceptTOS)
			switch {
			// EAB の処理は ErrUnsupportedKey を %v で包むので（v0.58 時点）、エラー文でも見る。
			case errors.Is(err, acme.ErrUnsupportedKey) || err != nil && strings.Contains(err.Error(), acme.ErrUnsupportedKey.Error()):
				t.Logf("golang.org/x/crypto/acme は %s のアカウント鍵にまだ対応していない", kt)
			case err == nil:
				t.Fatalf("golang.org/x/crypto/acme が %s のアカウント鍵で登録できた。#37 の mtls-agent の作業（account_key_type に ML-DSA を足す）を始め、この試験を消す", kt)
			default:
				t.Fatalf("golang.org/x/crypto/acme のふるまいが変わった（%s のアカウント鍵で ErrUnsupportedKey 以外のエラー）。対応の途中か、CA との食い違いの可能性がある: %v", kt, err)
			}
		})
	}
}
