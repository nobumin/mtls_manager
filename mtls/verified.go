package mtls

import (
	"crypto/x509"
	"sync"
	"time"
)

// verified は、このパッケージ（VerifyConnection / VerifyPeerCertificate）が検証を通した相手の証明書を覚える。
// ルート CA を読み直すため tls パッケージの標準の検証を使わないので、tls.ConnectionState.VerifiedChains は空になる。
// PeerNames は、VerifiedChains が無い接続でも、ここにある証明書なら検証済みとして名前を返す。
// 証明書は有効期限まで覚え、期限を過ぎたものは次に覚えるときに捨てる。
// ルート CA や連携先が変わっても捨てない（捨てると、確立済みの接続で PeerNames が空になる。外したルートの系統の相手の
// 新しい接続は VerifyConnection が拒否し、確立済みの接続を切るにはアプリの再起動が要る〔運用ガイド〕）。
var verified = &verifiedCerts{m: map[string]time.Time{}}

type verifiedCerts struct {
	mu        sync.Mutex
	m         map[string]time.Time // 証明書（DER）→ 有効期限
	lastPrune time.Time
}

func (v *verifiedCerts) add(c *x509.Certificate) {
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if now.Sub(v.lastPrune) >= time.Minute {
		v.lastPrune = now
		for k, exp := range v.m {
			if now.After(exp) {
				delete(v.m, k)
			}
		}
	}
	v.m[string(c.Raw)] = c.NotAfter
}

func (v *verifiedCerts) has(c *x509.Certificate) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	exp, ok := v.m[string(c.Raw)]
	return ok && !time.Now().After(exp)
}
