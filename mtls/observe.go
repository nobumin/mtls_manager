package mtls

import (
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"

	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// ConnectionInfo は接続に使った暗号の方式。ハンドシェイクが完了した接続について ConnectionInfoOf で作る。
// どの相手がまだ耐量子でない鍵交換でつないでいるかの棚卸しに使う（ログは LogConnection）。
type ConnectionInfo struct {
	// Server は、この接続でこちらがサーバ側なら true。
	Server bool
	// Version は TLS の版（例: "TLS 1.3"）。
	Version string
	// KeyExchange は鍵交換の方式（例: "X25519MLKEM768"、"X25519"）。分からなければ空。
	KeyExchange string
	// HybridKeyExchange は、鍵交換が耐量子のハイブリッド方式（従来の方式と ML-KEM の組み合わせ）なら true。
	// ML-KEM 単体の方式（MLKEM1024）は含まない。耐量子かどうかの棚卸しには PostQuantumKeyExchange を使う。
	HybridKeyExchange bool
	// PostQuantumKeyExchange は、鍵交換が耐量子の方式（ハイブリッド方式と ML-KEM 単体）なら true。
	// 通信を保存しておき後で解読する攻撃に備えられている。
	PostQuantumKeyExchange bool
	// CipherSuite は暗号スイート（例: "TLS_AES_128_GCM_SHA256"）。共通鍵暗号の強さ（AES-128 か AES-256 か）の棚卸しに使う。
	CipherSuite string
	// PeerNames は相手の証明書の DNS 名。
	PeerNames []string
	// PeerKeyType は相手の証明書の鍵の種類（例: "ecdsa-p256"。mtls-agent の key_type と同じ表記）。
	PeerKeyType string
	// PeerSignature は相手の証明書の署名方式（例: "ECDSA-SHA256"。発行した中間 CA の鍵で決まる）。
	PeerSignature string
}

// ConnectionInfoOf は接続の状態から ConnectionInfo を作る。server はこちらがサーバ側なら true。
// ハンドシェイクが完了した接続（cs.HandshakeComplete が true）の状態を渡す。tls.Config.VerifyConnection の中で
// 呼ばない（その時点では、相手が証明書の秘密鍵を持つことをまだ確かめていない）。
func ConnectionInfoOf(cs tls.ConnectionState, server bool) ConnectionInfo {
	info := ConnectionInfo{Server: server, Version: tls.VersionName(cs.Version), CipherSuite: tls.CipherSuiteName(cs.CipherSuite)}
	if cs.CurveID != 0 {
		info.KeyExchange = cs.CurveID.String()
		info.HybridKeyExchange = pki.IsHybridKeyExchange(cs.CurveID)
		info.PostQuantumKeyExchange = pki.IsPostQuantumKeyExchange(cs.CurveID)
	}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		info.PeerNames = slices.Clone(leaf.DNSNames)
		info.PeerKeyType = pki.KeyTypeOf(leaf.PublicKey)
		info.PeerSignature = leaf.SignatureAlgorithm.String()
	}
	return info
}

// LogConnection は、接続ごとに暗号の方式を記録する関数を返す（ObserveConnState・ClientTrace に渡す）。
// log が nil なら slog.Default()。属性 category=tls で絞り込める（文言は MTLS_LANG で変わるので、監視は属性で行う）。
// 接続（ハンドシェイク）ごとに Info で 1 行出る。接続の多いサーバでは、自分の関数を渡して相手と方式の組ごとに数える。
func LogConnection(log *slog.Logger) func(ConnectionInfo) {
	if log == nil {
		log = slog.Default()
	}
	return func(c ConnectionInfo) {
		log.Info(i18n.T("mtls: 接続した", "mtls: connected"), "category", "tls", "server", c.Server, "peer", c.PeerNames,
			"tls_version", c.Version, "key_exchange", c.KeyExchange, "hybrid_key_exchange", c.HybridKeyExchange,
			"post_quantum_key_exchange", c.PostQuantumKeyExchange, "cipher_suite", c.CipherSuite,
			"peer_key", c.PeerKeyType, "peer_signature", c.PeerSignature)
	}
}

// ObserveConnState は http.Server.ConnState に渡す関数を返す。ハンドシェイクが完了し、相手の証明書を受け入れた接続ごとに 1 回、
// on を呼ぶ（相手が証明書の秘密鍵を持つことまで確かめた後）。既存の ConnState があれば、両方を呼ぶ関数を自分で作って渡す。
func ObserveConnState(on func(ConnectionInfo)) func(net.Conn, http.ConnState) {
	var seen sync.Map // net.Conn → struct{}（同じ接続で 2 回呼ばないため。閉じたら消す）
	return func(c net.Conn, state http.ConnState) {
		switch state {
		case http.StateActive:
			tc, ok := c.(*tls.Conn)
			if !ok {
				return
			}
			if _, loaded := seen.LoadOrStore(c, struct{}{}); loaded {
				return
			}
			if cs := tc.ConnectionState(); cs.HandshakeComplete && len(cs.PeerCertificates) > 0 {
				on(ConnectionInfoOf(cs, true))
			}
		case http.StateClosed, http.StateHijacked:
			seen.Delete(c)
		}
	}
}

// ClientTrace は、クライアント側でハンドシェイクが成功するたびに on を呼ぶ httptrace.ClientTrace を返す。
// 要求の context に httptrace.WithClientTrace で付ける。接続を使い回したときはハンドシェイクが無いので呼ばれない。
// TLS 1.3 では、クライアント側のハンドシェイクはこちらの証明書を送った時点で完了するので、サーバがその証明書を拒否した接続も
// 記録される（拒否は要求のエラーで分かる）。記録するのはサーバの証明書と合意した鍵交換なので、サーバの方式の棚卸しには影響しない。
func ClientTrace(on func(ConnectionInfo)) *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			if err == nil && cs.HandshakeComplete {
				on(ConnectionInfoOf(cs, false))
			}
		},
	}
}
