//go:build upstream

package upstream

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

// TLS の拡張の番号（RFC 8446）。
const (
	extSignatureAlgorithms     = 13
	extSignatureAlgorithmsCert = 50
)

// TestTLSMLDSACertSignatureAlgorithms は、Go の crypto/tls が signature_algorithms_cert（受け付ける証明書の署名方式）に
// ML-DSA を戻したかを確かめる（#37）。Go 1.27 は外しているので（go.dev/issue/82536）、ML-DSA の CA が署名した証明書が
// Go と OpenSSL の間で通じない（OpenSSL のクライアントは Go のサーバにクライアント証明書を送らず、OpenSSL のサーバは Go のクライアントを断る）。
// Go のクライアントの ClientHello（暗号化されない）を読んで確かめる。Go は同じ一覧を、サーバとして送る CertificateRequest にも使う。
func TestTLSMLDSACertSignatureAlgorithms(t *testing.T) {
	sigAlgs, certSigAlgs := clientHelloSignatureAlgorithms(t)
	if !hasMLDSA(sigAlgs) {
		t.Fatalf("ClientHello の signature_algorithms に ML-DSA が無い（%s）。ふるまいが変わったので確かめる: %v", runtime.Version(), sigAlgs)
	}
	if hasMLDSA(certSigAlgs) {
		t.Fatalf("Go の crypto/tls が signature_algorithms_cert に ML-DSA を戻した（%s）。#37 の作業（playground の rotate-root.sh の ML-DSA を止める case を外して "+
			"./rotate-root.sh ml-dsa-87 を通しで確かめ、運用ガイド・セキュリティ設計の互換性の表と playground の README の「できないこと」を直す）を始め、この試験を消す: %v",
			runtime.Version(), certSigAlgs)
	}
	t.Logf("signature_algorithms_cert に ML-DSA はまだ無い（%s）: %v", runtime.Version(), certSigAlgs)
}

func hasMLDSA(l []tls.SignatureScheme) bool {
	for _, s := range l {
		switch s {
		case tls.MLDSA44, tls.MLDSA65, tls.MLDSA87:
			return true
		}
	}
	return false
}

// clientHelloSignatureAlgorithms は、Go のクライアントが送る ClientHello の signature_algorithms と signature_algorithms_cert を返す。
func clientHelloSignatureAlgorithms(t *testing.T) (sigAlgs, certSigAlgs []tls.SignatureScheme) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		// 相手は ClientHello を読んだら切るので、ハンドシェイクは失敗する（ClientHello を送らせるためだけに使う）。
		_ = tls.Client(conn, &tls.Config{ServerName: "upstream.test", MinVersion: tls.VersionTLS13}).Handshake()
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	msg, err := readClientHello(conn)
	if err != nil {
		t.Fatalf("ClientHello を読めない: %v", err)
	}
	sigAlgs, certSigAlgs, ok := parseSignatureAlgorithms(msg)
	if !ok {
		t.Fatalf("ClientHello を解釈できない（%d バイト）", len(msg))
	}
	if certSigAlgs == nil {
		t.Fatalf("ClientHello に signature_algorithms_cert が無い（%s）。ふるまいが変わったので確かめる", runtime.Version())
	}
	return sigAlgs, certSigAlgs
}

// readClientHello は、TLS のレコードを読み、ハンドシェイクのメッセージ（ClientHello）を返す（複数のレコードに分かれていてもつなぐ）。
func readClientHello(r io.Reader) ([]byte, error) {
	var msg []byte
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		if hdr[0] != 22 { // handshake
			return nil, fmt.Errorf("handshake のレコードではない（type %d）", hdr[0])
		}
		body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		msg = append(msg, body...)
		if len(msg) >= 4 {
			if n := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); len(msg) >= n {
				return msg[:n], nil
			}
		}
	}
}

// parseSignatureAlgorithms は、ClientHello の拡張から signature_algorithms と signature_algorithms_cert を取り出す。
func parseSignatureAlgorithms(msg []byte) (sigAlgs, certSigAlgs []tls.SignatureScheme, ok bool) {
	s := cryptobyte.String(msg)
	var msgType uint8
	var body, sessionID, cipherSuites, compression, exts cryptobyte.String
	if !s.ReadUint8(&msgType) || msgType != 1 || !s.ReadUint24LengthPrefixed(&body) ||
		!body.Skip(2+32) || // legacy_version、random
		!body.ReadUint8LengthPrefixed(&sessionID) ||
		!body.ReadUint16LengthPrefixed(&cipherSuites) ||
		!body.ReadUint8LengthPrefixed(&compression) ||
		!body.ReadUint16LengthPrefixed(&exts) {
		return nil, nil, false
	}
	for !exts.Empty() {
		var typ uint16
		var data, list cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, nil, false
		}
		if typ != extSignatureAlgorithms && typ != extSignatureAlgorithmsCert {
			continue
		}
		if !data.ReadUint16LengthPrefixed(&list) {
			return nil, nil, false
		}
		got := []tls.SignatureScheme{}
		for !list.Empty() {
			var v uint16
			if !list.ReadUint16(&v) {
				return nil, nil, false
			}
			got = append(got, tls.SignatureScheme(v))
		}
		if typ == extSignatureAlgorithms {
			sigAlgs = got
		} else {
			certSigAlgs = got
		}
	}
	return sigAlgs, certSigAlgs, true
}
