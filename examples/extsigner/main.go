// extsigner は mtls-ca の intermediate_signer（外部の署名プロセス）の入出力の見本。
//
// この見本は PEM の鍵ファイルで署名する。HSM / KMS は使わないので、本番の鍵の保管には使わないこと。
// 入出力の確かめ・試験用の環境での動作確認と、HSM / KMS とつなぐコマンドを書くときのひな形に使う
// （sign の中身を、PKCS#11 や KMS の署名の API の呼び出しに置き換える）。
//
//	go build -o /usr/local/bin/mtls-extsigner-file ./examples/extsigner
//	chmod 0755 /usr/local/bin/mtls-extsigner-file
//
// mtls-ca の設定:
//
//	intermediate_signer:
//	  command: ["/usr/local/bin/mtls-extsigner-file", "/etc/mtls-ca/intermediate.key"]
//
// 入出力の形式は internal/extsigner のパッケージの説明を参照。
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// request は mtls-ca から標準入力で受け取る内容（形式 1）。
type request struct {
	Format        int    `json:"format"`
	KeyType       string `json:"key_type"`
	PublicKey     []byte `json:"public_key"`
	Input         []byte `json:"input"`
	InputKind     string `json:"input_kind"` // "digest" / "message"
	Hash          string `json:"hash"`       // "SHA-256" / "SHA-384" / "SHA-512"（digest のとき）
	RSAPadding    string `json:"rsa_padding"`
	PSSSaltLength int    `json:"pss_salt_length"`
	Context       []byte `json:"context"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: extsigner <private key PEM>")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		// 標準エラーは mtls-ca のエラーの表示に含まれる。秘密を書かないこと。
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(keyPath string) error {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return err
	}
	if req.Format != 1 {
		return fmt.Errorf("unsupported format %d", req.Format)
	}
	if len(req.Context) != 0 {
		return errors.New("ML-DSA context is not supported")
	}
	key, err := loadKey(keyPath)
	if err != nil {
		return err
	}
	// 頼まれた鍵が手元の鍵と同じかを確かめる（設定の取り違えに早く気づくため。mtls-ca も署名を検証する）。
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	if string(spki) != string(req.PublicKey) {
		return errors.New("the requested public key does not match this key")
	}
	opts, err := signerOpts(&req)
	if err != nil {
		return err
	}
	sig, err := key.Sign(rand.Reader, req.Input, opts)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string][]byte{"signature": sig})
}

func signerOpts(req *request) (crypto.SignerOpts, error) {
	if req.InputKind == "message" {
		return crypto.Hash(0), nil
	}
	h, ok := map[string]crypto.Hash{"SHA-256": crypto.SHA256, "SHA-384": crypto.SHA384, "SHA-512": crypto.SHA512}[req.Hash]
	if !ok {
		return nil, fmt.Errorf("unsupported hash %q", req.Hash)
	}
	if req.RSAPadding == "pss" {
		return &rsa.PSSOptions{SaltLength: req.PSSSaltLength, Hash: h}, nil
	}
	return h, nil
}

func loadKey(path string) (crypto.Signer, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: permissions must be 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if k, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
			if k, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
				return nil, err
			}
		}
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("key %T cannot sign", k)
	}
	return s, nil
}
