// Package extsigner は、外部の署名プロセスに署名を頼む crypto.Signer を作る。
//
// 秘密鍵を mtls-ca のファイルに置かず、HSM / KMS に置くための口。mtls-ca は HSM / KMS の API を直接は呼ばず、
// 設定で指定したコマンドを署名のたびに起動し、標準入力で署名する内容を渡し、標準出力で署名を受け取る。
// HSM / KMS とつなぐ部分（コマンド）は利用者が用意する（例は docs/*/operations.md）。依存を増やさず、
// 製品ごとの違い（PKCS#11・クラウドの KMS など）をコマンドの側に閉じ込めるため。
//
// 受け取った署名は、証明書の公開鍵で必ず検証してから返す（壊れた署名・別の鍵の署名を外に出さない）。
//
// 入出力（形式 1）。どちらも JSON で、バイト列は base64（標準の符号化、パディングあり）。
//
//		標準入力:  {"format":1,"key_type":"ecdsa-p256","public_key":"<SPKI の DER>","input":"<署名する内容>",
//		           "input_kind":"digest","hash":"SHA-256","rsa_padding":"","pss_salt_length":0,"context":""}
//		標準出力:  {"signature":"<署名>"}
//
//	  - input_kind が "digest" なら input はハッシュ値（ECDSA・RSA）、"message" なら署名する内容そのもの（Ed25519・ML-DSA）
//	  - hash は input_kind が "digest" のときのハッシュ関数（"SHA-256" / "SHA-384" / "SHA-512"）
//	  - rsa_padding は RSA のとき "pkcs1v15" か "pss"。pss_salt_length は PSS の salt の長さ（バイト）
//	  - context は ML-DSA の context（FIPS 204。通常は空）
//	  - 署名の形は crypto.Signer と同じ（ECDSA は ASN.1 の DER、それ以外はそのままのバイト列）
//	  - 終了コード 0 以外は失敗。標準エラーの先頭はエラーの表示に含める（秘密を書かないこと）
package extsigner

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// Format は入出力の形式の版。
const Format = 1

const (
	// DefaultTimeout は 1 回の署名の待ち時間の既定。
	DefaultTimeout = 10 * time.Second
	// MaxTimeout は 1 回の署名の待ち時間の上限。
	MaxTimeout = 5 * time.Minute
	// maxConcurrent は同時に起動するコマンドの数の上限（要求が重なってもプロセスを増やしすぎない）。
	maxConcurrent = 4
	// maxOutput は標準出力の上限（ML-DSA-87 の署名でも 7 KB 程度）。
	maxOutput = 1 << 20
	// maxStderr はエラーの表示に含める標準エラーの長さ。
	maxStderr = 512
)

// Request は標準入力に渡す内容。
type Request struct {
	Format        int    `json:"format"`
	KeyType       string `json:"key_type"`
	PublicKey     []byte `json:"public_key"`
	Input         []byte `json:"input"`
	InputKind     string `json:"input_kind"`
	Hash          string `json:"hash,omitempty"`
	RSAPadding    string `json:"rsa_padding,omitempty"`
	PSSSaltLength int    `json:"pss_salt_length,omitempty"`
	Context       []byte `json:"context,omitempty"`
}

// Response は標準出力で受け取る内容。
type Response struct {
	Signature []byte `json:"signature"`
}

// 入力の種類。
const (
	InputDigest  = "digest"
	InputMessage = "message"
)

// Signer は外部の署名プロセスに署名を頼む crypto.Signer。
type Signer struct {
	command []string
	timeout time.Duration
	pub     crypto.PublicKey
	keyType string
	spki    []byte
	sem     chan struct{}
}

// New は Signer を作る。command はコマンドと引数（先頭は絶対パス）、pub は署名する鍵の公開鍵（証明書の公開鍵）。
// timeout が 0 なら DefaultTimeout。
func New(command []string, timeout time.Duration, pub crypto.PublicKey) (*Signer, error) {
	if len(command) == 0 {
		return nil, errors.New(i18n.T("署名のコマンドが空", "the signing command is empty"))
	}
	if err := CheckCommand(command[0]); err != nil {
		return nil, err
	}
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if timeout < 0 || timeout > MaxTimeout {
		return nil, fmt.Errorf(i18n.T("署名の待ち時間は %s まで", "the signing timeout must be at most %s"), MaxTimeout)
	}
	if err := pki.CheckPublicKey(pub); err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Signer{
		command: append([]string(nil), command...), timeout: timeout, pub: pub,
		keyType: pki.KeyTypeOf(pub), spki: spki, sem: make(chan struct{}, maxConcurrent),
	}, nil
}

// CheckCommand は、署名のコマンドを他人が差し替えられないことを確かめる（秘密鍵ファイルを 0600 に限るのと同じ考え方。
// 差し替えられると、HSM / KMS の鍵でどんな内容にも署名させられる。mtls-ca は署名を検証するが、正しい鍵の署名なら通るので気づけない）。
//   - 絶対パスの通常のファイルで、シンボリックリンクでない（リンクの張り替えで差し替えられるため。実体のパスを指定する）
//   - ファイルは、所有者が root か mtls-ca を動かしている利用者で、group / other が書けず、実行できる
//   - ファイルを置いたディレクトリから / までのすべての段が、所有者が root か mtls-ca の利用者で、group / other が書けない
//     （書けるとファイルを消して置き換えられる。sticky ビットのあるディレクトリは、他人のファイルを消せないので例外）。
//     途中の段がシンボリックリンク（/bin → /usr/bin など）なら、リンクの先の実体のパスの各段も同じく確かめる
//
// 確かめてから起動するまでの間に差し替えられる余地は残るが、置き場所の段をすべて確かめることで、差し替えられる配置そのものを拒否する。
func CheckCommand(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf(i18n.T("署名のコマンド %q は絶対パスで指定する", "the signing command %q must be an absolute path"), path)
	}
	path = filepath.Clean(path)
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf(i18n.T("署名のコマンド: %w", "signing command: %w"), err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf(i18n.T("署名のコマンド %s はシンボリックリンク。リンク先の実体のパスを指定する", "the signing command %s is a symbolic link; specify the path of the actual file"), path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf(i18n.T("署名のコマンド %s は通常のファイルではない", "the signing command %s is not a regular file"), path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf(i18n.T("署名のコマンド %s は所有者以外も書き換えられる（%04o）。chmod go-w にする", "the signing command %s is writable by others (%04o); run chmod go-w"), path, fi.Mode().Perm())
	}
	if fi.Mode().Perm()&0o100 == 0 {
		return fmt.Errorf(i18n.T("署名のコマンド %s に実行の権限が無い", "the signing command %s is not executable"), path)
	}
	if err := checkOwner(path, fi); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf(i18n.T("署名のコマンド: %w", "signing command: %w"), err)
	}
	for _, p := range []string{path, real} {
		if err := checkParents(p); err != nil {
			return err
		}
	}
	return nil
}

// checkParents は path を置いたディレクトリから / までの各段を確かめる。シンボリックリンクの段は、リンクそのものの権限に意味が無いので
// 飛ばす（リンクを置いたディレクトリは次の段で確かめ、リンクの先は実体のパスの側で確かめる）。
func checkParents(path string) error {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf(i18n.T("署名のコマンド: %w", "signing command: %w"), err)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf(i18n.T("署名のコマンドを置いたディレクトリ %s は所有者以外も書き換えられる（%04o）。ほかの利用者がコマンドを差し替えられるので、chmod go-w にするか、別の場所に置く", "the directory %s holding the signing command is writable by others (%04o); other users could replace the command, so run chmod go-w or move it elsewhere"), dir, fi.Mode().Perm())
			}
			if err := checkOwner(dir, fi); err != nil {
				return err
			}
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// Public は公開鍵を返す。
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Sign は外部の署名プロセスで署名し、公開鍵で検証してから返す。
func (s *Signer) Sign(_ io.Reader, input []byte, opts crypto.SignerOpts) ([]byte, error) {
	req, err := s.request(input, opts)
	if err != nil {
		return nil, err
	}
	sig, err := s.run(req)
	if err != nil {
		return nil, err
	}
	if err := s.verify(input, sig, opts); err != nil {
		return nil, fmt.Errorf(i18n.T("外部の署名プロセスが返した署名を、証明書の公開鍵で検証できない（鍵の取り違え・コマンドの誤り）: %w", "the signature returned by the external signing process does not verify with the certificate's public key (wrong key or a faulty command): %w"), err)
	}
	return sig, nil
}

// Check は試しに 1 回署名させ、検証できることを確かめる（起動の時点で設定の誤りに気づくため）。
func (s *Signer) Check() error {
	digest := make([]byte, 64)
	copy(digest, "mtls-ca external signer check")
	switch s.pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		h := crypto.SHA256.New()
		h.Write(digest)
		_, err := s.Sign(nil, h.Sum(nil), crypto.SHA256)
		return err
	default:
		_, err := s.Sign(nil, digest, crypto.Hash(0))
		return err
	}
}

func hashName(h crypto.Hash) (string, error) {
	switch h {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
		return h.String(), nil
	}
	return "", fmt.Errorf(i18n.T("外部の署名プロセスは、ハッシュ関数 %v に対応していない", "the external signing process does not support hash function %v"), h)
}

func (s *Signer) request(input []byte, opts crypto.SignerOpts) (*Request, error) {
	req := &Request{Format: Format, KeyType: s.keyType, PublicKey: s.spki, Input: input}
	switch s.pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		name, err := hashName(opts.HashFunc())
		if err != nil {
			return nil, err
		}
		if len(input) != opts.HashFunc().Size() {
			return nil, errors.New(i18n.T("ハッシュ値の長さが違う", "wrong digest length"))
		}
		req.InputKind, req.Hash = InputDigest, name
		if _, ok := s.pub.(*rsa.PublicKey); ok {
			req.RSAPadding = "pkcs1v15"
			if pss, ok := opts.(*rsa.PSSOptions); ok {
				req.RSAPadding, req.PSSSaltLength = "pss", pssSaltLength(pss, opts.HashFunc())
			}
		}
	case ed25519.PublicKey:
		// 素の Ed25519 だけ（Ed25519ph・context 付きは証明書でも JWS でも使わない）。
		if o, ok := opts.(*ed25519.Options); (ok && (o.Hash != 0 || o.Context != "")) || opts.HashFunc() != 0 {
			return nil, errors.New(i18n.T("外部の署名プロセスは、素の Ed25519 だけに対応している", "the external signing process supports only pure Ed25519"))
		}
		req.InputKind = InputMessage
	case *mldsa.PublicKey:
		if opts.HashFunc() != 0 {
			return nil, errors.New(i18n.T("ML-DSA は署名する内容そのものを渡す", "ML-DSA signs the message itself"))
		}
		req.InputKind = InputMessage
		if o, ok := opts.(*mldsa.Options); ok && o.Context != "" {
			req.Context = []byte(o.Context)
		}
	default:
		return nil, fmt.Errorf(i18n.T("未対応の鍵 %T", "unsupported key %T"), s.pub)
	}
	return req, nil
}

// pssSaltLength は PSS の salt の長さを、外部の署名プロセスに渡すバイト数にする。
// 自動（0）は、検証側がどの長さでも受け付けるので、ハッシュ値と同じ長さにする（証明書で使われる長さ）。
func pssSaltLength(o *rsa.PSSOptions, h crypto.Hash) int {
	if o.SaltLength > 0 {
		return o.SaltLength
	}
	return h.Size()
}

func (s *Signer) run(req *Request) ([]byte, error) {
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	// コマンドが起動の後に差し替えられていないか、署名のたびに確かめる。
	if err := CheckCommand(s.command[0]); err != nil {
		return nil, err
	}
	s.sem <- struct{}{}
	defer func() { <-s.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.command[0], s.command[1:]...)
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr limitedBuffer
	stdout.limit, stderr.limit = maxOutput, maxStderr
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf(i18n.T("外部の署名プロセスが %s 以内に終わらない", "the external signing process did not finish within %s"), s.timeout)
	}
	if err != nil {
		return nil, fmt.Errorf(i18n.T("外部の署名プロセスが失敗した: %v: %s", "the external signing process failed: %v: %s"), err, stderr.text())
	}
	if stdout.over {
		return nil, errors.New(i18n.T("外部の署名プロセスの出力が大きすぎる", "the external signing process output is too large"))
	}
	var res Response
	dec := json.NewDecoder(bytes.NewReader(stdout.buf.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&res); err != nil {
		return nil, fmt.Errorf(i18n.T("外部の署名プロセスの出力を解釈できない: %v", "cannot parse the external signing process output: %v"), err)
	}
	if len(res.Signature) == 0 {
		return nil, errors.New(i18n.T("外部の署名プロセスが署名を返さない", "the external signing process returned no signature"))
	}
	return res.Signature, nil
}

func (s *Signer) verify(input, sig []byte, opts crypto.SignerOpts) error {
	switch k := s.pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, input, sig) {
			return errors.New("ecdsa: verification error")
		}
		return nil
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return rsa.VerifyPSS(k, opts.HashFunc(), input, sig, &rsa.PSSOptions{SaltLength: pssSaltLength(pss, opts.HashFunc()), Hash: opts.HashFunc()})
		}
		return rsa.VerifyPKCS1v15(k, opts.HashFunc(), input, sig)
	case ed25519.PublicKey:
		if !ed25519.Verify(k, input, sig) {
			return errors.New("ed25519: verification error")
		}
		return nil
	case *mldsa.PublicKey:
		var o *mldsa.Options
		if mo, ok := opts.(*mldsa.Options); ok {
			o = mo
		}
		return mldsa.Verify(k, input, sig, o)
	}
	return fmt.Errorf(i18n.T("未対応の鍵 %T", "unsupported key %T"), s.pub)
}

// limitedBuffer は上限までだけためる書き込み先（上限を超えた分は捨て、over を立てる）。
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.buf.Len(); room < len(p) {
		b.over = true
		if room > 0 {
			b.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// text は標準エラーを 1 行の表示用の文字列にする。
func (b *limitedBuffer) text() string {
	s := b.buf.String()
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	s = strings.Join(strings.Fields(s), " ")
	if b.over {
		s += "…"
	}
	return s
}
