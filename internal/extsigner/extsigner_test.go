package extsigner_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/extsigner"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// テストでは、このテストのバイナリ自身を外部の署名プロセスとして起動する（環境変数 EXTSIGNER_HELPER_KEY があるとき）。
// 鍵はテストの実行時に生成してファイルに書く（固定の鍵をコミットしない）。
func TestMain(m *testing.M) {
	if path := os.Getenv("EXTSIGNER_HELPER_KEY"); path != "" {
		os.Exit(helper(path, os.Getenv("EXTSIGNER_HELPER_MODE")))
	}
	os.Exit(m.Run())
}

// helper は外部の署名プロセスの役をする。mode で失敗の仕方を変える。
func helper(keyPath, mode string) int {
	var req extsigner.Request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	switch mode {
	case "fail":
		fmt.Fprintln(os.Stderr, "HSM に接続できない")
		return 1
	case "sleep":
		time.Sleep(10 * time.Second)
	case "garbage":
		fmt.Print("not json")
		return 0
	case "dump":
		// 受け取った要求を、そのまま鍵のパスの隣に書く（要求の中身の確認用）。
		data, _ := json.Marshal(req)
		_ = os.WriteFile(keyPath+".req", data, 0o600)
	}
	key, err := pki.LoadPrivateKey(keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var opts crypto.SignerOpts = crypto.Hash(0)
	if req.InputKind == extsigner.InputDigest {
		h := map[string]crypto.Hash{"SHA-256": crypto.SHA256, "SHA-384": crypto.SHA384, "SHA-512": crypto.SHA512}[req.Hash]
		opts = h
		if req.RSAPadding == "pss" {
			opts = &rsa.PSSOptions{SaltLength: req.PSSSaltLength, Hash: h}
		}
	}
	sig, err := key.Sign(rand.Reader, req.Input, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if mode == "corrupt" {
		sig[len(sig)/2] ^= 0xff
	}
	_ = json.NewEncoder(os.Stdout).Encode(extsigner.Response{Signature: sig})
	return 0
}

// newSigner は keyType の鍵を生成してファイルに書き、それを使う外部の署名プロセスの Signer を作る。
func newSigner(t *testing.T, keyType, mode string) (*extsigner.Signer, crypto.Signer, string) {
	t.Helper()
	key, err := pki.GenerateKey(keyType)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := pki.SavePrivateKey(path, key); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXTSIGNER_HELPER_KEY", path)
	t.Setenv("EXTSIGNER_HELPER_MODE", mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := extsigner.New([]string{exe}, 2*time.Second, key.Public())
	if err != nil {
		t.Fatal(err)
	}
	return s, key, path
}

// どの鍵の種類でも、外部の署名プロセスで中間 CA として証明書を発行でき、ルート CA につながる。
func TestIssueWithExternalSigner(t *testing.T) {
	for _, kt := range pki.KeyTypes {
		t.Run(kt, func(t *testing.T) {
			s, _, _ := newSigner(t, kt, "")
			if err := s.Check(); err != nil {
				t.Fatalf("Check: %v", err)
			}
			rootKey, err := pki.GenerateKey(pki.KeyECDSAP256)
			if err != nil {
				t.Fatal(err)
			}
			root, err := pki.CreateRoot(rootKey, pki.RootOptions{CommonName: "Test Root", Validity: 24 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := pki.CreateCSR(s, "Test Intermediate", "")
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			inter, err := pki.SignIntermediate(root, rootKey, csr, pki.IntermediateOptions{Validity: 12 * time.Hour, PermittedDomains: []string{testca.Domain}})
			if err != nil {
				t.Fatal(err)
			}
			iss, err := pki.NewIssuer(inter, s, root)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, _ := pki.GenerateKey(pki.KeyECDSAP256)
			leaf, err := iss.IssueLeaf(leafKey.Public(), []string{"web1." + testca.Domain}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignatureFrom(inter); err != nil {
				t.Error(err)
			}
		})
	}
}

// RSA の PSS（RFC 8017）の署名も頼める。
func TestRSAPSS(t *testing.T) {
	s, _, path := newSigner(t, pki.KeyRSA2048, "dump")
	digest := make([]byte, 32)
	if _, err := s.Sign(nil, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path + ".req")
	if err != nil {
		t.Fatal(err)
	}
	var req extsigner.Request
	if err := json.Unmarshal(data, &req); err != nil {
		t.Fatal(err)
	}
	if req.Format != extsigner.Format || req.KeyType != pki.KeyRSA2048 || req.InputKind != extsigner.InputDigest ||
		req.Hash != "SHA-256" || req.RSAPadding != "pss" || req.PSSSaltLength != 32 {
		t.Errorf("要求 %+v", req)
	}
}

// 失敗・時間切れ・壊れた出力・検証できない署名は、どれもエラーにする（署名を外に出さない）。
func TestSignerFailures(t *testing.T) {
	for mode, want := range map[string]string{
		"fail":    "HSM に接続できない",
		"sleep":   "2s",
		"garbage": "",
		"corrupt": "",
	} {
		t.Run(mode, func(t *testing.T) {
			s, _, _ := newSigner(t, pki.KeyECDSAP256, mode)
			err := s.Check()
			if err == nil {
				t.Fatal("エラーにならない")
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("エラー %v に %q が無い", err, want)
			}
		})
	}
}

// 別の鍵で署名するコマンド（鍵の取り違え）は、起動の時点の確認で止める。
func TestSignerWrongKey(t *testing.T) {
	s, _, path := newSigner(t, pki.KeyMLDSA65, "")
	other, err := pki.GenerateKey(pki.KeyMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := pki.SavePrivateKey(path, other); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(); err == nil || !strings.Contains(err.Error(), "検証できない") && !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("別の鍵の署名を受け付けた: %v", err)
	}
}

// コマンドは絶対パスで、所有者以外が書き換えられないこと。
func TestCheckCommand(t *testing.T) {
	dir := t.TempDir()
	cmd := filepath.Join(dir, "sign")
	if err := os.WriteFile(cmd, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(cmd); err != nil {
		t.Errorf("正しいコマンド: %v", err)
	}
	if err := extsigner.CheckCommand("sign"); err == nil {
		t.Error("相対パスを受け付けた")
	}
	if err := extsigner.CheckCommand(dir); err == nil {
		t.Error("ディレクトリを受け付けた")
	}
	if err := os.Chmod(cmd, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(cmd); err == nil {
		t.Error("グループが書き換えられるコマンドを受け付けた")
	}
	if err := os.Chmod(cmd, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(cmd); err == nil {
		t.Error("実行できないコマンドを受け付けた")
	}
	key, _ := pki.GenerateKey(pki.KeyECDSAP256)
	if _, err := extsigner.New([]string{cmd}, extsigner.MaxTimeout+time.Second, key.Public()); err == nil {
		t.Error("上限を超える待ち時間を受け付けた")
	}
}

// コマンドを他人が差し替えられる配置（シンボリックリンク・他人が書けるディレクトリ・他人の所有）は拒否する。
func TestCheckCommandPlacement(t *testing.T) {
	write := func(t *testing.T, dir string) string {
		t.Helper()
		p := filepath.Join(dir, "sign")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mkdir := func(t *testing.T, parent, name string, perm os.FileMode) string {
		t.Helper()
		d := filepath.Join(parent, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, perm); err != nil {
			t.Fatal(err)
		}
		return d
	}
	base := t.TempDir()

	safe := mkdir(t, base, "safe", 0o755)
	good := write(t, safe)
	if err := extsigner.CheckCommand(good); err != nil {
		t.Fatalf("正しい配置: %v", err)
	}

	link := filepath.Join(safe, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(link); err == nil {
		t.Error("シンボリックリンクを受け付けた")
	}

	open := mkdir(t, base, "open", 0o777)
	if err := extsigner.CheckCommand(write(t, open)); err == nil {
		t.Error("誰でも書けるディレクトリ（sticky なし）のコマンドを受け付けた")
	}
	// 親の親が誰でも書ける場合も、親ディレクトリごと置き換えられるので拒否する。
	nested := mkdir(t, open, "bin", 0o755)
	if err := extsigner.CheckCommand(write(t, nested)); err == nil {
		t.Error("親の親が誰でも書けるコマンドを受け付けた")
	}

	sticky := mkdir(t, base, "sticky", 0o777|os.ModeSticky)
	if err := extsigner.CheckCommand(write(t, sticky)); err != nil {
		t.Errorf("sticky のディレクトリ: %v", err)
	}

	// 途中の段がシンボリックリンクなら、リンクの先の実体の段も確かめる。
	if err := os.Symlink(safe, filepath.Join(base, "via-safe")); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(filepath.Join(base, "via-safe", "sign")); err != nil {
		t.Errorf("安全なディレクトリへのリンクを通るパス: %v", err)
	}
	openReal := mkdir(t, open, "real", 0o755)
	write(t, openReal)
	if err := os.Symlink(openReal, filepath.Join(base, "via-open")); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(filepath.Join(base, "via-open", "sign")); err == nil {
		t.Error("リンクの先が誰でも書けるディレクトリの下にあるコマンドを受け付けた")
	}

	// 所有者が root でも自分でもないファイル・ディレクトリ（root で動かしているときだけ確かめられる）。
	if os.Geteuid() != 0 {
		return
	}
	other := mkdir(t, base, "other", 0o755)
	p := write(t, other)
	if err := os.Chown(p, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(p); err == nil {
		t.Error("他人の所有のコマンドを受け付けた")
	}
	if err := os.Chown(p, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(other, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := extsigner.CheckCommand(p); err == nil {
		t.Error("他人の所有のディレクトリに置いたコマンドを受け付けた")
	}
}
