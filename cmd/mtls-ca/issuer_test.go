package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/testca"
)

// 見本の外部の署名プロセス（examples/extsigner）を組み立て、intermediate_signer で中間 CA を読み、証明書を発行できる。
// 鍵と証明書はテストの実行時に生成する。
func TestLoadIssuerWithExternalSigner(t *testing.T) {
	if testing.Short() {
		t.Skip("見本のコマンドを組み立てるので -short では飛ばす")
	}
	dir := t.TempDir()
	signer := filepath.Join(dir, "extsigner")
	build := exec.Command("go", "build", "-o", signer, "../../examples/extsigner")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	if err := os.Chmod(signer, 0o755); err != nil {
		t.Fatal(err)
	}

	for _, kt := range []string{pki.KeyECDSAP256, pki.KeyRSA2048, pki.KeyEd25519, pki.KeyMLDSA65} {
		t.Run(kt, func(t *testing.T) {
			iss, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP384, kt, testca.Domain)
			d := t.TempDir()
			write := func(name string, data []byte) string {
				p := filepath.Join(d, name)
				if err := pki.WriteNewFile(p, data, 0o600); err != nil {
					t.Fatal(err)
				}
				return p
			}
			keyPEM, err := pki.MarshalPrivateKeyPEM(iss.Key)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &config.CA{
				RootCert:           write("root.pem", pki.EncodeCertsPEM(iss.Root)),
				IntermediateCert:   write("inter.pem", pki.EncodeCertsPEM(iss.Cert)),
				IntermediateSigner: &config.ExternalSigner{Command: []string{signer, write("inter.key", keyPEM)}, Timeout: config.Duration(10 * time.Second)},
			}
			got, err := loadIssuer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, _ := pki.GenerateKey(pki.KeyECDSAP256)
			leaf, err := got.IssueLeaf(leafKey.Public(), []string{"web1." + testca.Domain}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err := leaf.CheckSignatureFrom(iss.Cert); err != nil {
				t.Error(err)
			}
		})
	}

	// 中間 CA の証明書と違う鍵を指すと、起動の時点で止まる。
	iss, _ := testca.NewIssuerWithKeyTypes(t, pki.KeyECDSAP256, pki.KeyECDSAP256, testca.Domain)
	other, _ := pki.GenerateKey(pki.KeyECDSAP256)
	keyPEM, _ := pki.MarshalPrivateKeyPEM(other)
	d := t.TempDir()
	_ = pki.WriteNewFile(filepath.Join(d, "root.pem"), pki.EncodeCertsPEM(iss.Root), 0o600)
	_ = pki.WriteNewFile(filepath.Join(d, "inter.pem"), pki.EncodeCertsPEM(iss.Cert), 0o600)
	_ = pki.WriteNewFile(filepath.Join(d, "other.key"), keyPEM, 0o600)
	_, err := loadIssuer(&config.CA{
		RootCert: filepath.Join(d, "root.pem"), IntermediateCert: filepath.Join(d, "inter.pem"),
		IntermediateSigner: &config.ExternalSigner{Command: []string{signer, filepath.Join(d, "other.key")}},
	})
	if err == nil || !strings.Contains(err.Error(), "intermediate_signer") {
		t.Fatalf("別の鍵を指すコマンドで起動できた: %v", err)
	}
}
