//go:build upstream

package upstream

import (
	"os/exec"
	"strings"
	"testing"
)

// TestStdlibSLHDSA は、Go の標準ライブラリに SLH-DSA（FIPS 205。ハッシュに基づく耐量子の署名）の公開のパッケージが入ったかを確かめる。
// ML-DSA と ML-KEM はどちらも格子（module lattice）に基づくので、格子への攻撃が進んだときに移れる、格子以外の耐量子の署名として見張る（#19 の続き）。
// 試験を動かしている Go（weekly.yml では最新の版）と同じ go コマンドで、標準ライブラリを go list で調べる（まだ無いパッケージは import できないため）。
func TestStdlibSLHDSA(t *testing.T) {
	cmd := exec.Command("go", "list", "std")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list std: %v", err)
	}
	var found []string
	for _, p := range strings.Fields(string(out)) {
		if strings.Contains(p, "slhdsa") && !strings.Contains(p, "internal") && !strings.HasPrefix(p, "vendor/") {
			found = append(found, p)
		}
	}
	if len(found) > 0 {
		t.Fatalf("Go の標準ライブラリに SLH-DSA のパッケージが入った（%s、%s）。鍵の種類に足す検討（crypto/x509・crypto/tls の対応も確かめる）を始め、この試験を消す",
			strings.Join(found, ", "), strings.TrimSpace(goVersion(t)))
	}
	t.Logf("Go の標準ライブラリに SLH-DSA の公開のパッケージはまだ無い（%s）", strings.TrimSpace(goVersion(t)))
}

func goVersion(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("go", "env", "GOVERSION")
	out, err := cmd.Output()
	if err != nil {
		return "?"
	}
	return string(out)
}
