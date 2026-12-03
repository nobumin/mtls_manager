// Package version はビルド時に埋め込むバージョン情報を保持する。
package version

import "runtime"

// Version はリリース時に -ldflags "-X github.com/nobumin/mtls_manager/internal/version.Version=v1.2.3" で上書きする。
var Version = "dev"

// String は版と、ビルドに使った Go の版を返す（例: "v1.2.3 (go1.27.4)"）。
// 耐量子の署名（ML-DSA）などの対応は Go の版で決まるので、運用者が確かめられるように出す。
func String() string {
	return Version + " (" + runtime.Version() + ")"
}
