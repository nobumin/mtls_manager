//go:build unix

package extsigner

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/nobumin/mtls_manager/internal/i18n"
)

// checkOwner は、所有者が root か mtls-ca を動かしている利用者であることを確かめる（ほかの利用者は、所有するファイル・ディレクトリを
// 権限にかかわらず書き換えられるため）。
func checkOwner(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf(i18n.T("署名のコマンド: %s の所有者を確かめられない", "signing command: cannot check the owner of %s"), path)
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf(i18n.T("署名のコマンド: %s の所有者（uid %d）が root でも mtls-ca の利用者でもない。所有者は、権限にかかわらずコマンドを差し替えられる", "signing command: %s is owned by uid %d, which is neither root nor the mtls-ca user; its owner could replace the command regardless of permissions"), path, uid)
	}
	return nil
}
