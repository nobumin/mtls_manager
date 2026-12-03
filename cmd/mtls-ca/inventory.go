package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/inventory"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// showInventory は、有効なアカウントと証明書の暗号の方式を一覧し、受け付ける方式（設定の algorithms、または
// -cert-keys / -account-algorithms で試す値）の下で影響を受けるものに印を付ける。方式を止める前に使う。
func showInventory(args []string) error {
	var certKeys, accountAlgs string
	var affected bool
	cfg, db, err := openDB(args, "inventory", func(fs *flag.FlagSet) {
		fs.StringVar(&certKeys, "cert-keys", "", i18n.T("試す algorithms.cert_keys（カンマ区切り。省略すると設定の値）", "algorithms.cert_keys to try (comma-separated; defaults to the configured value)"))
		fs.StringVar(&accountAlgs, "account-algorithms", "", i18n.T("試す algorithms.account_algorithms（カンマ区切り。省略すると設定の値）", "algorithms.account_algorithms to try (comma-separated; defaults to the configured value)"))
		fs.BoolVar(&affected, "affected", false, i18n.T("影響を受けるものだけを表示する", "show only the affected entries"))
	})
	if err != nil {
		return err
	}
	defer db.Close()
	p := inventory.Policy{CertKeys: cfg.Algorithms.CertKeys, AccountAlgorithms: cfg.Algorithms.AccountAlgorithms}
	if certKeys != "" {
		p.CertKeys = splitList(certKeys)
		if err := pki.ValidateSubset("-cert-keys", p.CertKeys, pki.KeyTypes); err != nil {
			return err
		}
	}
	if accountAlgs != "" {
		p.AccountAlgorithms = splitList(accountAlgs)
		if err := pki.ValidateSubset("-account-algorithms", p.AccountAlgorithms, pki.AccountAlgorithms); err != nil {
			return err
		}
	}
	accounts, err := db.Accounts()
	if err != nil {
		return err
	}
	certs, err := db.Certs()
	if err != nil {
		return err
	}
	r := inventory.Build(accounts, certs, p, time.Now())
	printInventory(os.Stdout, r, p, affected)
	return nil
}

func printInventory(out io.Writer, r inventory.Report, p inventory.Policy, affected bool) {
	status := func(rejected bool) string {
		if rejected {
			return i18n.T("拒否される", "rejected")
		}
		return "OK"
	}
	orAll := func(l []string) string {
		if len(l) == 0 {
			return i18n.T("（狭めない）", "(not narrowed)")
		}
		return strings.Join(l, ",")
	}
	fmt.Fprintf(out, i18n.T("受け付ける方式: cert_keys=%s account_algorithms=%s\n\n", "Accepted algorithms: cert_keys=%s account_algorithms=%s\n\n"), orAll(p.CertKeys), orAll(p.AccountAlgorithms))

	fmt.Fprintln(out, i18n.T("アカウント（有効なもの）:", "Accounts (valid):"))
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ACCOUNT\tKEY\tALG\tEAB_KID\tVALID_CERTS\tCREATED\tSTATUS")
	for _, a := range r.Accounts {
		if affected && !a.Rejected {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", a.ID, a.KeyType, a.Algorithm, a.EABKeyID, a.ValidCerts, a.CreatedAt.Local().Format("2006-01-02 15:04"), status(a.Rejected))
	}
	_ = w.Flush()

	fmt.Fprintln(out, i18n.T("\n証明書（有効なもの）:", "\nCertificates (valid):"))
	w = tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SERIAL\tNAMES\tKEY\tNOT_AFTER\tACCOUNT\tSTATUS")
	for _, c := range r.Certs {
		if affected && !c.Rejected {
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", c.Serial, strings.Join(c.Names, ","), c.KeyType, c.NotAfter.Local().Format("2006-01-02 15:04"), c.AccountID, status(c.Rejected))
	}
	_ = w.Flush()

	fmt.Fprintf(out, i18n.T("\n影響: アカウント %d / %d 件（要求が拒否され、更新できなくなる。mtls-agent の account_key_type を先に変える）、証明書 %d / %d 件（同じ鍵の種類では更新できない。mtls-agent の key_type を先に変える）\n",
		"\nImpact: %d / %d accounts (their requests are rejected and they cannot renew; change account_key_type of mtls-agent first), %d / %d certificates (cannot be renewed with the same key type; change key_type of mtls-agent first)\n"),
		r.RejectedAccounts(), len(r.Accounts), r.RejectedCerts(), len(r.Certs))
}

// splitList はカンマ区切りの値を分ける（前後の空白は除く）。
func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
