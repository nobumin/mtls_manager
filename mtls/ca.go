package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/nobumin/mtls_manager/internal/i18n"
)

// caStore は信頼するルート CA（Config.CAFile）を持ち、ファイルが変わったら読み直す（ルート CA の入れ替えで、
// アプリを再起動しなくてよいように）。読み直せないとき（書き換えの途中など）は、直前のルート CA を使い続ける。
type caStore struct {
	path     string
	interval time.Duration
	log      *slog.Logger

	mu        sync.Mutex
	lastCheck time.Time
	stamp     string
	roots     []*x509.Certificate
	pool      *x509.CertPool
}

func newCAStore(path string, interval time.Duration, log *slog.Logger) (*caStore, error) {
	c := &caStore{path: path, interval: interval, log: log}
	stamp, err := fileStamp(path)
	if err != nil {
		return nil, err
	}
	roots, pool, err := loadRoots(path)
	if err != nil {
		return nil, err
	}
	c.stamp, c.roots, c.pool, c.lastCheck = stamp, roots, pool, time.Now()
	return c, nil
}

// loadRoots はルート CA の証明書ファイルを読む。
func loadRoots(path string) ([]*x509.Certificate, *x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	roots, err := parseCerts(data)
	if err != nil {
		return nil, nil, fmt.Errorf(i18n.T("mtls: %s に証明書が無い", "mtls: no certificate in %s"), path)
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	return roots, pool, nil
}

func fileStamp(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", fi.ModTime().UnixNano(), fi.Size()), nil
}

// current は、いま信頼するルート CA を返す。間隔が過ぎていれば、ファイルが変わったかを確かめて読み直す。
func (c *caStore) current() ([]*x509.Certificate, *x509.CertPool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.lastCheck) >= c.interval {
		c.lastCheck = time.Now()
		c.reloadLocked()
	}
	return c.roots, c.pool
}

func (c *caStore) reloadLocked() {
	stamp, err := fileStamp(c.path)
	if err != nil {
		c.log.Warn(i18n.T("mtls: ルート CA のファイルを確認できない（直前のルート CA を使い続ける）", "mtls: cannot check the root CA file (keeps using the previous root CAs)"), "err", err)
		return
	}
	if stamp == c.stamp {
		return
	}
	roots, pool, err := loadRoots(c.path)
	if err != nil {
		c.log.Warn(i18n.T("mtls: ルート CA を読み直せない（直前のルート CA を使い続ける）", "mtls: cannot reload the root CAs (keeps using the previous root CAs)"), "err", err)
		return
	}
	c.stamp, c.roots, c.pool = stamp, roots, pool
	verified.reset()
	subjects := make([]string, 0, len(roots))
	for _, r := range roots {
		subjects = append(subjects, r.Subject.CommonName)
	}
	c.log.Info(i18n.T("mtls: ルート CA を読み直した", "mtls: reloaded the root CAs"), "roots", subjects)
}

// 相手の証明書の検証。ルート CA を読み直せるよう、tls パッケージの標準の検証（RootCAs / ClientCAs は作った時点で固定）の代わりに、
// その時点のルート CA で確かめる。同じ検証を 2 か所に置く:
//   - VerifyConnection（セッション再開でも呼ばれる。クライアント側はホスト名も確かめる）
//   - VerifyPeerCertificate（利用者が返り値の VerifyConnection を差し替えても、チェーンの検証が残るように。再開では呼ばれない）

// verifyChain は、certs（先頭が相手の証明書）が pool のルート CA につながり、用途（usage）が合うことを確かめる。
// dnsName が空でなければ、ホスト名も確かめる。
func verifyChain(certs []*x509.Certificate, pool *x509.CertPool, usage x509.ExtKeyUsage, dnsName string) error {
	if len(certs) == 0 {
		return errors.New(i18n.T("mtls: 相手が証明書を提示しなかった", "mtls: the peer presented no certificate"))
	}
	inters := x509.NewCertPool()
	for _, ic := range certs[1:] {
		inters.AddCert(ic)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inters, DNSName: dnsName, KeyUsages: []x509.ExtKeyUsage{usage}})
	if err != nil {
		return fmt.Errorf(i18n.T("mtls: 相手の証明書を検証できない: %w", "mtls: cannot verify the peer certificate: %w"), err)
	}
	verified.add(certs[0])
	return nil
}

// parseRaw は tls.Config.VerifyPeerCertificate に渡される証明書（DER）を読む。
func parseRaw(raw [][]byte) ([]*x509.Certificate, error) {
	certs := make([]*x509.Certificate, 0, len(raw))
	for _, der := range raw {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf(i18n.T("mtls: 相手の証明書を読めない: %w", "mtls: cannot parse the peer certificate: %w"), err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// verifyServer は、サーバ証明書がその時点のルート CA につながり、接続先のホスト名に一致することを確かめる
// （クライアント側の tls.Config.VerifyConnection。InsecureSkipVerify と組で使う。Go の推奨する方法）。
func (c *caStore) verifyServer(cs tls.ConnectionState) error {
	// ServerName は SNI に載せた名前で、IP アドレスに接続すると空になる（Go は IP を SNI に載せない）。
	// 空のまま検証するとホスト名を確かめないことになるので、拒否する（証明書には IP アドレスを載せないので、元から通らない）。
	if cs.ServerName == "" {
		return errors.New(i18n.T("mtls: ホスト名（DNS 名）で接続する（IP アドレスでの接続はホスト名を確かめられない。tls.Config.ServerName を指定する）", "mtls: connect by host name (DNS name); a connection by IP address cannot check the host name (set tls.Config.ServerName)"))
	}
	_, pool := c.current()
	return verifyChain(cs.PeerCertificates, pool, x509.ExtKeyUsageServerAuth, cs.ServerName)
}

// verifyClient は、クライアント証明書がその時点のルート CA につながることを確かめる（サーバ側の tls.Config.VerifyConnection。
// ClientAuth: tls.RequireAnyClientCert と組で使う）。
func (c *caStore) verifyClient(cs tls.ConnectionState) error {
	_, pool := c.current()
	return verifyChain(cs.PeerCertificates, pool, x509.ExtKeyUsageClientAuth, "")
}

// verifyRaw は tls.Config.VerifyPeerCertificate に設定する関数を返す。相手の証明書のチェーンが、その時点のルート CA に
// つながることを確かめる（ホスト名は確かめない。VerifyPeerCertificate には接続先の名前が渡されないため）。
func (c *caStore) verifyRaw(usage x509.ExtKeyUsage) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		certs, err := parseRaw(raw)
		if err != nil {
			return err
		}
		_, pool := c.current()
		return verifyChain(certs, pool, usage, "")
	}
}
