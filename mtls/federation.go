package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nobumin/mtls_manager/internal/federation"
	"github.com/nobumin/mtls_manager/internal/i18n"
)

// 連携版（設計 9-1）: 自分のルート CA（CAFile）に加えて、トラストバンドル（TrustBundleFile）の連携先のルート CA を、
// その範囲の名前に限って信頼する。
//   - 自分のルート CA と自分の範囲は、バンドルからは取らない（CAFile と、自分の中間 CA の名前制約から得る）
//   - バンドルは再起動なしで読み直す。署名・自分のルートの指紋・範囲の重なりを確かめ、満たさなければ使わない
//   - バンドルの有効期限が切れたら、連携先のルートだけを外す（自分のルートは信頼し続ける）
//   - 連携先のルートにつながる証明書は、DNS 名が 1 つ以上・ワイルドカードなし・DNS 名以外の SAN なし・範囲の内に限る

// trustStore は自分のルート CA と、検証を通った連携先を持つ。
type trustStore struct {
	// ca は自分のルート CA（CAFile）。ファイルが変わると読み直す（ルート CA の入れ替え）。
	ca         *caStore
	bundleFile string
	ownDomains []string
	src        *Source
	interval   time.Duration
	log        *slog.Logger

	mu        sync.Mutex
	lastCheck time.Time
	accepted  *federation.Verified
	lastErr   string
	expired   bool
}

func newTrustStore(c Config, src *Source, ca *caStore) (*trustStore, error) {
	t := &trustStore{ca: ca, bundleFile: c.TrustBundleFile, ownDomains: c.OwnDomains, src: src, interval: c.ReloadInterval, log: c.Logger}
	t.reload(time.Now())
	return t, nil
}

func parseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		c, rest, err := nextCert(data)
		if err != nil {
			return nil, err
		}
		if c == nil {
			break
		}
		out, data = append(out, c), rest
	}
	if len(out) == 0 {
		return nil, errors.New(i18n.T("証明書が無い", "no certificate"))
	}
	return out, nil
}

// partners は、いま信頼してよい連携先を返す。間隔が過ぎていればバンドルを読み直す。
func (t *trustStore) partners(now time.Time) []federation.TrustedPartner {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now.Sub(t.lastCheck) >= t.interval {
		t.reloadLocked(now)
	}
	if t.accepted == nil {
		return nil
	}
	if !now.Before(t.accepted.Bundle.Expires) {
		if !t.expired {
			t.log.Error(i18n.T("mtls: トラストバンドルの有効期限が切れた。連携先のルート CA を外す（自分のルート CA は信頼し続ける）", "mtls: the trust bundle has expired; removing partner root CAs (your own root CA stays trusted)"), "expires", t.accepted.Bundle.Expires)
			t.expired = true
			verified.reset()
		}
		return nil
	}
	return t.accepted.Partners
}

func (t *trustStore) reload(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reloadLocked(now)
}

func (t *trustStore) reloadLocked(now time.Time) {
	t.lastCheck = now
	v, err := t.load(now)
	// 古いバンドル（停止の前のもの等）にファイルを戻されても、受け入れない（mtls-agent と同じ比較。設計 9-1）。
	if err == nil && t.accepted != nil {
		prev, b := t.accepted.Bundle, v.Bundle
		switch {
		case b.Epoch == prev.Epoch && b.Seq < prev.Seq:
			err = fmt.Errorf(i18n.T("古いトラストバンドル（連番 %d < %d）", "older trust bundle (sequence %d < %d)"), b.Seq, prev.Seq)
		case b.Epoch != prev.Epoch && !b.IssuedAt.After(prev.IssuedAt):
			err = fmt.Errorf(i18n.T("エポックが変わったのに、発行時刻（%s）が直前のもの（%s）より新しくない", "the epoch changed but the issue time (%s) is not newer than the previous one (%s)"), b.IssuedAt, prev.IssuedAt)
		}
	}
	switch {
	case err == nil:
		if t.accepted == nil || v.Bundle.Epoch != t.accepted.Bundle.Epoch || v.Bundle.Seq != t.accepted.Bundle.Seq {
			verified.reset() // 連携先が変わったので、外れた連携先の相手を検証済みのまま残さない
			for _, d := range v.Dropped {
				t.log.Error(i18n.T("mtls: トラストバンドルの連携先を外した", "mtls: removed partners from the trust bundle"), "reason", d)
			}
			ids := make([]string, 0, len(v.Partners))
			for _, p := range v.Partners {
				ids = append(ids, p.ID)
			}
			t.log.Info(i18n.T("mtls: トラストバンドルを読み込んだ", "mtls: loaded the trust bundle"), "seq", v.Bundle.Seq, "partners", ids, "expires", v.Bundle.Expires)
		}
		t.accepted, t.lastErr, t.expired = v, "", false
	case errors.Is(err, federation.ErrBundleExpired):
		if t.accepted != nil {
			verified.reset()
		}
		t.accepted = nil
		if err.Error() != t.lastErr {
			t.log.Error(i18n.T("mtls: トラストバンドルの有効期限が切れている。連携先のルート CA を信頼しない（mtls-agent を確認する）", "mtls: the trust bundle has expired; partner root CAs are not trusted (check mtls-agent)"))
			t.lastErr = err.Error()
		}
	default:
		// 不正なバンドルは使わず、直前に受け入れたものを有効期限まで使う。
		if err.Error() != t.lastErr {
			t.log.Error(i18n.T("mtls: トラストバンドルを使えない（直前のものを有効期限まで使う）", "mtls: cannot use the trust bundle (the previous one is used until it expires)"), "err", err)
			t.lastErr = err.Error()
		}
	}
}

func (t *trustStore) load(now time.Time) (*federation.Verified, error) {
	data, err := os.ReadFile(t.bundleFile)
	if err != nil {
		return nil, err
	}
	inter, err := t.ownIntermediate()
	if err != nil {
		return nil, err
	}
	ownRoots, ownPool := t.ca.current()
	scope, err := federation.OwnScope(inter, ownPool, t.ownDomains)
	if err != nil {
		return nil, err
	}
	return federation.Verify(strings.TrimSpace(string(data)), federation.VerifyOptions{
		OwnRoots: ownRoots, OwnScope: scope, SignerConstraints: inter.PermittedDNSDomains, Now: now,
	})
}

// ownIntermediate は自分の証明書（fullchain）から、自分の証明書を発行した中間 CA を得る。
func (t *trustStore) ownIntermediate() (*x509.Certificate, error) {
	cert := t.src.Certificate()
	if len(cert.Certificate) < 2 {
		return nil, errors.New(i18n.T("CertFile に中間 CA が無い（連携版では fullchain を指定する）", "CertFile contains no intermediate CA (use the fullchain for federation)"))
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err == nil && leaf.CheckSignatureFrom(c) == nil {
			return c, nil
		}
	}
	return nil, errors.New(i18n.T("自分の証明書を発行した中間 CA が CertFile に無い", "the intermediate CA that issued your certificate is not in CertFile"))
}

// verifyConnection は、自分のルート CA または連携先のルート CA（範囲の内に限る）につながることを確かめる。
// server が true ならクライアント証明書を、false ならサーバ証明書（ホスト名も）を確かめる。
func (t *trustStore) verifyConnection(server bool, allowed []string) func(tls.ConnectionState) error {
	allowed = slices.Clone(allowed)
	return func(cs tls.ConnectionState) error {
		// クライアント側の ServerName は SNI に載せた名前で、IP アドレスに接続すると空になる（Go は IP を SNI に載せない）。
		// 空のまま検証するとホスト名を確かめないことになるので、拒否する。
		if !server && cs.ServerName == "" {
			return errors.New(i18n.T("mtls: 連携版のクライアントは、ホスト名（DNS 名）で接続する（IP アドレスでの接続はホスト名を確かめられない。tls.Config.ServerName を指定する）", "mtls: federation clients must connect by host name (DNS name); a connection by IP address cannot check the host name (set tls.Config.ServerName)"))
		}
		dnsName := ""
		if !server {
			dnsName = cs.ServerName
		}
		viaOwn, err := t.verifyChain(cs.PeerCertificates, server, dnsName)
		if err != nil {
			return err
		}
		if len(allowed) > 0 {
			return VerifyPeer(allowed)(cs)
		}
		// AllowAnyPeer（サーバ側で AllowedPeers が空）は、自分のルートにつながる相手だけに効く。
		// 連携先の相手は、必ず AllowedPeers に一致すること（信頼が黙って組織の外へ広がらないように）。
		if server && !viaOwn {
			return fmt.Errorf(i18n.T("mtls: 連携先の相手 %v は AllowedPeers に一致しない（AllowAnyPeer は自分の組織の相手にだけ効く）", "mtls: partner peer %v does not match AllowedPeers (AllowAnyPeer applies only to peers of your own organization)"), cs.PeerCertificates[0].DNSNames)
		}
		return nil
	}
}

// verifyRaw は tls.Config.VerifyPeerCertificate に設定する関数を返す。チェーンと連携先の範囲だけを確かめる
// （ホスト名は確かめない。返り値の VerifyConnection を利用者が差し替えても、信頼しない相手を受け入れないように）。
func (t *trustStore) verifyRaw(server bool) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		certs, err := parseRaw(raw)
		if err != nil {
			return err
		}
		_, err = t.verifyChain(certs, server, "")
		return err
	}
}

// verifyChain は、certs（先頭が相手の証明書）が自分のルート CA、または連携先のルート CA（範囲の内に限る）に
// つながることを確かめる。viaOwn は自分のルート CA につながったかどうか。dnsName が空でなければホスト名も確かめる。
func (t *trustStore) verifyChain(certs []*x509.Certificate, server bool, dnsName string) (viaOwn bool, err error) {
	if len(certs) == 0 {
		return false, errors.New(i18n.T("mtls: 相手が証明書を提示しなかった", "mtls: the peer presented no certificate"))
	}
	leaf := certs[0]
	inters := x509.NewCertPool()
	for _, c := range certs[1:] {
		inters.AddCert(c)
	}
	partners := t.partners(time.Now())
	ownRoots, ownPool := t.ca.current()
	roots := ownPool.Clone()
	for _, p := range partners {
		for _, r := range p.Roots {
			roots.AddCert(r)
		}
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: dnsName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if !server {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	chains, err := leaf.Verify(opts)
	if err != nil {
		return false, fmt.Errorf(i18n.T("mtls: 相手の証明書を検証できない: %w", "mtls: cannot verify the peer certificate: %w"), err)
	}
	var reasons []string
	viaPartner := false
	for _, chain := range chains {
		root := chain[len(chain)-1]
		if slices.ContainsFunc(ownRoots, root.Equal) {
			verified.add(leaf)
			return true, nil
		}
		for _, p := range partners {
			if !slices.ContainsFunc(p.Roots, root.Equal) {
				continue
			}
			if err := federation.CheckPeer(leaf, p.Domains); err != nil {
				reasons = append(reasons, fmt.Sprintf(i18n.T("連携先 %s: %v", "partner %s: %v"), p.ID, err))
				continue
			}
			viaPartner = true
		}
	}
	if !viaPartner {
		if len(reasons) == 0 {
			reasons = append(reasons, i18n.T("信頼するルート CA につながらない", "does not chain to a trusted root CA"))
		}
		return false, fmt.Errorf(i18n.T("mtls: 相手 %v を受け入れない（%s）", "mtls: rejecting peer %v (%s)"), leaf.DNSNames, strings.Join(reasons, "、"))
	}
	verified.add(leaf)
	return false, nil
}

// nextCert は PEM の次の証明書を返す（無ければ nil）。
func nextCert(data []byte) (*x509.Certificate, []byte, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, nil, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		return c, data, nil
	}
}
