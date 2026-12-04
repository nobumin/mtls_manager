// Package agent は mtls-agent の本体。ACME で証明書を取得し、期限の前に自動で更新する。
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/names"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/version"
)

// EnvEABHMAC は EAB の HMAC 鍵を渡す環境変数（hmac_file の代わり）。
const EnvEABHMAC = "MTLS_AGENT_EAB_HMAC"

// Agent は証明書の取得・更新を行う。
type Agent struct {
	cfg *config.Agent
	log *slog.Logger
	// roots は信頼するルート CA。ルート CA の入れ替え中は新旧の 2 枚を並べる。
	roots []*x509.Certificate
	pool  *x509.CertPool
	http  *http.Client

	mu     sync.Mutex
	client *acme.Client

	// fed は連携版（トラストバンドル）の、プロセスの中だけの状態。
	fed fedRuntime

	// reloader は、手動の更新要求（SIGHUP）のときに設定を読み直す関数（SetReloader）。nil なら読み直さない。
	reloader func() (*config.Agent, error)
}

// New は Agent を作る。
func New(cfg *config.Agent, log *slog.Logger) (*Agent, error) {
	roots, pool, hc, err := trust(cfg)
	if err != nil {
		return nil, err
	}
	return &Agent{cfg: cfg, log: log, roots: roots, pool: pool, http: hc, fed: fedRuntime{hookBackoff: backoff{min: minBackoff, max: maxBackoff}}}, nil
}

// Status は現在の証明書の状態。
type Status struct {
	Exists   bool
	Names    []string
	Serial   string
	NotAfter time.Time
	RenewAt  time.Time
	// Algorithms は、末端の証明書・発行した中間 CA・信頼するルート CA の鍵の種類と署名方式（クリプト・アジリティの棚卸し用）。
	Algorithms []CertAlgorithm
	// Reason は更新が必要な理由。空なら更新不要。
	Reason string
}

// CertAlgorithm は証明書 1 枚の鍵の種類と署名方式。
type CertAlgorithm struct {
	// Role は「末端の証明書」「中間 CA」「ルート CA」（表示の言語に従う）。
	Role    string
	Subject string
	// KeyType は鍵の種類（設定の key_type と同じ表記。例: "ecdsa-p256"）。
	KeyType string
	// Signature はこの証明書の署名方式（発行者の鍵で決まる。例: "ECDSA-SHA256"）。
	Signature string
	NotAfter  time.Time
}

func certAlgorithm(role string, c *x509.Certificate) CertAlgorithm {
	return CertAlgorithm{Role: role, Subject: c.Subject.CommonName, KeyType: pki.KeyTypeOf(c.PublicKey), Signature: c.SignatureAlgorithm.String(), NotAfter: c.NotAfter}
}

// algorithms は、末端の証明書・それを発行した中間 CA・信頼するルート CA の方式を並べる。
func (a *Agent) algorithms(leaf *x509.Certificate, inters []*x509.Certificate) []CertAlgorithm {
	out := []CertAlgorithm{certAlgorithm(i18n.T("末端の証明書", "end-entity certificate"), leaf)}
	for _, c := range inters {
		if leaf.CheckSignatureFrom(c) == nil {
			out = append(out, certAlgorithm(i18n.T("中間 CA", "intermediate CA"), c))
			break
		}
	}
	for _, r := range a.roots {
		out = append(out, certAlgorithm(i18n.T("ルート CA", "root CA"), r))
	}
	return out
}

// NeedsRenewal は更新が必要かを返す。
func (s Status) NeedsRenewal() bool { return s.Reason != "" }

// Check は出力済みの証明書を調べ、更新が必要かを判断する。
func (a *Agent) Check(now time.Time) Status {
	certs, err := pki.LoadCerts(a.cfg.Output.Cert)
	if err != nil {
		return Status{Reason: i18n.T("証明書が無い、または読めない", "certificate missing or unreadable")}
	}
	leaf := certs[0]
	saved := a.loadState()
	st := Status{
		Exists: true, Names: leaf.DNSNames, Serial: serialHex(leaf), NotAfter: leaf.NotAfter,
		RenewAt: renewAt(leaf, saved, a.cfg.Renew.Fraction),
	}
	st.Algorithms = a.algorithms(leaf, slices.Concat(certs[1:], a.intermediates(saved)))
	key, err := pki.LoadPrivateKey(a.cfg.Output.Key)
	if err != nil && a.cfg.Output.KeyFileMode() != 0o600 {
		// 0640 の鍵は CheckPrivateFile を通らないので、権限を問わずに読む。
		key, err = loadKeyAnyMode(a.cfg.Output.Key)
	}
	switch {
	case err != nil:
		st.Reason = i18n.T("秘密鍵が無い、または読めない", "private key missing or unreadable")
	case !pki.PublicKeyEqual(leaf.PublicKey, key.Public()):
		st.Reason = i18n.T("証明書と秘密鍵が対応していない", "certificate and private key do not match")
	case !slices.Equal(normalized(leaf.DNSNames), a.cfg.Names):
		st.Reason = fmt.Sprintf(i18n.T("名前が設定と違う（証明書 %v、設定 %v）", "names differ from the configuration (certificate %v, configuration %v)"), leaf.DNSNames, a.cfg.Names)
	case a.verifyChain(leaf, a.intermediates(saved)) != nil:
		st.Reason = i18n.T("ルート CA につながらない（CA が変わった可能性）", "does not chain to the root CA (the CA may have changed)")
	case !now.Before(leaf.NotAfter):
		st.Reason = i18n.T("有効期限が切れている", "expired")
	case !now.Before(st.RenewAt):
		st.Reason = i18n.T("更新時期を過ぎた", "renewal time passed")
	}
	return st
}

func loadKeyAnyMode(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParsePrivateKeyPEM(data)
}

func normalized(list []string) []string {
	out := make([]string, 0, len(list))
	for _, n := range list {
		out = append(out, names.Normalize(n))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// intermediates はチェーンの検証に使う中間 CA を集める。内部状態（<account_key>.state.json）に保存したものを必ず含めるので、
// chain / fullchain を出力しない設定でも検証できる（出力済みのファイルにあるものも加える）。
func (a *Agent) intermediates(saved *state) []*x509.Certificate {
	var out []*x509.Certificate
	if saved != nil && saved.IntermediatesPEM != "" {
		if c, err := pki.ParseCertsPEM([]byte(saved.IntermediatesPEM)); err == nil {
			out = append(out, c...)
		}
	}
	if a.cfg.Output.Chain != "" {
		if c, err := pki.LoadCerts(a.cfg.Output.Chain); err == nil {
			out = append(out, c...)
		}
	}
	if a.cfg.Output.Fullchain != "" {
		if c, err := pki.LoadCerts(a.cfg.Output.Fullchain); err == nil && len(c) > 1 {
			out = append(out, c[1:]...)
		}
	}
	return out
}

// renewAt は更新時期を返す。取得した時刻が分かれば、そこから有効期間の fraction を数える
// （CA は NotBefore を過去にずらすので、NotBefore から数えると、有効期間が短いときに発行直後から更新時期を過ぎてしまう）。
func renewAt(leaf *x509.Certificate, saved *state, fraction float64) time.Time {
	start := leaf.NotBefore
	if saved != nil && saved.Serial == serialHex(leaf) && saved.ObtainedAt.After(start) && saved.ObtainedAt.Before(leaf.NotAfter) {
		start = saved.ObtainedAt
	}
	return start.Add(time.Duration(float64(leaf.NotAfter.Sub(start)) * fraction))
}

func serialHex(c *x509.Certificate) string { return fmt.Sprintf("%x", c.SerialNumber) }

func (a *Agent) verifyChain(leaf *x509.Certificate, inters []*x509.Certificate) error {
	ipool := x509.NewCertPool()
	for _, c := range inters {
		ipool.AddCert(c)
	}
	for _, ku := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: a.pool, Intermediates: ipool, KeyUsages: []x509.ExtKeyUsage{ku}, CurrentTime: leaf.NotBefore.Add(time.Minute)}); err != nil {
			return err
		}
	}
	return nil
}

// acmeClient はアカウントを用意した ACME クライアントを返す（初回はアカウント鍵の作成と EAB での登録）。
func (a *Agent) acmeClient(ctx context.Context) (*acme.Client, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client != nil {
		return a.client, nil
	}
	key, err := a.accountKey()
	if err != nil {
		return nil, err
	}
	if t := pki.KeyTypeOf(key.Public()); t != a.cfg.AccountKeyType {
		// 設定の account_key_type と違えば、新しい鍵で登録し直す。できなければ今の鍵で続ける（CA がまだ受け付けていれば動く）。
		if nk, rerr := a.replaceAccountKey(ctx, t, key); rerr != nil {
			a.log.Warn(i18n.T("アカウント鍵を account_key_type に入れ替えられない（今の鍵で続ける）", "cannot replace the account key with account_key_type (continuing with the current key)"),
				"current", t, "account_key_type", a.cfg.AccountKeyType, "err", rerr)
		} else {
			key = nk
		}
	}
	c := &acme.Client{Key: key, DirectoryURL: a.cfg.CAURL, HTTPClient: a.http, UserAgent: "mtls-agent/" + version.Version}
	_, err = c.GetReg(ctx, "")
	if errors.Is(err, acme.ErrNoAccount) {
		hmacKey, herr := a.eabHMAC()
		if herr != nil {
			return nil, herr
		}
		_, err = c.Register(ctx, &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: a.cfg.EAB.KID, Key: hmacKey}}, acme.AcceptTOS)
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			err = nil
		}
		if err == nil {
			a.log.Info(i18n.T("CA にアカウントを登録した", "registered an account with the CA"), "eab_kid", a.cfg.EAB.KID)
		}
	}
	if err != nil {
		return nil, fmt.Errorf(i18n.T("アカウントを用意できない: %w", "cannot prepare the account: %w"), err)
	}
	// 入れ替えの後に残った古いアカウントを無効化する（入れ替えた直後と、前回できなかったときの再試行）。
	a.retireOldAccount(ctx, c.Key)
	a.client = c
	return c, nil
}

func (a *Agent) accountKey() (crypto.Signer, error) {
	key, err := pki.LoadPrivateKey(a.cfg.AccountKey)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("account_key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.cfg.AccountKey), 0o700); err != nil {
		return nil, err
	}
	key, err = pki.GenerateKey(a.cfg.AccountKeyType)
	if err != nil {
		return nil, err
	}
	if err := pki.SavePrivateKey(a.cfg.AccountKey, key); err != nil {
		return nil, fmt.Errorf("account_key: %w", err)
	}
	a.log.Info(i18n.T("アカウント鍵を作成した", "created the account key"), "path", a.cfg.AccountKey)
	return key, nil
}

// replaceAccountKey は account_key_type の鍵に入れ替える。手順:
//  1. 新しい鍵を account_key.new に保存する（前回の失敗で残っていて、種類が合えばそれを使い直す。失敗のたびにアカウントが増えないように）
//  2. ACME の keyChange で、今のアカウントの鍵を新しい鍵に替える（rolloverAccountKey。アカウントはそのままで、EAB は要らない）。
//     できなければ（CA が今の鍵の方式をもう受け付けていない等）、EAB で新しいアカウントを登録する。
//     どちらも、済むまで account_key は変えない
//  3. EAB で登録したときは、古い鍵を account_key.old に退避する（古いアカウントの無効化に使う）
//  4. account_key を新しい鍵に置き換える
//  5. 古い鍵で古いアカウントを無効化する（retireOldAccount。account_key.old があるときだけ。できなければ残して警告する）
func (a *Agent) replaceAccountKey(ctx context.Context, current string, old crypto.Signer) (crypto.Signer, error) {
	pending := a.cfg.AccountKey + newKeySuffix
	key, err := pki.LoadPrivateKey(pending)
	if err != nil || pki.KeyTypeOf(key.Public()) != a.cfg.AccountKeyType {
		if key, err = pki.GenerateKey(a.cfg.AccountKeyType); err != nil {
			return nil, err
		}
		data, err := pki.MarshalPrivateKeyPEM(key)
		if err != nil {
			return nil, err
		}
		if err := pki.WriteFileAtomic(pending, data, 0o600); err != nil {
			return nil, fmt.Errorf("account_key: %w", err)
		}
	}
	how := "keyChange"
	retire, rerr := a.rolloverAccountKey(ctx, old, key)
	if rerr != nil {
		a.log.Info(i18n.T("keyChange でアカウント鍵を入れ替えられないので、EAB で登録し直す", "cannot change the account key with keyChange; registering again with EAB"), "err", rerr)
		hmacKey, err := a.eabHMAC()
		if err != nil {
			return nil, fmt.Errorf(i18n.T("keyChange: %v、EAB: %w", "keyChange: %v, EAB: %w"), rerr, err)
		}
		c := a.newACMEClient(key)
		_, err = c.Register(ctx, &acme.Account{ExternalAccountBinding: &acme.ExternalAccountBinding{KID: a.cfg.EAB.KID, Key: hmacKey}}, acme.AcceptTOS)
		if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return nil, fmt.Errorf(i18n.T("keyChange: %v、EAB: %w", "keyChange: %v, EAB: %w"), rerr, err)
		}
		retire, how = true, "eab"
	}
	if retire {
		if err := a.saveOldAccountKey(old); err != nil {
			return nil, err
		}
	}
	data, err := pki.MarshalPrivateKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := pki.WriteFileAtomic(a.cfg.AccountKey, data, 0o600); err != nil {
		// account_key は古い鍵のまま。同じ鍵の .old を残すと「入れ替えが済んだ後の古い鍵」と区別できないので消す。
		// keyChange が済んでいれば CA では新しい鍵になっているが、account_key.new が残るので次の入れ替えで使われる。
		if retire {
			_ = os.Remove(a.cfg.AccountKey + oldKeySuffix)
		}
		return nil, fmt.Errorf("account_key: %w", err)
	}
	_ = os.Remove(pending)
	a.log.Info(i18n.T("アカウント鍵を入れ替えた", "replaced the account key"),
		"from", current, "to", a.cfg.AccountKeyType, "method", how)
	return key, nil
}

// rolloverAccountKey は、今の鍵（old）のアカウントの鍵を ACME の keyChange で新しい鍵（key）に替える。
// 新しい鍵がすでにアカウントを持っていれば（前回、CA で入れ替えた後や EAB で登録した後に、account_key を書き換える前に止まった）、
// keyChange はせずに retire=true を返す。古い鍵のアカウントが残っていれば retireOldAccount で無効化する（keyChange が済んでいれば、古い鍵のアカウントは無い）。
func (a *Agent) rolloverAccountKey(ctx context.Context, old, key crypto.Signer) (retire bool, err error) {
	if _, err := a.newACMEClient(key).GetReg(ctx, ""); err == nil {
		return true, nil
	}
	// 今の鍵のアカウントを先に引く。AccountKeyRollover は、アカウントを引けなかった理由（CA が今の鍵の方式をもう受け付けない
	// badSignatureAlgorithm など）を捨てて "account does not exist" を返すので、ここで引いて本当の理由を返す。
	c := a.newACMEClient(old)
	acct, err := c.GetReg(ctx, "")
	if err != nil {
		return false, err
	}
	c.KID = acme.KeyID(acct.URI)
	return false, c.AccountKeyRollover(ctx, key)
}

func (a *Agent) newACMEClient(key crypto.Signer) *acme.Client {
	return &acme.Client{Key: key, DirectoryURL: a.cfg.CAURL, HTTPClient: a.http, UserAgent: "mtls-agent/" + version.Version}
}

// saveOldAccountKey は古い鍵を account_key.old に退避する。前の入れ替えの古い鍵（まだ無効化できていない別の鍵）が
// 残っていれば、それを失わないよう入れ替えをやめる（retireOldAccount が済むか、CA の管理者が無効化して消すまで）。
func (a *Agent) saveOldAccountKey(old crypto.Signer) error {
	path := a.cfg.AccountKey + oldKeySuffix
	prev, err := pki.LoadPrivateKey(path)
	switch {
	case err == nil && pki.PublicKeyEqual(prev.Public(), old.Public()):
		return nil // 前回、置き換える前に止まった（同じ鍵を退避済み）
	case err == nil:
		return fmt.Errorf(i18n.T("前の入れ替えの古い鍵 %s がまだ残っている（古いアカウントを無効化してから消す）", "the old key from the previous replacement %s is still there (deactivate the old account, then remove it)"), path)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("account_key: %w", err)
	}
	data, err := pki.MarshalPrivateKeyPEM(old)
	if err != nil {
		return err
	}
	if err := pki.WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("account_key: %w", err)
	}
	return nil
}

// 入れ替えの途中の鍵ファイル（account_key に付ける接尾辞）。
const (
	newKeySuffix = ".new" // 登録が済むまでの新しい鍵
	oldKeySuffix = ".old" // 古いアカウントを無効化するまでの古い鍵
)

// retireOldAccount は、account_key.old があれば、その鍵の古いアカウントを CA で無効化して account_key.old を消す。
// CA がその鍵の方式をもう受け付けていない等で無効化できなければ、警告して account_key.old を残す（次に CA へつなぐときにまた試す）。
// account_key.old が今の鍵（current）と同じなら、入れ替えが済む前に止まったもの（今のアカウントの鍵）なので、無効化せずに消す。
func (a *Agent) retireOldAccount(ctx context.Context, current crypto.Signer) {
	path := a.cfg.AccountKey + oldKeySuffix
	old, err := pki.LoadPrivateKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		a.log.Warn(i18n.T("退避した古いアカウント鍵を読めない", "cannot read the saved old account key"), "path", path, "err", err)
		return
	}
	if pki.PublicKeyEqual(old.Public(), current.Public()) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			a.log.Warn(i18n.T("退避した古いアカウント鍵を消せない", "cannot remove the saved old account key"), "path", path, "err", err)
		}
		return
	}
	c := &acme.Client{Key: old, DirectoryURL: a.cfg.CAURL, HTTPClient: a.http, UserAgent: "mtls-agent/" + version.Version}
	acct, err := c.GetReg(ctx, "")
	switch {
	case errors.Is(err, acme.ErrNoAccount):
		// CA に無い（もう消えている）。無効化するものが無い。
	case err != nil:
		a.log.Warn(i18n.T("古いアカウントを無効化できない（古い鍵は残す。CA の管理者が mtls-ca deactivate-account で無効化できる）", "cannot deactivate the old account (the old key is kept; the CA administrator can deactivate it with mtls-ca deactivate-account)"),
			"path", path, "err", err)
		return
	case acct.Status != acme.StatusDeactivated:
		if err := c.DeactivateReg(ctx); err != nil {
			a.log.Warn(i18n.T("古いアカウントを無効化できない（古い鍵は残す。CA の管理者が mtls-ca deactivate-account で無効化できる）", "cannot deactivate the old account (the old key is kept; the CA administrator can deactivate it with mtls-ca deactivate-account)"),
				"path", path, "account", acct.URI, "err", err)
			return
		}
		a.log.Info(i18n.T("古いアカウントを無効化した", "deactivated the old account"), "account", acct.URI)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		a.log.Warn(i18n.T("退避した古いアカウント鍵を消せない", "cannot remove the saved old account key"), "path", path, "err", err)
	}
}

func (a *Agent) eabHMAC() ([]byte, error) {
	if a.cfg.EAB.KID == "" {
		return nil, errors.New(i18n.T("初回の登録には eab.kid が必要（mtlsctl eab create で発行する）", "the first registration requires eab.kid (issue one with mtlsctl eab create)"))
	}
	raw := os.Getenv(EnvEABHMAC)
	if raw == "" {
		if a.cfg.EAB.HMACFile == "" {
			return nil, fmt.Errorf(i18n.T("初回の登録には eab.hmac_file か環境変数 %s が必要", "the first registration requires eab.hmac_file or the environment variable %s"), EnvEABHMAC)
		}
		data, err := pki.ReadPrivateFile(a.cfg.EAB.HMACFile)
		if err != nil {
			return nil, fmt.Errorf("eab.hmac_file: %w", err)
		}
		raw = string(data)
	}
	raw = strings.TrimSpace(raw)
	key, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		return nil, errors.New(i18n.T("EAB の HMAC 鍵を base64url として解釈できない", "cannot decode the EAB HMAC key as base64url"))
	}
	return key, nil
}

// Obtain は証明書を取得してファイルに書き、更新後のコマンドを実行する。
func (a *Agent) Obtain(ctx context.Context) (err error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Renew.Timeout.D())
	defer cancel()
	defer func() {
		if needsReregistration(err) {
			// CA 側でアカウントが失われた（データベースを古いバックアップから戻した等）。
			// 使い回しのクライアントを捨て、次の試行で EAB による再登録からやり直す。
			a.log.Warn(i18n.T("CA がアカウントを受け付けない。次の試行でアカウントを確認し直す", "the CA does not accept the account; it will be checked again on the next attempt"), "err", err)
			a.mu.Lock()
			a.client = nil
			a.mu.Unlock()
		}
	}()
	c, err := a.acmeClient(ctx)
	if err != nil {
		return err
	}
	order, err := c.AuthorizeOrder(ctx, acme.DomainIDs(a.cfg.Names...))
	if err != nil {
		return fmt.Errorf(i18n.T("注文できない: %w", "cannot place the order: %w"), err)
	}

	resp, err := newResponder(a.cfg.Challenge, c)
	if err != nil {
		return err
	}
	defer resp.close()
	var pending []string
	for _, u := range order.AuthzURLs {
		z, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if z.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, ch := range z.Challenges {
			if ch.Type == a.cfg.Challenge.Type {
				chal = ch
			}
		}
		if chal == nil {
			return fmt.Errorf(i18n.T("CA が %s のチャレンジを提示しなかった", "the CA did not offer a %s challenge"), a.cfg.Challenge.Type)
		}
		if err := resp.add(chal.Token, z.Identifier.Value); err != nil {
			return err
		}
		if _, err := c.Accept(ctx, chal); err != nil {
			return fmt.Errorf(i18n.T("チャレンジを開始できない: %w", "cannot start the challenge: %w"), err)
		}
		pending = append(pending, u)
	}
	for _, u := range pending {
		if _, err := c.WaitAuthorization(ctx, u); err != nil {
			return fmt.Errorf(i18n.T("所有確認に失敗した: %w", "ownership validation failed: %w"), err)
		}
	}
	resp.close()

	key, err := pki.GenerateKey(a.cfg.KeyType)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: a.cfg.Names}, key)
	if err != nil {
		return err
	}
	ders, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf(i18n.T("発行に失敗した: %w", "issuance failed: %w"), err)
	}
	chain := make([]*x509.Certificate, 0, len(ders))
	for _, d := range ders {
		cert, err := x509.ParseCertificate(d)
		if err != nil {
			return fmt.Errorf(i18n.T("発行された証明書を解釈できない: %w", "cannot parse the issued certificate: %w"), err)
		}
		chain = append(chain, cert)
	}
	if err := a.checkIssued(chain, key); err != nil {
		return fmt.Errorf(i18n.T("発行された証明書が想定と違う: %w", "the issued certificate is not as expected: %w"), err)
	}
	// 内部状態を先に保存する（失敗したら出力を書き換えずにやり直す）。
	if err := a.saveState(chain[0], chain[1:], time.Now()); err != nil {
		return fmt.Errorf(i18n.T("内部状態を保存できない: %w", "cannot save the internal state: %w"), err)
	}
	if err := a.write(chain, key); err != nil {
		return fmt.Errorf(i18n.T("証明書を書き出せない: %w", "cannot write the certificate: %w"), err)
	}
	a.log.Info(i18n.T("証明書を更新した", "renewed the certificate"), "names", a.cfg.Names, "serial", serialHex(chain[0]), "not_after", chain[0].NotAfter)
	a.runHook(ctx)
	return nil
}

func (a *Agent) checkIssued(chain []*x509.Certificate, key crypto.Signer) error {
	if len(chain) == 0 {
		return errors.New(i18n.T("証明書が空", "the certificate is empty"))
	}
	leaf := chain[0]
	if !pki.PublicKeyEqual(leaf.PublicKey, key.Public()) {
		return errors.New(i18n.T("公開鍵が一致しない", "public key does not match"))
	}
	if !slices.Equal(normalized(leaf.DNSNames), a.cfg.Names) {
		return fmt.Errorf(i18n.T("名前が一致しない（%v）", "names do not match (%v)"), leaf.DNSNames)
	}
	return a.verifyChain(leaf, chain[1:])
}

// write は鍵 → 証明書の順にアトミックに書く。アプリ側（mtls ライブラリ）は対応しない組を読んでも
// 直前の証明書を使い続けるので、途中の状態で接続が切れることはない。
func (a *Agent) write(chain []*x509.Certificate, key crypto.Signer) error {
	o := a.cfg.Output
	keyPEM, err := pki.MarshalPrivateKeyPEM(key)
	if err != nil {
		return err
	}
	type out struct {
		path string
		data []byte
		perm fs.FileMode
	}
	outs := []out{
		{o.Key, keyPEM, o.KeyFileMode()},
		{o.CA, pki.EncodeCertsPEM(a.roots...), 0o644},
		{o.Chain, pki.EncodeCertsPEM(chain[1:]...), 0o644},
		{o.Fullchain, pki.EncodeCertsPEM(chain...), 0o644},
		// cert は最後に書く（更新の検知に使えるようにする。deploy/systemd/mtls-reload-nginx.path）
		{o.Cert, pki.EncodeCertsPEM(chain[0]), 0o644},
	}
	for _, f := range outs {
		if f.path == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			return err
		}
		if err := pki.WriteFileAtomic(f.path, f.data, f.perm); err != nil {
			return err
		}
	}
	return nil
}

// runHook は更新後のコマンドを実行する。失敗しても証明書の更新は取り消さない（ログに残す）。
func (a *Agent) runHook(ctx context.Context) {
	argv := a.cfg.Hooks.PostRenew
	if len(argv) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Hooks.Timeout.D())
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(),
		"MTLS_AGENT_NAMES="+strings.Join(a.cfg.Names, ","),
		"MTLS_AGENT_CERT="+a.cfg.Output.Cert,
		"MTLS_AGENT_KEY="+a.cfg.Output.Key,
		"MTLS_AGENT_FULLCHAIN="+a.cfg.Output.Fullchain,
	)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Run(); err != nil {
		a.log.Error(i18n.T("更新後のコマンドが失敗した", "the post-renewal command failed"), "command", argv, "err", err, "output", truncate(buf.String(), 2000))
		return
	}
	a.log.Info(i18n.T("更新後のコマンドを実行した", "ran the post-renewal command"), "command", argv)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// 再試行の待ち時間（指数バックオフ）。
const (
	minBackoff = 30 * time.Second
	maxBackoff = 15 * time.Minute
)

// backoff は待ち時間を倍にしていく（min から始めて max で止める）。
type backoff struct {
	min, max, cur time.Duration
}

// next は次の待ち時間を返す。呼ぶたびに倍になる。
func (b *backoff) next() time.Duration {
	if b.cur == 0 {
		b.cur = b.min
	} else {
		b.cur = min(b.cur*2, b.max)
	}
	return b.cur
}

// reset は待ち時間を最初に戻す。
func (b *backoff) reset() { b.cur = 0 }

// Run は ctx が終わるまで、状態の確認と更新を繰り返す。renewNow に値が届くと、時期を問わず更新する。
func (a *Agent) Run(ctx context.Context, renewNow <-chan struct{}) {
	// failure は取得に失敗したとき、safety は取得した直後なのに更新が必要と判断されたとき（安全弁）の待ち時間。
	// 安全弁が続けて働くたびに待ち時間を伸ばし、同種の不具合で再発行を繰り返さないようにする。
	failure := &backoff{min: minBackoff, max: maxBackoff}
	safety := &backoff{min: minBackoff, max: maxBackoff}
	force := false
	for {
		_ = a.SyncBundle(ctx, time.Now())
		st := a.Check(time.Now())
		var wait time.Duration
		if st.NeedsRenewal() || force {
			reason := st.Reason
			if force {
				reason = i18n.T("手動での更新要求", "manual renewal request")
			}
			a.log.Info(i18n.T("証明書を取得する", "obtaining a certificate"), "reason", reason)
			if err := a.Obtain(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				wait = jitter(failure.next())
				a.log.Error(i18n.T("証明書を取得できない（再試行する）", "cannot obtain a certificate (will retry)"), "err", err, "retry_in", wait.Round(time.Second))
			} else {
				force = false
				failure.reset()
				if after := a.Check(time.Now()); after.NeedsRenewal() {
					wait = jitter(max(a.cfg.Renew.CheckInterval.D(), safety.next()))
					a.log.Warn(i18n.T("取得した直後なのに更新が必要と判断された。設定と CA の状態を確認すること", "renewal is judged necessary right after obtaining a certificate; check the configuration and the CA"),
						"reason", after.Reason, "retry_in", wait)
				} else {
					safety.reset()
					continue
				}
			}
		} else {
			safety.reset()
			wait = min(a.cfg.Renew.CheckInterval.D(), time.Until(st.RenewAt))
			a.log.Debug(i18n.T("更新は不要", "no renewal needed"), "renew_at", st.RenewAt, "not_after", st.NotAfter)
		}
		t := time.NewTimer(max(wait, time.Second))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-renewNow:
			t.Stop()
			a.reload()
			force = true
		case <-t.C:
		}
	}
}

// jitter は ±20% の揺らぎを加える（多数のホストの再試行が同時に集中しないようにする）。
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(d)*2/5+1))
	if err != nil {
		return d
	}
	return d - d/5 + time.Duration(n.Int64())
}

// needsReregistration は、アカウントを確認し直すべきエラー（CA がアカウントを知らない・受け付けない）かを返す。
func needsReregistration(err error) bool {
	var ae *acme.Error
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.ProblemType {
	case "urn:ietf:params:acme:error:accountDoesNotExist", "urn:ietf:params:acme:error:unauthorized":
		return true
	}
	return false
}

// Config は設定を返す。
func (a *Agent) Config() *config.Agent { return a.cfg }

// trust は ca_root を読み、ルート CA と、CA に接続する HTTP クライアントを作る。
func trust(cfg *config.Agent) ([]*x509.Certificate, *x509.CertPool, *http.Client, error) {
	roots, err := pki.LoadCerts(cfg.CARoot)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ca_root: %w", err)
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		if !r.IsCA {
			return nil, nil, nil, fmt.Errorf(i18n.T("ca_root: %s に CA ではない証明書（%s）が含まれる", "ca_root: %s contains a certificate that is not a CA (%s)"), cfg.CARoot, r.Subject)
		}
		pool.AddCert(r)
	}
	tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if err := pki.ApplyKeyExchange(tc, cfg.KeyExchange); err != nil {
		return nil, nil, nil, err
	}
	hc := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			// 社内の CA へ直接つなぐ（環境変数のプロキシを経由しない）。
			Proxy:               nil,
			TLSClientConfig:     tc,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
	return roots, pool, hc, nil
}

// SetReloader は、手動の更新要求（Run の renewNow。mtls-agent run では SIGHUP）のときに、更新の前に設定を読み直す関数を設定する。
// ルート CA の入れ替え（ca_root）や鍵の種類（key_type）の変更を、mtls-agent を再起動せずに反映するため。
func (a *Agent) SetReloader(f func() (*config.Agent, error)) { a.reloader = f }

// reload は設定を読み直して入れ替える。読めない・正しくないときは、直前の設定のまま続ける（Run の中から呼ぶ）。
func (a *Agent) reload() {
	if a.reloader == nil {
		return
	}
	cfg, err := a.reloader()
	if err == nil {
		var roots []*x509.Certificate
		var pool *x509.CertPool
		var hc *http.Client
		if roots, pool, hc, err = trust(cfg); err == nil {
			// 接続の仕方を差し替えていれば（テストで CA の名前を向け直すなど）、それを引き継ぐ
			if old, ok := a.http.Transport.(*http.Transport); ok && old.DialContext != nil {
				hc.Transport.(*http.Transport).DialContext = old.DialContext
			}
			a.mu.Lock()
			a.cfg, a.roots, a.pool, a.http, a.client = cfg, roots, pool, hc, nil
			a.mu.Unlock()
			a.log.Info(i18n.T("設定を読み直した", "reloaded the configuration"), "roots", len(roots), "key_type", cfg.KeyType, "key_exchange", cfg.KeyExchange)
			WarnKeyExchange(a.log, cfg)
			return
		}
	}
	a.log.Error(i18n.T("設定を読み直せない（直前の設定で続ける）", "cannot reload the configuration (continuing with the previous one)"), "err", err)
}

// WarnKeyExchange は、既定の鍵交換の方針（key_exchange: default）で GODEBUG が耐量子の鍵交換を外しているときに警告する
// （明示した方針〔hybrid / cnsa2〕は GODEBUG の影響を受けない）。起動時と、設定を読み直したときに呼ぶ。
func WarnKeyExchange(log *slog.Logger, cfg *config.Agent) {
	if cfg.KeyExchange != pki.KeyExchangeDefault {
		return
	}
	if d := pki.MLKEMDisabledByGODEBUG(); len(d) > 0 {
		log.Warn(i18n.T("GODEBUG で耐量子の鍵交換が外されている。CA へは従来の方式でつながる（外すのをやめるか、key_exchange を hybrid にする）", "post-quantum key exchange is disabled by GODEBUG; connections to the CA use classical key exchange (stop disabling it, or set key_exchange to hybrid)"), "godebug", d)
	}
}

// AccountKeyInfo はアカウント鍵の種類と ACME の署名方式（JWS の alg）を返す（棚卸し用。鍵がまだ無ければ空）。
func (a *Agent) AccountKeyInfo() (keyType, alg string, err error) {
	key, err := pki.LoadPrivateKey(a.Config().AccountKey)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("account_key: %w", err)
	}
	return pki.KeyTypeOf(key.Public()), pki.AccountAlgorithmOf(key.Public()), nil
}
