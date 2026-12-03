package federation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/cryptosigner"

	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// BundleFormat はトラストバンドルの形式。
const BundleFormat = "mtls-manager-trust-bundle/v1"

// バンドルの有効期限（設計 8-1）。「CA が止まっても連携が続く期間」と「停止が届かないときの最悪の期間」を兼ねる。
const (
	DefaultBundleValidity = 48 * time.Hour
	MinBundleValidity     = time.Hour
	MaxBundleValidity     = 7 * 24 * time.Hour
)

// ErrBundleExpired はバンドルの有効期限が切れていることを表す。連携先のルートだけを外す（自分のルートは信頼し続ける）。
var ErrBundleExpired = i18n.Error("トラストバンドルの有効期限が切れている", "the trust bundle has expired")

// Bundle は CA が各サーバへ配るトラストバンドル。中間 CA の鍵で署名した JWS（compact）として配る。
// 自分のルート CA と範囲は、バンドルからは取らない（OwnRoots は照合のための参照）。
type Bundle struct {
	Format string `json:"format"`
	// Epoch は mtls-ca の起動（データの初期化・復旧を含む）ごとに変わる乱数の ID。Seq は同じエポックの中で単調に増える。
	Epoch    string    `json:"epoch"`
	Seq      uint64    `json:"seq"`
	IssuedAt time.Time `json:"issued_at"`
	Expires  time.Time `json:"expires"`
	// OwnRoots は自分のルート CA の指紋の一覧（入れ替え中は新旧の 2 つ）。すべてが受け取る側の CAFile に含まれること。
	OwnRoots []string        `json:"own_roots"`
	Partners []BundlePartner `json:"partners"`
}

// BundlePartner はバンドルの中の連携先 1 件。
type BundlePartner struct {
	ID         string    `json:"id"`
	RootCert   string    `json:"root_cert"`
	RootSHA256 string    `json:"root_sha256"`
	Domains    []string  `json:"domains"`
	Expires    time.Time `json:"expires"`
	// NextRootCert はルート CA の入れ替え中の新しいルート（予告で取り込み、承認したもの）。同じ範囲で信頼する。
	NextRootCert   string `json:"next_root_cert,omitempty"`
	NextRootSHA256 string `json:"next_root_sha256,omitempty"`
}

// TrustedPartner は検証を通った連携先。
type TrustedPartner struct {
	ID   string
	Root *x509.Certificate
	// Roots は信頼するルート（Root と、入れ替え中なら次のルート）。
	Roots   []*x509.Certificate
	Domains []string
}

// Verified は検証を通ったバンドル。
type Verified struct {
	Bundle   *Bundle
	Partners []TrustedPartner
	// Dropped は、条件を満たさずに外した連携先とその理由（エラーのログに出す）。
	Dropped []string
}

// VerifyOptions はバンドルの検証の条件。
type VerifyOptions struct {
	// OwnRoots は自分のルート CA（CAFile）。バンドルの署名者（中間 CA）はこれにつながること。
	OwnRoots []*x509.Certificate
	// OwnScope は自分の範囲（自分の中間 CA の名前制約から OwnScope で得たもの）。連携先がこれと重なれば外す。
	OwnScope []string
	// SignerConstraints は署名者（中間 CA）の名前制約が一致すべき値（自分の中間 CA の名前制約）。
	// 同じルートの下の、別の範囲の中間 CA が署名したバンドルを受け入れないため。
	SignerConstraints []string
	// RootKeys は受け付ける連携先のルート CA の鍵の種類（CA の algorithms.partner_root_keys）。空なら狭めない。
	// CA がバンドルを作るときに使う（各サーバはバンドルを作った CA の判断に従うので、空のまま検証する）。
	RootKeys []string
	Now      time.Time
}

// CheckRootKey は連携先のルート CA の鍵の種類が、allowed（CA の algorithms.partner_root_keys）に含まれるかを確かめる。
// allowed が空なら狭めない。連携情報・予告の取り込みと、トラストバンドルを作るときに使う。
func CheckRootKey(root *x509.Certificate, allowed []string) error {
	return pki.CheckAllowedKey(root.PublicKey, allowed, "algorithms.partner_root_keys")
}

// signingAlgs はバンドルの署名に使ってよいアルゴリズム。
var signingAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.PS256, jose.EdDSA, jose.MLDSA44, jose.MLDSA65, jose.MLDSA87}

func algFor(key crypto.Signer) (jose.SignatureAlgorithm, error) {
	return algForPublic(key.Public())
}

// algForPublic は、公開鍵の種類から連携版の署名（JWS）のアルゴリズムを返す。署名できない鍵の種類ならエラー。
// 中間 CA（トラストバンドル）とルート CA（入れ替えの予告）の両方の確認に使う。
func algForPublic(pub crypto.PublicKey) (jose.SignatureAlgorithm, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		case elliptic.P521():
			return jose.ES512, nil
		}
	case *rsa.PublicKey:
		return jose.RS256, nil
	case ed25519.PublicKey:
		return jose.EdDSA, nil
	case *mldsa.PublicKey:
		// ML-DSA（RFC 9964）。受け取る側（mtls-agent・連携先の mtls-ca）も、ML-DSA に対応した版（この版以降）が要る。
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return jose.MLDSA44, nil
		case mldsa.MLDSA65():
			return jose.MLDSA65, nil
		case mldsa.MLDSA87():
			return jose.MLDSA87, nil
		}
	}
	return "", errors.New(i18n.T("連携版の署名に対応していない鍵の種類", "unsupported key type for federation signatures"))
}

// opaque は鍵を go-jose の OpaqueSigner に包む。go-jose は鍵の型（*ecdsa.PrivateKey など）で署名の方法を決めるので、
// 外部の署名プロセス（HSM / KMS）のような crypto.Signer は、そのままでは渡せない。どの鍵も同じ経路で署名する。
func opaque(key crypto.Signer) jose.OpaqueSigner {
	return cryptosigner.Opaque(key)
}

// Sign はバンドルに中間 CA の鍵で署名する（x5c に中間 CA の証明書を入れる）。
func Sign(b *Bundle, inter *x509.Certificate, key crypto.Signer) (string, error) {
	alg, err := algFor(key)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	opts := (&jose.SignerOptions{}).WithHeader("x5c", []string{base64.StdEncoding.EncodeToString(inter.Raw)})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: opaque(key)}, opts)
	if err != nil {
		return "", err
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

// Verify はバンドルの署名と内容を確かめ、信頼してよい連携先を返す。
//   - 署名者（x5c の中間 CA）が OwnRoots につながり、名前制約が SignerConstraints と一致すること
//   - OwnRoots の指紋が空でなく、すべて o.OwnRoots に含まれること（満たさなければバンドル全体を拒否）
//   - 有効期限が切れていれば ErrBundleExpired
//   - 連携先ごとに、識別子・ルート CA・指紋・範囲（広すぎない・自分や他の連携先と重ならない）・連携の有効期限を確かめ、
//     満たさないものは外す（Dropped に理由）
//
// エポックと連番の比較（古いバンドルの再送の拒否）は、状態を持つ呼び出し側（mtls-agent）が行う。
func Verify(compact string, o VerifyOptions) (*Verified, error) {
	if len(o.OwnRoots) == 0 {
		return nil, errors.New(i18n.T("自分のルート CA が無い", "own root CA is missing"))
	}
	if len(o.SignerConstraints) == 0 {
		return nil, errors.New(i18n.T("自分の中間 CA の名前制約が無いので、バンドルの署名者を確かめられない", "your own intermediate CA has no name constraints, so the bundle signer cannot be checked"))
	}
	jws, err := jose.ParseSignedCompact(compact, signingAlgs)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("トラストバンドルを解釈できない: %w", "cannot parse the trust bundle: %w"), err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New(i18n.T("トラストバンドルの署名は 1 つにする", "the trust bundle must have exactly one signature"))
	}
	pool := x509.NewCertPool()
	for _, r := range o.OwnRoots {
		pool.AddCert(r)
	}
	chains, err := jws.Signatures[0].Protected.Certificates(x509.VerifyOptions{
		Roots: pool, CurrentTime: o.Now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf(i18n.T("トラストバンドルの署名者を、自分のルート CA で検証できない: %w", "cannot verify the trust bundle signer with your own root CA: %w"), err)
	}
	signer := chains[0][0]
	if !signer.IsCA || !slices.Equal(sortedUnique(normalizeAll(signer.PermittedDNSDomains)), sortedUnique(normalizeAll(o.SignerConstraints))) {
		return nil, errors.New(i18n.T("トラストバンドルの署名者が、自分の中間 CA（同じ名前制約）ではない", "the trust bundle signer is not your own intermediate CA (same name constraints)"))
	}
	payload, err := jws.Verify(signer.PublicKey)
	if err != nil {
		return nil, fmt.Errorf(i18n.T("トラストバンドルの署名が正しくない: %w", "invalid trust bundle signature: %w"), err)
	}
	var b Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return nil, fmt.Errorf(i18n.T("トラストバンドルを解釈できない: %w", "cannot parse the trust bundle: %w"), err)
	}
	if b.Format != BundleFormat {
		return nil, fmt.Errorf(i18n.T("トラストバンドルの形式 %q に対応していない", "unsupported trust bundle format %q"), b.Format)
	}
	if b.Epoch == "" || b.Seq == 0 || b.IssuedAt.IsZero() || !b.Expires.After(b.IssuedAt) {
		return nil, errors.New(i18n.T("トラストバンドルのエポック・連番・発行時刻・有効期限が不正", "invalid trust bundle epoch, sequence, issue time or expiry"))
	}
	if len(b.OwnRoots) == 0 {
		return nil, errors.New(i18n.T("トラストバンドルに自分のルート CA の指紋が無い", "the trust bundle has no fingerprint of your own root CA"))
	}
	for _, fp := range b.OwnRoots {
		if !slices.ContainsFunc(o.OwnRoots, func(r *x509.Certificate) bool { return FingerprintEqual(fp, Fingerprint(r)) }) {
			return nil, fmt.Errorf(i18n.T("トラストバンドルの自分のルート CA（%s）が、CAFile のルート CA に無い", "own root CA %s in the trust bundle is not among the root CAs in CAFile"), fp)
		}
	}
	v := &Verified{Bundle: &b}
	if !o.Now.Before(b.Expires) {
		return v, ErrBundleExpired
	}
	var accepted [][]string
	for _, p := range b.Partners {
		tp, reason := checkPartner(p, o, accepted)
		if reason != "" {
			v.Dropped = append(v.Dropped, fmt.Sprintf("%s: %s", p.ID, reason))
			continue
		}
		accepted = append(accepted, tp.Domains)
		v.Partners = append(v.Partners, tp)
	}
	return v, nil
}

func checkPartner(p BundlePartner, o VerifyOptions, accepted [][]string) (TrustedPartner, string) {
	if err := ValidateID(p.ID); err != nil {
		return TrustedPartner{}, err.Error()
	}
	root, err := parseRoot(p.RootCert)
	if err != nil {
		return TrustedPartner{}, err.Error()
	}
	if !FingerprintEqual(p.RootSHA256, Fingerprint(root)) {
		return TrustedPartner{}, i18n.T("指紋がルート CA の証明書と一致しない", "the fingerprint does not match the root CA certificate")
	}
	if err := CheckRootKey(root, o.RootKeys); err != nil {
		return TrustedPartner{}, err.Error()
	}
	for _, own := range o.OwnRoots {
		if own.Equal(root) {
			return TrustedPartner{}, i18n.T("自分のルート CA と同じ", "same as your own root CA")
		}
	}
	scope, err := NormalizeScope(p.Domains)
	if err != nil {
		return TrustedPartner{}, err.Error()
	}
	if ScopesOverlap(scope, o.OwnScope) {
		return TrustedPartner{}, fmt.Sprintf(i18n.T("範囲 %v が自分の範囲 %v と重なる", "scope %v overlaps your own scope %v"), scope, o.OwnScope)
	}
	for _, other := range accepted {
		if ScopesOverlap(scope, other) {
			return TrustedPartner{}, fmt.Sprintf(i18n.T("範囲 %v が他の連携先の範囲 %v と重なる", "scope %v overlaps another partner's scope %v"), scope, other)
		}
	}
	if !p.Expires.IsZero() && !o.Now.Before(p.Expires) {
		return TrustedPartner{}, i18n.T("連携の有効期限が切れている", "the federation has expired")
	}
	roots := []*x509.Certificate{root}
	if p.NextRootCert != "" {
		next, err := parseRoot(p.NextRootCert)
		if err != nil {
			return TrustedPartner{}, i18n.T("次のルート: ", "next root: ") + err.Error()
		}
		if !FingerprintEqual(p.NextRootSHA256, Fingerprint(next)) {
			return TrustedPartner{}, i18n.T("次のルートの指紋が証明書と一致しない", "the next root fingerprint does not match the certificate")
		}
		if err := CheckRootKey(next, o.RootKeys); err != nil {
			return TrustedPartner{}, i18n.T("次のルート: ", "next root: ") + err.Error()
		}
		for _, own := range o.OwnRoots {
			if own.Equal(next) {
				return TrustedPartner{}, i18n.T("次のルートが自分のルート CA と同じ", "the next root is the same as your own root CA")
			}
		}
		roots = append(roots, next)
	}
	return TrustedPartner{ID: p.ID, Root: root, Roots: roots, Domains: scope}, ""
}

// Builder は CA 側でトラストバンドルを作る。連携情報のファイルが変わったとき、
// または有効期限の半分が過ぎたときに作り直す（連番を進める）。
type Builder struct {
	store    *Store
	inter    *x509.Certificate
	key      crypto.Signer
	ownRoots []*x509.Certificate
	ownScope []string
	validity time.Duration
	rootKeys []string
	log      *slog.Logger

	mu         sync.Mutex
	epoch      string
	seq        uint64
	lastIssued time.Time
	compact    string
	etag       string
}

// NewBuilder は Builder を作る。エポックは起動ごとに変わる（バックアップからの復旧で連番が戻っても、
// 各サーバは発行時刻の新しさで受け入れられる。設計 8-1）。rootKeys は受け付ける連携先のルート CA の鍵の種類
// （CA の algorithms.partner_root_keys。空なら狭めない）で、これ以外の連携先はバンドルに入れない。
func NewBuilder(store *Store, inter *x509.Certificate, key crypto.Signer, ownRoots []*x509.Certificate, validity time.Duration, rootKeys []string, log *slog.Logger) (*Builder, error) {
	if validity == 0 {
		validity = DefaultBundleValidity
	}
	if validity < MinBundleValidity || validity > MaxBundleValidity {
		return nil, fmt.Errorf(i18n.T("トラストバンドルの有効期限は %s〜%s", "the trust bundle validity must be %s to %s"), MinBundleValidity, MaxBundleValidity)
	}
	// 署名できない鍵なら、起動の時点で止める（最初のバンドルを作るときまで気づけないため）。
	if _, err := algFor(key); err != nil {
		return nil, err
	}
	// ルート CA も確かめる（次のルート CA の入れ替えの予告には、今のルート CA の鍵で署名するため）。
	for _, r := range ownRoots {
		if _, err := algForPublic(r.PublicKey); err != nil {
			return nil, fmt.Errorf(i18n.T("ルート CA: %w", "root CA: %w"), err)
		}
	}
	if log == nil {
		log = slog.Default()
	}
	pool := x509.NewCertPool()
	for _, r := range ownRoots {
		pool.AddCert(r)
	}
	ownScope, err := OwnScope(inter, pool, nil)
	if err != nil {
		return nil, err
	}
	e := make([]byte, 16)
	if _, err := rand.Read(e); err != nil {
		return nil, err
	}
	return &Builder{
		store: store, inter: inter, key: key, ownRoots: ownRoots, ownScope: ownScope,
		validity: validity, rootKeys: rootKeys, log: log, epoch: hex.EncodeToString(e),
	}, nil
}

// OwnScope は自分の範囲（中間 CA の名前制約）を返す。
func (b *Builder) OwnScope() []string { return slices.Clone(b.ownScope) }

// OwnRoots は自分のルート CA（CAFile）を返す。
func (b *Builder) OwnRoots() []*x509.Certificate { return slices.Clone(b.ownRoots) }

// Current は現在のバンドル（JWS）と ETag を返す。必要なら作り直す。
func (b *Builder) Current(now time.Time) (string, string, error) {
	f, changed, err := b.store.Snapshot()
	if err != nil {
		return "", "", fmt.Errorf(i18n.T("連携情報のファイルを読めない: %w", "cannot read the federation file: %w"), err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.compact != "" && !changed && now.Before(b.lastIssued.Add(b.validity/2)) {
		return b.compact, b.etag, nil
	}
	issued := now.UTC().Truncate(time.Second)
	if !issued.After(b.lastIssued) {
		issued = b.lastIssued.Add(time.Second)
	}
	bundle := &Bundle{Format: BundleFormat, Epoch: b.epoch, Seq: b.seq + 1, IssuedAt: issued, Expires: issued.Add(b.validity), Partners: []BundlePartner{}}
	for _, r := range b.ownRoots {
		bundle.OwnRoots = append(bundle.OwnRoots, Fingerprint(r))
	}
	var accepted [][]string
	for _, p := range f.Partners {
		if p.State != StateActive {
			continue
		}
		bp := BundlePartner{ID: p.ID, RootCert: p.RootCert, RootSHA256: p.RootSHA256, Domains: p.Domains, Expires: p.Expires}
		if p.NextState == NextActive {
			// 次のルートだけが受け付けない鍵の種類なら、次のルートだけを外す（今のルートで通信を続ける）。
			if err := checkNextRootKey(p.NextRootCert, b.rootKeys); err != nil {
				b.log.Warn(i18n.T("連携先の次のルートをトラストバンドルに入れない", "not including a partner's next root in the trust bundle"), "category", "audit", "partner", p.ID, "reason", err.Error())
			} else {
				bp.NextRootCert, bp.NextRootSHA256 = p.NextRootCert, p.NextRootSHA256
			}
		}
		if _, reason := checkPartner(bp, VerifyOptions{OwnRoots: b.ownRoots, OwnScope: b.ownScope, RootKeys: b.rootKeys, Now: now}, accepted); reason != "" {
			b.log.Warn(i18n.T("連携先をトラストバンドルに入れない", "not including a partner in the trust bundle"), "category", "audit", "partner", p.ID, "reason", reason)
			continue
		}
		if p.Expires.Sub(now) < 30*24*time.Hour {
			b.log.Warn(i18n.T("連携の有効期限が近い（照合と承認をやり直す）", "the federation expires soon (redo the comparison and approval)"), "partner", p.ID, "expires", p.Expires)
		}
		accepted = append(accepted, p.Domains)
		bundle.Partners = append(bundle.Partners, bp)
	}
	compact, err := Sign(bundle, b.inter, b.key)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(compact))
	b.seq, b.lastIssued, b.compact, b.etag = bundle.Seq, issued, compact, `"`+hex.EncodeToString(sum[:16])+`"`
	b.log.Info(i18n.T("トラストバンドルを作った", "built the trust bundle"), "epoch", b.epoch, "seq", b.seq, "partners", len(bundle.Partners), "expires", bundle.Expires)
	return b.compact, b.etag, nil
}

// DummyRootPEM は「どこにもつながらない PEM」を作る。自己署名の証明書 1 枚で、秘密鍵は作った直後に捨てる。
// 停止・期限切れの連携先のファイルをこれに置き換えると、nginx などの reload は成功し、連携先からの接続は検証に失敗する（設計 8-2）。
func DummyRootPEM() ([]byte, error) {
	key, err := pki.GenerateKey(pki.KeyECDSAP256)
	if err != nil {
		return nil, err
	}
	root, err := pki.CreateRoot(key, pki.RootOptions{CommonName: "mtls-agent placeholder (trusts nothing)", Validity: 10 * 365 * 24 * time.Hour})
	if err != nil {
		return nil, err
	}
	return pki.EncodeCertsPEM(root), nil
}

// RootKeys は受け付ける連携先のルート CA の鍵の種類（空なら狭めない）を返す。
func (b *Builder) RootKeys() []string { return slices.Clone(b.rootKeys) }
