// Package inventory は、CA の記録（アカウントと発行済みの証明書）から、使われている暗号の方式を棚卸しする。
// 受け付ける方式を狭める前に、影響を受けるアカウントと証明書を確かめるのに使う（mtls-ca inventory）。
package inventory

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/nobumin/mtls_manager/internal/federation"
	"github.com/nobumin/mtls_manager/internal/pki"
	"github.com/nobumin/mtls_manager/internal/store"
)

// Policy は受け付ける方式（config.CAAlgorithms と同じ意味。空の項目は狭めない）。
type Policy struct {
	CertKeys          []string
	AccountAlgorithms []string
	PartnerRootKeys   []string
}

// Account はアカウントの棚卸しの 1 行。
type Account struct {
	ID       string
	EABKeyID string
	// KeyType はアカウント鍵の種類（"ecdsa-p256" など）。Algorithm は JWS の alg（"ES256" など）。
	KeyType   string
	Algorithm string
	CreatedAt time.Time
	// ValidCerts は、このアカウントで発行した有効な証明書の数（0 なら、使われていない古いアカウントの可能性が高い）。
	ValidCerts int
	// Rejected は、Policy の下でこのアカウントの要求が拒否されること（更新できなくなる）を表す。
	Rejected bool
}

// Cert は有効な証明書の棚卸しの 1 行。
type Cert struct {
	Serial    string
	AccountID string
	Names     []string
	KeyType   string
	NotAfter  time.Time
	// Rejected は、Policy の下で同じ鍵の種類では更新できないことを表す（mtls-agent の key_type を先に変える）。
	Rejected bool
}

// Report は棚卸しの結果。
type Report struct {
	Accounts []Account
	Certs    []Cert
	Partners []Partner
}

// RejectedAccounts は、Policy の下で要求が拒否されるアカウントの数。
func (r Report) RejectedAccounts() int {
	return count(r.Accounts, func(a Account) bool { return a.Rejected })
}

// RejectedCerts は、Policy の下で同じ鍵の種類では更新できない証明書の数。
func (r Report) RejectedCerts() int {
	return count(r.Certs, func(c Cert) bool { return c.Rejected })
}

func count[T any](s []T, f func(T) bool) int {
	n := 0
	for _, v := range s {
		if f(v) {
			n++
		}
	}
	return n
}

// Build は、有効なアカウント（status が valid）と、有効な証明書（失効・期限切れ・未完了を除く）を棚卸しする。
func Build(accounts []store.Account, certs []store.Cert, p Policy, now time.Time) Report {
	var r Report
	valid := map[string]int{}
	for _, c := range certs {
		if c.Pending || c.Revoked || !now.Before(c.NotAfter) {
			continue
		}
		kt := LeafKeyType(c.ChainPEM)
		r.Certs = append(r.Certs, Cert{
			Serial: c.Serial, AccountID: c.AccountID, Names: c.Names, KeyType: kt, NotAfter: c.NotAfter,
			Rejected: len(p.CertKeys) > 0 && !slices.Contains(p.CertKeys, kt),
		})
		valid[c.AccountID]++
	}
	slices.SortFunc(r.Certs, func(a, b Cert) int {
		return strings.Compare(strings.Join(a.Names, ","), strings.Join(b.Names, ","))
	})
	allowed := p.AccountAlgorithms
	if len(allowed) == 0 {
		allowed = pki.AccountAlgorithms
	}
	for _, a := range accounts {
		if a.Status != store.StatusValid {
			continue
		}
		kt, alg := accountKey(a.JWK)
		r.Accounts = append(r.Accounts, Account{
			ID: a.ID, EABKeyID: a.EABKeyID, KeyType: kt, Algorithm: alg, CreatedAt: a.CreatedAt,
			ValidCerts: valid[a.ID], Rejected: !slices.Contains(allowed, alg),
		})
	}
	slices.SortFunc(r.Accounts, func(a, b Account) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return r
}

// LeafKeyType は、証明書のチェーン（PEM）の先頭の鍵の種類を返す。読めなければ "unknown"（ルート CA 1 枚の PEM にも使う）。
func LeafKeyType(chainPEM []byte) string {
	certs, err := pki.ParseCertsPEM(chainPEM)
	if err != nil || len(certs) == 0 {
		return "unknown"
	}
	return pki.KeyTypeOf(certs[0].PublicKey)
}

// accountKey は、アカウントの JWK から鍵の種類と JWS の alg を返す。読めなければ "unknown" と空。
func accountKey(raw json.RawMessage) (keyType, alg string) {
	var k jose.JSONWebKey
	if err := k.UnmarshalJSON(raw); err != nil || k.Key == nil {
		return "unknown", ""
	}
	return pki.KeyTypeOf(k.Key), pki.AccountAlgorithmOf(k.Key)
}

// Partner は連携先（連携版）の棚卸しの 1 行。
type Partner struct {
	ID    string
	State string
	// KeyType は今のルート CA の鍵の種類。NextKeyType は次のルート（入れ替えの予告で取り込んだもの。無ければ空）の鍵の種類。
	KeyType     string
	NextKeyType string
	// Rejected は、Policy の下で今のルートが受け付けられず、この連携先をトラストバンドルに入れないことを表す。
	// NextRejected は、次のルートだけが受け付けられず、次のルートだけを外す（今のルートで続ける）ことを表す。
	// 停止中の連携先は数えない（もともと信頼していない）。
	Rejected     bool
	NextRejected bool
}

// RejectedPartners は、Policy の下でトラストバンドルに入らなくなる連携先の数。
func (r Report) RejectedPartners() int {
	return count(r.Partners, func(p Partner) bool { return p.Rejected })
}

// BuildPartners は連携先のルート CA の鍵の種類を棚卸しする（取り込んだだけの連携先も含む）。
func BuildPartners(partners []federation.Partner, p Policy) []Partner {
	allowed := func(kt string) bool { return len(p.PartnerRootKeys) == 0 || slices.Contains(p.PartnerRootKeys, kt) }
	out := make([]Partner, 0, len(partners))
	for _, fp := range partners {
		row := Partner{ID: fp.ID, State: fp.State, KeyType: LeafKeyType([]byte(fp.RootCert))}
		counted := fp.State != federation.StateSuspended
		row.Rejected = counted && !allowed(row.KeyType)
		if fp.NextRootCert != "" {
			row.NextKeyType = LeafKeyType([]byte(fp.NextRootCert))
			row.NextRejected = counted && !row.Rejected && !allowed(row.NextKeyType)
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b Partner) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// NextRejectedPartners は、Policy の下で次のルートだけを外す（今のルートで続ける）連携先の数。
func (r Report) NextRejectedPartners() int {
	return count(r.Partners, func(p Partner) bool { return p.NextRejected })
}
