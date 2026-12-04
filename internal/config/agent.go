package config

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"time"

	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/names"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// Agent は mtls-agent の設定。
type Agent struct {
	// CAURL は ACME のディレクトリ URL（例: https://ca.internal.example.com:8443/acme/directory）。
	CAURL string `yaml:"ca_url"`
	// CARoot はルート CA の証明書。CA への接続の検証と、発行された証明書の検証に使う。
	// ルート CA の入れ替え中は、新旧の証明書を 1 つのファイルに並べてよい。
	CARoot string `yaml:"ca_root"`
	// AccountKey は ACME アカウントの鍵。無ければ初回に作る（0600）。
	AccountKey string `yaml:"account_key"`
	// AccountKeyType はアカウント鍵の種類（ecdsa-p256 / ecdsa-p384）。既定 ecdsa-p256。今の鍵と違えば、次に CA へつなぐときに
	// 新しい鍵を作って EAB で登録し直し、成功したら account_key を置き換える（CA が受け付けるアカウント鍵の方式を狭める前に使う）。
	AccountKeyType string `yaml:"account_key_type"`

	EAB AgentEAB `yaml:"eab"`

	// Names は証明書に載せる名前（FQDN）。
	Names []string `yaml:"names"`
	// KeyType は証明書の鍵の種類。既定 ecdsa-p256。
	KeyType string `yaml:"key_type"`
	// KeyExchange は CA（ACME サーバ）への接続の TLS の鍵交換の方針。"default"（既定。Go の既定）/ "hybrid"（耐量子のハイブリッド方式だけ）/
	// "cnsa2"（ML-KEM-1024 を使う方式だけ）。"hybrid" / "cnsa2" では TLS 1.3 だけになる。
	KeyExchange string `yaml:"key_exchange"`

	Challenge AgentChallenge `yaml:"challenge"`
	Output    AgentOutput    `yaml:"output"`
	Renew     AgentRenew     `yaml:"renew"`
	Hooks     AgentHooks     `yaml:"hooks"`
	Log       Log            `yaml:"log"`
}

// AgentEAB は初回のアカウント登録に使う External Account Binding。
type AgentEAB struct {
	// KID は mtlsctl eab create が表示する鍵 ID。
	KID string `yaml:"kid"`
	// HMACFile は HMAC 鍵（base64url）のファイル（0600）。環境変数 MTLS_AGENT_EAB_HMAC でも渡せる。
	HMACFile string `yaml:"hmac_file"`
}

// AgentChallenge は所有確認への応答方法。
type AgentChallenge struct {
	// Type は http-01 / tls-alpn-01。既定 http-01。
	Type string `yaml:"type"`
	// Listen は応答用に一時的に開くアドレス。既定 http-01 は ":80"、tls-alpn-01 は ":443"。
	Listen string `yaml:"listen"`
	// Webroot を指定すると、http-01 で待ち受けず、既存の Web サーバの公開ディレクトリに応答ファイルを置く。
	Webroot string `yaml:"webroot"`
}

// AgentOutput は証明書・鍵の出力先。
type AgentOutput struct {
	Cert      string `yaml:"cert"`      // 末端の証明書のみ
	Chain     string `yaml:"chain"`     // 中間 CA の証明書（任意）
	Fullchain string `yaml:"fullchain"` // 末端 + 中間 CA（任意）
	Key       string `yaml:"key"`       // 秘密鍵
	CA        string `yaml:"ca"`        // ルート CA の写し（任意。アプリの信頼先に使う）
	// TrustBundle は連携版のトラストバンドル（署名付きの JWS）の出力先。mtls ライブラリの TrustBundleFile に指定する。
	// TrustBundle か FederationDir を指定すると、CA からトラストバンドルを取得する（任意）。
	TrustBundle string `yaml:"trust_bundle"`
	// FederationDir は連携先ごとの PEM（<連携先>.pem。その連携先のルート CA だけ）と範囲（<連携先>.domains）の出力先。
	// nginx などで連携先からの接続を受けるときに使う（任意）。
	FederationDir string `yaml:"federation_dir"`
	// KeyMode は秘密鍵の権限。0600（既定）または 0640（同じグループのアプリに読ませる場合）。
	KeyMode string `yaml:"key_mode"`

	keyMode fs.FileMode
}

// AgentRenew は更新の条件。
type AgentRenew struct {
	// Fraction は有効期間のうち、この割合が過ぎたら更新する。既定 0.66（残り 1/3 で更新）。
	Fraction float64 `yaml:"fraction"`
	// CheckInterval は状態を確かめる間隔。既定 1m。
	CheckInterval Duration `yaml:"check_interval"`
	// Timeout は 1 回の取得の制限時間。既定 5m。
	Timeout Duration `yaml:"timeout"`
}

// AgentHooks は更新後に実行するコマンド。
type AgentHooks struct {
	// PostRenew は更新後に実行するコマンド（シェルを介さず実行する。例: ["systemctl", "reload", "nginx"]）。
	PostRenew []string `yaml:"post_renew"`
	// PostBundle はトラストバンドル（連携先）の更新後に実行するコマンド（例: ["/bin/sh", "-c", "nginx -t && systemctl reload nginx"]）。
	// 失敗したら、指数バックオフで成功するまで再試行する。
	PostBundle []string `yaml:"post_bundle"`
	// Timeout は既定 60s。
	Timeout Duration `yaml:"timeout"`
}

// LoadAgent は設定を読み、既定値を補って検証する。
func LoadAgent(path string) (*Agent, error) {
	a := &Agent{}
	if err := load(path, a); err != nil {
		return nil, err
	}
	if err := a.Complete(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// Complete は既定値を補って検証する。
func (a *Agent) Complete() error {
	u, err := url.Parse(a.CAURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New(i18n.T("ca_url は https:// で始まる ACME ディレクトリの URL にする", "ca_url must be an ACME directory URL starting with https://"))
	}
	for _, f := range []struct{ name, v string }{
		{"ca_root", a.CARoot}, {"account_key", a.AccountKey}, {"output.cert", a.Output.Cert}, {"output.key", a.Output.Key},
	} {
		if f.v == "" {
			return fmt.Errorf(i18n.T("%s は必須", "%s is required"), f.name)
		}
	}
	if len(a.Names) == 0 {
		return errors.New(i18n.T("names は必須", "names is required"))
	}
	for i, n := range a.Names {
		n = names.Normalize(n)
		if err := names.ValidateHostname(n); err != nil {
			return fmt.Errorf("names: %w", err)
		}
		a.Names[i] = n
	}
	slices.Sort(a.Names)
	a.Names = slices.Compact(a.Names)
	if a.KeyType == "" {
		a.KeyType = pki.KeyECDSAP256
	}
	if !slices.Contains(pki.KeyTypes, a.KeyType) {
		return fmt.Errorf(i18n.T("key_type: 未対応の %q（%v）", "key_type: unsupported %q (%v)"), a.KeyType, pki.KeyTypes)
	}
	if a.AccountKeyType == "" {
		a.AccountKeyType = pki.KeyECDSAP256
	}
	if !slices.Contains(pki.AccountKeyTypes, a.AccountKeyType) {
		return fmt.Errorf(i18n.T("account_key_type: 未対応の %q（%v）", "account_key_type: unsupported %q (%v)"), a.AccountKeyType, pki.AccountKeyTypes)
	}
	if a.KeyExchange == "" {
		a.KeyExchange = pki.KeyExchangeDefault
	}
	if _, err := pki.KeyExchangeCurves(a.KeyExchange); err != nil {
		return err
	}

	switch a.Challenge.Type {
	case "":
		a.Challenge.Type = ChallengeHTTP01
	case ChallengeHTTP01, ChallengeTLSALPN01:
	default:
		return fmt.Errorf(i18n.T("challenge.type: 未対応の %q", "challenge.type: unsupported %q"), a.Challenge.Type)
	}
	if a.Challenge.Webroot != "" && a.Challenge.Type != ChallengeHTTP01 {
		return errors.New(i18n.T("challenge.webroot は http-01 でのみ使える", "challenge.webroot can only be used with http-01"))
	}
	if a.Challenge.Listen == "" {
		if a.Challenge.Type == ChallengeHTTP01 {
			a.Challenge.Listen = ":80"
		} else {
			a.Challenge.Listen = ":443"
		}
	}

	switch a.Output.KeyMode {
	case "", "0600", "600":
		a.Output.keyMode = 0o600
	case "0640", "640":
		a.Output.keyMode = 0o640
	default:
		return fmt.Errorf(i18n.T("output.key_mode は 0600 か 0640（%q）", "output.key_mode must be 0600 or 0640 (%q)"), a.Output.KeyMode)
	}

	if a.Renew.Fraction == 0 {
		a.Renew.Fraction = 0.66
	}
	if a.Renew.Fraction < 0.1 || a.Renew.Fraction > 0.9 {
		return errors.New(i18n.T("renew.fraction は 0.1〜0.9", "renew.fraction must be 0.1 to 0.9"))
	}
	if a.Renew.CheckInterval == 0 {
		a.Renew.CheckInterval = Duration(time.Minute)
	}
	if a.Renew.CheckInterval.D() < time.Second {
		return errors.New(i18n.T("renew.check_interval は 1s 以上", "renew.check_interval must be at least 1s"))
	}
	if a.Renew.Timeout == 0 {
		a.Renew.Timeout = Duration(5 * time.Minute)
	}
	if a.Hooks.Timeout == 0 {
		a.Hooks.Timeout = Duration(60 * time.Second)
	}
	return a.Log.complete()
}

// KeyFileMode は秘密鍵の出力権限を返す。
func (o AgentOutput) KeyFileMode() fs.FileMode { return o.keyMode }

// FederationEnabled は連携版のトラストバンドルを取得するかを返す。
func (a *Agent) FederationEnabled() bool {
	return a.Output.TrustBundle != "" || a.Output.FederationDir != ""
}
