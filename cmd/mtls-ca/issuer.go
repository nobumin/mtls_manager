package main

import (
	"fmt"
	"time"

	"github.com/nobumin/mtls_manager/internal/config"
	"github.com/nobumin/mtls_manager/internal/extsigner"
	"github.com/nobumin/mtls_manager/internal/i18n"
	"github.com/nobumin/mtls_manager/internal/pki"
)

// loadIssuer は中間 CA を読む。鍵は intermediate_key（ファイル）か intermediate_signer（外部の署名プロセス）のどちらか。
// 外部の署名プロセスは、起動の時点で試しに 1 回署名させ、中間 CA の証明書の公開鍵で検証できることを確かめる。
func loadIssuer(cfg *config.CA) (*pki.Issuer, error) {
	if cfg.IntermediateSigner == nil {
		return pki.LoadIssuer(cfg.IntermediateCert, cfg.IntermediateKey, cfg.RootCert)
	}
	inter, err := pki.LoadCert(cfg.IntermediateCert)
	if err != nil {
		return nil, err
	}
	root, err := pki.LoadCert(cfg.RootCert)
	if err != nil {
		return nil, err
	}
	s, err := extsigner.New(cfg.IntermediateSigner.Command, time.Duration(cfg.IntermediateSigner.Timeout), inter.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("intermediate_signer: %w", err)
	}
	if err := s.Check(); err != nil {
		return nil, fmt.Errorf(i18n.T("intermediate_signer: 試しの署名に失敗した: %w", "intermediate_signer: the test signature failed: %w"), err)
	}
	return pki.NewIssuer(inter, s, root)
}
