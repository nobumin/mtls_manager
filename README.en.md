# mtls_manager

[日本語](README.md)

A private CA and automatic certificate renewal toolkit for protecting server-to-server traffic with **mTLS (mutual TLS)**.
It runs entirely inside a private network and never contacts any external service.

Let's Encrypt stopped issuing certificates for TLS client authentication in 2026, so mTLS can no longer be built on a public CA;
you need your own CA. mtls_manager aims to make in-house mTLS as easy to operate as server certificates with Let's Encrypt and certbot.

> **Status: v0.x (early development).** Interfaces may change. We recommend an independent security review
> before broad production use (see [SECURITY.md](SECURITY.md)).

## Features

- **A CA in a single binary**: `mtls-ca` is an ACME (RFC 8555) server. Renewal can be automated with the bundled
  `mtls-agent` or with standard ACME clients such as `lego`.
- **Built for mTLS**: each certificate is valid for both server and client authentication. Lifetimes are short
  (24 hours by default), so the design does not depend on revocation.
- **Secure by default**
  - **External Account Binding (EAB) is required**: only servers holding a pre-shared key can request certificates.
  - Each key can be restricted to specific names (e.g. only `web1.internal.example.com`).
  - **The intermediate CA carries Name Constraints**: even if its key leaks, it cannot issue certificates outside the permitted domains.
  - The root CA key stays offline; only the intermediate key lives on the CA server.
  - Access to the CA can be restricted by source IP. Services refuse to start if private key files are not 0600.
- **Easy to integrate**: the Go library (`mtls` package) adds hot certificate reloading and a peer-name allowlist in a few lines.
  It also works with existing software such as nginx and curl.
- **Admin web UI**: view the overview, issued certificates, EAB keys and logs in a browser. Authorized admins can also issue and revoke EAB keys and revoke certificates (without stopping the CA). Login is mTLS with certificates issued by this CA, and every access is audit-logged.
- **Federation with other organizations**: servers managed by separate mtls-cas (separate root CAs) can also connect with mTLS, each trusting the other's root CA only within the other's scope (domains). Federations are established with fingerprint comparison and two-person approval (the admin UI checks approvers by certificate), and one person can suspend them immediately ([operations guide](docs/en/operations.md#federating-with-another-organization)).
- **Ready to replace algorithms (crypto agility)**: end-entity certificates last 24 hours, so changing the key type in the configuration switches every server within a day. The intermediate CA, the root CA and a partner's root CA can also be replaced without stopping communication. Go-to-Go connections use post-quantum hybrid key exchange (`X25519MLKEM768`) by default and can be limited to post-quantum methods by configuration (including ML-KEM-1024 to match CNSA 2.0), certificate keys and federation signatures can use post-quantum signatures (ML-DSA), and the intermediate CA key can be kept in an HSM / KMS through an external signing process (and moved back to a key file); accepted algorithms (certificate keys, account key signatures and partners' root CA keys) can be narrowed by configuration, after listing the accounts, certificates and partners that would be affected ([security design](docs/en/security.md#crypto-agility-preparing-to-replace-algorithms)).
- **Linux first, macOS supported**: example systemd units and launchd jobs are included.
- **Japanese and English**: logs, errors, CLI output and the admin UI are in Japanese by default and in English with the environment variable `MTLS_LANG=en` ([configuration reference](docs/en/configuration.md#message-language-environment-variable-mtls_lang)).

## Architecture

```
 ┌────────────────────┐   sign CSR (about once a year)   ┌─────────────────────────────┐
 │ Offline machine    │ ───────────────────────────────▶ │ CA server                   │
 │  root CA key       │                                  │  mtls-ca (ACME server)      │
 │  mtlsctl root ...  │                                  │  intermediate key, EAB keys │
 └────────────────────┘                                  └──────────────┬──────────────┘
                                                                        │ ACME (HTTPS)
                                         ┌──────────────────────────────┼──────────────────────────────┐
                                         ▼                              ▼                              ▼
                                ┌────────────────┐            ┌────────────────┐            ┌────────────────┐
                                │ Server A       │    mTLS    │ Server B       │    mTLS    │ Server C       │
                                │  mtls-agent    │ ◀────────▶ │  mtls-agent    │ ◀────────▶ │  mtls-agent    │
                                │  app           │            │  app           │            │  nginx, etc.   │
                                └────────────────┘            └────────────────┘            └────────────────┘
```

| Command | Role |
| --- | --- |
| `mtlsctl` | Creates the root and intermediate CAs and manages EAB keys (per-server issuance permission) |
| `mtls-ca` | ACME server that issues certificates with the intermediate CA, with an admin web UI; also lists and revokes issued certificates |
| `mtls-agent` | Runs on each server, obtains a certificate and renews it before it expires |
| `mtls` (Go package) | Library for adding mTLS to Go applications |

## Installation

Requires Go 1.27.4 or later (on macOS, macOS 13 Ventura or later, as required by Go 1.27).

```sh
go install github.com/nobumin/mtls_manager/cmd/...@latest
```

To build for another platform (e.g. Linux arm64):

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/ ./cmd/...
```

## Getting started

> **Messages are in Japanese by default.** Set `MTLS_LANG=en` to get English logs, errors, CLI output and admin UI
> (for systemd, add `Environment=MTLS_LANG=en` to the units; see the [configuration reference](docs/en/configuration.md#message-language-environment-variable-mtls_lang)).

**Try it first**: with nothing but Docker, experience mTLS between a CA and two servers (a Go application and nginx) in about 10 minutes ([playground](docs/playground/README.en.md)).

Follow the [getting started guide](docs/en/getting-started.md):

1. Create the root CA on an offline machine
2. Create the intermediate CA on the CA server and start `mtls-ca`
3. Issue an EAB key for each server
4. Start `mtls-agent` on each server
5. Integrate with your applications

## Documentation

| Document | Contents |
| --- | --- |
| [Getting started](docs/en/getting-started.md) | From building the CA to integrating applications |
| [Playground](docs/playground/README.en.md) | With nothing but Docker, try the CA, mTLS between two servers (a Go application and nginx) and the admin UI, from start to removal |
| [Test procedure](docs/en/test-procedure.md) | Setting up a test environment on one Linux machine and testing the CA, mtls-agent, application integration and revocation end to end |
| [Configuration reference](docs/en/configuration.md) | Settings for `mtls-ca` and `mtls-agent` |
| [Operations guide](docs/en/operations.md) | Adding/removing servers, revocation, intermediate rotation, backup, monitoring, troubleshooting |
| [Operations design guide (detailed)](docs/en/operations-design.md) | Network design, what is automated, admin UI, monitoring, failure and incident response, backup, pre-deployment checklist |
| [Security design](docs/en/security.md) | Threat model, what is and is not protected, recommendations |
| [Federation design](docs/en/federation-design.md) | mTLS between servers managed by separate mtls-managers (scoped mutual trust of root CAs). Stages 1 and 2, plus root CA rotation announcements from stage 3, implemented |
| [SECURITY.md](SECURITY.md) | How to report vulnerabilities |

## Handling of secrets

This repository contains **no secrets** — no keys, certificates or EAB keys.

- All secrets are read at runtime from files outside the repository (e.g. `/etc/mtls-ca`).
  Configuration files refer to secrets by path and never contain them.
- Only example configurations without values (`examples/`) are committed.
- Keys and certificates used by tests are generated on the fly.
- `.gitignore` excludes `*.key`, `*.pem`, `eab.json` and similar files, and CI runs gitleaks over the full history.

## Development

```sh
go test -race ./...                                           # unit and integration tests
go vet ./...
LEGO_BIN=$(which lego) go test -tags interop ./test/interop/  # interop test with lego (needs /etc/hosts entries)
```

CI (`.github/workflows/ci.yml`) runs formatting checks, static analysis (staticcheck), tests on Linux and macOS,
the lego interop test, cross builds for each OS/CPU, govulncheck and gitleaks.
CI runs only for pull requests to develop / main (when opened or updated), not on the push after a merge.
Because new vulnerabilities can be published even when the code has not changed, `.github/workflows/weekly.yml` checks develop and main with govulncheck once a week.
The same workflow also checks whether dependencies now support features we are waiting for (`test/upstream/`: it uses the latest dependencies and Go, runs `go test -tags upstream` and fails in the week support arrives. Currently ML-DSA account keys in `golang.org/x/crypto/acme`, ML-DSA in `signature_algorithms_cert` of `crypto/tls` (ML-DSA certificates between Go and OpenSSL), and SLH-DSA (a post-quantum signature not based on lattices) in the Go standard library, [#37](https://github.com/nobumin/mtls_manager/issues/37)).

## License

[MIT](LICENSE)
