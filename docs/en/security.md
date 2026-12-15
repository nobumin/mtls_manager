# Security design

[日本語](../ja/security.md)

What mtls_manager protects against, and what it does not. Please read this before deploying.

## Assumptions

- Everything runs **inside a private network**; no external service is contacted.
- A server's identity is its **FQDN**. The DNS names in a certificate tell who the peer is.
- Eligibility for a certificate is checked by both an **EAB key (prior authorization)** and **domain validation (http-01 / tls-alpn-01)**.

## What is protected

| Threat | Mitigation |
| --- | --- |
| Any device on the network obtains certificates | **EAB is required**; accounts cannot be created without a pre-shared key |
| A server with an EAB key obtains certificates for another server's name | **Each EAB key is bound to fixed names**, and the CA also validates by connecting to the name |
| Internal DNS is hijacked to pass validation | DNS alone is not enough: an EAB key that permits the name is also required |
| The intermediate key leaks and is used for outside domains | The intermediate carries **critical Name Constraints**; certificates outside the permitted domains fail verification |
| The root key leaks | The root key lives **only on an offline machine**, never on the CA server |
| A stolen certificate is used for a long time | **24-hour lifetime by default.** Revoking the EAB key prevents the next renewal |
| Replay of signed requests | Single-use nonces and checking the `url` header against the request target (RFC 8555) |
| Access to another account's orders or certificates | Every operation checks that the object belongs to the requesting account |
| Use of the CA from unexpected sources | `allowed_client_cidrs` restricts source addresses |
| Other local users reading keys | Services **refuse to start unless private key and EAB files are 0600**; keys are written as 0600 |
| Inconsistent state during renewal | Files are written to a temporary file and renamed; the library keeps the previous pair if certificate and key do not match |
| Accepting the wrong peer | The library's server configuration **requires a peer-name allowlist** (it does not default to "anyone with a certificate from this CA") |
| Validation redirection | http-01 does not follow redirects and ignores proxy environment variables |
| Unauthorized access to the admin UI | It listens on a port separate from ACME and can be restricted by source. Login is **mTLS** with certificates issued by this CA, restricted by name with `admin.allowed_clients` (no passwords to guess or reuse). Every access and rejection is audit-logged. Revoked admin certificates and certificates with no issuance record at this CA are rejected, as are certificates whose issuing EAB key no longer permits the admin name exactly (key revoked, or the configuration widened later) |
| Obtaining an admin certificate with a server's EAB key | Certificates for names matching `admin.allowed_clients` are issued only with EAB keys that permit that exact name without a wildcard (a server key such as `*.internal.example.com` is rejected). Issuing EAB keys from the admin UI also rejects wildcards overlapping admin names, and existing keys are warned about at startup |
| Leakage or tampering via the admin UI | It never shows secrets such as keys or HMACs (the HMAC of a newly issued EAB key is shown once; the response is not cached and the HMAC is never logged). Changes are limited to admins in `admin.operators`, POST only, with confirmation. No external scripts are loaded (CSP). Log content is rendered as text, never interpreted as HTML. Result messages are fixed texts chosen by the server; arbitrary text cannot be injected through the URL |
| Forged requests to the admin UI (CSRF) | With mTLS the browser attaches the certificate even to requests started by other sites. Change forms carry a per-admin token (an HMAC with a key that changes at every start) and requests whose `Origin` / `Sec-Fetch-Site` indicate another site are rejected. CSP `form-action 'self'` and `frame-ancestors 'none'` prevent redirecting form submissions and framing (clickjacking) |
| A partner CA issuing certificates for your names or names outside its scope (federation) | A partner's root CA is trusted only for names within the approved scope. Scopes need at least two labels, cannot be public suffixes, and cannot be approved if they overlap your scope or another partner's. Partner certificates with wildcards, non-DNS SANs or no DNS names are rejected |
| Substitution during the first federation exchange (federation) | The whole fingerprint is compared over a separate channel with a contact known independently of the file. Both request and approval require typing the whole fingerprint, and requester and approver must be different names |
| Man-in-the-middle against federated clients (federation) | Federated clients reject connections not made by host name (IP connections cannot have the host name checked). On the server side, `AllowAnyPeer` applies only to your own organization's peers, and partner peers must match `AllowedPeers` |
| Swapping your own organization's trust by compromising the CA server (federation) | Your own root CA and scope never come from the trust bundle (the root from `CAFile`, the scope from the name constraints of the intermediate signed by the offline root). Bundles are signed with the intermediate key, and receivers check the signature, your root fingerprints and scope overlaps |
| Replaying old trust bundles or suppressing suspensions (federation) | Bundles carry an epoch, sequence number and expiry (2 days by default), and older ones are rejected. Both mtls-agent and the `mtls` library compare them. On expiry only partners are dropped |
| Substitution during a partner's root CA rotation (federation) | Rotation announcements are accepted only when signed with the old root key currently trusted. Announcements cannot widen the scope, expire (180 days at most), and cannot be used for suspended partners. Announcements are not used for rotations due to key compromise (suspend and redo the comparison and two-person approval) |

## What is not protected (needs measures on your side)

| Item | Details and recommendations |
| --- | --- |
| Compromise of the CA server | The intermediate key can issue any certificate within the name constraints. Dedicate the CA server, restrict logins, keep the OS patched |
| Compromise of a server holding a certificate | Its key can impersonate that server. Revoke its EAB key and, if needed, its certificate. Treat its account key (`account_key`) as stolen too (next row) |
| Theft of an account key (takeover with keyChange) | With a stolen account key, ACME keyChange can switch that account's key to the attacker's own key (it needs only a signature with the current key, not EAB, as in RFC 8555). Once switched, the attacker's account stays valid even if the legitimate server changes `account_key_type` to replace its key (keyChange fails and a separate account is registered with EAB; the old key's account no longer exists, so it cannot be deactivated) or if `algorithms.account_algorithms` is narrowed (if the attacker switched to an algorithm that remains allowed). `mtls-ca inventory` cannot tell it apart from a legitimate replacement either. **If an account key may have been stolen, replacing the key on the server is not enough: revoke that account's EAB key (the account stays bound to the same EAB key after keyChange, so this stops it) or deactivate it with `mtls-ca deactivate-account`.** The legitimate server then registers again with a new EAB key |
| Immediate revocation | In v0.x the library and mtls-agent do not check the CRL, and nginx's `ssl_crl` cannot be used with this CA's CRL alone (there is no root CA CRL; a command to create one is future work); short lifetimes bound the exposure ([operations guide](operations.md#revoking-a-certificate)) |
| Key protection (HSM / KMS) | By default keys are PEM files. Encrypt the CA server's disk. The intermediate CA key can be kept in an HSM / KMS with `intermediate_signer` (you provide the command that talks to the HSM / KMS; [operations guide](operations.md#keep-the-intermediate-ca-key-in-an-hsm--kms-intermediate_signer)). Even with an HSM / KMS, an attacker can have it sign while the CA server is compromised (the key cannot be copied away) |
| Delivery of EAB keys / HMACs | Use a secure channel (e.g. scp) and delete them from the server after the first registration |
| Storage of the root key | The file is not encrypted; store it on encrypted media |
| CA availability | Renewal stops while the CA is down. With 24-hour certificates, expirations begin after about 8 hours of downtime. Monitor the CA and consider a longer `cert.validity` if needed |
| Compromise of an admin machine | A stolen admin certificate and key allow viewing the admin UI (no secrets are shown). For an admin in `admin.operators`, the attacker could also issue EAB keys (register new servers) or revoke certificates. Keep operators to a minimum. Revoking that admin's certificate or EAB key locks them out immediately; revoke both, remove the name from `admin.allowed_clients` / `admin.operators`, and review the audit log |
| Clock skew | Certificate verification depends on time; use NTP everywhere |
| Partners added by a compromised CA server (federation) | A compromised CA server can add "partners" whose names do **not** overlap your scope to the trust bundle (a stage 1 limitation). Restrict logins to the CA server, monitor `mtls-agent check` and the logs (list of partners) on each server, and keep application `AllowedPeers` to the peers actually needed |
| Identity of the two approvers (federation, CLI) | The admin UI checks the operating admin's name with the login certificate (mTLS). The `-by` name in `mtlsctl federation`, however, is self-declared, and only "requester and approver have different names" can be checked. Approval must use the same channel as the request (across channels, one person could appear as two names). Approve in the admin UI, and review the records of partners requested or approved via the CLI (marked "includes CLI (self-declared)" in the UI). Restrict logins to the CA server |
| Software that cannot check partner scopes (federation) | nginx etc. cannot check per-partner scopes. Use a separate port for partner connections, trust only that partner's root there, and limit the allowlist to exact names ([operations guide](operations.md#federating-with-another-organization)) |
| Delayed suspension (federation) | If traffic between the CA and the servers is blocked, a suspension does not arrive and the partner may stay trusted until the trust bundle expires (2 days by default) in the worst case. In urgent cases, also remove the partner from application `AllowedPeers` |
| An algorithm is broken | Certificates using the broken algorithm can be forged by anyone. This cannot be prevented until the root CA is replaced with one using a different algorithm and the old root is removed. How fast you rotate decides how long you are exposed, so drill the procedure ([operations guide](operations.md#when-an-algorithm-is-broken)) with the playground's `rotate-root.sh` |

## Crypto agility (preparing to replace algorithms)

Cryptographic algorithms eventually weaken or get broken (including by quantum computers). One of the design pillars of mtls_manager is **crypto agility: replacing algorithms quickly, without stopping communication**.

### What you can do today

| Mechanism | How it helps replace algorithms |
| --- | --- |
| End-entity certificates last 24 hours by default | Change mtls-agent's `key_type`, and every server switches key types at its next renewal (within a day by default) |
| Key types are defined in one place | `internal/pki/keys.go`. Root CA, intermediate CA (`mtlsctl -key-type`) and end entity (`key_type`) choose from the same 9 types (ECDSA P-256 / P-384, RSA 2048 / 3072 / 4096, Ed25519, ML-DSA-44 / 65 / 87) |
| Rotating the intermediate CA | With the same root CA, switch without touching any server ([operations guide](operations.md#rotating-the-intermediate-ca-before-it-expires)) |
| Rotating the root CA | Trust the old and new roots side by side, switch, then remove the old one. Communication does not stop. On each server you only replace `ca_root` and run `systemctl reload mtls-agent`; neither mtls-agent nor the applications (`mtls` library) need a restart (only when an algorithm is broken, restart the applications at the end to drop established connections; [operations guide](operations.md#rotating-the-root-ca)) |
| Rotating a partner's root CA (federation) | Done without breaking the federation, using an announcement signed with the old root's key |
| Post-quantum signatures (ML-DSA) | Root CA, intermediate CA and end-entity keys can use ML-DSA (FIPS 204), and you can move to it without stopping communication using the root CA rotation procedure ([operations guide](operations.md#moving-to-post-quantum-signatures-ml-dsa)). Works between Go applications, and between nginx / curl on OpenSSL 3.5 or later (Go 1.27 omits ML-DSA from the TLS `signature_algorithms_cert` extension, so certificates signed by an ML-DSA CA do not work between Go and OpenSSL). Federation signatures (trust bundles and announcements) also use ML-DSA (RFC 9964; the receiving mtls-agent and partner mtls-ca must be this version or later). The CA also accepts ML-DSA account keys. Not yet available for the admin UI (browsers) and mtls-agent's account key (`golang.org/x/crypto/acme` does not support it). ML-DSA works only with TLS 1.3, and ACME clients also need ML-DSA support (the ACME server certificate is signed by the intermediate CA) |
| Where the intermediate CA key lives | A file, or an external signing process (`intermediate_signer`; HSM / KMS). Even if the HSM / KMS does not support a new algorithm (such as ML-DSA) yet, you can move by creating an intermediate CA for that algorithm with a key file (switching algorithms never waits for the HSM / KMS). Either way, signatures are verified with the intermediate CA certificate's public key before use |
| Post-quantum hybrid key exchange | With Go 1.27 defaults, Go-to-Go connections (`mtls` library, mtls-agent, mtls-ca) prefer `X25519MLKEM768` over TLS 1.3. This protects against attackers who record traffic now to decrypt it later. Peers without support fall back to classical key exchange. The `key_exchange` setting (`KeyExchange` in the library) limits key exchange to post-quantum methods with no fallback (`hybrid`, or `cnsa2` to match CNSA 2.0; see the [operations guide](operations.md#limiting-key-exchange-to-post-quantum-methods-key_exchange)). A warning is logged at startup if `GODEBUG=tlsmlkem=0` removes them from the defaults. From Go 1.27.5, the GODEBUG settings `tlskex` / `tlsauth` can also restrict the key exchanges and certificate algorithms of the whole process (they take precedence over the configuration; see the [operations guide](operations.md#limiting-key-exchange-to-post-quantum-methods-key_exchange)) |
| Inventory of algorithms in use | `mtls-agent check` and the admin UI overview show key types and signature algorithms of certificates. Go applications can log the TLS version, key exchange (post-quantum or not), cipher suite and peer key type of every completed connection with `mtls.ObserveConnState` and `mtls.ClientTrace` (`mtls.LogConnection`). nginx and curl use hybrid key exchange with OpenSSL 3.5 and later ([operations guide](operations.md#checking-the-algorithms-in-use)) |
| Narrowing accepted algorithms | mtls-ca's `algorithms` narrows the key types of issued certificates (`cert_keys`), the signature algorithms of ACME account keys (`account_algorithms`) and the key types of partners' root CAs (`partner_root_keys`) (not narrowed by default; the configuration cannot widen them). Before stopping an algorithm, list the affected accounts and certificates with `mtls-ca inventory` and move mtls-agent's `key_type` and `account_key_type` first (account keys are switched with ACME keyChange, keeping the same account and without EAB; if the CA no longer accepts the old algorithm they are registered again with EAB and the old account is deactivated; deactivate any that remain with `mtls-ca deactivate-account`) ([operations guide](operations.md#narrowing-accepted-algorithms-algorithms)). The federation signature algorithms follow the keys: root CA rotation announcements are signed with the partner's old root key, so `partner_root_keys` narrows them, and trust bundles are signed with your own intermediate CA key (servers accept only signatures from an intermediate CA chaining to their own root CA) |
| Rotating when an algorithm is broken | A procedure to move to a root CA with a different algorithm without stopping communication ([operations guide](operations.md#when-an-algorithm-is-broken)). It can be drilled with the playground's `rotate-root.sh` (about two minutes for two servers and the administrator) |

### Mapping to CNSA 2.0

The US NSA requires national security systems to move to CNSA 2.0 (a suite of algorithms that includes post-quantum ones), and in December 2026 advised an immediate transition to post-quantum cryptography.
The table below shows how far each CNSA 2.0 requirement can be met with mtls_manager's settings. It describes what mtls_manager can do; it is not a proof of compliance. Check NSA's CNSA 2.0 documents for the exact requirements, including deadlines (sources below the table).

| CNSA 2.0 requirement | What mtls_manager offers | Status |
| --- | --- | --- |
| Key establishment: ML-KEM-1024 | `key_exchange: cnsa2` (`KeyExchange: "cnsa2"` in the library) limits TLS 1.3 key exchange to `SecP384r1MLKEM1024` (hybrid of P-384 and ML-KEM-1024) and `MLKEM1024` (ML-KEM-1024 alone). Applies to mtls-agent, mtls-ca (ACME server and admin UI) and the `mtls` library ([operations guide](operations.md#limiting-key-exchange-to-post-quantum-methods-key_exchange)). ACME challenge validation traffic is out of scope (http-01 is plaintext; tls-alpn-01 uses Go's default key exchange). It carries only values that may be public, no secrets | Supported |
| Digital signatures: ML-DSA-87 | Root CA and intermediate CA (`mtlsctl -key-type ml-dsa-87`) and end-entity (`key_type: ml-dsa-87`) certificates. ACME account keys are ECDSA P-256 (ES256) by default; mtls-agent's `account_key_type: ecdsa-p384` switches them to ECDSA P-384 (ES384), and the CA's `algorithms.account_algorithms: [ES384]` stops P-256 (mtls-agent cannot use ML-DSA account keys because `golang.org/x/crypto/acme` does not support them; the CA also accepts ML-DSA-87 account keys). Federation signatures (JWS) use the algorithm of the intermediate and root CA keys: ML-DSA-87 for ML-DSA-87 keys | Partial (mtls-agent's account key; [#37](https://github.com/nobumin/mtls_manager/issues/37)) |
| Symmetric encryption: AES-256 | Go does not let you configure TLS 1.3 cipher suites. As the receiving side, Go picks AES-128-GCM on CPUs with AES instructions (even when the peer prefers AES-256; confirmed with an OpenSSL 3.5.5 peer). If the OpenSSL side, such as nginx, is limited with `ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;`, Go clients connect with AES-256 (confirmed with nginx 1.29 / OpenSSL 3.5.5). The cipher suite used can be checked with `cipher_suite` from `mtls.LogConnection` | Not possible between Go peers (Go limitation) |
| Hashing: SHA-384 or stronger | The TLS 1.3 handshake hash is set by the cipher suite (SHA-384 for `TLS_AES_256_GCM_SHA384`, SHA-256 for `TLS_AES_128_GCM_SHA256`). ML-DSA signatures use SHAKE256 internally. Signatures and MACs that use SHA-256: the ACME account key signature (ES256 by default: P-256 with SHA-256; ES384 with `account_key_type: ecdsa-p384`), the EAB HMAC (HS256, used at first registration; fixed to HS256 by `golang.org/x/crypto/acme`), and federation signatures (ES256 when the key is P-256; no SHA-256 with ML-DSA keys). Other uses of SHA-256 are fixed by the ACME protocol (challenge validation, RFC 8555), the admin UI's CSRF HMAC, and display fingerprints of certificates and the trust bundle ETag | Partial (the handshake follows symmetric encryption; account key and EAB use SHA-256) |
| Software and firmware signing: LMS / XMSS | Outside mtls_manager's scope | — |

Sources:

- NSA, “NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems” (December 2, 2026). The Cybersecurity Advisory linked from it: <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- CNSA 2.0 documents (requirements and deadlines): NSA's Post-Quantum Cryptography Resource Hub (also linked from the announcement above) <https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/>

To get close to CNSA 2.0, use `ml-dsa-87` for the root CA, intermediate CA and end entities, and set `key_exchange` (`KeyExchange`) to `cnsa2` on mtls-ca and on every server's mtls-agent and application. This comes with the following limits.

- **Browsers**: current browsers cannot open the admin UI (they do not support ML-KEM-1024 key exchange). With ML-DSA certificates alone, Chrome 158 was confirmed to open it (when the administrator's key is ECDSA; see the [compatibility table in the operations guide](operations.md#moving-to-post-quantum-signatures-ml-dsa)).
- **Federation**: available. Upgrade mtls-agent on every server and the partners' mtls-ca to this version or later first (older versions cannot read ML-DSA signatures).
- **OpenSSL peers**: nginx and curl need OpenSSL 3.5 or later and an explicit group setting (`ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024;`, `curl --curves SecP384r1MLKEM1024`). In addition, while on Go 1.27, ML-DSA certificates do not work between Go and OpenSSL ([Not yet possible](#not-yet-possible-planned)).

### The NSA advisory and mtls_manager

The NSA advisory asks for an inventory of cryptographic dependencies, risk assessment and prioritization, migration, and crypto agility. With mtls_manager, each can be done as follows.

| Advisory | What mtls_manager offers |
| --- | --- |
| Inventory | `mtls-agent check` (key type and signature algorithm of each server's certificates), `mtls-ca inventory` (algorithms per account, per certificate and per partner, and those affected when an algorithm is stopped), the admin UI overview (the CA's algorithms and the number of certificates per key type), `mtls.LogConnection` (TLS version, key exchange, cipher suite and peer key per connection). Peers logged with `post_quantum_key_exchange=false` still use classical key exchange |
| Prioritization | Make key exchange post-quantum first (attackers who record traffic now to decrypt it later target today's traffic). For signatures, replacing them before they are broken is enough |
| Migration | Narrow key exchange step by step: `default` → `hybrid` → `cnsa2` ([operations guide](operations.md#limiting-key-exchange-to-post-quantum-methods-key_exchange)). Move signatures to ML-DSA with the root CA rotation procedure ([operations guide](operations.md#moving-to-post-quantum-signatures-ml-dsa)). Once migrated, stop accepting the old algorithms with the CA's `algorithms` ([operations guide](operations.md#narrowing-accepted-algorithms-algorithms)) |
| Crypto agility | "What you can do today" above (24-hour end-entity certificates by default, root CA rotation without stopping communication) |

### Principles

- **No home-grown cryptography**: new algorithms (such as post-quantum signatures) are adopted as Go's standard library and well-established libraries support them.
- **Be careful about widening**: changes that accept more algorithms can lower security, so the PR must explain why.
- **People decide the switch**: turning off an algorithm is never automatic (turning off the wrong one disconnects every server).

### Not yet possible (planned)

| Item | Plan |
| --- | --- |
| Distributing `ca_root` to servers signed (less manual work for root CA rotation) | [#18](https://github.com/nobumin/mtls_manager/issues/18) |
| Remaining work for post-quantum signatures (ML-DSA): mtls-agent's ACME account key (waiting for `golang.org/x/crypto/acme`), using the admin UI from a browser with an ML-DSA administrator key (browser key stores cannot import ML-DSA keys) | [#37](https://github.com/nobumin/mtls_manager/issues/37) |
| Revocation checks in the library (HSM / KMS for the intermediate CA key is done with `intermediate_signer`; the root CA key stays a file on the offline machine) | [#20](https://github.com/nobumin/mtls_manager/issues/20) |
| Limiting Go-to-Go connections to AES-256 (CNSA 2.0) | Waiting for Go, which has no setting for TLS 1.3 cipher suites ([Mapping to CNSA 2.0](#mapping-to-cnsa-20)) |
| Using ML-DSA certificates between Go and OpenSSL (nginx, curl). Go 1.27 omits ML-DSA from the TLS `signature_algorithms_cert` extension ([go.dev/issue/82536](https://go.dev/issue/82536)) | Waiting for Go ([#37](https://github.com/nobumin/mtls_manager/issues/37); the scheduled check in `weekly.yml`, `test/upstream/`, reports the week it returns; [operations guide](operations.md#check-before-moving)) |
| Post-quantum signatures not based on lattices (SLH-DSA, FIPS 205; hash-based). ML-DSA and ML-KEM are both lattice-based, so this is where to move if lattice attacks advance | Waiting for the Go standard library (the scheduled check in `weekly.yml`, `test/upstream/`, reports the week it arrives) |

## Implementation choices

- **Keep the custom code small**: signing uses Go's standard `crypto/x509`, JWS parsing, verification and signing use `go-jose`,
  storage uses `bbolt`, and the ACME client uses `golang.org/x/crypto/acme`. HSMs / KMSs are used through an external signing process (a command),
  not by calling their APIs (to avoid product-specific dependencies; returned signatures are always verified).
- **Interoperability**: CI tests interoperability with Go's ACME client and with lego on every run.
- **Secure defaults**: EAB required, intermediates are not signed without name constraints (unless explicitly disabled),
  `allowed_domains` required, TLS 1.3 minimum (library), no wildcard certificates.
- **The `mtls` library verifies peer certificates itself**: to reload root CAs without a restart, it does not use the standard verification of the `tls` package (`ClientCAs` / `RootCAs` are fixed when the config is created) and instead checks against the current root CAs in `VerifyConnection` and `VerifyPeerCertificate`.
  As a result, `VerifiedChains` of a connection is empty. Get the verified peer names with `mtls.PeerNames` and the certificate chain from `PeerCertificates`.
  `PeerNames` remembers the certificates this library verified and returns their names (until the certificate expires; established connections keep their names even when root CAs or partners change). Do not use it on connections accepted by another `tls.Config` that does not verify peers.
- **No secrets in the repository**: test keys are generated on the fly, and CI runs gitleaks over the full history.

## Reporting vulnerabilities

Please report privately as described in [SECURITY.md](../../SECURITY.md), not in a public issue.
