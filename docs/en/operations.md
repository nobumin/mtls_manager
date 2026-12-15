# Operations guide

[日本語](../ja/operations.md)

## Adding a server

1. Create an EAB key on the CA server.

   ```sh
   sudo mtlsctl eab create -file /etc/mtls-ca/eab.json -names web2.internal.example.com -note "web2" -hmac-out ./web2.hmac
   ```

2. Copy `root.crt` and `web2.hmac` to web2 and start mtls-agent as in [getting started, step 5](getting-started.md#5-start-mtls-agent-on-each-server).

No CA restart is needed (changes to the EAB key file are picked up automatically).

With `admin.operators` configured, you can also issue keys from the "EAB keys" page of the admin UI (the HMAC key is shown once, right after issuing; see [operations design guide 9-6](operations-design.md#9-6-changes-from-the-admin-ui)).

## Removing a server (decommissioned or suspected compromise)

```sh
sudo mtlsctl eab list   -file /etc/mtls-ca/eab.json
sudo mtlsctl eab revoke -file /etc/mtls-ca/eab.json -kid <kid>
```

Accounts registered with that EAB key can **no longer obtain new certificates**.
Already issued certificates remain usable until they expire (24 hours by default). To stop them immediately, revoke them as well.
EAB keys can also be revoked from the "EAB keys" page of the admin UI (`admin.operators`).

## Revoking a certificate

```sh
sudo systemctl stop mtls-ca
sudo -u mtls-ca mtls-ca certs  -config /etc/mtls-ca/config.yaml
sudo -u mtls-ca mtls-ca revoke -config /etc/mtls-ca/config.yaml -serial <serial> -reason 1
sudo systemctl start mtls-ca
```

Revocations are published in the CRL (`https://ca.internal.example.com:8443/crl`).

From the "Issued certificates" page of the admin UI (`admin.operators`), you can revoke **without stopping the CA**.

Entries that `certs` shows as `incomplete` are serials recorded before signing whose issuance did not complete
(e.g. the CA stopped or the disk failed). They were never returned to a client, so exposure is unlikely, but you can revoke them to be safe.

> **Note**: in v0.x neither the `mtls` library nor `mtls-agent` checks the CRL. Revocation only affects software configured to read the CRL.
> However, **nginx's `ssl_crl` cannot be used with this CA's CRL alone**: nginx requires CRLs for every level of the chain (including the root CA level
> that issued the intermediate), and there is no root CA CRL, so every connection is refused, including certificates that are not revoked
> (error.log: `unable to get certificate CRL`). To work around it, create an empty root CA CRL (one that revokes no intermediate) with the root CA key on the offline machine, and put it in one file together with the CA's CRL. The root CA CRL also expires, so it must be recreated regularly. `mtlsctl` cannot do this yet; a command to create the root CA CRL (such as `mtlsctl root crl`) is future work.
> Check whether a certificate is revoked with `openssl verify -crl_check` ([test procedure 5.](test-procedure.md#5-revocation-and-eab-key-revocation)).
> mtls_manager is designed around **short lifetimes** (24 hours by default) instead of revocation.
> In urgent cases, also consider removing the peer from the applications' allowlists (`AllowedPeers`).

A server can also revoke its own certificate with an ACME revocation request (e.g. `lego revoke`).

## Changing certificate names

If the new names are allowed by the EAB key, change `names` in the mtls-agent configuration and run `systemctl restart mtls-agent`
(the configuration is read at startup, so `reload` is not enough; on start the agent detects the name mismatch and re-issues immediately).
For names outside the key's permission, create a new EAB key, delete mtls-agent's `account_key`, and restart with the new `eab.kid` / `eab.hmac_file`.

## Rotating the intermediate CA (before it expires)

The intermediate's default validity is 2 years. mtls-ca logs a warning at startup and daily when fewer than 30 days remain.
Once less than half of the certificate lifetime (`cert.validity`) remains, it **refuses to issue** rather than handing out
ever-shorter certificates (which would make every server re-issue constantly). Rotate before then.
Since the root CA is unchanged, **no work is needed on the servers**.

1. On the CA server, create a new key and CSR in a separate directory.

   ```sh
   sudo install -d -m 0750 -o root -g mtls-ca /etc/mtls-ca/2028
   sudo mtlsctl intermediate csr -out-dir /etc/mtls-ca/2028 -cn "Example mTLS CA 2028"
   sudo chown mtls-ca:mtls-ca /etc/mtls-ca/2028/intermediate.key
   ```

2. Sign it on the offline machine ([getting started, step 3-2](getting-started.md#3-2-offline-machine-sign-it)).
3. Put the certificate in `/etc/mtls-ca/2028/`, update `intermediate_cert` / `intermediate_key` in `config.yaml`, and run `sudo systemctl restart mtls-ca`.

Certificates issued by the old intermediate remain valid until they expire; each server switches to the new intermediate at its next renewal.

## Keep the intermediate CA key in an HSM / KMS (intermediate_signer)

By default the intermediate CA key is a file on the CA server (0600). If the CA server is compromised, the key can be copied away and used elsewhere to create any certificate within the name constraints.
With the key in an HSM / KMS, the key cannot be copied away (an attacker can still have it sign while the server is compromised, but forgery stops once the compromise is stopped).

mtls-ca does not call HSM / KMS APIs directly. For every signature it starts the **command** set in `intermediate_signer`, passes what to sign on standard input, and reads the signature from standard output.
You provide the command that talks to the HSM / KMS (this keeps product differences such as PKCS#11 or cloud KMS inside the command, without adding dependencies to mtls-ca).

- The input/output format is described in the package documentation of `internal/extsigner`. The sample `examples/extsigner` signs with a PEM key file; use it to check the format and as a template for your command (not for storing production keys).
- mtls-ca always verifies the returned signature with the intermediate CA certificate's public key before using it. At startup it also has the command sign once and refuses to start if that does not verify (so a wrong key or a faulty command is caught at startup).
- The command must be an absolute path to the actual file (not a symbolic link). The file and every directory from the one holding it up to `/` must be owned by root or the mtls-ca user and not writable by group / other (directories with the sticky bit are exempt; when a directory on the way is a symbolic link such as `/bin`, the directories of its target are checked too). Whoever can replace the command can have anything signed with the HSM / KMS key, and mtls-ca cannot notice because the signature is made with the right key. This is checked for every signature. Placing it under `/usr/local/bin` owned by `root` satisfies this.
- The beginning of standard error is included in mtls-ca's error messages (logs). The command must not write secrets to standard error.
- The intermediate CA key signs leaf certificates, CRLs, the CA's own server certificate and federation trust bundles. The number of signatures is about the number of issued certificates (with the default 24-hour certificates, once or twice a day per server).

Steps (same flow as rotating the intermediate CA, but the key is created inside the HSM / KMS):

1. Create the key inside the HSM / KMS and a CSR for its public key (with the HSM / KMS tools; do not use `mtlsctl intermediate csr`, which creates the key in a file).
   Use a key type the HSM / KMS supports (for example `ml-dsa-65` on products that support ML-DSA).
2. Sign it on the offline machine ([getting started, step 3-2](getting-started.md#3-2-offline-machine-sign-it)).
3. Install the signing command (for example `/usr/local/bin/hsm-sign`, owned by `root`, mode `0755`).
4. Remove `intermediate_key` from `config.yaml`, add the following and run `sudo systemctl restart mtls-ca`. The startup log shows `intermediate_signer=true`.

   ```yaml
   intermediate_cert: "/etc/mtls-ca/2028/intermediate.crt"
   intermediate_signer:
     command: ["/usr/local/bin/hsm-sign", "--key", "mtls-intermediate-2028"]
     timeout: "10s"
   ```

**You can go back to a key file** (remove `intermediate_signer` and set `intermediate_key`). Support for post-quantum signatures (ML-DSA) in HSMs / KMSs depends on the product.
If you must move quickly to an algorithm your HSM / KMS does not support ([When an algorithm is broken](#when-an-algorithm-is-broken)), create an intermediate CA for that algorithm with a key file and run with the file key for the time being (so switching algorithms never waits for the HSM / KMS vendor).


## Rotating the root CA

Do this when the root CA is close to expiring, when its key may have leaked, or when a cryptographic algorithm is broken ([next section](#when-an-algorithm-is-broken)). It touches every server.

> **Each server must be made to reload the root CAs.** mtls-agent reloads its configuration (including `ca_root`) on `systemctl reload` (SIGHUP),
> renews right away and writes the new roots to `output.ca` for applications. Go applications (`mtls` library) check `CAFile` every `ReloadInterval` (30 seconds by default) and reload it, so they need no restart.
> If you only replace the `ca_root` file (without a reload) and then switch the CA, peers that received certificates from the new root are rejected and **communication stops** (confirmed in a playground drill).
> mtls-agent and the `mtls` library before this version read the root CAs only when they start. In that case, restart mtls-agent and the applications instead of reloading, and renew with `mtls-agent renew -force`.

1. Create a new root CA on the offline machine (use `-key-type` to change the algorithm).
2. On every server, put **a file containing both the old and new roots** as `ca_root`, then run the following.

   ```sh
   sudo systemctl reload mtls-agent   # reload the configuration, renew now and write both roots to output.ca
   ```

   Go applications reload both roots within 30 seconds (nginx is reloaded by the path unit or the post-renewal command).
   Check that `output.ca`, which applications read, contains both roots (`grep -c 'BEGIN CERTIFICATE' /etc/mtls-agent/tls/ca.pem` prints 2).
   "Algorithms:" in `mtls-agent check` reads `ca_root`, so it does not confirm `output.ca`.

   For the administrator, also set `ca_root` of the mtls-agent that obtains the administrator certificate to both roots, and **add** the new root CA to the browser / OS (do not remove the old one).
   **Go to step 3 only after every server is done and the applications have reloaded (30 seconds).**
3. Create an intermediate under the new root and switch the CA server to it (replace `root_cert` / `intermediate_cert` / `intermediate_key` in the configuration and restart).
   **Re-obtain the administrator certificate right away (`mtls-agent renew -force`) and import it into the browser again.** From the switch on, the admin UI accepts only certificates from the new root's hierarchy.
   If the algorithm is broken, also change `key_type` of the administrator's mtls-agent to a different algorithm before re-obtaining ([next section](#when-an-algorithm-is-broken)).
4. On every server, run `sudo systemctl reload mtls-agent` (renew now). If you wait instead, renewal happens within about 16 hours by default (2/3 of the lifetime).
   Check under "Algorithms:" that the end-entity certificate and the intermediate CA belong to the new hierarchy.
5. On every server, set `ca_root` to the new root only, and run `sudo systemctl reload mtls-agent` as in step 2 (Go applications reload within 30 seconds).
   Check that `output.ca` now contains one root (the `grep -c` above prints 1). Remove the old root CA from the administrator's `ca_root` and from the browser / OS too.
   The reloaded root CAs apply to new connections; established connections (keep-alive, HTTP/2) continue. If the algorithm is broken, restart the applications (nginx too) afterwards to drop established connections ([next section](#when-an-algorithm-is-broken)).

In the playground, you can drill this procedure with `./rotate-root.sh` (about two minutes for two servers and the administrator, about 90 seconds of which is waiting for the Go application to reload; see the [playground guide](../playground/README.en.md#drilling-a-root-ca-rotation)).

**If you use federation**, partners must also trust the new root CA.

- After step 1 and before step 3, create **an announcement signed with the old root key** on the offline machine and give it to each partner. Partners verify its signature with the old root they currently trust, import it and approve it (no fingerprint comparison is needed).

  ```sh
  mtlsctl root announce -old-root-cert old/root.crt -old-root-key old/root.key -new-root-cert new/root.crt \
    -domains a.example.com -switch-at 2026-12-01 -out announce.jws
  ```

  `-domains` must not exceed the scope declared to partners (an announcement cannot widen the scope). The announcement expires after 90 days by default.
- After step 4, ask each partner to remove the old root (`retire-root`).
- **Do not use an announcement if the root key may have leaked** (an announcement signed with a leaked key cannot be trusted). Ask each partner to suspend the federation and redo the first federation (comparison and two-person approval) with the new root CA.

## When an algorithm is broken

When a signature algorithm (for example ECDSA) is known to be broken, assume anyone can forge certificates using it.
Forgery is only possible after the break (unlike recording traffic now to decrypt it later, nothing can be prepared in advance), so **how fast you rotate** decides how long you are exposed.

Follow [Rotating the root CA](#rotating-the-root-ca). The differences from a key leak are:

| | Key leak | Algorithm broken |
| --- | --- | --- |
| New root CA and intermediate CA | Same algorithm is fine | Use **a different algorithm** (`mtlsctl -key-type`; e.g. RSA if ECDSA is broken). Avoid algorithms based on the same mathematics (ECDSA and Ed25519 are both elliptic-curve based). If the cause is quantum computing, use ML-DSA ([next section](#moving-to-post-quantum-signatures-ml-dsa)) |
| Server and administrator keys (`key_type`) | No change needed | Change to a different algorithm (servers before step 4; the administrator when re-obtaining right after step 3). Certificates are public, so if the algorithm is broken badly enough that private keys can be derived from public keys, an attacker can pair a certificate that still has an old-algorithm key with its private key and impersonate its owner. Do not forget the administrators (especially `admin.operators`) |
| Renewal in step 4 | Waiting is fine | **Do not wait**; renew every server now (`systemctl reload mtls-agent`) |
| Federation announcement | Cannot be used | Cannot be used (signatures by the old root can be forged too). Ask each partner to suspend and redo the first federation (comparison and two-person approval) with the new root CA |
| Revocation | Useful to assess damage | Cannot be relied on (forged certificates are not in the CA's records; the `mtls` library and mtls-agent do not check CRLs) |

- Until step 5 (removing the old root), certificates forged under the old hierarchy are still accepted. Run steps 2 to 5 back to back.
- After step 5, restart the applications on every server (Go applications, nginx, etc.). Reloading the root CAs only affects new connections, so connections established earlier with a forged certificate (keep-alive, HTTP/2) would otherwise stay open (an nginx reload also keeps old workers until their connections close).
- From step 3 on, the admin UI requires an administrator certificate from the new hierarchy. Re-obtain it right after step 3 so you can check for forged certificates and the audit log (`category=audit`).
- The time it takes depends on the number of servers and whether distributing `ca_root` and running `systemctl reload mtls-agent` are automated (about two minutes for the playground's two servers and the administrator, about 90 seconds of which is waiting for the Go application to reload).
  With many servers, distribute `ca_root` with configuration management (Ansible etc.) so `systemctl reload mtls-agent` can run on all servers at once.
- Algorithm replacement is a rare event, so we recommend drilling the procedure with the playground's `./rotate-root.sh`.


## Moving to post-quantum signatures (ML-DSA)

If classical signatures (RSA, ECDSA, Ed25519) are broken by quantum computers or new attacks, certificates can be forged.
The post-quantum signature **ML-DSA** (FIPS 204) is available as the key types `ml-dsa-44` / `ml-dsa-65` / `ml-dsa-87` for the root and intermediate CAs (`-key-type` of `mtlsctl`) and for each server (`key_type`).
A larger number means stronger keys and larger certificates. The US CNSA 2.0 requires `ml-dsa-87`.

### Check before moving

| Peer / feature | ML-DSA certificates |
| --- | --- |
| Go applications (`mtls` library), mtls-agent, mtls-ca | Supported between Go peers (when built with Go 1.27 or later). For OpenSSL-based peers, see the next row |
| nginx, curl and other OpenSSL-based software | Supported between OpenSSL-based peers with **OpenSSL 3.5 or later** (verified with the Debian trixie builds of nginx 1.29 and curl 8.14, OpenSSL 3.5.5). Not supported with OpenSSL 3.0 (Debian bookworm, Ubuntu 24.04, etc.). **Certificates signed by an ML-DSA CA do not work with software built with Go 1.27 (Go applications, mtls-agent, mtls-ca)**: Go 1.27 omits ML-DSA from the TLS `signature_algorithms_cert` extension (the certificate signature algorithms it accepts; [go.dev/issue/82536](https://go.dev/issue/82536)), so OpenSSL clients do not send their client certificate to Go servers (Go logs `client didn't provide a certificate`), and OpenSSL servers refuse the handshake with Go clients with `handshake failure` (confirmed with Go 1.27.4 and OpenSSL 3.5.5). OpenSSL clients can verify a Go server's certificate (connections without client certificates, such as to the ACME server). Waiting for Go |
| ACME clients (lego, certbot, acme.sh, cert-manager, etc., and older mtls-agent) | The certificate of mtls-ca's ACME server is signed by the intermediate CA, so once the intermediate CA uses ML-DSA, clients without ML-DSA support cannot connect to the ACME server. **They cannot renew, and communication stops when the end-entity certificate (24 hours by default) expires**. Before step 3, update all of them to versions with support (built with Go 1.27 or later, or using OpenSSL 3.5 or later) |
| TLS implementations not listed above (Go applications built with Go older than 1.27; Java, .NET, rustls, BoringSSL [Envoy etc.]) | Before moving, check that they verify ML-DSA certificates and support the TLS signature schemes (`mldsa44` / `mldsa65` / `mldsa87`) |
| TLS 1.2 | **ML-DSA works only with TLS 1.3**. Peers limited to TLS 1.2 fail with errors that hide the cause, such as `remote error: tls: internal error`. If you allow TLS 1.2 with `mtls.Config.MinVersion` (TLS 1.3 by default) or nginx's `ssl_protocols`, check that peers can use TLS 1.3 |
| Admin UI (browser) | The admin UI's server certificate is signed by the intermediate CA, so once the intermediate CA uses ML-DSA, browsers without ML-DSA support cannot open the admin UI. **Chrome 158 was confirmed to open it** (Chrome for Testing 158.0.8127.36 on Linux, with a `ml-dsa-87` root CA, a `ml-dsa-65` intermediate CA and an `ecdsa-p256` administrator key). Keep the administrator's key (`key_type`) ECDSA, though: the key store the browser uses (NSS 3.98 on Linux) cannot import ML-DSA keys (`pk12util` fails with `SEC_ERROR_PKCS12_UNABLE_TO_IMPORT_KEY`). The same NSS cannot add an ML-DSA root CA either (`certutil -A` fails with `SEC_ERROR_ADDING_CERT`), so in Chrome on Linux the root CA cannot be added through "Manage certificates" and **must be given through the Chrome policy `CACertificates`** (the test used this method). Other browsers and versions, and the Windows and macOS key stores, have not been tested. If the administrator's `key_type` is ML-DSA, `openssl pkcs12 -export`, which creates `admin.p12`, also needs **OpenSSL 3.5 or later** (OpenSSL 3.0, as in Debian bookworm, cannot create it; if you create it in `hooks.post_renew`, every renewal fails). Opening the admin UI with an OpenSSL client such as curl does not work either while on Go 1.27, because the client does not send the administrator certificate (see the OpenSSL row above) |
| Federation | Supported (trust bundles are signed with the intermediate CA key and root CA rotation announcements with the old root CA key, using ML-DSA signatures [RFC 9964]). However, **upgrade the receiving side to this version or later first**: the mtls-agent on every server (which verifies trust bundles) and each partner's mtls-ca and `mtlsctl` (which import announcements). Older versions cannot read ML-DSA signatures, keep failing to update the trust bundle, and stop trusting partners once the trust bundle expires (2 days by default). If a partner narrows `algorithms.partner_root_keys`, ask them to add the ML-DSA key type |
| ACME account keys | mtls-agent stays ECDSA (the ACME client `golang.org/x/crypto/acme` does not support ML-DSA). The CA also accepts ML-DSA (`ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`) account keys, for other ACME clients that support ML-DSA. Forging an account key only allows issuance requests, limited to the names allowed by the EAB key, and the public key is only sent to the CA |

- Size: a certificate is about 7 KB (under 1 KB with ECDSA), and a handshake exchanges 10 KB or more of extra data.
- What prevents forgery is the **signature of the CAs (root and intermediate)**. Switching only end-entity certificates to ML-DSA does not prevent forgery once the classical algorithm of the CAs is broken. ML-DSA end-entity keys prevent impersonation by deriving the private key from the public key. Switch both to ML-DSA.

### Procedure

Follow [Rotating the root CA](#rotating-the-root-ca) with these differences:

1. In step 1, create the root CA with `-key-type ml-dsa-87` and the intermediate CA with `-key-type ml-dsa-65` (`ml-dsa-87` to match CNSA 2.0).
2. After step 1 (before step 3), check against the table above that every server's ACME client and every peer support ML-DSA. The `version` command of mtls-agent, mtls-ca and mtlsctl (e.g. `mtls-agent version`) also shows the Go version they were built with (output example: `mtls-agent v1.2.3 (go1.27.5)`; Go 1.27 or later has support). Output without parentheses (e.g. `mtls-agent v1.2.3`) comes from a release that predates this display; check it with `go version <path to binary>`. For other Go-based clients such as lego and cert-manager, `go version <path to binary>` shows the Go version used to build them (Go is needed on the machine where you check). For OpenSSL, use `openssl version`. If any Go and OpenSSL-based software connect with mTLS (a Go application ⇔ nginx, etc.), do not go to step 3: with Go 1.27 they do not work, as the table above shows.
3. Once the intermediate CA is switched in step 3, browsers without ML-DSA support cannot open the admin UI. If you keep using the admin UI from a browser, check that your browser supports ML-DSA before step 3, and keep the administrator's `key_type` ECDSA (see the "Admin UI (browser)" row in the table above).
4. In step 4, set `key_type` of every server to `ml-dsa-65` (or `ml-dsa-87`), then run `sudo systemctl reload mtls-agent`.

Check the algorithms afterwards with the "Algorithms:" section of `mtls-agent check` and the admin UI overview ([Checking the algorithms in use](#checking-the-algorithms-in-use)).

## Federating with another organization

Connect, with mTLS, servers **managed by separate mtls-cas (separate root CAs)**, such as company A's and company B's servers.
Each side trusts the other's root CA **only for names within the other's scope (domains)**. See the [federation design](federation-design.md) for details.

Prerequisites:

- A and B use different domains (e.g. `a.example.com` for A and `b.example.net` for B)
- Each organization's intermediate has name constraints (`mtlsctl intermediate sign -permitted-domain`). Federation cannot be used with an intermediate without name constraints

### 1. Enable federation on the CA (both organizations)

Add the following to `config.yaml` and restart mtls-ca.

```yaml
federation:
  file: "/etc/mtls-ca/federation.json"
```

When managing partners from the admin UI (`admin.operators`), mtls-ca rewrites `federation.file`, so, like the EAB key file, put it in a directory
mtls-ca can write (`/var/lib/mtls-ca/federation.json` with the bundled systemd unit); otherwise mtls-ca refuses to start.

### 2. Exchange federation records (both organizations)

```sh
sudo mtlsctl federation export -config /etc/mtls-ca/config.yaml -org "Company A" -contacts security@a.example.com -out a.json
```

Give `a.json` to the partner (it contains no secrets, so email is fine). Import the partner's `b.json`:

```sh
sudo mtlsctl federation import -config /etc/mtls-ca/config.yaml -in b.json -id b-corp
```

`-id` is an identifier you choose (lowercase letters, digits, hyphens; used in file names).

### 3. Compare the fingerprint and approve with two people

1. Read the **whole fingerprint (64 digits)** aloud with **a partner contact you already know independently of the file** (the contact in the contract, etc.)
   over **a channel other than the file's** (phone, in person). Do not use the contacts written in the file; they are the partner's unverified claims
2. The first admin requests approval (typing the fingerprint while hearing it read aloud):

   ```sh
   sudo mtlsctl federation request -config /etc/mtls-ca/config.yaml -id b-corp \
     -compared-with "Mr./Ms. X, IT department of Company B named in the contract; phone" -by alice
   ```

   Add `-domains api.b.example.net` to narrow the scope (it cannot exceed the partner's declaration).
3. **Another** admin approves (typing the fingerprint again):

   ```sh
   sudo mtlsctl federation approve -config /etc/mtls-ca/config.yaml -id b-corp -by bob
   ```

The partner approves A the same way (traffic flows **only after both sides approve**).
`mtlsctl federation list -config ... [-id b-corp]` shows the state and the record of operations.

**The admin UI's "Federation" page offers the same operations (import, request, approve, suspend, remove, and exporting your own record). It is the recommended way.**
The admin UI checks the operating admin's name with the certificate used to log in (mTLS), so it guarantees that requester and approver really are different people.
The fingerprint fields do not accept pasting; type the fingerprint while hearing it read aloud.
**Approval must use the same channel as the request** (UI requests are approved in the UI, CLI requests in the CLI). The UI and the CLI name admins differently (certificate names vs. self-declared names), and mixing them would let one person pass the two-person approval.

> In the CLI, the `-by` name is self-declared (two-person approval only checks that the names differ). Partners requested or approved via the CLI
> are marked "includes CLI (self-declared)" in the admin UI. Restrict who can log in to the CA server and review the record of operations (`federation list -id`) regularly.

### 4. Receive partners with mtls-agent on each server

Add the outputs (and, for nginx etc., the post-update command) to the mtls-agent configuration and restart it.

```yaml
output:
  trust_bundle: "/etc/mtls-agent/tls/trust-bundle.jws"   # for the mtls library
  federation_dir: "/etc/mtls-agent/federation"           # for nginx etc. (<id>.pem / <id>.domains)
hooks:
  post_bundle: ["/bin/sh", "-c", "nginx -t && systemctl reload nginx"]
```

mtls-agent fetches the trust bundle from the CA every minute by default, verifies its signature and contents, and writes it out.

### 5. Accept partners in applications

- **Go (`mtls` library)**: add `TrustBundleFile`, and add the partner's server names to `AllowedPeers`. Use the fullchain for `CertFile`.

  ```go
  cfg, err := mtls.NewServerTLSConfig(mtls.Config{
      CertFile: "/etc/mtls-agent/tls/fullchain.pem", KeyFile: "/etc/mtls-agent/tls/key.pem",
      CAFile: "/etc/mtls-agent/tls/ca.pem", TrustBundleFile: "/etc/mtls-agent/tls/trust-bundle.jws",
      AllowedPeers: []string{"app1.a.example.com", "web1.b.example.net"},
  })
  ```

  - Always list partner peers in `AllowedPeers` (`AllowAnyPeer` applies only to peers in your own organization).
  - Clients must **connect by host name (DNS name)**. Connections by IP address cannot have their host name checked and are rejected (set `tls.Config.ServerName` to connect).

- **nginx etc.**: they cannot check scopes, so **use a separate port for connections from the partner**, trust only
  `federation_dir/<id>.pem` (that partner's root CA) there, and allow the partner's names as **exact names** (no wildcards).
  At setup and after a suspension, confirm that `nginx -t` passes and that connections from the partner are rejected after the reload.

### 6. Suspend a federation

```sh
sudo mtlsctl federation suspend -config /etc/mtls-ca/config.yaml -id b-corp -reason "suspected compromise" -by carol
```

One person can suspend immediately. Servers receive it within 1 minute by default, and the PEM in `federation_dir` is replaced with a "PEM that chains to nothing".
**If traffic between the CA and the servers is blocked, trust may remain until the trust bundle expires (2 days by default) in the worst case.**
In urgent cases, also remove the partner's names from each application's `AllowedPeers` (the allowlist for nginx).
Resuming requires the comparison and two-person approval again (step 3). Remove a partner that is no longer needed with `mtlsctl federation remove`. Removing also deletes its record of operations from the file, so save it first with `mtlsctl federation list -config ... -id <id>` (a summary remains in the audit log).

### 7. Follow a partner's root CA rotation

When a partner rotates its root CA, it sends **an announcement signed with its old root key**.

1. Import the announcement (paste it in the partner's details on the admin UI's "Federation" page, or use the CLI). Its signature is verified with the old root you currently trust, so no fingerprint comparison is needed.

   ```sh
   sudo mtlsctl federation announce -config /etc/mtls-ca/config.yaml -id b-corp -in announce.jws
   ```

   Announcements that widen the scope, have expired, target a suspended partner, or name your own root CA as the new root are refused.
   They are also refused while a next root already exists (pending or approved), so it is never silently replaced. To import a different announcement, cancel the existing one first with `mtlsctl federation cancel-next`.
2. Approve the next root (one person is enough). Once approved, both old and new roots are trusted with the same scope.

   ```sh
   sudo mtlsctl federation approve-next -config /etc/mtls-ca/config.yaml -id b-corp
   ```

3. When the partner reports that it now issues under the new root, remove the old root (`mtlsctl federation retire-root`). To abort, use `cancel-next`.

If a partner rotates its root CA because of key compromise, announcements cannot be used. Suspend the federation and redo the first-time procedure (comparison and two-person approval) with the new root CA.

### Monitoring

`mtls-agent check` returns exit code 1 when the trust bundle has expired, has less than 1 day left, or the post-update command keeps failing.
When a federation expiry (1 year by default) is less than 30 days away, mtls-ca logs a warning; redo the comparison and approval before then.

## Checking the algorithms in use

Before replacing an algorithm, check which certificates and connections use which algorithms ([crypto agility](security.md#crypto-agility-preparing-to-replace-algorithms)).

### Key types and signature algorithms of certificates

- **On each server**: `mtls-agent check` shows the key type, signature algorithm and expiry of the end-entity certificate, the intermediate CA that issued it, and the trusted root CAs.
  When the configured `key_type` differs from the current certificate's key, it says so (the key switches at the next renewal).
  It also shows the type and signature algorithm of the ACME account key (`Account key: ecdsa-p256 (ACME signature ES256)`), and says so when it differs from the configured `account_key_type`.

  ```text
  Algorithms:
    end-entity certificate: key ecdsa-p256, signature ECDSA-SHA256, expires 2026-12-01T09:00:00+09:00 (web1.internal.example.com)
    intermediate CA: key ecdsa-p256, signature ECDSA-SHA384, expires 2028-11-30T09:00:00+09:00 (Example mTLS CA 2026)
    root CA: key ecdsa-p384, signature ECDSA-SHA384, expires 2036-11-28T09:00:00+09:00 (Example Internal Root CA)
  ```

- **On the CA**: the admin UI overview shows the key type and signature algorithm of the root and intermediate CAs, and the number of valid certificates per key type.
  `mtls-ca inventory` lists the algorithms per account and per certificate ([Narrowing accepted algorithms](#narrowing-accepted-algorithms-algorithms)).

### Key exchange per connection (post-quantum hybrid or not)

Whether a connection is protected against attackers who record traffic now to decrypt it later depends on its key exchange.
Go-to-Go connections use the post-quantum hybrid `X25519MLKEM768` by default with Go 1.27. Peers without support fall back to classical key exchange (`X25519` etc.).
From Go 1.27.5, the preference order of classical key exchanges is P-384, P-521, X25519, then P-256. When Go is the client, a peer without post-quantum support may end up with `CurveP384` (confirmed with a Go 1.27.5 client and an OpenSSL 3.0.22 server; Go 1.27.4 used `X25519`). When Go is the server, an OpenSSL 3.0 client still got `X25519` (confirmed with a Go 1.27.5 server).

- **Go applications**: log the algorithms of every connection whose handshake completed (after confirming that the peer holds its certificate's private key).
  Filter on the attribute `category=tls`; the `peer` of lines with `post_quantum_key_exchange=false` still connects with classical key exchange.
  - Receiving side (server): pass `mtls.ObserveConnState(mtls.LogConnection(nil))` as `ConnState` of `http.Server`. Logs once per connection.
  - Connecting side (client): add `httptrace.WithClientTrace(ctx, mtls.ClientTrace(mtls.LogConnection(nil)))` to the request context. Logs once per handshake (not when a connection is reused). With TLS 1.3, connections where the server rejects your certificate are also logged (the rejection shows up as a request error). What is logged is the server's certificate and the agreed key exchange, so the inventory of servers' algorithms is not affected.

  ```go
  srv := &http.Server{
  	TLSConfig: cfg, // mtls.NewServerTLSConfig(...)
  	ConnState: mtls.ObserveConnState(mtls.LogConnection(nil)),
  	// …
  }
  ```

  ```text
  INFO mtls: connected category=tls server=true peer=[app1.internal.example.com] tls_version="TLS 1.3" key_exchange=X25519 hybrid_key_exchange=false post_quantum_key_exchange=false cipher_suite=TLS_AES_128_GCM_SHA256 peer_key=ecdsa-p256 peer_signature=ECDSA-SHA256
  ```

  `LogConnection` writes one line per connection (handshake). On servers with many peers that reconnect every time (health checks etc.), pass your own function instead (it receives `mtls.ConnectionInfo`) and count per peer and algorithm.
  `post_quantum_key_exchange` (`PostQuantumKeyExchange`) is true for post-quantum key exchanges (hybrids, and `MLKEM1024` alone, which `key_exchange: cnsa2` may use). `hybrid_key_exchange` (`HybridKeyExchange`) is true only for key exchanges that combine classical cryptography with ML-KEM (ML-KEM alone is false).
  `cipher_suite` is the cipher suite, which tells whether the symmetric cipher is AES-128 or AES-256 (CNSA 2.0 requires AES-256; see [security design](security.md#mapping-to-cnsa-20)).

- **Software using OpenSSL, such as nginx and curl**: whether it uses hybrid key exchange depends on the OpenSSL version.
  OpenSSL 3.5 and later prefer `X25519MLKEM768` by default. 3.4 and earlier do not support it and use classical key exchange (Debian 12 ships OpenSSL 3.0; the playground's nginx and curl use OpenSSL 3.5 from Debian 13, so they use the hybrid).
  - Check the version with `openssl version` (for curl, `curl --version`).
  - nginx follows OpenSSL's defaults unless `ssl_ecdh_curve` is set (the default is `auto`). To record the actual key exchange per connection, add `$ssl_curve` (nginx 1.21.5 and later) to `log_format`.
  - When a Go application is the receiving side, the `LogConnection` log above shows the peer's (curl's or nginx's) key exchange.

### Limiting key exchange to post-quantum methods (`key_exchange`)

By default (`default`), connections fall back to classical key exchange when the peer does not support post-quantum methods. Once the records above show that every peer supports them,
you can stop the fallback.

| Policy | Methods | When to use |
| --- | --- | --- |
| `default` (default) | Go's defaults (prefers `X25519MLKEM768` and others, falls back to `X25519` and others when the peer lacks support) | During migration |
| `hybrid` | Post-quantum hybrid methods only (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) | After every peer supports hybrid methods. Current browsers, and nginx / curl on OpenSSL 3.5 or later, connect without extra settings (verified with OpenSSL 3.5.5) |
| `cnsa2` | Only methods using ML-KEM-1024 (`SecP384r1MLKEM1024`, `MLKEM1024`), matching the US CNSA 2.0 | When CNSA 2.0 is required. Peers that only support `X25519MLKEM768` (most current browsers) cannot connect. **nginx / curl on OpenSSL 3.5 or later cannot connect with default settings either** (these groups are not in OpenSSL's default group list). Set `ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024;` in nginx and `--curves SecP384r1MLKEM1024` in curl (verified with OpenSSL 3.5.5) |

Move in stages: `default` → `hybrid` → `cnsa2` (switching straight to `cnsa2` cuts off every unsupported peer at once).

- Where to set it:
  - **mtls-ca**: `key_exchange` (applies to both the ACME server and the admin UI). Restart mtls-ca after changing it. With `cnsa2`, fewer browsers can open the admin UI.
  - **mtls-agent**: `key_exchange` (applies to connections to the CA). `sudo systemctl reload mtls-agent` applies it.
  - **Go applications**: `KeyExchange` in `mtls.Config` (`"hybrid"` / `"cnsa2"`).
- **Before setting the CA to `hybrid` / `cnsa2`**, check that **every client** that connects to the CA over ACME supports it. Unsupported clients cannot connect to the CA
  and cannot renew, so communication stops when the end-entity certificate (24 hours by default) expires.

  | ACME client | `hybrid` | `cnsa2` |
  | --- | --- | --- |
  | Go-based (mtls-agent, lego, cert-manager, etc.) | Built with Go 1.24 or later | Built with Go 1.26 or later |
  | OpenSSL-based (certbot, acme.sh [curl], etc.) | OpenSSL 3.5 or later | OpenSSL 3.5 or later, plus the group settings in the table above |

  Check the Go version used to build mtls-agent with `mtls-agent version`, and for other Go-based clients with `go version <path to binary>`.
- `hybrid` / `cnsa2` work only with TLS 1.3. mtls-ca and mtls-agent then use TLS 1.3 only. In the `mtls` library, setting `MinVersion` to TLS 1.2 is an error.
- Once limited, handshakes with peers that lack support fail (no fallback to classical methods). Check the peers' methods before limiting, and go back to the previous policy if there is a problem.
- **GODEBUG**: `GODEBUG=tlsmlkem=0` (or `tlssecpmlkem=0`) removes post-quantum methods from Go's defaults. If it is set while the policy is `default`,
  mtls-ca, mtls-agent and the `mtls` library log a warning ("post-quantum key exchange is disabled by GODEBUG"). mtls-ca and the `mtls` library check at startup (when creating the configuration);
  mtls-agent checks at startup and when it reloads its configuration (`systemctl reload`).
  `hybrid` / `cnsa2` list the methods explicitly, so `tlsmlkem` and `tlssecpmlkem` do not affect them.
- **GODEBUG `tlskex` / `tlsauth` (Go 1.27.5 and later)**: these restrict the methods allowed for all TLS in the process and take precedence over `key_exchange` / `KeyExchange` (they also apply with `hybrid` / `cnsa2`).
  The values are `all` (the default; no restriction), `no256ecc` and `pq`. mtls_manager does not set them. To restrict key exchange, use `key_exchange` first (it lets you decide which connections it applies to).
  - `tlskex=pq`: limits key exchange to post-quantum methods (the hybrids and ML-KEM on its own). It works much like applying `key_exchange: hybrid` to every connection. `tlskex=no256ecc` also allows P-384 and P-521.
  - `tlsauth=no256ecc`: rejects certificates with ECDSA P-256 keys. It applies not only to the end-entity certificate but to **every certificate in the chain, including the root CA**. Before setting it, move all of the following off P-256 (to `ecdsa-p384` or similar):
    - every server's `key_type` (mtls-agent's default is `ecdsa-p256`) and the administrator's `key_type`
    - the intermediate CA key (the default `-key-type` of `mtlsctl intermediate csr` is `ecdsa-p256`). If it is P-256, first move to a P-384 (or similar) intermediate CA with [Rotating the intermediate CA](#rotating-the-intermediate-ca-before-it-expires). Add `-key-type ecdsa-p384` or similar to `mtlsctl intermediate csr` in step 1 of that procedure (without it, you get another P-256 intermediate CA).
      Right after the switch, certificates signed by the old intermediate CA remain (each server switches at its next renewal, up to 24 hours by default). Set `tlsauth` only after the certificates of every server and the administrator come from the new intermediate CA. To hurry, run `sudo mtls-agent renew -force` on each server. Check the switch on each server with the key in the "intermediate CA:" line of `mtls-agent check` (`ecdsa-p384` or similar)
    - the root CA key (the default of `mtlsctl root create` is `ecdsa-p384`, so it is not affected if you kept the default). If it is P-256, first move with [Rotating the root CA](#rotating-the-root-ca)

    If you set it while the intermediate CA is still P-256, all mTLS communication stops. The certificate of mtls-ca's ACME server is signed by the same intermediate CA, so mtls-agent can no longer renew certificates (with Go 1.27.5, a chain with a P-256 intermediate CA was rejected with `certificate chain is not allowed by GODEBUG setting tlsauth=no256ecc`).
  - `tlsauth=pq`: limits certificates to ML-DSA. Every certificate in the chain, including the root CA, needs an ML-DSA key, and only TLS 1.3 can be used. With Go 1.27, ML-DSA certificates do not work between Go and OpenSSL ([Moving to post-quantum signatures (ML-DSA)](#moving-to-post-quantum-signatures-ml-dsa)), so this is limited to Go-only setups.
  - Neither can be changed while running (set them with the `GODEBUG` environment variable or with `//go:debug` at build time). An invalid value stops the process at startup.

### Narrowing accepted algorithms (`algorithms`)

To stop an algorithm (for example, no longer accept RSA certificates or P-256 account keys), narrow what mtls-ca accepts with `algorithms`.
Nothing is narrowed by default. The configuration can only narrow (accepting more algorithms requires a code change).

| Setting | What it narrows | What happens after narrowing |
| --- | --- | --- |
| `algorithms.cert_keys` | Key types of issued certificates (same notation as `key_type`) | mtls-agent with another `key_type` is rejected at its next renewal (`badPublicKey`). Current certificates stay usable until they expire |
| `algorithms.account_algorithms` | Signature algorithms of ACME account keys (`ES256` / `ES384` / `RS256` / `EdDSA` / `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`) | mtls-agent with another account key has every request rejected (`badSignatureAlgorithm`, existing accounts included) |
| `algorithms.partner_root_keys` | Key types of partners' root CAs (federation) | Partners whose current root has another key type are left out of the trust bundle and servers stop trusting them (approved partners included). If only the next root does, only the next root is left out. Importing their federation record or announcement and approving the next root are also rejected |

Stopping the wrong algorithm leaves many servers unable to renew, and communication stops when the end-entity certificates (24 hours by default) expire. Proceed in this order.

1. **Check the impact.** Stop mtls-ca and try the narrowed values (do not change the configuration yet).

   ```sh
   sudo systemctl stop mtls-ca
   sudo -u mtls-ca mtls-ca inventory -config /etc/mtls-ca/config.yaml -cert-keys ecdsa-p384,ml-dsa-87 -account-algorithms ES384 -partner-root-keys ecdsa-p384 -affected
   sudo systemctl start mtls-ca
   ```

   The valid accounts and certificates (and partners, when using federation) that would be rejected (`STATUS` is `rejected`) are listed, with the counts on the last line.
   Accounts with `VALID_CERTS` 0 are most likely unused old accounts.
2. **Move the affected servers' mtls-agent first.**
   - Certificate keys: set `key_type` to a remaining algorithm and run `sudo systemctl reload mtls-agent` (it switches at the next renewal; run `mtls-agent renew -force` to switch now).
   - Account keys: set `account_key_type` to `ecdsa-p384` and run `sudo systemctl reload mtls-agent`. At the next connection to the CA, ACME keyChange **switches only the key of the same account** and replaces `account_key` (the log shows `method=keyChange`).
     No EAB HMAC key is needed, the account ID does not change, and no old account is left behind.
     keyChange is signed with the current key, so **do it while the CA still accepts the old algorithm** (this is why it comes before narrowing in step 4).
     If keyChange is not possible (for example, the CA no longer accepts the old algorithm), the new key is registered again with EAB (the log shows `method=eab`).
     In that case **the EAB HMAC key (`eab.hmac_file` or the environment variable) is needed for that time** (without it, the current key is kept and a warning is logged; if the EAB key was revoked, issue a new one),
     and after the replacement the old account is deactivated with the old key. If it cannot be deactivated, the old key is kept next to `account_key` as `.old` and a warning is logged (it is tried again at the next connection to the CA).
   - For ACME clients other than mtls-agent (lego, certbot, etc.), change the key type in their own configuration and switch with keyChange (if the client supports it) or by registering again.
     mtls-ca checks the new key's algorithm against `algorithms.account_algorithms` too, so a client that supports ML-DSA can switch an ECDSA account's key to ML-DSA.
   - Partners' root CAs: ask the partner to rotate its root CA ([Follow a partner's root CA rotation](#7-follow-a-partners-root-ca-rotation)). Import the announcement, approve the next root and retire the old root.
3. **Confirm that every server has switched.** Check the `Account key:` line (and the certificate key type) of `mtls-agent check` on each server.
   Then repeat step 1 and **confirm the impact is 0** (deactivated accounts are not listed).
   If the remaining accounts are old accounts of servers that have already switched (deactivation failed) or accounts no longer in use, the CA administrator deactivates them.

   ```sh
   sudo systemctl stop mtls-ca
   sudo -u mtls-ca mtls-ca deactivate-account -config /etc/mtls-ca/config.yaml -id <ACCOUNT value>
   sudo systemctl start mtls-ca
   ```

   Remove the key of the deactivated old account (`.old` next to `account_key`, created only when re-registered with EAB) on that server (mtls-agent removes it itself while the CA still accepts the old algorithm).
4. **Set `algorithms` on mtls-ca and restart it** (the startup log shows `cert_keys`, `account_algorithms` and `partner_root_keys`). If something goes wrong, revert the setting and restart.

If you narrow without deactivating the old accounts, the old keys become usable again when the setting is reverted. Clean them up in step 3 before narrowing.

In the playground, you can drill everything from replacing the account keys to narrowing with `./rotate-account-key.sh` (including cleaning up after the wrong order; [playground](../playground/README.en.md#5-2-replace-the-account-keys-and-narrow-the-accepted-algorithms)).

## Backup

| Item | Location | Notes |
| --- | --- | --- |
| Root CA key | Offline machine | Two copies on encrypted media, stored apart from the CA server |
| Intermediate key and certificate | `/etc/mtls-ca/` | If lost, create a new intermediate (no work on the servers) |
| EAB key file | `/etc/mtls-ca/eab.json` | If lost, every server's EAB key must be re-issued |
| Federation records file (federation) | `/etc/mtls-ca/federation.json` | Partners and approval records. If lost, comparison and approval must be redone (contains no secrets) |
| Database | `/var/lib/mtls-ca/` | Accounts and issuance history. Copy while mtls-ca is stopped. If lost, servers must re-register |

Backups contain private keys. Encrypt them and restrict access.

## Monitoring

- With the admin UI enabled (`admin.listen`), you can check CA certificate expiry, late renewals and recent logs in a browser
  (see the [operations design guide](operations-design.md#9-admin-web-ui)).
- `mtls-agent check -config ...` returns **exit code 1** when renewal is needed (expired, overdue, name mismatch, etc.).
  Run it periodically from your monitoring system.
- `https://ca.internal.example.com:8443/healthz` reports CA liveness.
- Main log messages (with `MTLS_LANG=en`; the Japanese messages are in the [Japanese guide](../ja/operations.md)):

  | Message | Meaning |
  | --- | --- |
  | `certificate issued` (mtls-ca) | Certificate issued (serial, names, EAB key) |
  | `ownership validation failed` (mtls-ca) | Validation failed (check ports, name resolution, firewall) |
  | `refused a connection from a disallowed source` (mtls-ca) | Connection from outside `allowed_client_cidrs` |
  | `cannot obtain a certificate (will retry)` (mtls-agent) | Issuance failed; the reason follows |
  | `the post-renewal command failed` (mtls-agent) | Certificate renewed, but `hooks.post_renew` failed |
  | `renewal is judged necessary right after obtaining a certificate` (mtls-agent) | Something is wrong with the configuration or the CA; the agent waits instead of re-issuing in a loop. The reason follows |
  | `the intermediate CA expires soon` (mtls-ca) | Rotate the intermediate ([procedure](#rotating-the-intermediate-ca-before-it-expires)) |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| mtls-ca refuses to start: permissions too loose (`permissions too loose`) | `chmod 600` `intermediate.key` / `eab.json` and make mtls-ca the owner |
| mtls-ca cannot open the database (`cannot open the database`) | Another mtls-ca is running (`certs` / `revoke` require the CA to be stopped) |
| mtls-agent: EAB key invalid (`invalid EAB key`) | Wrong kid, or the key was revoked with `mtlsctl eab revoke` |
| Not allowed for this account (`is not allowed for this account (EAB key)`) | `names` is not covered by the EAB key's `-names` |
| Outside the CA's domains (`is outside the domains this CA issues`) | Check `policy.allowed_domains` and the intermediate's name constraints |
| Validation fails with `connection` | Can the CA server reach port 80 (or 443) on the server, and resolve its name? |
| Validation fails with `incorrectResponse` | Is another web server answering on port 80? (use `challenge.webroot`) |
| Cannot open port 80 | Does mtls-agent have `CAP_NET_BIND_SERVICE` (granted in the bundled unit)? Is the port in use? |
| Cannot connect to the CA (`x509: certificate signed by unknown authority`) | Is `ca_root` the right root? Is the host in `ca_url` listed in `hostnames`? |
| CA unreachable when HTTPS_PROXY is set | mtls-agent ignores proxy environment variables. For other clients such as lego, add the CA host to `NO_PROXY` |
