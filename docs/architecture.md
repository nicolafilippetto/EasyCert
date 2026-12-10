# Architecture

EasyCert runs as three containers on one host, plus an agent on every server that uses certificates.

| Component | Role | Listens on |
|---|---|---|
| **acme-dns** | Authoritative DNS server for a small zone (for example `acme.example.com`). Serves the TXT records of DNS-01 challenges. | 53/udp+tcp (Internet), 80 (internal Docker network, API used only by the core) |
| **core** | ACME client, renewal scheduler, SQLite database, internal CA for agents, e-mail alerts. | 8080 (admin API, Docker network only), 8443 (agent API, mTLS) |
| **web** | Portal: dashboard, certificates, servers, domains, CA accounts, users, activity log. | 8443 inside the container, published as 443 |
| **agent** | Windows service / systemd unit on each server. Fetches its certificates and installs them. | nothing: outbound connections only |

## Issuing a certificate (DNS-01 through acme-dns)

1. **Domain**: when a name is added, the core registers an account on acme-dns and shows the CNAME to create
   once: `_acme-challenge.www.example.com CNAME <uuid>.acme.example.com`. The core checks the delegation
   with the system resolver (or the resolvers in `AcmeDns:CheckNameServers`).
2. **Order**: the core creates the order with the CA (RFC 8555), gets one dns-01 challenge per name,
   writes the TXT values to acme-dns through its API and waits for them to be visible.
3. **Validation**: the CA resolves `_acme-challenge.<name>`, follows the CNAME and gets the TXT from acme-dns.
4. **Finalize**: the core generates a new key (ECDSA P-384 by default), sends the CSR and downloads the chain.
   The private key is encrypted at rest with ASP.NET Core Data Protection keys kept in the data volume.

Wildcards (`*.example.com`) and the apex (`example.com`) share the same `_acme-challenge.example.com` record,
so one domain entry covers both.

The ACME client is EasyCert's own implementation (`src/EasyCert.Acme`): JWS with ES384/ES256/RS256 account
keys, External Account Binding (HS256) for commercial CAs, nonce handling and retries. It is tested
against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA.

## Renewal

The renewal worker checks every certificate periodically (`Renewal:CheckIntervalMinutes`). A certificate is
renewed when the remaining lifetime falls below its "renew before" setting, or by default when one third of
its lifetime remains (30 days for a 90-day certificate; this keeps working when CAs move to shorter
lifetimes). Failures are retried with exponential backoff and reported by e-mail. "Renew now" in the portal
forces a renewal.

## Agents

- **Enrollment**: an administrator creates a single-use token (valid 1 hour to 7 days). The agent first
  downloads the agent CA certificate and checks it against the SHA-256 fingerprint in its configuration, so it
  never sends the token to an impostor. It generates its key pair locally and sends a CSR with the token,
  its host name, OS and the *names and types* of its actions (never their commands or paths).
- **Approval**: the agent appears as *Pending* and gets nothing until an administrator approves it.
- **Operation**: every minute (configurable) the agent sends a heartbeat over mutual TLS with its client
  certificate. The answer lists its assignments (certificate, version thumbprint, action name). When a
  thumbprint changes the agent downloads the material, installs it with the local action and reports the
  result. The client certificate is renewed automatically before it expires.
- **Updates**: when the core has a newer agent version, the agent downloads the signed manifest and the
  package, checks the signature against the public keys built into the agent and the package hash
  against the manifest, then replaces itself. The core only relays files and cannot forge an update.

## Data

| Where | What |
|---|---|
| `core-data` volume | `easycert.db` (SQLite: CA accounts, domains, certificates and versions, agents, deployments, audit, alerts), Data Protection keys, agent CA. |
| `web-data` volume | `portal.db` (users, roles, passkeys), Data Protection keys, cached portal certificate. |
| `shared` volume | The admin API token, written by the core and read by the portal. |
| `acme-dns-data` volume | acme-dns accounts and current TXT records. |

Secrets at rest (ACME account keys, EAB keys, acme-dns credentials, certificate private keys) are encrypted
with Data Protection. Back up the volumes together (see [installation.md](installation.md#backups)).

## Crypto agility

Key algorithms are plug-ins (`IKeyAlgorithm` in `src/EasyCert.Crypto`): `ecdsa-p384` (default), `ecdsa-p256`,
`rsa-2048`, `rsa-3072`, `rsa-4096`. Certificate keys and ACME account keys go through the registry, and the
algorithm is stored per certificate and per account, so existing certificates keep theirs while new ones use
another. Adding an algorithm (for example ML-DSA once public CAs issue such certificates) means adding one class
and registering it. The internal agent PKI (agent CA, agent identities, update signatures) uses ECDSA P-384
and is contained in two classes (`AgentCa`, `IdentityStore`). TLS key exchange is negotiated by the platform: see [security.md](security.md#post-quantum).
