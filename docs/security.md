# Security

## Goals

1. Certificates and their private keys reach only the servers they are assigned to.
2. A compromise of the EasyCert server must **not** give an attacker code execution on the managed servers.
3. Nobody reaches the portal without a phishing-resistant credential, from an allowed network.
4. Nothing secret is stored in clear text or in the repository.

## Attack surface

| Exposure | Service | Notes |
|---|---|---|
| Internet, UDP/TCP 53 | acme-dns | Answers DNS queries for its zone. Its API (registration and TXT updates) is not published: only the core reaches it, on a Docker network that the portal is not on. Static Go binary in a distroless image (no shell, no libc, no package manager), non-root, read-only, all capabilities dropped. Not a resolver: it answers only for its own zone. |
| Internal network, 443 | portal | IP allow-list before any page, passkeys, CSP, HSTS, `SameSite=Strict` cookies, antiforgery. |
| Internal network, 8443 | agent API | Mutual TLS. Only enrollment (single-use tokens, rate limited) and the CA certificate are reachable without a client certificate. |
| Docker network only, 8080 | admin API | Bearer token generated at first start (shared with the portal through a volume). |

A compromised acme-dns cannot reach the portal or the agents, nor read the core's data, but it controls the
answers to DNS-01 challenges for the delegated names: someone could then validate those names with *another*
ACME account. CAA records with `accounturi` (see [installation](installation.md#recommended-lock-issuance-to-your-acme-account-caa))
close that path: the CA then issues only to your EasyCert account.

## The agent cannot be ordered to run anything

The agent's actions, commands and writable folders exist only in its local configuration, which only
administrators of that server can change. The server sends assignments of the form *(certificate, version,
action name)*; the agent looks the action up locally, refuses unknown names and checks `AllowedNames`.
Commands run without a shell, with fixed arguments and only two placeholders computed locally (thumbprint and
directory). Every path is resolved and checked against `AllowedPaths`, symbolic links included.

What a compromised server *could* do: deliver a valid certificate for another name to an action that does not
restrict `AllowedNames`, stop renewals, or offer an update, which agents refuse unless it is signed by the
release key that never leaves the release pipeline. Use `AllowedNames` on sensitive actions.

## Agent identity

- Enrollment: single-use token (stored hashed), agent CA fingerprint pinned before anything is sent, manual
  approval. Pending and disabled agents get nothing.
- Each agent has its own ECDSA P-384 key generated locally (DPAPI-protected on Windows, `0600` on Linux) and a
  short-lived client certificate (90 days by default) renewed automatically over the authenticated channel.
- Disabling or deleting an agent in the portal cuts it off at its next request.

## Portal

- **Passkeys only** (WebAuthn, user verification and discoverable credentials required). Accounts are created by
  invitation: a single-use link valid 48 hours registers the first passkey. A lost device is handled by a new
  invitation, which removes the old passkeys.
- **Break-glass account**: a long random password from a Docker secret (minimum 20 characters, otherwise the
  account is disabled), only its hash in memory, global throttling (5 failures per 15 minutes), 60-minute
  session without sliding renewal. Every use is recorded and **mailed immediately**; if the core cannot record
  it, the sign-in is refused.
- **Roles**: Administrator (all changes) and Viewer (read-only). Checks run on the server.
- **IP filter**: by default only loopback and private ranges; configure `AllowedNetworks`.
- **Audit**: every change, issuance, installation and sign-in event is in the activity log.

## Secrets

| Secret | Where |
|---|---|
| Certificate private keys, ACME account keys, EAB HMAC keys, acme-dns credentials | SQLite, encrypted with ASP.NET Core Data Protection (keys in the core volume) |
| Agent CA key | core volume, encrypted with Data Protection |
| Admin API token | `shared` volume, mode `0600`, generated at first start |
| Break-glass and SMTP passwords | Docker secrets (`deploy/secrets/`, ignored by git) |
| Agent update signing key | GitHub Actions secret `AGENT_UPDATE_SIGNING_KEY` only |

The repository contains no secrets; gitleaks scans its whole history in CI. Keep the host's disk encrypted and
the Docker volumes in your backups protected like a key vault.

## Cryptography and post-quantum

- **Certificates**: ECDSA P-384 by default (P-256 and RSA 2048-4096 available). The algorithm is a plug-in
  (`IKeyAlgorithm`), stored per certificate, so a new one can be introduced without code changes elsewhere.
- **PKCS#12** files use AES-256 and SHA-256 (PBES2); a legacy 3DES mode exists for old consumers only.
- **TLS**: 1.2 and 1.3 only. The Docker images are based on Ubuntu 26.04 (OpenSSL 3.5), where TLS 1.3 offers the
  hybrid post-quantum key exchange **X25519MLKEM768** first: browsers and agents that support it (current
  Chrome, Edge, Firefox; .NET on Windows Server 2025 / Windows 11 24H2 and Linux with OpenSSL 3.5+) get
  quantum-resistant key exchange on both the portal and the agent API, others fall back to X25519/P-384.
  Verified with OpenSSL 3.5 (`openssl s_client`) against both ports of the containers.
- **ML-DSA** signatures are not used by public CAs yet; the agent PKI is isolated (`AgentCa`, `IdentityStore`)
  so it can move to ML-DSA when the platform support is broadly available.

## Supply chain

- Dependencies: Dependabot for NuGet, the .NET SDK, GitHub Actions (pinned by commit), base images (pinned by digest), Go and npm; a weekly workflow for the versions pinned in the Dockerfiles. See [development](development.md#keeping-dependencies-current).
- CI: build with warnings as errors and analyzers, unit tests, Pebble integration tests, end-to-end test,
  `dotnet list package --vulnerable`, Trivy (dependencies, Dockerfiles, secrets, images), gitleaks,
  CodeQL and dependency review (public repository).
- Releases: images with SBOM and provenance; signed with cosign; agent binaries with build provenance; agent
  updates signed with a dedicated key verified by the agents themselves.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
