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

Where certificates go and which commands run exist only in the agent's local configuration, which only
administrators of that server can change (on Linux the agent refuses a configuration writable by others).
The server only sends grants of the form *(certificate name, version)*; the agent installs a certificate only
where its own configuration says, and nowhere if the name is not configured. Commands run without a shell,
with fixed arguments and only two placeholders computed locally (thumbprint and directory). Every destination
writes only inside its own folder (and the folder of its password file), never through symbolic links, never
into a folder any user can write to or below one, such as `/tmp` (Linux), and inside `AllowedPaths` when that is set. Files holding a private
key or a password are `0600` on Linux; on Windows they keep the folder's permissions except those for all users
(Everyone, Users, Authenticated Users and similar), which are removed before anything is written. The name the
server reports for the configured destinations is informational only. The folder itself may be a link: it is the
administrator's choice. The checks come just before the write, not in the same step: whoever may change the
destination folder (on Windows, through its permissions) could still redirect a write, so give the agent
folders that only administrators can change.

What a compromised server *could* do: deliver a valid certificate for other names under a configured
certificate name, stop renewals, or offer an update, which agents refuse unless it is signed by the release
key that never leaves the release pipeline. It could also deliver a certificate at a time of its choosing, which
runs the commands configured before and after that destination: they are still the local commands, with the
local arguments. Use `AllowedNames` on sensitive destinations: a certificate must then carry only allowed names,
and one without any name (a subject only) is refused.

The agent's installation needs no trust in the network either: the association code carries the CA
fingerprint, the one-line Linux command pins the server's public key, and the script checks the SHA-256 of the
package it downloads.

The first installation does trust the EasyCert server itself: the quick Linux command runs, as root, a script
the server generates, and the checksum in it comes from the same server. A compromised server could therefore
give a *new* installation a different program (installed agents only accept updates signed with the release
key). `EASYCERT_AGENT_SHA256` does not change that: the script that checks it comes from the server too.

To install without trusting the server for what runs as root, use the script of the
[GitHub release](https://github.com/nicolafilippetto/EasyCert/releases). The portal shows this command too, but
a compromised server could show another one: check that it is exactly this, with your address, or type it.

```sh
curl -fsSL https://github.com/nicolafilippetto/EasyCert/releases/download/v<version>/install-agent.sh \
  | sudo sh -s -- --server https://easycert.example.internal:8443
```

The script holds the checksums of the agents of that release, downloads the agent from the release and asks for
the association code. It needs Internet access.

For an agent downloaded by hand (Windows, or a server without Internet access), compare its SHA-256 with `SHA256SUMS` of the release, or check its build provenance with
`gh attestation verify easycert-agent-win-x64.exe --repo nicolafilippetto/EasyCert` (this works for
`install-agent.sh` as well).

The association code must reach whoever installs the agent through a channel you trust, together with the
address. It protects against an impostor on the network, not against someone who rewrites the instructions: they
could put another address and another code, or any other command, in their place. A signature in the code would
not help, because they would replace that too. This is an accepted limit. The code is not left in the list of
processes: the Linux commands pass it outside the arguments (with `--code` it is visible to the users of the
machine while the agent installs; `EASYCERT_CODE` avoids that).

The installation folders are owned by root (Linux) or by Administrators (Windows) and only they can change them;
the state folder with the agent's keys is readable by them only.

## Agent identity

- Association: single-use code (secret stored hashed), agent CA fingerprint (part of the code) checked before
  anything is sent, manual approval. Pending and disabled agents get nothing.
- The agent checks that the server certificate chains to the pinned agent CA and has the server
  authentication usage, which that CA gives only to the EasyCert server (agents get client authentication
  only). The host name is not checked, so the agent can be pointed at an IP address.
- Each agent has its own ECDSA P-384 key generated locally (DPAPI-protected on Windows, `0600` on Linux) and a
  short-lived client certificate (90 days by default) renewed automatically over the authenticated channel.
  Until the agent first uses the new certificate the core accepts the previous one too, so an answer lost in
  the network cannot lock the agent out.
- An association code is spent atomically: two agents racing with the same code cannot both be associated.
- Disabling or deleting an agent in the portal cuts it off at its next request.

## Entra ID access stays on the agent (beta)

The Entra application proxy destination needs write access to app registrations. That access belongs to the
agent, never to the EasyCert server: the agent signs in as its own app registration with a certificate whose
RSA 3072 key it creates locally (a non-exportable CNG machine key on Windows, a `0600` file on Linux) and
whose public part only is uploaded to Entra. The recommended permission is `Application.ReadWrite.OwnedBy`,
limited to the application proxy apps the agent's app owns. The server only ever sends the certificate, as
for any other destination; the PFX uploaded to Entra exists in memory only, with a one-time random password,
and only goes to apps whose external URL the certificate covers. The sign-in certificate is renewed by the
agent itself (`addKey` with a proof of possession) 60 days before its five years run out; the previous one is
removed once the new one works, within a day; if Entra refuses, the agent logs it, shows it in its status and
tries again every day. The first certificate is uploaded by hand: if the agent cannot find it among
its app registration's certificates, the renewal message says to delete it from **Certificates & secrets**.

## Portal

- **Passkeys only** (WebAuthn, user verification and discoverable credentials required). Accounts are created by
  invitation: a single-use link valid 48 hours registers the first passkey. A lost device is handled by a new
  invitation, which removes the old passkeys.
- **First-run setup**: while no administrator has a passkey, the portal prints a one-time setup code to its log
  (12 random characters, about 60 bits). `/setup` creates the first administrator only with that code, which
  proves access to the server and not just to the network. Only its hash is kept, in memory; it expires after
  an hour and is spent as soon as it is accepted, so two visitors cannot both use it. Five wrong codes refuse the
  address they came from, not the others. The code is checked before the user name, so the page does not tell
  which names exist to someone who does not have it.
  Once an administrator has a passkey the setup is closed for good.
- **Break-glass account**: a random password (25 characters, about 145 bits) generated by the portal at setup
  or on request from **Users**, shown once; only its PBKDF2 hash is stored, and replacing it ends the account's
  sessions. Alternatively a Docker secret file (minimum 20 characters) takes precedence. Throttling: 5 failures
  per 15 minutes lock out that address, and 50 failures per 15 minutes from all addresses lock out everyone, so
  that nobody can lock the administrators out from a single address. An attempt counts before its password is
  checked, so attempts sent together do not get past the limit. 60-minute session without sliding renewal.
  Every use and every new password is recorded and **mailed immediately**; if the core cannot record a sign-in,
  it is refused. A sign-in still works if the mail cannot be sent: the break-glass account is for emergencies,
  which can include a broken mail server, and the sign-in is in the activity log anyway.
- **Roles**: Administrator (all changes) and Viewer (read-only). Checks run on the server, and every change
  checks again that the user still exists and is still an administrator. Open sessions are checked every
  minute: removing a user or a passkey ends their sessions within a minute.
- **Sign-in** asks only for a passkey, with no user name, so the page does not tell who has an account.
  After sign-in the portal goes back only to its own pages.
- **IP filter**: by default only loopback and private ranges; configure `AllowedNetworks`.
- **Rate limit**: at most 20 sign-in and setup form submissions a minute from one address, on top of the
  break-glass and setup-code throttling. Five failed break-glass sign-ins within 15 minutes are mailed to the
  alert recipients (at most once an hour). Request bodies over 1 MB are refused (portal and core).
- **Browser protections**: HTTPS only (TLS 1.2+, HSTS one year, no plain HTTP listener); cookies `Secure`,
  `HttpOnly`, `SameSite=Strict` with the `__Host-` prefix; antiforgery tokens on every form and sign-in request;
  a strict Content-Security-Policy (scripts only from the portal itself), `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy` and `Permissions-Policy`. Razor encodes all output; user input never becomes
  markup, and the database is reached only through EF Core with parameterised queries.
- **Validation on the server**: every form and API request is validated by the core or the portal on the
  server; nothing relies on checks in the browser.
- **Audit**: every change, issuance, installation and sign-in event is in the activity log, which only
  administrators can see. Failed break-glass sign-ins are recorded as `anonymous`, with the name tried in the
  details; past 200 in an hour they are no longer recorded (the alert still counts them), so the log cannot be
  filled from outside.
- **Uploaded certificates and exports**: uploaded files are checked on the server (at most 256 KB each;
  the key must match the certificate; expired certificates and RSA keys under 2048 bits are refused) and the
  private key is stored encrypted like any other. Exporting a certificate with its key (PFX with a password
  of at least 8 characters, or PEM files) is for administrators only, is never cached by the portal and is
  recorded in the activity log with the format; so are uploads, replacements and every **Install now**.

To check a running installation from the outside (headers, cookies, TLS, files that must not be served,
antiforgery, rate limit), run `tests/e2e/security-checks.sh https://<EASYCERT_HOSTNAME>` from a machine
allowed to reach the portal. It does not sign in and changes nothing.

## Secrets

| Secret | Where |
|---|---|
| Certificate private keys, ACME account keys, EAB HMAC keys, acme-dns credentials, SMTP password | SQLite, encrypted with ASP.NET Core Data Protection |
| Agent CA key | core volume, encrypted with Data Protection |
| Data Protection key rings (core and web) | their volumes, each key encrypted with the master key (AES-256-GCM, key derived with HKDF-SHA256) |
| Master key | Docker secret (`deploy/secrets/master_key`, ignored by git), never in the volumes or the backups |
| Admin API token | `shared` volume, mode `0600` (also corrected on an existing file), generated at first start |
| Portal TLS key (certificate chosen with **Use for this portal**, or the self-signed one) | web volume, encrypted with Data Protection, `0600` |
| Break-glass password | PBKDF2 hash in the portal database (or a Docker secret file, if you choose) |
| Agent update signing key | GitHub Actions secret `AGENT_UPDATE_SIGNING_KEY` of the `release` environment, used only by the signing job |
| Agent sign-in key for Entra ID (beta) | On the agent's server only: non-exportable machine key (Windows) or `0600` file (Linux) |

The repository contains no secrets; gitleaks scans its whole history in CI. A copy of the volumes alone, such
as a backup, does not reveal the private keys: the master key is needed too. Keep it in a password vault,
apart from the backups, and keep the host's disk encrypted. At start the core and the portal log a warning if
no master key is configured or if any key in their key ring is stored unencrypted.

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
  updates signed with a dedicated key verified by the agents themselves. The key is used by a job of its own
  in the protected `release` environment (required reviewer), which runs no build, test or package code.
- ACME: the core talks to CAs over HTTPS only and does not follow redirects. The URLs in a CA's answers may be on other
  hosts than its directory only if those have public addresses, so a CA cannot make the core call your internal
  services. An internal CA (step-ca, for example) works as long as its URLs are on the host of its directory, as
  is usual. Through an outbound proxy, the proxy decides what can be reached.
- The update keys the agents trust are built into the agent. If the signing key were stolen, a new agent version
  with another key would have to be installed and the old key removed from it; agents cannot be told remotely
  to stop trusting a key, because a compromised server could then do the same.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
