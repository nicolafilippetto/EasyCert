<p align="center">
  <img src="assets/logo/easycert.svg" alt="EasyCert" width="112">
</p>

<h1 align="center">EasyCert</h1>

<p align="center">
  <strong>Your TLS certificates obtained, renewed and installed on every server, automatically.</strong><br>
  Self-hosted, outbound-only agents for Windows and Linux, passkey-only portal.
</p>

<p align="center">
  <a href="https://github.com/nicolafilippetto/EasyCert/actions/workflows/ci.yml"><img src="https://github.com/nicolafilippetto/EasyCert/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/nicolafilippetto/EasyCert/releases"><img src="https://img.shields.io/github/v/release/nicolafilippetto/EasyCert" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/.NET-11-512bd4" alt=".NET 11">
  <img src="https://img.shields.io/badge/built%20with-AI-16b8a0" alt="Built with AI">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="#security">Security</a> ·
  <a href="docs/installation.md">Installation</a> ·
  <a href="docs/agent.md">Agent</a>
</p>

---

Public certificates now last at most 200 days, 100 from March 2027 and 47 from 2029 (CA/Browser Forum):
renewing them by hand on IIS, Tomcat, appliances and Linux boxes stops being an option. **EasyCert** runs on one
Docker host in your network, gets the certificates from Let's Encrypt or any ACME CA (or takes the ones you
buy), and its small agent installs them on each server, in the window you choose.

> Add a domain once, install the agent on a server and choose where the certificate goes. From then on it renews
> and installs itself: you only look at the dashboard, and get an e-mail if something needs you.

![Dashboard](docs/images/dashboard.png)

## Features

- **Any ACME CA**: Let's Encrypt, or commercial CAs such as DigiCert, Sectigo/ZeroSSL or Google Trust
  Services with External Account Binding (EAB). Wildcards included.
- **DNS-01 through a dedicated acme-dns server**: each name delegates `_acme-challenge` with one CNAME.
  Your DNS provider's API keys are never needed, and acme-dns (port 53) is the only service on the Internet.
- **Certificates from any other CA too**: upload a PFX, or the certificate and key (CRT/KEY, with the
  chain), from a commercial CA or an internal PKI. Each certificate keeps its own identity: when the CA
  renews it, open it and click **Replace**, and every server that receives it installs the new version.
  You can move a certificate between ACME and uploads at any time, and **export** it (PFX, PEM files or
  certificate only; administrators only, recorded in the activity log).
- **Installation windows**: each server installs new versions only in its window (e.g. `Mon-Fri 22:00-23:30`),
  per server or per certificate, so services restart when it suits you. **Install now** in the portal skips
  the window for urgent changes; a certificate about to expire is never left waiting.
- **Agents for Windows and Linux** (.NET, single executable). On Windows: download it from the portal,
  double-click, type the EasyCert address and the association code; a small window then lets you pick the
  **IIS websites**, the **certificate store**, **folders** (PEM, PFX, DER) or **Tomcat** for each certificate.
  Silent installation for scripts too. Commands before and after (an .exe, a .bat, a PowerShell or shell
  script) restart what needs it. On Linux: **one command** copied from the portal, then
  `sudo easycert-agent setup`. Agents only connect *out* to EasyCert over mutual TLS, report the result of
  every installation and **update themselves with signed packages**.
- **Entra ID application proxy (beta)**: the agent can also replace the custom domain certificate of
  Microsoft Entra application proxy apps, which Entra does not renew. It signs in to Entra ID as its own app
  registration, with a certificate whose key never leaves the server (and that it renews itself every five
  years): the EasyCert server never gets any access to your tenant.
- **The portal authorizes, the server decides**: in the portal you choose which certificates a server may
  receive; where they go and which commands run is chosen only on the server itself. EasyCert cannot run
  commands on your servers.
- **Secures itself too**: one click (*Use for this portal*) puts any of its certificates on the portal's own
  HTTPS, checked before use, with the self-signed certificate as automatic fallback.
- **Portal** with dashboard and charts, **passkey-only sign-in** (no passwords), IP filter, an alerted
  break-glass account and a full activity log.
- **E-mail alerts**: certificates about to expire, failed renewals, failed installations, agents offline,
  break-glass use.
- **Post-quantum ready**: ECDSA P-384 certificates by default; hybrid TLS key exchange
  (X25519MLKEM768) wherever the platform supports it (the Docker images do); key algorithms are pluggable,
  so new ones can be added without rewriting the application.

## How it works

```
                 Internet                    │                 Internal network
                                             │
  ACME CA ──── DNS query ──► acme-dns :53 ◄──┼── core (ACME client, renewals, SQLite, alerts)
 (Let's Encrypt,                             │     ▲  admin API (internal only)
  DigiCert...)  ◄───── ACME over HTTPS ──────┼─────┤
                                             │     │                    ┌──────────────┐
  _acme-challenge.www.example.com            │  web portal :443 ◄────── │ you (passkey)│
     CNAME → <id>.acme.example.com           │                          └──────────────┘
                                             │  agent API :8443 (mTLS) ◄── agents on your servers
                                             │                             (outbound only)
```

See [docs/architecture.md](docs/architecture.md) for the details and [docs/security.md](docs/security.md) for
the threat model.

## Screenshots

| | |
|---|---|
| ![Certificates](docs/images/certificates.png) | ![Servers](docs/images/servers.png) |
| **Certificates**: ACME and uploaded, with their state | **Servers**: what each may receive, and where it went |
| ![Upload](docs/images/upload.png) | ![Domains](docs/images/domains.png) |
| **Upload** a PFX or CRT/KEY from any CA | **Domains**: one CNAME per name, checked for you |
| ![Windows agent](docs/images/agent-windows.png) | ![Installation window](docs/images/agent-window.png) |
| **Windows agent**: IIS sites, store, folders, Tomcat | **Installation window** per server or per certificate |

## Quick start

You need a Linux host with Docker, a public IP that can receive DNS (UDP/TCP 53) and a DNS zone you can edit.

```bash
git clone https://github.com/nicolafilippetto/EasyCert.git easycert && cd easycert/deploy
./setup.sh                 # creates .env: set host name, acme-dns zone and public IP
./setup.sh                 # creates the master key (copy it to your vault) and the acme-dns configuration
docker compose pull && docker compose up -d
```

The stack uses the signed release images from GitHub Container Registry. The templates are in
[`deploy/`](deploy): [`docker-compose.yml`](deploy/docker-compose.yml) and [`.env.example`](deploy/.env.example)
(shown in full in the [installation guide](docs/installation.md#templates)); each release also has them in
`easycert-deploy-<version>.tar.gz`, if you prefer not to clone the repository. The portal (443) and agent
(8443) ports can be changed in `.env` (`PORTAL_PORT`, `AGENT_PORT`). Prefer Portainer? The same
`docker-compose.yml` works as a stack: see [Portainer](docs/installation.md#portainer).

1. **Delegate the acme-dns zone** in your parent DNS zone, once (`acme.example.com NS ns-acme.example.com`
   and `ns-acme.example.com A <public IP>`), see [docs/installation.md](docs/installation.md).
2. **Set up the portal**: `docker compose logs web | grep "setup code"`, open
   `https://<EASYCERT_HOSTNAME>/setup`, create your administrator, store the break-glass password shown once and
   create your passkey. Then **E-mail alerts**: recipients, SMTP server, test message.
3. **Certificate authorities**: add Let's Encrypt (or your CA with EAB).
4. **Domains**: add each name and create the CNAME record the portal shows.
5. **Servers → Add a server**: install the agent with the association code (Windows) or the one-line command
   (Linux), see [docs/agent.md](docs/agent.md), then approve it.
6. **Certificates**: create the certificate (or upload one) and allow it to the server. On the server, choose
   where it goes (IIS sites, store, folder, Tomcat). Done.

## Security

EasyCert holds the private keys of your services, so it is built to be a hard target and to limit the damage
if any one part is compromised. The full threat model is in [docs/security.md](docs/security.md); in short:

- **Outbound-only agents with mutual TLS**: servers open no port. The portal can only *allow* certificates; what
  is installed where, and which command runs after, is decided on the server alone. EasyCert cannot run
  commands on your servers.
- **Passkey-only portal** (WebAuthn), filtered by network, with a single break-glass account whose every use is
  e-mailed. Every change is in the activity log.
- **Encryption at rest**: private keys, ACME and acme-dns credentials and the SMTP password are encrypted with a
  master key that is never in the volumes or the backups.
- **Minimal containers**: chiselled Ubuntu and distroless images with no shell, read-only file systems, all
  capabilities dropped; only acme-dns (port 53) faces the Internet.
- **Signed supply chain**: images signed with cosign, with SBOM and provenance attestations; agent updates
  signed with a project key that the agents verify before installing.

### Security checks

They run in CI on every pull request, on every change to `main` and weekly; any finding fails the build.
Releases run the tests and the image scan again before publishing:

| Check | Tool |
|---|---|
| Secrets in the whole git history | gitleaks |
| Vulnerable dependencies, secrets in files, Dockerfile misconfiguration | Trivy, `dotnet list package --vulnerable` |
| Vulnerabilities in the built images (blocking on any fixable one) | Trivy |
| Static analysis of the C#, JavaScript, Go and workflow code | CodeQL, .NET analyzers with warnings as errors |
| New dependencies in pull requests | GitHub dependency review |
| Pinned GitHub Actions (by commit), base images (by digest) and tools | Dependabot, *Pinned versions* workflow |
| End to end: agent enrolment over mTLS, admin API refused without a token and on the agent port, codes for another server refused, mismatched keys, uploads, exports, passkey sign-in | Pebble + acme-dns + core + real agent + Playwright |

Before publication the whole history was checked for secrets and personal data. There has been **no
independent security audit**: reviews and reports are welcome, see [SECURITY.md](SECURITY.md) to report a
vulnerability privately.

## Documentation

| | |
|---|---|
| [Installation and operations](docs/installation.md) | DNS delegation, first-run setup, portal certificate, backups, upgrades |
| [Agent](docs/agent.md) | Installing on Windows/Linux, choosing IIS sites, store, folders, Tomcat, commands and Entra application proxy |
| [Architecture](docs/architecture.md) | Components, protocols, data |
| [Security](docs/security.md) | Threat model, cryptography, post-quantum |
| [Development](docs/development.md) | Building, tests (Pebble), CI, releases and signing keys |

## Built with AI

**All the code of EasyCert was written by AI** (Claude, by Anthropic), with a human deciding *what* to build and
*how it must behave*: the architecture, the security model, the workflows and every design choice are human,
and each change was reviewed, tested on real servers and accepted by a person. The project is open precisely
so that anyone can read, test and improve it. Use it with the care you would give any open-source tool that
handles your certificates: it comes **with no warranty**, as the license says.

## License

[MIT](LICENSE): free to use, modify and redistribute, provided "as is", without warranty or liability of any
kind.
