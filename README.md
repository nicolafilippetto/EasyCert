# EasyCert

Self-hosted platform that **obtains, renews and installs TLS certificates on all your servers automatically**,
with a clear web portal to see the state of everything.

> Add a domain once, install the agent on a server and choose where the certificate goes, and from then on
> it renews and installs itself. You only look at the dashboard.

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
  Silent installation for scripts too. On Linux: **one command** copied from the portal, then
  `sudo easycert-agent setup`. Agents only connect *out* to EasyCert over mutual TLS, report the result of
  every installation and **update themselves with signed packages**.
- **The portal authorizes, the server decides**: in the portal you choose which certificates a server may
  receive; where they go and which commands run is chosen only on the server itself. EasyCert cannot run
  commands on your servers.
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

## Quick start

Requirements: a Linux host with Docker, a public IP for DNS (UDP/TCP 53), and a DNS zone you can edit.

```bash
git clone <this repository> easycert && cd easycert/deploy
./setup.sh                 # creates .env: edit it (host name, acme-dns zone, public IP)
./setup.sh                 # generates the master key (store it in your vault) and the acme-dns configuration
docker compose up -d       # builds the images locally, or set EASYCERT_IMAGE_PREFIX to the released ones
```

1. In your parent DNS zone delegate the acme-dns zone (`acme.example.com NS` + `A`), see
   [docs/installation.md](docs/installation.md).
2. Read the setup code with `docker compose logs web | grep "setup code"`, open
   `https://<EASYCERT_HOSTNAME>/setup` and create your administrator account. Store the break-glass password it
   shows once, then create your passkey. From now on use the passkey.
   **E-mail alerts**: set the recipients and the SMTP server, and send a test message.
3. **Certificate authorities**: add Let's Encrypt (or your CA with EAB).
4. **Domains**: add each name and create the CNAME record the portal shows.
5. **Servers → Add a server**: install the agent with the association code (Windows) or the one-line command
   (Linux), see [docs/agent.md](docs/agent.md), then approve it.
6. **Certificates**: create the certificate and allow it to the server. On the server, choose where it goes
   (IIS sites, store, folder, Tomcat). Done.

## Documentation

| | |
|---|---|
| [Installation and operations](docs/installation.md) | DNS delegation, first-run setup, portal certificate, backups, upgrades |
| [Agent](docs/agent.md) | Installing on Windows/Linux, choosing IIS sites, store, folders and Tomcat |
| [Architecture](docs/architecture.md) | Components, protocols, data |
| [Security](docs/security.md) | Threat model, cryptography, post-quantum |
| [Development](docs/development.md) | Building, tests (Pebble), CI, releases and signing keys |

## License

[Apache License 2.0](LICENSE).
