# Installation and operations

## Requirements

- A Linux host with Docker Engine and the Compose plugin (amd64 or arm64), 1 CPU and 1 GB of RAM are plenty.
  Portainer works too, see [Portainer](#portainer).
- A public IPv4 address reaching the host on **UDP and TCP 53** (only acme-dns). The portal (443) and the
  agent API (8443) should be reachable only from your internal networks. Both ports can be changed, see
  [Ports](#ports).
- Access to the DNS zones of the names you want certificates for, to create one CNAME per name, once.
- An SMTP server for alerts (optional but recommended), set up in the portal.

## 1. Configure

You need four files from the [`deploy`](../deploy) folder: `docker-compose.yml`, `.env.example`, `setup.sh`
and `acme-dns/config.cfg.template`. Get them in one of these ways:

```bash
# A) from a release (0.4.1 and later): the files only, with EASYCERT_VERSION already set to that version
#    (see https://github.com/nicolafilippetto/EasyCert/releases for the latest one)
V=0.4.1
curl -fsSLO https://github.com/nicolafilippetto/EasyCert/releases/download/v$V/easycert-deploy-$V.tar.gz
tar -xzf easycert-deploy-$V.tar.gz && cd easycert

# B) or the whole repository
git clone https://github.com/nicolafilippetto/EasyCert.git easycert && cd easycert/deploy
```

Then, in that folder:

```bash
./setup.sh            # first run: creates .env from .env.example
$EDITOR .env          # set EASYCERT_HOSTNAME, ACMEDNS_ZONE, ACMEDNS_PUBLIC_IP (and the networks, if needed)
./setup.sh            # second run: master key + acme-dns configuration
```

The templates are also shown in full at the end of this guide: [docker-compose.yml](#docker-composeyml) and
[.env.example](#envexample).

`.env` holds only what the containers need before the portal exists: host name, published addresses and ports,
and the acme-dns zone. E-mail alerts, certificate authorities, domains and users are configured in the portal.

`setup.sh` creates (in the folder with `docker-compose.yml`, `deploy/` in the repository):

- `deploy/secrets/master_key`: the **master key** (random, 64 characters). It encrypts the keys that protect
  everything EasyCert stores: certificate private keys, ACME account keys, acme-dns credentials, the SMTP
  password. **Copy it to your password vault now**: a backup cannot be restored without it, and it is not in
  the backups. Never change it on a running installation: the stored secrets could no longer be read.
- `deploy/data/acme-dns/config.cfg`: generated from `deploy/acme-dns/config.cfg.template`.

### Ports

| `.env` | Default | Who uses it |
|---|---|---|
| `PORTAL_PORT` | 443 | Browsers: `https://EASYCERT_HOSTNAME`, or `https://EASYCERT_HOSTNAME:PORTAL_PORT` with another port |
| `AGENT_PORT` | 8443 | Agents: `https://EASYCERT_HOSTNAME:AGENT_PORT` |
| `PORTAL_BIND`, `AGENT_BIND` | 0.0.0.0 | The host address each port is published on |

Only the published ports change: inside the containers the portal and the agent API keep listening on 8443,
so firewall rules between containers stay the same. The portal learns both ports from `.env`: the setup link,
the server address under **Servers → Add a server** and the agent install commands include them.

Choose `AGENT_PORT` **before installing agents**: each agent keeps the address it was installed with. To change
it later, update `.env` and run `docker compose up -d`, then on every server change `ServerUrl` in the agent's
`agentsettings.json` (`C:\Program Files\EasyCert Agent` on Windows, `/etc/easycert-agent` on Linux) to the new
port and restart the agent service. The agents keep their identity and their certificates: only the address
changes. Changing `PORTAL_PORT` affects nothing else: passkeys are bound to the host name, not the port.

## 2. Delegate the acme-dns zone

Pick a zone that acme-dns will own, such as `acme.example.com`, and add to the parent zone `example.com`.
This zone is set up once: it serves the validations of **every** domain you add in the portal, in any DNS
zone and at any provider, because each name only gets a CNAME pointing into it.

```
acme.example.com.      NS  ns-acme.example.com.
ns-acme.example.com.   A   203.0.113.10        ; ACMEDNS_PUBLIC_IP
```

The name server gets its own name (`ns-acme`) so that the parent zone holds an ordinary A record and needs no
glue: every DNS provider's panel accepts it. Any other name outside `acme.example.com` works as well.

Then open UDP and TCP port 53 from the Internet to the host. On hosts running systemd-resolved (Ubuntu, for
example) set `DNS_BIND` in `.env` to the IP of that interface, because 127.0.0.53:53 is already in use.
Check from outside:

```bash
dig +short NS acme.example.com                  # ns-acme.example.com.
dig +short A acme.example.com @203.0.113.10     # 203.0.113.10
```

## 3. Start

```bash
docker compose pull
docker compose up -d
docker compose ps             # core and web become "healthy"
```

The stack uses the release images from `ghcr.io/nicolafilippetto/easycert-{core,web,acme-dns}`. They are signed
(cosign, with SBOM and provenance) and the core image contains the signed agents that the portal offers for
download and that agents update themselves from. Set `EASYCERT_VERSION` in `.env` to a version (for example
`0.2.2`) to choose when to upgrade; `latest` follows every release.

To build from source instead, set `COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml` in `.env` and run
`docker compose build`. Such images contain no agent packages: download the agents from the
[releases](https://github.com/nicolafilippetto/EasyCert/releases), and they will not update themselves.

### Portainer

The same `docker-compose.yml` works as a Portainer stack, in place of `docker compose`:

1. On the host, run steps 1 and 2 above in a folder that stays, for example `/opt/easycert/deploy`: Portainer
   needs the master key and the acme-dns configuration as files on the host.
2. **Stacks → Add stack**, name it **`easycert`** (the volumes are named after the stack: keep the name), and
   paste `docker-compose.yml` or point the stack at this repository (*Repository*, compose path
   `deploy/docker-compose.yml`).
3. Under *Environment variables* load `.env` (*Load variables from .env file*) and add
   `EASYCERT_DIR=/opt/easycert/deploy`, the folder of step 1.
4. Deploy. The setup code is in the logs of the `easycert-web-1` container.

You can move an installation between the command line and Portainer at any time: stop it on one side
(`docker compose down`, **never** with `-v`, which deletes the volumes) and deploy it on the other with the same
`EASYCERT_DIR` files.

## 4. First-run setup

1. Make sure `EASYCERT_HOSTNAME` resolves to the host on your network.
2. Read the one-time setup code from the portal's log:

   ```bash
   docker compose logs web | grep "setup code"
   ```

   It is valid for one hour and five attempts from each address; `docker compose restart web` prints a new one. Asking for it
   proves you run the server: someone who can only reach the portal over the network cannot do the setup.
3. Open `https://<EASYCERT_HOSTNAME>/setup` (the certificate is self-signed for now), type the code and your
   user name. EasyCert creates you as Administrator and shows, **once**, the password of the `breakglass`
   emergency account: store it in your password vault.
4. **Continue: create my passkey** (Windows Hello, Touch ID, Android/iOS, or a FIDO2 security key). The setup
   is complete when the passkey exists; from then on `/setup` is closed and no code is printed.
5. Add a second passkey (for example a security key) under **Passkeys**, and invite at least one other
   administrator, so that losing one device never needs the break-glass account.
6. **E-mail alerts**: enter the recipients and your SMTP server, then *Send a test message*. The dashboard
   lists the remaining first steps until they are done.

### The break-glass account

`breakglass` signs in with a password at `https://<EASYCERT_HOSTNAME>/Account/BreakGlass`, for when no passkey
works. Every use is mailed to the alert recipients. An administrator can generate a new password from
**Users** (shown once; the old one stops working and its sessions end).

If you prefer to keep the password in a file instead (for example from your secrets manager), mount it as a
Docker secret and set `EasyCert__BreakGlass__PasswordFile` on `web`: a file with at least 20 characters takes
precedence over the generated password, and the portal can no longer change it.

## 5. Certificates

1. **Certificate authorities → Add**: choose a preset. Let's Encrypt needs nothing else; DigiCert, ZeroSSL and
   Google need the EAB key ID and HMAC key from their console.
2. **Domains → Add**: add every name (the apex, `www`, `intranet`...). One entry covers the name and its
   wildcard. Create the CNAME shown, press *Check now* until it says *Delegated*.
3. **Certificates → New**: name, DNS names, CA and key algorithm. The first issuance starts immediately.
4. Allow it to servers from the certificate page or from **Servers**, then choose on each server where it goes
   (see [agent.md](agent.md)).

### Recommended: lock issuance to your ACME account (CAA)

With the `_acme-challenge` CNAME, whoever controls acme-dns can pass DNS-01 validation for your names. A
CAA record with `accounturi` (RFC 8657) makes the CA refuse any account but yours, so even a compromised
acme-dns, or a stolen delegation, cannot get a certificate issued. Add it at the apex of each domain,
with the account URL shown on **Certificate authorities** (Let's Encrypt and most public CAs honour it):

```
example.com.  CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
example.com.  CAA 0 issuewild "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789"
```

### A trusted certificate for the portal

Create (or upload) a certificate that covers `EASYCERT_HOSTNAME`, a wildcard works too, open it and click
**Use for this portal**. Before using it the portal checks the key, the dates, the name and a real TLS
handshake: if anything is wrong it says why and keeps its current certificate. From then on every renewal
is picked up within an hour; should a new version ever be unusable, the portal keeps the previous one while
it is valid and then returns to its own self-signed certificate, so HTTPS never stops. **Back to the
self-signed certificate** on the same page undoes it.

A certificate named **`portal`** is also used automatically, as in earlier versions, unless you choose
another one. You can instead mount your own PEM files and set `EasyCert__Tls__CertificatePemFile` /
`EasyCert__Tls__KeyPemFile`: they always win, and the button is then hidden.

### Certificate authority accounts

**Edit** changes an account's name and contact e-mail (the contact is changed at the CA too). To stop using
an account, **Delete** it and choose the account that renews its certificates from now on; a single
certificate can also be moved from its page (*Use for renewals*). The key algorithm of an account cannot be
changed: add a new account and move the certificates to it.

## Settings reference

Advanced settings are environment variables in `docker-compose.yml` (`EasyCert__Section__Key`). The most
useful:

| Variable | Default | |
|---|---|---|
| `EasyCert__Renewal__CheckIntervalMinutes` (core) | 15 | How often renewals are evaluated |
| `EasyCert__AgentEndpoint__PollSeconds` (core) | 60 | Agent check-in interval |
| `EasyCert__AcmeDns__CheckNameServers__0..n` (core) | system resolver | Resolvers for the delegation check |
| `EasyCert__AllowedNetworks__0` (web) | private ranges | Networks allowed to reach the portal (comma separated) |
| `EasyCert__TrustedProxies__0..n` (web) | none | Reverse proxies whose `X-Forwarded-For` is trusted |
| `EasyCert__BreakGlass__SessionMinutes` (web) | 60 | Break-glass session length |
| `EasyCert__BreakGlass__PasswordFile` (web) | none | Break-glass password from a file, see above |
| `EasyCert__MasterKeyFile` (core, web) | `/run/secrets/master_key` | Master key; without it the keys are stored unencrypted (a warning is logged) |

## Backups

Back up the four Docker volumes together, ideally with the stack stopped for a consistent copy:

```bash
docker compose stop
for v in core-data web-data shared acme-dns-data; do
  docker run --rm -v easycert_$v:/v -v "$PWD/backup:/b" busybox tar czf /b/$v.tgz -C /v .
done
docker compose start
```

The backups contain the encrypted private keys and the key ring, itself encrypted with the master key, which is
**not** in the volumes. Keep `deploy/secrets/master_key` in your password vault, separately from the backups: a
stolen backup is useless without it, and a restore needs it. To restore, put the same master key in
`deploy/secrets/master_key`, unpack the volumes and start the stack.

## Upgrades

```bash
# set EASYCERT_VERSION in .env (or keep latest), then:
docker compose pull && docker compose up -d
# from source: git pull && docker compose build && docker compose up -d
```

In Portainer: change `EASYCERT_VERSION` and **Update the stack** with *Re-pull image*.

Database migrations run automatically at start and only go forward: never go back to an older version on the
same volumes (restore the backup taken before the upgrade instead). Agents update themselves when the core image
contains a newer signed agent (release images do).

## Troubleshooting

| Symptom | Check |
|---|---|
| Domain stays *CNAME not found* | `dig CNAME _acme-challenge.<name>`: the record must point to the target shown, with no extra zone suffix. |
| Validation fails | From outside: `dig TXT _acme-challenge.<name>` must reach acme-dns (port 53 open, NS delegation correct). |
| acme-dns does not start: *address already in use* on port 53 | systemd-resolved (Ubuntu and others) holds 127.0.0.53:53. Set `DNS_BIND` in `.env` to the IP of the interface that receives DNS traffic, then `docker compose up -d`. |
| Agent cannot be installed | Code copied whole and not expired or used; `AGENT_PORT` (8443) reachable from the server; the server's clock is correct. |
| Certificate shown as *To configure on the server* | Choose where it goes on the server: Start menu → EasyCert Agent, or `sudo easycert-agent setup`. |
| Portal answers 403 | The client network is not in `AllowedNetworks`; behind a proxy, set `TrustedProxies`. |
| No e-mails | **E-mail alerts → Send a test message** shows the SMTP server's answer; `docker compose logs core` has the details. |
| Setup code lost or expired | `docker compose restart web`, then `docker compose logs web \| grep "setup code"`. |
| "encrypted with another master key" at start | `deploy/secrets/master_key` is not the key this installation was created with: restore the original. |

## Templates

The deployment files as they are in this version of the repository, to read or to paste (for example into a
Portainer stack). `setup.sh` and `acme-dns/config.cfg.template` are in [`deploy`](../deploy).

### docker-compose.yml

```yaml
# EasyCert: three containers on one host.
#   acme-dns  answers DNS-01 challenges: port 53 is the only one meant for the Internet
#   core      ACME client, renewals, SQLite, agent API (mTLS, AGENT_PORT, default 8443, on the internal network)
#   web       portal (HTTPS, PORTAL_PORT, default 443, on the internal network), passkeys, IP filter, break-glass
#
# Prepare with deploy/setup.sh, then: docker compose up -d
# The release images are used (ghcr.io); to build from source add docker-compose.build.yml (see .env.example).
# As a Portainer stack: name it "easycert" and set EASYCERT_DIR to this folder on the host (see docs/installation.md).
name: easycert

services:
  acme-dns:
    image: ${EASYCERT_IMAGE_PREFIX:-ghcr.io/nicolafilippetto/easycert}-acme-dns:${EASYCERT_VERSION:-latest}
    restart: unless-stopped
    ports:
      - "${DNS_BIND:-0.0.0.0}:53:53/udp"
      - "${DNS_BIND:-0.0.0.0}:53:53/tcp"
    volumes:
      - ${EASYCERT_DIR:-.}/data/acme-dns/config.cfg:/etc/acme-dns/config.cfg:ro
      - acme-dns-data:/var/lib/acme-dns
    # Its own network, shared only with the core: from here the portal is unreachable.
    networks: [dns]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

  core:
    image: ${EASYCERT_IMAGE_PREFIX:-ghcr.io/nicolafilippetto/easycert}-core:${EASYCERT_VERSION:-latest}
    restart: unless-stopped
    depends_on: [acme-dns]
    ports:
      - "${AGENT_BIND:-0.0.0.0}:${AGENT_PORT:-8443}:8443"
    environment:
      # The address agents use: the published port, not the one inside the container.
      EasyCert__AgentEndpoint__PublicUrl: https://${EASYCERT_HOSTNAME}:${AGENT_PORT:-8443}
      EasyCert__AcmeDns__ApiUrl: http://acme-dns:80/
      EasyCert__AcmeDns__Zone: ${ACMEDNS_ZONE}
      # E-mail alerts are configured in the portal (E-mail alerts page).
      EasyCert__MasterKeyFile: /run/secrets/master_key
    secrets: [master_key]
    volumes:
      - core-data:/data
      - shared:/shared
    networks: [backend, dns]
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

  web:
    image: ${EASYCERT_IMAGE_PREFIX:-ghcr.io/nicolafilippetto/easycert}-web:${EASYCERT_VERSION:-latest}
    restart: unless-stopped
    depends_on: [core]
    ports:
      - "${PORTAL_BIND:-0.0.0.0}:${PORTAL_PORT:-443}:8443"
    environment:
      EasyCert__CoreUrl: http://core:8080/
      EasyCert__CoreApiTokenFile: /shared/core-api-token
      EasyCert__PublicHostname: ${EASYCERT_HOSTNAME}
      EasyCert__PublicPort: ${PORTAL_PORT:-443}
      EasyCert__AllowedNetworks__0: ${PORTAL_ALLOWED_NETWORKS:-}
      # Once EasyCert has issued a certificate named "portal", the portal serves it (refreshed hourly).
      EasyCert__Tls__CoreCertificateName: portal
      EasyCert__MasterKeyFile: /run/secrets/master_key
    secrets: [master_key]
    volumes:
      - web-data:/data
      - shared:/shared:ro
    networks: [backend]
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

secrets:
  master_key:
    file: ${EASYCERT_DIR:-.}/secrets/master_key

volumes:
  acme-dns-data:
  core-data:
  web-data:
  shared:

networks:
  # core <-> web
  backend:
  # core <-> acme-dns (the only container exposed to the Internet)
  dns:
```

### .env.example

Copy it to `.env` next to `docker-compose.yml` and set at least `EASYCERT_HOSTNAME`, `ACMEDNS_ZONE`,
`ACMEDNS_PUBLIC_IP` and `ACMEDNS_NSADMIN`.

```bash
# EasyCert deployment settings. Copy to .env (deploy/setup.sh does it) and adjust.
# No secrets here: the master key lives in deploy/secrets/ (created by deploy/setup.sh).

# Release images from ghcr.io. Pin a version (e.g. 0.2.2) to decide when to upgrade: change it, then
# docker compose pull && docker compose up -d. Never go back to an older version: migrations only go forward.
EASYCERT_VERSION=latest
# A mirror of the images:  EASYCERT_IMAGE_PREFIX=registry.example.internal/easycert
# Build from this source tree instead (no agent downloads, no agent self-update):
# COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml

# Internal name of the server, used by agents and browsers (must resolve on your network).
EASYCERT_HOSTNAME=easycert.example.internal

# Addresses and ports the portal and the agent API are published on. Keep them on internal
# networks: only acme-dns (53) is meant to be reachable from the Internet.
PORTAL_BIND=0.0.0.0
AGENT_BIND=0.0.0.0
# Portal: users open https://EASYCERT_HOSTNAME (or https://EASYCERT_HOSTNAME:PORTAL_PORT if not 443).
PORTAL_PORT=443
# Agent API: agents connect to https://EASYCERT_HOSTNAME:AGENT_PORT. Changing it on a running installation
# moves every agent off its server address: set it before installing agents (see docs/installation.md).
AGENT_PORT=8443

# Networks allowed to open the portal (CIDR, comma separated). Empty = private ranges.
PORTAL_ALLOWED_NETWORKS=

# acme-dns: the DNS zone delegated to this server, and the public IP that answers on port 53.
# In the parent zone (example.com) create:   acme.example.com.     NS  ns-acme.example.com.
#                                            ns-acme.example.com.  A   <ACMEDNS_PUBLIC_IP>
ACMEDNS_ZONE=acme.example.com
ACMEDNS_PUBLIC_IP=203.0.113.10
ACMEDNS_NSADMIN=hostmaster.example.com
# Address acme-dns listens on for port 53. On hosts where systemd-resolved runs (Ubuntu, Fedora...)
# 127.0.0.53:53 is already taken and 0.0.0.0 fails with "address already in use": use the IP of the
# network interface that receives the DNS traffic instead.
DNS_BIND=0.0.0.0

# Everything else (e-mail alerts, certificate authorities, domains, users) is set in the portal.
```
