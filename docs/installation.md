# Installation and operations

## Requirements

- A Linux host with Docker Engine and the Compose plugin (amd64 or arm64), 1 CPU and 1 GB of RAM are plenty.
  Portainer works too, see [Portainer](#portainer).
- A public IPv4 address reaching the host on **UDP and TCP 53** (only acme-dns). The portal (443) and the
  agent API (8443) should be reachable only from your internal networks.
- Access to the DNS zones of the names you want certificates for, to create one CNAME per name, once.
- An SMTP server for alerts (optional but recommended), set up in the portal.

## 1. Configure

```bash
git clone https://github.com/nicolafilippetto/EasyCert.git easycert && cd easycert/deploy
./setup.sh            # first run: creates .env from .env.example
$EDITOR .env          # set EASYCERT_HOSTNAME, ACMEDNS_ZONE, ACMEDNS_PUBLIC_IP (and the networks, if needed)
./setup.sh            # second run: master key + acme-dns configuration
```

`.env` holds only what the containers need before the portal exists: host name, published addresses and the
acme-dns zone. E-mail alerts, certificate authorities, domains and users are configured in the portal.

`setup.sh` creates:

- `deploy/secrets/master_key`: the **master key** (random, 64 characters). It encrypts the keys that protect
  everything EasyCert stores: certificate private keys, ACME account keys, acme-dns credentials, the SMTP
  password. **Copy it to your password vault now**: a backup cannot be restored without it, and it is not in
  the backups. Never change it on a running installation: the stored secrets could no longer be read.
- `deploy/data/acme-dns/config.cfg`: generated from `deploy/acme-dns/config.cfg.template`.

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

   It is valid for one hour and five attempts; `docker compose restart web` prints a new one. Asking for it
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
| Agent cannot be installed | Code copied whole and not expired or used; port 8443 reachable from the server; the server's clock is correct. |
| Certificate shown as *To configure on the server* | Choose where it goes on the server: Start menu → EasyCert Agent, or `sudo easycert-agent setup`. |
| Portal answers 403 | The client network is not in `AllowedNetworks`; behind a proxy, set `TrustedProxies`. |
| No e-mails | **E-mail alerts → Send a test message** shows the SMTP server's answer; `docker compose logs core` has the details. |
| Setup code lost or expired | `docker compose restart web`, then `docker compose logs web \| grep "setup code"`. |
| "encrypted with another master key" at start | `deploy/secrets/master_key` is not the key this installation was created with: restore the original. |
