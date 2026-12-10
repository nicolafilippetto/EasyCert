# Installation and operations

## Requirements

- A Linux host with Docker Engine and the Compose plugin (amd64 or arm64), 1 CPU and 1 GB of RAM are plenty.
- A public IPv4 address reaching the host on **UDP and TCP 53** (only acme-dns). The portal (443) and the
  agent API (8443) should be reachable only from your internal networks.
- Access to the DNS zones of the names you want certificates for, to create one CNAME per name, once.
- An SMTP server for alerts (optional but recommended).

## 1. Configure

```bash
cd deploy
./setup.sh            # first run: creates .env from .env.example
$EDITOR .env          # set at least EASYCERT_HOSTNAME, ACMEDNS_ZONE, ACMEDNS_PUBLIC_IP, ALERT_RECIPIENTS, SMTP_*
./setup.sh            # second run: secrets + acme-dns configuration
```

`setup.sh` creates:

- `deploy/secrets/breakglass_password`: the emergency password (random, 44 characters). Store it in your
  password vault. To change it, replace the file and restart `web`.
- `deploy/secrets/smtp_password`: put the SMTP password here, if your server needs one.
- `deploy/data/acme-dns/config.cfg`: generated from `deploy/acme-dns/config.cfg.template`.

## 2. Delegate the acme-dns zone

Pick a zone that acme-dns will own, such as `acme.example.com`, and add to the parent zone `example.com`:

```
acme.example.com.   NS  acme.example.com.
acme.example.com.   A   203.0.113.10        ; ACMEDNS_PUBLIC_IP
```

Then open UDP and TCP port 53 from the Internet to the host. Check from outside:

```bash
dig +short NS acme.example.com
dig +short A acme.example.com @203.0.113.10
```

## 3. Start

```bash
docker compose up -d          # or: docker compose build && docker compose up -d
docker compose ps             # core and web become "healthy"
```

To use the released images instead of building, set in `.env`:
`EASYCERT_IMAGE_PREFIX=ghcr.io/<owner>/easycert` and `EASYCERT_VERSION=<version>`.

## 4. First sign-in

1. Make sure `EASYCERT_HOSTNAME` resolves to the host on your network.
2. Open `https://<EASYCERT_HOSTNAME>/Account/BreakGlass` (the certificate is self-signed for now), sign in
   as `breakglass` with the password from `deploy/secrets/breakglass_password`. This sends an alert e-mail.
3. **Users → Invite**: create your account as Administrator and open the invitation link. Create your passkey
   (Windows Hello, Touch ID, Android/iOS, or a FIDO2 security key). Sign out of the break-glass session.
4. Add a second passkey (for example a security key) under **Passkeys**, and invite at least one other
   administrator, so that losing one device never needs the break-glass account.

## 5. Certificates

1. **Certificate authorities → Add**: choose a preset. Let's Encrypt needs nothing else; DigiCert, ZeroSSL and
   Google need the EAB key ID and HMAC key from their console.
2. **Domains → Add**: add every name (the apex, `www`, `intranet`...). One entry covers the name and its
   wildcard. Create the CNAME shown, press *Check now* until it says *Delegated*.
3. **Certificates → New**: name, DNS names, CA and key algorithm. The first issuance starts immediately.
4. Assign it to servers from the certificate page (see [agent.md](agent.md)).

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

Create a certificate named **`portal`** for `EASYCERT_HOSTNAME`. The portal picks it up within an hour (or on
restart) and keeps it renewed. You can instead mount your own PEM files and set
`EasyCert__Tls__CertificatePemFile` / `EasyCert__Tls__KeyPemFile`.

## Settings reference

Settings are environment variables in `docker-compose.yml` (`EasyCert__Section__Key`). The most useful:

| Variable | Default | |
|---|---|---|
| `EasyCert__Renewal__CheckIntervalMinutes` (core) | 15 | How often renewals are evaluated |
| `EasyCert__Alerts__ExpiryWarningDays__0..n` (core) | 21, 14, 7, 3, 1 | Expiry warning thresholds |
| `EasyCert__Alerts__AgentOfflineMinutes` (core) | 60 | Agent offline alert |
| `EasyCert__AgentEndpoint__PollSeconds` (core) | 60 | Agent check-in interval |
| `EasyCert__AcmeDns__CheckNameServers__0..n` (core) | system resolver | Resolvers for the delegation check |
| `EasyCert__AllowedNetworks__0` (web) | private ranges | Networks allowed to reach the portal (comma separated) |
| `EasyCert__TrustedProxies__0..n` (web) | none | Reverse proxies whose `X-Forwarded-For` is trusted |
| `EasyCert__BreakGlass__SessionMinutes` (web) | 60 | Break-glass session length |

## Backups

Back up the four Docker volumes together, ideally with the stack stopped for a consistent copy:

```bash
docker compose stop
for v in core-data web-data shared acme-dns-data; do
  docker run --rm -v easycert_$v:/v -v "$PWD/backup:/b" busybox tar czf /b/$v.tgz -C /v .
done
docker compose start
```

The backups contain encrypted private keys **and** the keys that decrypt them: protect them like a key vault.

## Upgrades

```bash
git pull && docker compose build && docker compose up -d    # from source
# or set EASYCERT_VERSION in .env, then: docker compose pull && docker compose up -d
```

Database migrations run automatically at start. Agents update themselves when the core image contains a newer
signed agent (release images do).

## Troubleshooting

| Symptom | Check |
|---|---|
| Domain stays *CNAME not found* | `dig CNAME _acme-challenge.<name>`: the record must point to the target shown, with no extra zone suffix. |
| Validation fails | From outside: `dig TXT _acme-challenge.<name>` must reach acme-dns (port 53 open, NS delegation correct). |
| Agent cannot enroll | Fingerprint copied exactly; port 8443 reachable; the agent's clock is correct. |
| Portal answers 403 | The client network is not in `AllowedNetworks`; behind a proxy, set `TrustedProxies`. |
| No e-mails | `docker compose logs core` shows SMTP errors; check `SMTP_*` and `secrets/smtp_password`. |
