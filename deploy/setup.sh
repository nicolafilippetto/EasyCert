#!/usr/bin/env bash
# Prepares a host for "docker compose up": .env, secrets and the acme-dns configuration.
# Safe to run again: existing secrets are kept.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created deploy/.env from .env.example: edit it, then run this script again."
  exit 0
fi
set -a; source ./.env; set +a
for v in EASYCERT_HOSTNAME ACMEDNS_ZONE ACMEDNS_PUBLIC_IP ACMEDNS_NSADMIN; do
  [[ -n "${!v:-}" ]] || { echo "Set $v in deploy/.env" >&2; exit 1; }
done
[[ "$ACMEDNS_ZONE" =~ ^[A-Za-z0-9.-]+$ && "$ACMEDNS_NSADMIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Invalid ACMEDNS_ZONE or ACMEDNS_NSADMIN" >&2; exit 1; }
[[ "$ACMEDNS_PUBLIC_IP" =~ ^[0-9.]+$ ]] || { echo "ACMEDNS_PUBLIC_IP must be an IPv4 address" >&2; exit 1; }

# Secrets: readable by the containers' non-root users, kept in a folder only you can open.
mkdir -p secrets data/acme-dns
chmod 700 secrets
umask 022
if [[ ! -s secrets/breakglass_password ]]; then
  head -c 33 /dev/urandom | base64 | tr -d '\n/+=' >secrets/breakglass_password
  echo "Generated the break-glass password in deploy/secrets/breakglass_password: store it in your password vault."
fi
[[ -f secrets/smtp_password ]] || : >secrets/smtp_password
chmod 644 secrets/breakglass_password secrets/smtp_password

sed -e "s/__ACMEDNS_ZONE__/${ACMEDNS_ZONE}/g" \
    -e "s/__ACMEDNS_PUBLIC_IP__/${ACMEDNS_PUBLIC_IP}/g" \
    -e "s/__ACMEDNS_NSADMIN__/${ACMEDNS_NSADMIN}/g" \
    acme-dns/config.cfg.template >data/acme-dns/config.cfg
chmod 644 data/acme-dns/config.cfg

cat <<MSG
Ready. Next steps:
  1. In the parent DNS zone create:  ${ACMEDNS_ZONE}. NS ${ACMEDNS_ZONE}.   and   ${ACMEDNS_ZONE}. A ${ACMEDNS_PUBLIC_IP}
     and allow UDP/TCP 53 from the Internet to this host. Keep 443 and 8443 internal.
  2. Put the SMTP password (if any) in deploy/secrets/smtp_password.
  3. docker compose up -d
  4. Open https://${EASYCERT_HOSTNAME}/Account/BreakGlass, sign in as "breakglass" and invite the first administrator.
MSG
