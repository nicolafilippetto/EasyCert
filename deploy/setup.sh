#!/usr/bin/env bash
# Prepares a host for "docker compose up": .env, secrets and the acme-dns configuration.
# Safe to run again: existing secrets are kept.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example: edit it, then run this script again."
  exit 0
fi
set -a; source ./.env; set +a
for v in EASYCERT_HOSTNAME ACMEDNS_ZONE ACMEDNS_PUBLIC_IP ACMEDNS_NSADMIN; do
  [[ -n "${!v:-}" ]] || { echo "Set $v in .env" >&2; exit 1; }
done
PORTAL_PORT=${PORTAL_PORT:-443}
AGENT_PORT=${AGENT_PORT:-8443}
for v in PORTAL_PORT AGENT_PORT; do
  [[ "${!v}" =~ ^[0-9]+$ ]] && (( ${!v} >= 1 && ${!v} <= 65535 )) || { echo "$v must be a port number (1-65535)" >&2; exit 1; }
done
[[ "$PORTAL_PORT" != "$AGENT_PORT" ]] || { echo "PORTAL_PORT and AGENT_PORT must differ" >&2; exit 1; }
[[ "$PORTAL_PORT" != 53 && "$AGENT_PORT" != 53 ]] || { echo "Port 53 belongs to acme-dns" >&2; exit 1; }
PORTAL_URL="https://${EASYCERT_HOSTNAME}"
[[ "$PORTAL_PORT" == 443 ]] || PORTAL_URL="${PORTAL_URL}:${PORTAL_PORT}"
[[ "$ACMEDNS_ZONE" =~ ^[A-Za-z0-9.-]+$ && "$ACMEDNS_NSADMIN" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Invalid ACMEDNS_ZONE or ACMEDNS_NSADMIN" >&2; exit 1; }
[[ "$ACMEDNS_PUBLIC_IP" =~ ^[0-9.]+$ ]] || { echo "ACMEDNS_PUBLIC_IP must be an IPv4 address" >&2; exit 1; }

# Secrets: readable by the containers' non-root users, kept in a folder only you can open.
mkdir -p secrets data/acme-dns
chmod 700 secrets
umask 022
if [[ ! -s secrets/master_key ]]; then
  head -c 48 /dev/urandom | base64 | tr -d '\n' >secrets/master_key
  echo "Generated the master key in secrets/master_key. It encrypts every secret EasyCert stores:"
  echo "  keep a copy in your password vault, apart from the backups. Without it a backup cannot be restored."
fi
chmod 644 secrets/master_key

sed -e "s/__ACMEDNS_ZONE__/${ACMEDNS_ZONE}/g" \
    -e "s/__ACMEDNS_PUBLIC_IP__/${ACMEDNS_PUBLIC_IP}/g" \
    -e "s/__ACMEDNS_NSADMIN__/${ACMEDNS_NSADMIN}/g" \
    acme-dns/config.cfg.template >data/acme-dns/config.cfg
chmod 644 data/acme-dns/config.cfg

cat <<MSG
Ready. Next steps:
  1. In the parent DNS zone create (once):
       ${ACMEDNS_ZONE}.  NS  ns-${ACMEDNS_ZONE}.
       ns-${ACMEDNS_ZONE}.  A  ${ACMEDNS_PUBLIC_IP}
     and allow UDP/TCP 53 from the Internet to this host. Keep ${PORTAL_PORT} (portal) and ${AGENT_PORT} (agents) internal.
  2. docker compose pull && docker compose up -d
  3. docker compose logs web | grep "setup code"
     then open ${PORTAL_URL}/setup, enter the code and create the first administrator.
     Store the break-glass password it shows in your password vault: it is shown only once.
MSG
