#!/usr/bin/env bash
# Installs the EasyCert agent as a systemd service.
#
#   sudo ./install-linux.sh --package ./easycert-agent-linux-x64 \
#        --server-url https://easycert.example.internal:8443 --ca-fingerprint sha256:... [--token ect_...]
#
# Afterwards define the actions in /etc/easycert-agent/agentsettings.json, run
# "easycert-agent check-config", then approve the server in the portal.
set -euo pipefail
PACKAGE="" SERVER_URL="" FINGERPRINT="" TOKEN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --package) PACKAGE=$2; shift 2 ;;
    --server-url) SERVER_URL=$2; shift 2 ;;
    --ca-fingerprint) FINGERPRINT=$2; shift 2 ;;
    --token) TOKEN=$2; shift 2 ;;
    *) echo "Unknown option $1" >&2; exit 1 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
[[ -f "$PACKAGE" && -n "$SERVER_URL" && -n "$FINGERPRINT" ]] || { echo "Required: --package, --server-url, --ca-fingerprint" >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"

install -d -m 755 -o root -g root /opt/easycert-agent
install -m 755 -o root -g root "$PACKAGE" /opt/easycert-agent/easycert-agent
ln -sf /opt/easycert-agent/easycert-agent /usr/local/bin/easycert-agent
install -d -m 700 -o root -g root /etc/easycert-agent /var/lib/easycert-agent

CONFIG=/etc/easycert-agent/agentsettings.json
if [[ ! -f "$CONFIG" ]]; then
  umask 077
  cat >"$CONFIG" <<JSON
{
  "Agent": {
    "ServerUrl": "$SERVER_URL",
    "CaFingerprint": "$FINGERPRINT",
    "AllowedPaths": [],
    "Actions": {}
  }
}
JSON
  echo "Created $CONFIG: add the actions this server allows (see docs/agent.md)."
fi
chmod 600 "$CONFIG"; chown root:root "$CONFIG"

export EASYCERT_AGENT_CONFIG="$CONFIG"
if [[ -n "$TOKEN" ]]; then
  /opt/easycert-agent/easycert-agent enroll --token "$TOKEN"
fi

install -m 644 "$HERE/easycert-agent.service" /etc/systemd/system/easycert-agent.service
systemctl daemon-reload
systemctl enable --now easycert-agent
echo "EasyCert agent installed and started. Approve it in the portal (Servers)."
