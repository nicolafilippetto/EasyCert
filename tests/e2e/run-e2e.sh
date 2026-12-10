#!/usr/bin/env bash
# End-to-end test: Pebble (test CA) + acme-dns + EasyCert core + EasyCert agent, all on localhost.
#
#   1. registers a CA account and a domain (acme-dns registration + CNAME delegation),
#   2. enrolls an agent with a one-time token and approves it,
#   3. issues a certificate with dns-01 through acme-dns and has the agent install it,
#   4. forces a renewal and checks the agent installs the new certificate.
#
#   5. (PORTAL_UI=1, or auto when Playwright is installed) drives the portal in Chromium with a
#      virtual passkey: break-glass sign-in, invitation, passkey registration and sign-in.
#
# Needs: dotnet, jq, curl, and these binaries in $TOOLS (default /opt/tools):
#   pebble, pebble-challtestsrv, acme-dns, e2e-dnsproxy   (see .github/workflows/ci.yml)
# and PEBBLE_TEST_DIR pointing at Pebble's "test" folder (certificates).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOOLS="${TOOLS:-/opt/tools}"
PEBBLE_TEST_DIR="${PEBBLE_TEST_DIR:?set PEBBLE_TEST_DIR to the Pebble test folder}"
WORK="$(mktemp -d -t easycert-e2e-XXXXXX)"
CONFIG="${CONFIG:-Debug}"
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}" no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}"
PIDS=()

cleanup() {
  local code=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ $code -ne 0 ]]; then
    echo "---- logs ($WORK) ----"
    for f in "$WORK"/*.log; do echo "== $f"; tail -n 40 "$f"; done
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

step() { echo; echo "==> $*"; }
start() { local name=$1; shift; "$@" >"$WORK/$name.log" 2>&1 & PIDS+=($!); }
wait_for() {
  local what=$1 cmd=$2
  for _ in $(seq 1 120); do
    if eval "$cmd" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  echo "Timed out waiting for $what" >&2; return 1
}

step "Building"
dotnet build "$ROOT/src/EasyCert.Core" -c "$CONFIG" -v q -nologo >/dev/null
dotnet build "$ROOT/src/EasyCert.Agent" -c "$CONFIG" -v q -nologo >/dev/null
CORE_DLL="$ROOT/src/EasyCert.Core/bin/$CONFIG/net11.0/EasyCert.Core.dll"
AGENT_DLL="$ROOT/src/EasyCert.Agent/bin/$CONFIG/net11.0/easycert-agent.dll"

step "Starting DNS (challtestsrv, acme-dns, proxy) and Pebble"
start challtestsrv "$TOOLS/pebble-challtestsrv" -dnsserver 127.0.0.1:18053 -management 127.0.0.1:18055 -http01 "" -https01 "" -tlsalpn01 "" -doh ""
mkdir -p "$WORK/acme-dns"
cat >"$WORK/acme-dns/config.cfg" <<CFG
[general]
listen = "127.0.0.1:18054"
protocol = "both4"
domain = "auth.e2e.test"
nsname = "auth.e2e.test"
nsadmin = "admin.e2e.test"
records = [ "auth.e2e.test. A 127.0.0.1", "auth.e2e.test. NS auth.e2e.test." ]
debug = false
[database]
engine = "sqlite"
connection = "$WORK/acme-dns/acme-dns.db"
[api]
ip = "127.0.0.1"
disable_registration = false
port = "18081"
tls = "none"
corsorigins = [ "*" ]
use_header = false
header_name = "X-Forwarded-For"
[logconfig]
loglevel = "info"
logtype = "stdout"
logformat = "text"
CFG
start acme-dns "$TOOLS/acme-dns" -c "$WORK/acme-dns/config.cfg"
start dnsproxy "$TOOLS/e2e-dnsproxy" -listen 127.0.0.1:18052 -zone auth.e2e.test -acme-dns 127.0.0.1:18054 -fallback 127.0.0.1:18053
cat >"$WORK/pebble.json" <<CFG
{"pebble":{"listenAddress":"127.0.0.1:14000","managementListenAddress":"127.0.0.1:15000",
"certificate":"$PEBBLE_TEST_DIR/certs/localhost/cert.pem","privateKey":"$PEBBLE_TEST_DIR/certs/localhost/key.pem",
"httpPort":5002,"tlsPort":5001,"ocspResponderURL":"","externalAccountBindingRequired":false,
"retryAfter":{"authz":1,"order":1}}}
CFG
PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 start pebble "$TOOLS/pebble" -config "$WORK/pebble.json" -dnsserver 127.0.0.1:18052
wait_for "Pebble" "curl -sf --cacert '$PEBBLE_TEST_DIR/certs/pebble.minica.pem' https://127.0.0.1:14000/dir"
wait_for "acme-dns" "curl -s -o /dev/null http://127.0.0.1:18081/health"

step "Starting EasyCert core"
mkdir -p "$WORK/core"
head -c 48 /dev/urandom | base64 | tr -d '\n' >"$WORK/master_key"
EasyCert__DataDirectory="$WORK/core/data" \
EasyCert__MasterKeyFile="$WORK/master_key" \
EasyCert__ApiTokenFile="$WORK/core/api-token" \
EasyCert__AdminPort=18080 \
EasyCert__AgentEndpoint__Port=18443 \
EasyCert__AgentEndpoint__PublicUrl=https://localhost:18443 \
EasyCert__AgentEndpoint__PollSeconds=2 \
EasyCert__AcmeDns__ApiUrl=http://127.0.0.1:18081/ \
EasyCert__AcmeDns__Zone=auth.e2e.test \
EasyCert__AcmeDns__CheckNameServers__0=127.0.0.1:18052 \
EasyCert__AcmeDns__PropagationSeconds=0 \
EasyCert__Renewal__CheckIntervalMinutes=1 \
EasyCert__AcmeExtraTrustedRootsFile="$PEBBLE_TEST_DIR/certs/pebble.minica.pem" \
start core dotnet "$CORE_DLL"
wait_for "core" "curl -sf http://127.0.0.1:18080/healthz"
# The data protection key ring is encrypted with the master key.
ls "$WORK"/core/data/keys/key-*.xml >/dev/null
if grep -L "<encryptedSecret" "$WORK"/core/data/keys/key-*.xml | grep -q .; then echo "Unencrypted data protection key" >&2; exit 1; fi
TOKEN="$(cat "$WORK/core/api-token")"
api() { local method=$1 path=$2; shift 2; curl -sf -X "$method" -H "Authorization: Bearer $TOKEN" -H "X-EasyCert-Actor: e2e" -H "Content-Type: application/json" "http://127.0.0.1:18080/api/admin$path" "$@"; }

step "Admin API rejects missing token and is not served on the agent port"
[[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/admin/meta)" == 401 ]]
[[ "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" https://127.0.0.1:18443/api/admin/meta)" == 404 ]]

step "Creating CA account (Pebble)"
CA_ID="$(api POST /ca-accounts -d '{"name":"Pebble","directoryUrl":"https://127.0.0.1:14000/dir","email":"admin@e2e.test","agreeTermsOfService":true}' | jq -r .id)"
echo "CA account $CA_ID"

step "Registering domain and delegating _acme-challenge"
DOMAIN="$(api POST /domains -d '{"name":"app.e2e.test"}')"
DOMAIN_ID="$(jq -r .id <<<"$DOMAIN")"; TARGET="$(jq -r .cnameTarget <<<"$DOMAIN")"
echo "CNAME _acme-challenge.app.e2e.test -> $TARGET"
curl -sf -X POST http://127.0.0.1:18055/set-cname -d "{\"host\":\"_acme-challenge.app.e2e.test.\",\"target\":\"$TARGET.\"}"
[[ "$(api POST "/domains/$DOMAIN_ID/check" | jq -r .delegationStatus)" == Ok ]]

step "Enrolling agent"
ENROLL="$(api POST /enrollment-tokens -d '{"description":"e2e","validHours":1}')"
SECRET="$(jq -r .secret <<<"$ENROLL")"; FINGERPRINT="$(jq -r .caFingerprint <<<"$ENROLL")"
mkdir -p "$WORK/agent/out"
cat >"$WORK/agent/agentsettings.json" <<CFG
{
  "Agent": {
    "ServerUrl": "https://localhost:18443",
    "CaFingerprint": "$FINGERPRINT",
    "StateDirectory": "$WORK/agent/state",
    "AllowedPaths": [ "$WORK/agent/out" ],
    "Actions": {
      "web": { "Type": "Folder", "Directory": "$WORK/agent/out/web", "Format": "All", "PasswordFile": "$WORK/agent/out/web/pfx.pass",
               "AllowedNames": [ "app.e2e.test", "*.app.e2e.test" ],
               "PostCommand": { "Program": "/usr/bin/touch", "Arguments": [ "$WORK/agent/out/web/reloaded-{thumbprint}" ] } }
    }
  }
}
CFG
dotnet "$AGENT_DLL" check-config --config "$WORK/agent/agentsettings.json"
# A wrong fingerprint must be refused before anything is sent.
sed "s/$FINGERPRINT/sha256:$(printf '0%.0s' {1..64})/" "$WORK/agent/agentsettings.json" >"$WORK/agent/bad.json"
if dotnet "$AGENT_DLL" enroll --token "$SECRET" --config "$WORK/agent/bad.json" >"$WORK/bad-enroll.log" 2>&1; then echo "enrollment with a wrong CA fingerprint succeeded" >&2; exit 1; fi
dotnet "$AGENT_DLL" enroll --token "$SECRET" --config "$WORK/agent/agentsettings.json"
# The token is single use.
if dotnet "$AGENT_DLL" enroll --token "$SECRET" --config "$WORK/agent/bad.json" >/dev/null 2>&1; then exit 1; fi
start agent dotnet "$AGENT_DLL" run --config "$WORK/agent/agentsettings.json"
wait_for "agent heartbeat" "api GET /agents | jq -e '.[0].actions | length == 1'"
AGENT_ID="$(api GET /agents | jq -r '.[0].id')"
[[ "$(api GET /agents | jq -r '.[0].state')" == Pending ]]
api POST "/agents/$AGENT_ID/approve" >/dev/null

step "Requesting certificate and deployment"
CERT_ID="$(api POST /certificates -d "{\"name\":\"app\",\"dnsNames\":[\"app.e2e.test\",\"*.app.e2e.test\"],\"caAccountId\":\"$CA_ID\"}" | jq -r .id)"
api POST /deployments -d "{\"agentId\":\"$AGENT_ID\",\"certificateId\":\"$CERT_ID\",\"action\":\"web\"}" >/dev/null
wait_for "issuance" "api GET /certificates/$CERT_ID | jq -e '.certificate.thumbprint != null'"
THUMB1="$(api GET "/certificates/$CERT_ID" | jq -r .certificate.thumbprint)"
wait_for "installation" "api GET /certificates/$CERT_ID | jq -e '.deployments[0].upToDate == true'"
for f in cert.pem chain.pem fullchain.pem privkey.pem certificate.pfx certificate.der "reloaded-$THUMB1"; do test -f "$WORK/agent/out/web/$f"; done
openssl x509 -in "$WORK/agent/out/web/cert.pem" -noout -ext subjectAltName | grep -q "DNS:\*.app.e2e.test"
openssl x509 -in "$WORK/agent/out/web/cert.pem" -noout -text | grep -q "ASN1 OID: secp384r1"
[[ "$(stat -c %a "$WORK/agent/out/web/privkey.pem")" == 600 ]]
openssl pkcs12 -in "$WORK/agent/out/web/certificate.pfx" -passin "file:$WORK/agent/out/web/pfx.pass" -nokeys -noout
echo "Installed $THUMB1"

step "Forcing a renewal"
api POST "/certificates/$CERT_ID/renew" >/dev/null
wait_for "renewal" "api GET /certificates/$CERT_ID | jq -e '.certificate.thumbprint != \"$THUMB1\"'"
THUMB2="$(api GET "/certificates/$CERT_ID" | jq -r .certificate.thumbprint)"
wait_for "re-installation" "test -f '$WORK/agent/out/web/reloaded-$THUMB2'"
wait_for "report" "api GET /certificates/$CERT_ID | jq -e '.deployments[0].upToDate == true'"

PORTAL_UI="${PORTAL_UI:-auto}"
if [[ "$PORTAL_UI" == auto ]]; then
  if (cd "$ROOT/tests/e2e" && node -e "require('playwright')") >/dev/null 2>&1; then PORTAL_UI=1; else PORTAL_UI=0; echo "(Playwright not installed: portal UI test skipped)"; fi
fi
if [[ "$PORTAL_UI" == 1 ]]; then
  step "Portal: first-run setup, passkey sign-in (virtual authenticator), break-glass"
  dotnet publish "$ROOT/src/EasyCert.Web" -c "$CONFIG" -o "$WORK/web-bin" -v q -nologo >/dev/null
  # Started from its folder so the published static assets are found.
  start web env -C "$WORK/web-bin" \
    EasyCert__DataDirectory="$WORK/web" \
    EasyCert__MasterKeyFile="$WORK/master_key" \
    EasyCert__CoreUrl=http://127.0.0.1:18080/ \
    EasyCert__CoreApiTokenFile="$WORK/core/api-token" \
    EasyCert__HttpsPort=18444 \
    EasyCert__PublicHostname=localhost \
    dotnet EasyCert.Web.dll
  wait_for "portal" "curl -skf https://localhost:18444/healthz"
  SHOTS="${SCREENSHOTS:-$WORK/screenshots}"
  (cd "$ROOT/tests/e2e" && EXPECT_CERTIFICATE=1 node portal-ui.cjs https://localhost:18444/ "$WORK/web.log" "$SHOTS")
  for action in security.first-run-setup security.break-glass-login security.break-glass-password-changed; do
    api GET /audit | jq -e --arg a "$action" 'map(.action) | index($a) != null' >/dev/null || { echo "Missing audit entry $action" >&2; exit 1; }
  done
  echo "Screenshots in $SHOTS"
fi

step "Disabling the agent cuts it off"
api POST "/agents/$AGENT_ID/disable" >/dev/null
api GET /dashboard | jq '{certificates, valid, agentsOnline, deploymentsOk}'
api GET /audit | jq -r '.[].action' | sort | uniq -c

echo; echo "E2E OK: issued $THUMB1, renewed to $THUMB2"
