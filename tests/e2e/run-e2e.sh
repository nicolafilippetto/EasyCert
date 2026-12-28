#!/usr/bin/env bash
# End-to-end test: Pebble (test CA) + acme-dns + EasyCert core + EasyCert agent, all on localhost.
#
#   1. registers a CA account and a domain (acme-dns registration + CNAME delegation),
#   2. installs an agent with the one-line Linux command shown in the portal (downloaded from the core,
#      under a prefix instead of as root) and approves it,
#   3. issues a certificate with dns-01 through acme-dns, allows it to the server, chooses with
#      "easycert-agent setup" where it goes, and checks the agent installs it,
#   4. forces a renewal and checks the agent installs the new certificate,
#   5. uploads a certificate from another CA, replaces it (it waits for the server's installation
#      window until "Install now"), and exports it.
#
#   6. (PORTAL_UI=1, or auto when Playwright is installed) drives the portal in Chromium with a
#      virtual passkey: break-glass sign-in, invitation, passkey registration and sign-in.
#
# Needs: dotnet, jq, curl, and these binaries in $TOOLS (default /opt/tools):
#   pebble, pebble-challtestsrv, acme-dns, e2e-dnsproxy   (see .github/workflows/ci.yml)
# and PEBBLE_TEST_DIR pointing at Pebble's "test" folder (certificates).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOOLS="${TOOLS:-/opt/tools}"
PEBBLE_TEST_DIR="${PEBBLE_TEST_DIR:?set PEBBLE_TEST_DIR to the Pebble test folder}"
# Not under /tmp: the agent refuses to write below a folder any user can write to.
WORK="$(mktemp -d "${E2E_WORK_ROOT:-$HOME}/easycert-e2e-XXXXXX")"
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
trap 'echo "FAILED at line $LINENO: $BASH_COMMAND" >&2' ERR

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
CORE_DLL="$ROOT/src/EasyCert.Core/bin/$CONFIG/net11.0/EasyCert.Core.dll"
case "$(uname -m)" in x86_64) RID=linux-x64 ;; aarch64) RID=linux-arm64 ;; *) echo "unsupported architecture" >&2; exit 1 ;; esac
# The agent package the core hands out, as in the release images.
dotnet publish "$ROOT/src/EasyCert.Agent" -c "$CONFIG" -f net11.0 -r "$RID" -o "$WORK/agent-build" -v q -nologo >/dev/null
mkdir -p "$WORK/agent-updates"
cp "$WORK/agent-build/easycert-agent" "$WORK/agent-updates/easycert-agent-$RID"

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
EasyCert__AgentUpdatesDirectory="$WORK/agent-updates" \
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

step "Installing the agent with the one-line command"
ENROLL="$(api POST /enrollment-tokens -d '{"description":"e2e","validHours":1}')"
CODE="$(jq -r .associationCode <<<"$ENROLL")"; LINUX_COMMAND="$(jq -r .linuxCommand <<<"$ENROLL")"
echo "$LINUX_COMMAND"
api GET /agent-packages | jq -e --arg f "easycert-agent-$RID" 'map(.fileName) | index($f) != null' >/dev/null
[[ "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:18443/api/agent/v1/install/not-a-token)" == 404 ]]
# A code whose CA fingerprint is not this server's is refused before anything is sent.
BAD_CODE="${CODE%.*}.$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')"
if "$WORK/agent-build/easycert-agent" install --server localhost:18443 --code "$BAD_CODE" --prefix "$WORK/bad" >"$WORK/bad-install.log" 2>&1; then
  echo "installation with a wrong CA fingerprint succeeded" >&2; exit 1
fi
grep -q "not the EasyCert server" "$WORK/bad-install.log"
# What the portal shows, run without sudo under a prefix (EASYCERT_AGENT_PREFIX) instead of as root.
[[ "$LINUX_COMMAND" == *" | sudo sh" ]]
# The single-use code is not an argument of curl, which every user of the machine could see.
[[ "${LINUX_COMMAND#*| curl}" != *"/install/"* ]]
eval "${LINUX_COMMAND% | sudo sh}" | EASYCERT_AGENT_PREFIX="$WORK/agent" sh
# The code is single use.
if { eval "${LINUX_COMMAND% | sudo sh}" | EASYCERT_AGENT_PREFIX="$WORK/agent2" sh; } >/dev/null 2>&1; then echo "association code reused" >&2; exit 1; fi
AGENT="$WORK/agent/opt/easycert-agent/easycert-agent"
AGENT_CONFIG="$WORK/agent/etc/easycert-agent/agentsettings.json"
[[ "$(stat -c %a "$AGENT_CONFIG")" == 600 ]]
[[ "$(stat -c %a "$WORK/agent/var/lib/easycert-agent")" == 700 ]]
chmod 660 "$AGENT_CONFIG"
if "$AGENT" run --config "$AGENT_CONFIG" >/dev/null 2>&1; then echo "started with a group-writable configuration" >&2; exit 1; fi
chmod 600 "$AGENT_CONFIG"
start agent "$AGENT" run --config "$AGENT_CONFIG"
wait_for "agent heartbeat" "api GET /agents | jq -e '.[0].lastSeenAt != null'"
AGENT_ID="$(api GET /agents | jq -r '.[0].id')"
[[ "$(api GET /agents | jq -r '.[0].state')" == Pending ]]
api POST "/agents/$AGENT_ID/approve" >/dev/null

step "Requesting a certificate and allowing it to the server"
CERT_ID="$(api POST /certificates -d "{\"name\":\"app\",\"dnsNames\":[\"app.e2e.test\",\"*.app.e2e.test\"],\"caAccountId\":\"$CA_ID\"}" | jq -r .id)"
api POST /deployments -d "{\"agentId\":\"$AGENT_ID\",\"certificateId\":\"$CERT_ID\"}" >/dev/null
if api POST /deployments -d "{\"agentId\":\"$AGENT_ID\",\"certificateId\":\"$CERT_ID\"}" >/dev/null 2>&1; then echo "duplicate grant accepted" >&2; exit 1; fi
wait_for "issuance" "api GET /certificates/$CERT_ID | jq -e '.certificate.thumbprint != null'"
THUMB1="$(api GET "/certificates/$CERT_ID" | jq -r .certificate.thumbprint)"
# Allowed but not configured on the server yet: nothing is installed.
wait_for "grant known to the agent" "jq -e '.grants | length == 1' '$WORK/agent/var/lib/easycert-agent/state.json'"
[[ "$(api GET "/certificates/$CERT_ID" | jq -r '.deployments[0].configured')" == false ]]
"$AGENT" status --config "$AGENT_CONFIG" | grep -q "NOT configured"

step "Choosing on the server where the certificate goes (easycert-agent setup)"
WEB="$WORK/agent/out/web"
printf '%s\n' 1 a 1 "$WEB" all "" "" "/usr/bin/touch $WEB/reloaded-{thumbprint}" b q | "$AGENT" setup --config "$AGENT_CONFIG" >"$WORK/setup.log"
"$AGENT" check-config --config "$AGENT_CONFIG"
wait_for "installation" "api GET /certificates/$CERT_ID | jq -e '.deployments[0].upToDate == true'"
api GET "/certificates/$CERT_ID" | jq -e '.deployments[0].configured and (.deployments[0].targets[0] | startswith("Folder: "))' >/dev/null
for f in cert.pem chain.pem fullchain.pem privkey.pem certificate.pfx certificate.der "reloaded-$THUMB1"; do test -f "$WEB/$f"; done
openssl x509 -in "$WEB/cert.pem" -noout -ext subjectAltName | grep -q "DNS:\*.app.e2e.test"
openssl x509 -in "$WEB/cert.pem" -noout -text | grep -q "ASN1 OID: secp384r1"
[[ "$(stat -c %a "$WEB/privkey.pem")" == 600 ]]
openssl pkcs12 -in "$WEB/certificate.pfx" -passin "file:$WEB/certificate.pass" -nokeys -noout
"$AGENT" status --config "$AGENT_CONFIG" | grep -q "installed"
echo "Installed $THUMB1"

step "Forcing a renewal"
api POST "/certificates/$CERT_ID/renew" >/dev/null
wait_for "renewal" "api GET /certificates/$CERT_ID | jq -e '.certificate.thumbprint != \"$THUMB1\"'"
THUMB2="$(api GET "/certificates/$CERT_ID" | jq -r .certificate.thumbprint)"
wait_for "re-installation" "test -f '$WEB/reloaded-$THUMB2'"
wait_for "report" "api GET /certificates/$CERT_ID | jq -e '.deployments[0].upToDate == true'"

step "Uploading a certificate obtained elsewhere (CRT + KEY + chain)"
PKI="$WORK/pki"; mkdir -p "$PKI"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/ca.key" -out "$PKI/ca.crt" -subj "/CN=E2E Other CA" -days 30 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/int.key" -out "$PKI/int.csr" -subj "/CN=E2E Other Intermediate" 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' >"$PKI/int.ext"
openssl x509 -req -in "$PKI/int.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial -out "$PKI/int.crt" -days 30 -extfile "$PKI/int.ext" 2>/dev/null
leaf() { # leaf <file name> <dns name>
  openssl req -newkey rsa:2048 -nodes -keyout "$PKI/$1.key" -out "$PKI/$1.csr" -subj "/CN=$2" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid\n' "$2" >"$PKI/$1.ext"
  openssl x509 -req -in "$PKI/$1.csr" -CA "$PKI/int.crt" -CAkey "$PKI/int.key" -CAcreateserial -out "$PKI/$1.crt" -days 20 -extfile "$PKI/$1.ext" 2>/dev/null
}
thumbprint() { openssl x509 -in "$1" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :; }
b64() { base64 -w0 "$1"; }
code() { local method=$1 path=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' -X "$method" -H "Authorization: Bearer $TOKEN" -H "X-EasyCert-Actor: e2e" -H "Content-Type: application/json" "http://127.0.0.1:18080/api/admin$path" "$@"; }
leaf v1 other.e2e.test; leaf v2 other.e2e.test; leaf wrong different.e2e.test; leaf portal localhost
cat "$PKI/v1.crt" "$PKI/int.crt" >"$PKI/v1-with-chain.crt"
jq -n --arg c "$(b64 "$PKI/v1.crt")" --arg k "$(b64 "$PKI/v1.key")" --arg ch "$(b64 "$PKI/int.crt")" \
  '{certificate:$c, privateKey:$k, chain:$ch}' >"$PKI/v1.json"
PREVIEW="$(api POST /certificates/upload/preview --data @"$PKI/v1.json")"
jq -e '.dnsNames == ["other.e2e.test"] and .chainLength == 1 and (.warnings | length == 0) and .suggestedName == "other.e2e.test"' <<<"$PREVIEW" >/dev/null \
  || { echo "Unexpected preview ($(openssl version)): $PREVIEW" >&2; false; }
THUMB_A="$(thumbprint "$PKI/v1.crt")"
[[ "$(jq -r .thumbprint <<<"$PREVIEW")" == "$THUMB_A" ]]
# A key that is not the certificate's is refused.
jq --arg k "$(b64 "$PKI/v2.key")" '.privateKey = $k' "$PKI/v1.json" >"$PKI/mismatch.json"
[[ "$(code POST /certificates/upload --data @"$PKI/mismatch.json")" == 400 ]]
OTHER="$(jq '.name = "other"' "$PKI/v1.json" | api POST /certificates/upload --data @-)"
OTHER_ID="$(jq -r .id <<<"$OTHER")"
jq -e '.source == "Manual" and .caAccountId == null' <<<"$OTHER" >/dev/null
[[ "$(code POST /certificates/upload --data @<(jq '.name = "other"' "$PKI/v1.json"))" == 400 ]]   # name taken
[[ "$(code POST "/certificates/$OTHER_ID/renew")" == 400 ]]   # no ACME renewal for uploads
api POST /deployments -d "{\"agentId\":\"$AGENT_ID\",\"certificateId\":\"$OTHER_ID\"}" >/dev/null
OTHER_DEPLOYMENT="$(api GET "/certificates/$OTHER_ID" | jq -r '.deployments[0].id')"
WEB2="$WORK/agent/out/other"
wait_for "grant known to the agent" "jq -e '.grants | length == 2' '$WORK/agent/var/lib/easycert-agent/state.json'"
printf '%s\n' 2 a 1 "$WEB2" all "" "" "/usr/bin/touch $WEB2/reloaded-{thumbprint}" b q | "$AGENT" setup --config "$AGENT_CONFIG" >"$WORK/setup-other.log"
wait_for "installation of the uploaded certificate" "test -f '$WEB2/reloaded-$THUMB_A'"
openssl verify -CAfile "$PKI/ca.crt" -untrusted "$WEB2/chain.pem" "$WEB2/cert.pem" >/dev/null
wait_for "report" "api GET /certificates/$OTHER_ID | jq -e '.deployments[0].upToDate == true'"

step "Installation window: a replacement waits for it, Install now skips it"
CLOSED="daily $(date -d '+12 hours' +%H):00-$(date -d '+13 hours' +%H):00"
printf '%s\n' w "$CLOSED" q | "$AGENT" setup --config "$AGENT_CONFIG" >"$WORK/setup-window.log"
grep -q "Saved: new versions are installed $CLOSED" "$WORK/setup-window.log"
wait_for "window shown in the portal" "api GET /certificates/$OTHER_ID | jq -e --arg w '$CLOSED' '.deployments[0].installWindow == \$w'"
# Different names need a confirmation.
jq -n --arg c "$(b64 "$PKI/wrong.crt")" --arg k "$(b64 "$PKI/wrong.key")" '{certificate:$c, privateKey:$k}' >"$PKI/wrong.json"
[[ "$(code POST "/certificates/$OTHER_ID/replace" --data @"$PKI/wrong.json")" == 409 ]]
# The renewed certificate, this time as a PFX file.
openssl pkcs12 -export -inkey "$PKI/v2.key" -in "$PKI/v2.crt" -certfile "$PKI/int.crt" -passout pass:pfx-pass-123 -out "$PKI/v2.pfx" 2>/dev/null
THUMB_B="$(thumbprint "$PKI/v2.crt")"
jq -n --arg p "$(b64 "$PKI/v2.pfx")" '{pfx:$p, pfxPassword:"pfx-pass-123"}' | api POST "/certificates/$OTHER_ID/replace" --data @- \
  | jq -e --arg t "$THUMB_B" '.thumbprint == $t and .id != null' >/dev/null
[[ "$(api GET "/certificates/$OTHER_ID" | jq -r .certificate.id)" == "$OTHER_ID" ]]
wait_for "new version scheduled" "api GET /certificates/$OTHER_ID | jq -e '.deployments[0].scheduledAt != null'"
"$AGENT" status --config "$AGENT_CONFIG" | grep -q "waits for the installation window"
sleep 5
test ! -f "$WEB2/reloaded-$THUMB_B"
api POST "/deployments/$OTHER_DEPLOYMENT/install-now" >/dev/null
api GET "/certificates/$OTHER_ID" | jq -e '.deployments[0].installNowRequestedAt != null' >/dev/null
wait_for "installation on request" "test -f '$WEB2/reloaded-$THUMB_B'"
wait_for "report" "api GET /certificates/$OTHER_ID | jq -e '.deployments[0].upToDate == true and .deployments[0].installNowRequestedAt == null and .deployments[0].scheduledAt == null'"
printf '%s\n' w immediate q | "$AGENT" setup --config "$AGENT_CONFIG" >/dev/null

step "Exporting a certificate"
[[ "$(code POST "/certificates/$OTHER_ID/export" -d '{"format":"pfx","password":"short"}')" == 400 ]]
api POST "/certificates/$OTHER_ID/export" -d '{"format":"pfx","password":"export-pass-123"}' | jq -r .content | base64 -d >"$PKI/export.pfx"
openssl pkcs12 -in "$PKI/export.pfx" -passin pass:export-pass-123 -clcerts -nokeys 2>/dev/null | openssl x509 -noout -fingerprint -sha1 | tr -d : | grep -q "$THUMB_B"
api POST "/certificates/$OTHER_ID/export" -d '{"format":"pem"}' | jq -r .content | base64 -d >"$PKI/export.zip"
for f in other.crt other.chain.crt other.fullchain.crt other.key; do grep -aq "$f" "$PKI/export.zip"; done
api POST "/certificates/$OTHER_ID/export" -d '{"format":"certificate"}' | jq -e '.fileName | endswith(".crt")' >/dev/null
for action in certificate.uploaded certificate.replaced certificate.exported deployment.install-now; do
  api GET /audit | jq -e --arg a "$action" 'map(.action) | index($a) != null' >/dev/null || { echo "Missing audit entry $action" >&2; exit 1; }
done
export UPLOAD_CERT="$PKI/v1.crt" UPLOAD_KEY="$PKI/v1.key" UPLOAD_CHAIN="$PKI/int.crt"

step "Certificate authorities: edit, move the certificates to another account, delete"
api PUT "/ca-accounts/$CA_ID" -d '{"name":"Pebble main","email":"pki@e2e.test"}' | jq -e '.name == "Pebble main" and .email == "pki@e2e.test"' >/dev/null
[[ "$(code PUT "/ca-accounts/$CA_ID" -d '{"name":"Pebble main","email":"not-an-address"}')" == 400 ]]
CA2_ID="$(api POST /ca-accounts -d '{"name":"Pebble 2","directoryUrl":"https://127.0.0.1:14000/dir","agreeTermsOfService":true}' | jq -r .id)"
[[ "$(code PUT "/ca-accounts/$CA2_ID" -d '{"name":"Pebble main"}')" == 400 ]]   # name taken
[[ "$(code DELETE "/ca-accounts/$CA_ID")" == 400 ]]                              # still renews "app"
[[ "$(code DELETE "/ca-accounts/$CA_ID?moveTo=$CA2_ID")" == 204 ]]
api GET "/certificates/$CERT_ID" | jq -e --arg ca "$CA2_ID" '.certificate.caAccountId == $ca and .certificate.caAccountName == "Pebble 2"' >/dev/null
api POST "/certificates/$CERT_ID/renew" >/dev/null
wait_for "renewal with the other account" "api GET /certificates/$CERT_ID | jq -e '.certificate.thumbprint != \"$THUMB2\" and .certificate.lastError == null'"
THUMB3="$(api GET "/certificates/$CERT_ID" | jq -r .certificate.thumbprint)"
[[ "$(code PUT "/certificates/$OTHER_ID" -d "{\"caAccountId\":\"$CA2_ID\"}")" == 400 ]]   # uploads have no CA account
for action in ca-account.updated ca-account.deleted certificate.ca-changed; do
  api GET /audit | jq -e --arg a "$action" 'map(.action) | index($a) != null' >/dev/null || { echo "Missing audit entry $action" >&2; exit 1; }
done

# A certificate for the portal's own name (localhost in this test), for "Use for this portal".
PORTAL_CERT_ID="$(jq -n --arg c "$(b64 "$PKI/portal.crt")" --arg k "$(b64 "$PKI/portal.key")" --arg ch "$(b64 "$PKI/int.crt")" \
  '{name:"portal-local", certificate:$c, privateKey:$k, chain:$ch}' | api POST /certificates/upload --data @- | jq -r .id)"
export PORTAL_CERT_ID OTHER_ID PORTAL_THUMB="$(thumbprint "$PKI/portal.crt")"
export PORTAL_TRUST="$WORK/web/portal-selfsigned.crt,$PKI/int.crt,$PKI/ca.crt"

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
  for action in security.first-run-setup security.break-glass-login security.break-glass-password-changed security.portal-certificate-changed; do
    api GET /audit | jq -e --arg a "$action" 'map(.action) | index($a) != null' >/dev/null || { echo "Missing audit entry $action" >&2; exit 1; }
  done
  echo "Screenshots in $SHOTS"
fi

step "Disabling the agent cuts it off"
api POST "/agents/$AGENT_ID/disable" >/dev/null
api GET /dashboard | jq '{certificates, valid, agentsOnline, deploymentsOk}'
api GET /audit | jq -r '.[].action' | sort | uniq -c

echo; echo "E2E OK: issued $THUMB1, renewed to $THUMB2, then with another CA account to $THUMB3"
