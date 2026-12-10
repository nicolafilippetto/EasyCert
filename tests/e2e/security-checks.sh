#!/usr/bin/env bash
# Checks the portal's protections from the outside, without signing in. Safe to run against a live
# installation: it only reads pages and sends requests that must be refused. It does spend up to
# 20 sign-in form submissions of this address for one minute (rate limit test).
# Usage: tests/e2e/security-checks.sh https://easycert.example.internal
set -uo pipefail

BASE="${1:?usage: $0 https://<portal-host>[:port]}"
BASE="${BASE%/}"
CURL=(curl -sk --noproxy '*' --max-time 20)
failures=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures + 1)); }
get() { "${CURL[@]}" "$@"; }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

echo "Transport"
host=${BASE#https://}; host=${host%%/*}; port=${host##*:}; [[ "$port" == "$host" ]] && port=443; host=${host%:*}
plain=$("${CURL[@]}" -o /dev/null -w '%{http_code}' "http://$host:$port/")
check "plain HTTP is not served" "[[ $plain == 000 || $plain == 400 ]]"
check "TLS 1.1 is refused" "! echo | openssl s_client -connect $host:$port -servername $host -tls1_1 >/dev/null 2>&1"
check "TLS 1.3 is accepted" "echo | openssl s_client -connect $host:$port -servername $host -tls1_3 2>/dev/null | grep -q 'TLSv1.3'"

echo "Headers"
headers=$("${CURL[@]}" -D - -o /dev/null "$BASE/Account/Login" | tr -d '\r' | tr 'A-Z' 'a-z')
for h in "strict-transport-security: max-age=" "content-security-policy: default-src 'self'" "x-frame-options: deny" \
         "x-content-type-options: nosniff" "referrer-policy: same-origin" "permissions-policy:"; do
  check "$h" "grep -qF \"$h\" <<<\"\$headers\" || { [[ \"$h\" == strict* && \"$host\" == localhost ]]; }"
done
check "no Server header" "! grep -q '^server:' <<<\"\$headers\""
check "one Content-Security-Policy header" "[[ \$(grep -c '^content-security-policy:' <<<\"\$headers\") == 1 ]]"
cookies=$(grep '^set-cookie:' <<<"$headers")
check "a cookie is set (antiforgery)" "[[ -n \"\$cookies\" ]]"
check "cookies are Secure, HttpOnly, SameSite=Strict" "! grep -v -e '; secure' <<<\"\$cookies\" | grep -q . && ! grep -v 'httponly' <<<\"\$cookies\" | grep -q . && ! grep -v 'samesite=strict' <<<\"\$cookies\" | grep -q ."

echo "Access"
for p in users settings agents certificates audit; do
  check "/$p needs sign-in" "[[ \$(get -o /dev/null -w '%{http_code}' $BASE/$p) == 302 ]]"
done
for p in appsettings.json EasyCert.Web.dll EasyCert.Web.deps.json portal.db data/portal.db keys/ data/keys/ .env \
         ../../etc/passwd %2e%2e/%2e%2e/etc/passwd run/secrets/master_key shared/core-api-token; do
  check "/$p is not served" "[[ \$(get --path-as-is -o /dev/null -w '%{http_code}' $BASE/$p) =~ ^(302|400|404)$ ]]"
done

echo "Forms"
check "POST without antiforgery token is refused" "[[ \$(get -o /dev/null -w '%{http_code}' -X POST $BASE/Account/PasskeyRequestOptions) == 400 ]]"
check "break-glass form without antiforgery token is refused" "[[ \$(get -o /dev/null -w '%{http_code}' -X POST -d 'Input.UserName=breakglass&Input.Password=x&_handler=breakglass' $BASE/Account/BreakGlass) == 400 ]]"
check "2 MB request body is refused" "[[ \$(head -c 2000000 /dev/zero | get -o /dev/null -w '%{http_code}' -X POST --data-binary @- $BASE/Account/PasskeyRequestOptions) =~ ^(400|413)$ ]]"
codes=""
for _ in $(seq 1 25); do codes+=$("${CURL[@]}" -o /dev/null -w '%{http_code} ' -X POST "$BASE/Account/PasskeyRequestOptions"); done
check "sign-in requests are rate limited (429)" "grep -q 429 <<<\"$codes\""
check "pages still load after the limit" "[[ \$(get -o /dev/null -w '%{http_code}' $BASE/Account/Login) == 200 ]]"

echo
if ((failures)); then echo "$failures check(s) failed"; exit 1; fi
echo "All checks passed"
