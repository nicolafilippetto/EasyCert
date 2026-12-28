#!/bin/sh
# EasyCert agent @VERSION@: installation on Linux from the GitHub release.
#
#   curl -fsSL https://github.com/nicolafilippetto/EasyCert/releases/download/v@VERSION@/install-agent.sh \
#     | sudo sh -s -- --server https://easycert.example.internal:8443
#
# This script and the agent come from the release, not from your EasyCert server: the checksums below are
# written by the release workflow. It asks for the association code shown in the portal (or reads it from
# EASYCERT_CODE); the agent then checks that the server is the one of the code before sending anything.
set -eu

fail() { echo "EasyCert: $*" >&2; exit 1; }

# Everything is in a function called on the last line, so a truncated download runs nothing.
main() {
  SERVER=''
  while [ $# -gt 0 ]; do
    case "$1" in
      --server) [ $# -ge 2 ] || fail "--server needs the address of EasyCert"; SERVER="$2"; shift 2 ;;
      *) fail "unknown option $1 (usage: install-agent.sh --server <address>)" ;;
    esac
  done
  [ -n "$SERVER" ] || fail "usage: install-agent.sh --server <address of EasyCert>"

  # EASYCERT_AGENT_PREFIX (tests, packaging): install under that folder, without root and without a service.
  PREFIX="${EASYCERT_AGENT_PREFIX:-}"
  [ -n "$PREFIX" ] || [ "$(id -u)" -eq 0 ] || fail "run as root: ... | sudo sh -s -- --server $SERVER"
  command -v curl >/dev/null || fail "curl is required"
  command -v sha256sum >/dev/null || fail "sha256sum is required"
  case "$(uname -m)" in
    x86_64|amd64) RID=linux-x64; SHA='@SHA_LINUX_X64@' ;;
    aarch64|arm64) RID=linux-arm64; SHA='@SHA_LINUX_ARM64@' ;;
    *) fail "unsupported architecture $(uname -m)" ;;
  esac

  if [ -z "${EASYCERT_CODE:-}" ]; then
    # The standard input is this script: ask on the terminal.
    { printf 'Association code (portal: Servers, Add a server): ' >/dev/tty; } 2>/dev/null \
      || fail "no terminal to ask for the association code: set EASYCERT_CODE"
    IFS= read -r EASYCERT_CODE </dev/tty || fail "no association code"
  fi
  [ -n "$EASYCERT_CODE" ] || fail "no association code"
  # In the environment, not in the arguments, which every user of the machine can see.
  export EASYCERT_CODE

  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  echo "Downloading the EasyCert agent @VERSION@ ($RID) from the GitHub release"
  curl -fsSL --proto '=https' --proto-redir '=https' -o "$TMP/easycert-agent" \
    "https://github.com/nicolafilippetto/EasyCert/releases/download/v@VERSION@/easycert-agent-$RID"
  echo "$SHA  $TMP/easycert-agent" | sha256sum -c --quiet - || fail "the downloaded agent does not match its checksum"
  chmod 755 "$TMP/easycert-agent"
  if [ -n "$PREFIX" ]; then
    "$TMP/easycert-agent" install --server "$SERVER" --prefix "$PREFIX"
  else
    "$TMP/easycert-agent" install --server "$SERVER"
  fi
}

main "$@"
