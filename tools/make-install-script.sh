#!/usr/bin/env bash
# Writes the Linux installation script of a release: deploy/install-agent.sh with the version and the
# checksums of the agents filled in.
#
#   tools/make-install-script.sh <version> <packages-folder> <output-file>
set -euo pipefail
version="${1:?version}"; packages="${2:?packages folder}"; out="${3:?output file}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*$ ]] || { echo "Invalid version $version" >&2; exit 1; }
template="$(dirname "$0")/../deploy/install-agent.sh"
sha() { sha256sum "$packages/easycert-agent-$1" | cut -d' ' -f1; }
x64="$(sha linux-x64)"; arm64="$(sha linux-arm64)"
sed -e "s/@VERSION@/$version/g" -e "s/@SHA_LINUX_X64@/$x64/" -e "s/@SHA_LINUX_ARM64@/$arm64/" "$template" >"$out"
if grep -nE '@[A-Z0-9_]+@' "$out"; then echo "Placeholders left in $out" >&2; exit 1; fi
sh -n "$out"
