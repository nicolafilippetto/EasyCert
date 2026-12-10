#!/usr/bin/env bash
# Builds the signed agent update folder that the core serves to agents.
#
#   tools/make-agent-update.sh <version> <packages-folder> <signing-key.pem> <output-folder>
#
# <packages-folder> holds the single-file agents named easycert-agent-<rid>[.exe]
# (for example easycert-agent-win-x64.exe, easycert-agent-linux-x64).
# The output folder (manifest.json + packages) goes into the core's AgentUpdatesDirectory;
# the release images already contain it.
set -euo pipefail
version="${1:?version}"; packages="${2:?packages folder}"; key="${3:?signing key}"; out="${4:?output folder}"
mkdir -p "$out"

entries=()
for f in "$packages"/easycert-agent-*; do
  [[ -f "$f" ]] || continue
  name="$(basename "$f")"
  rid="${name#easycert-agent-}"; rid="${rid%.exe}"
  cp "$f" "$out/$name"
  entries+=("$(jq -cn --arg runtime "$rid" --arg fileName "$name" \
      --arg sha256 "$(sha256sum "$f" | cut -d' ' -f1)" --argjson size "$(stat -c %s "$f")" \
      '{runtime: $runtime, fileName: $fileName, sha256: $sha256, size: $size}')")
done
[[ ${#entries[@]} -gt 0 ]] || { echo "No easycert-agent-* packages in $packages" >&2; exit 1; }

printf '%s\n' "${entries[@]}" | jq -cs --arg version "$version" --arg published "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '{version: $version, packages: ., published: $published}' | tr -d '\n' >"$out/manifest.unsigned.json"
openssl dgst -sha384 -sign "$key" -out "$out/manifest.sig" "$out/manifest.unsigned.json"
key_id="$(openssl pkey -in "$key" -pubout -outform DER | sha256sum | cut -c1-16)"
# The manifest is carried base64-encoded so that the signed bytes are exactly preserved.
jq -n --arg manifest "$(base64 -w0 "$out/manifest.unsigned.json")" --arg signature "$(base64 -w0 "$out/manifest.sig")" --arg keyId "$key_id" \
  '{manifest: $manifest, signature: $signature, keyId: $keyId}' >"$out/manifest.json"
# Self-check with the public key before publishing.
openssl pkey -in "$key" -pubout | openssl dgst -sha384 -verify /dev/stdin -signature "$out/manifest.sig" "$out/manifest.unsigned.json" >/dev/null
rm "$out/manifest.unsigned.json" "$out/manifest.sig"
echo "Signed update $version (key $key_id) with ${#entries[@]} package(s) in $out"
