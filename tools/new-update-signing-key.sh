#!/usr/bin/env bash
# Creates the key pair that signs agent self-updates (ECDSA P-384).
#
#   tools/new-update-signing-key.sh <output-folder>
#
# Then:
#   1. store <output-folder>/update-signing-key.pem as the secret AGENT_UPDATE_SIGNING_KEY of the "release"
#      environment (Settings > Environments > release, with a required reviewer), and delete the file;
#   2. append <output-folder>/update-signing-key.pub.pem to src/EasyCert.Agent/update-signing-keys.pem
#      and commit it. Agents built from then on accept updates signed with this key.
# To rotate, add the new public key next to the old one, release, then remove the old one later.
set -euo pipefail
out="${1:?usage: $0 <output-folder>}"
mkdir -p "$out"
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$out/update-signing-key.pem"
openssl pkey -in "$out/update-signing-key.pem" -pubout -out "$out/update-signing-key.pub.pem"
chmod 644 "$out/update-signing-key.pub.pem"
echo "Private key: $out/update-signing-key.pem  (secret AGENT_UPDATE_SIGNING_KEY, never commit)"
echo "Public key:  $out/update-signing-key.pub.pem (append to src/EasyCert.Agent/update-signing-keys.pem)"
