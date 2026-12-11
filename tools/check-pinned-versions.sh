#!/usr/bin/env bash
# Compares the versions pinned with ARG in the Dockerfiles and the gitleaks version of the CI, which
# Dependabot does not track, with their upstream repositories, and prints a Markdown report of what is behind.
# Exit code: 0 when everything is current, 10 when something should be updated, other on errors.
# Usage: tools/check-pinned-versions.sh [repository root]
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
DOCKER="$ROOT/deploy/docker"
# A newer chisel-releases commit matters less (new slices, rarely fixes): report it once the pinned
# commit is this many days older than the branch head.
SLICES_MAX_AGE_DAYS="${SLICES_MAX_AGE_DAYS:-60}"

arg() { # arg <file> <name>: default value of an ARG
  sed -n "s/^ARG $2=\(.*\)$/\1/p" "$1" | head -n 1
}

latest_tag() { # latest stable vX.Y.Z tag of a repository
  git ls-remote --tags --refs "$1" | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1
}

commit_time() { # commit_time <repository> <commit>: committer time, seconds since the epoch
  local dir
  dir="$(mktemp -d)"
  git -C "$dir" init --quiet
  git -C "$dir" fetch --quiet --depth 1 "$1" "$2"
  git -C "$dir" log -1 --format=%ct FETCH_HEAD
  rm -rf "$dir"
}

report=()
add() { report+=("$1"); }

# The core and portal images must use the same pins.
for name in CHISEL_VERSION CHISEL_RELEASES_COMMIT; do
  if [ "$(arg "$DOCKER/Dockerfile.core" $name)" != "$(arg "$DOCKER/Dockerfile.web" $name)" ]; then
    add "- \`$name\` differs between \`Dockerfile.core\` and \`Dockerfile.web\`."
  fi
done

# acme-dns: the service exposed to the Internet.
url=https://github.com/joohoi/acme-dns
pinned="$(arg "$DOCKER/Dockerfile.acme-dns" ACME_DNS_VERSION)"
latest="$(latest_tag "$url")"
if [ -n "$latest" ] && [ "$latest" != "$pinned" ]; then
  add "- **acme-dns** \`$pinned\` → \`$latest\` ($url/releases/tag/$latest): update \`ACME_DNS_VERSION\` and \`ACME_DNS_COMMIT\` in \`deploy/docker/Dockerfile.acme-dns\`."
fi

# chisel: cuts the Ubuntu root filesystem of the core and portal images.
url=https://github.com/canonical/chisel
pinned="$(arg "$DOCKER/Dockerfile.core" CHISEL_VERSION)"
latest="$(latest_tag "$url")"
if [ -n "$latest" ] && [ "$latest" != "$pinned" ]; then
  add "- **chisel** \`$pinned\` → \`$latest\` ($url/releases/tag/$latest): update \`CHISEL_VERSION\` in \`deploy/docker/Dockerfile.core\` and \`Dockerfile.web\`."
fi

# gitleaks: secret scan of the CI, pinned with its checksums in .github/workflows/ci.yml.
url=https://github.com/gitleaks/gitleaks
pinned="v$(sed -n 's/^ *GITLEAKS_VERSION: *//p' "$ROOT/.github/workflows/ci.yml" | head -n 1)"
latest="$(latest_tag "$url")"
if [ -n "$latest" ] && [ "$latest" != "$pinned" ]; then
  add "- **gitleaks** \`$pinned\` → \`$latest\` ($url/releases/tag/$latest): update \`GITLEAKS_VERSION\` and the two \`GITLEAKS_SHA256_*\` (from the release's checksums file) in \`.github/workflows/ci.yml\`."
fi

# chisel-releases: slice definitions and Ubuntu archive keys, pinned by commit.
url=https://github.com/canonical/chisel-releases
branch=ubuntu-26.04
pinned="$(arg "$DOCKER/Dockerfile.core" CHISEL_RELEASES_COMMIT)"
head="$(git ls-remote "$url" "refs/heads/$branch" | cut -f1)"
if [ -z "$head" ]; then
  add "- **chisel-releases**: branch \`$branch\` not found. Has the base moved to a newer Ubuntu release?"
elif [ "$head" != "$pinned" ]; then
  age=$(( ( $(commit_time "$url" "$head") - $(commit_time "$url" "$pinned") ) / 86400 ))
  if [ "$age" -ge "$SLICES_MAX_AGE_DAYS" ]; then
    add "- **chisel-releases** (\`$branch\`) pinned commit is $age days behind the branch head: set \`CHISEL_RELEASES_COMMIT\` to \`$head\` in \`deploy/docker/Dockerfile.core\` and \`Dockerfile.web\`."
  fi
fi

if [ ${#report[@]} -eq 0 ]; then
  echo "All pinned versions are current."
  exit 0
fi
echo "These versions are pinned in the Dockerfiles, where Dependabot does not look:"
echo
printf '%s\n' "${report[@]}"
echo
echo "After updating, build the images (CI does it on the pull request) and check the image scan."
exit 10
