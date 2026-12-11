# Development

## Layout

| Path | |
|---|---|
| `src/EasyCert.Crypto` | Key algorithms (pluggable), CSR, PEM/PKCS#12 conversions |
| `src/EasyCert.Acme` | RFC 8555 ACME client, EAB, acme-dns client, CNAME delegation checker |
| `src/EasyCert.Contracts` | DTOs shared by core, portal and agent |
| `src/EasyCert.Hosting` | Shared by core and portal: Data Protection with the master key |
| `src/EasyCert.Core` | Core service (minimal APIs, EF Core + SQLite, workers) |
| `src/EasyCert.Web` | Portal (Blazor, ASP.NET Core Identity with passkeys) |
| `src/EasyCert.Agent` | Agent (worker service, installers, `install`/`setup` commands; `Gui/` = Windows windows, built for `net11.0-windows` only) |
| `tests/EasyCert.Tests` | Unit and Pebble integration tests (xUnit v3) |
| `tests/e2e` | End-to-end script, DNS helper, Playwright portal test |
| `deploy/` | Dockerfiles, compose file and setup script |
| `tools/` | Release helpers (update signing), logo rendering |
| `assets/logo/` | The logo (SVG), source of the favicon and of the Windows icons |

## Build and test

Requirements: the .NET SDK from `global.json`. Optional: Go (Pebble, acme-dns), Node.js (portal test), Docker.

```bash
dotnet build EasyCert.slnx
dotnet test --project tests/EasyCert.Tests
```

The Pebble integration tests run when the Pebble binaries are found (`PEBBLE_BIN_DIR`, `/opt/tools` or `PATH`)
and are skipped otherwise; CI sets `EASYCERT_REQUIRE_PEBBLE=1` so they cannot be skipped there:

```bash
go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3
go install github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.10.3
export PEBBLE_TEST_DIR=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3/test
```

### End-to-end

`tests/e2e/run-e2e.sh` starts Pebble, challtestsrv, acme-dns, a small DNS proxy, the core, an agent and the
portal on localhost and checks the whole flow: CA account, domain delegation, the one-line Linux installation
(agent downloaded from the core, code refused with a wrong fingerprint and when reused), approval, wildcard
issuance with dns-01, a grant, `easycert-agent setup`, installation in all formats, post command, forced
renewal and reinstallation, disabling an agent, and in Chromium with a virtual WebAuthn
authenticator: first-run setup with the code from the log, passkey registration and sign-in, break-glass sign-in
and a new break-glass password. See the header of the script for the tools it needs (the CI job installs them).

`tests/e2e/security-checks.sh <portal-url>` checks a running portal from the outside: TLS, security headers,
cookie flags, private files, antiforgery, body size and rate limit.

```bash
(cd tests/e2e && npm ci && npx playwright install chromium)
TOOLS=/path/to/tools PEBBLE_TEST_DIR=... bash tests/e2e/run-e2e.sh
```

### Logo

`assets/logo/easycert.svg` is the master. After changing it, regenerate the favicons
(`src/EasyCert.Web/wwwroot`) and the agent's icon and images (`src/EasyCert.Agent/Gui`) with Playwright's
Chromium (installed by `npm ci` in `tests/e2e`):

```bash
cd tests/e2e && npm ci && node ../../tools/render-logo.cjs
```

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and pull request:

- build (warnings are errors, .NET analyzers), unit + Pebble tests, vulnerable NuGet packages,
  end-to-end test with screenshots of the portal as an artifact;
- Windows build and tests, single-file agent publish, and a smoke test that renders every agent window to a
  PNG (artifact `agent-windows-screenshots`). This job runs only on pushes to `main` and when the workflow is
  started by hand (*Actions → CI → Run workflow*), not on pull requests: Windows minutes count double;
- the three container images: build, start and health check, Trivy scan;
- gitleaks over the whole history and Trivy over the repository (dependencies, secrets, Dockerfiles);
- dependency review on pull requests (public repository).

`codeql.yml` runs CodeQL (C#, JavaScript, workflows) on public repositories.

### Runners

While the repository is private, the Linux jobs of `ci.yml`, `release.yml` and `pinned-versions.yml` run on a
self-hosted runner with the labels `self-hosted` and `linux`, to save Actions minutes; once the repository is
public they go back to `ubuntu-latest`, where minutes are free and pull requests from forks cannot reach your
own machine. The Windows job always runs on `windows-latest`, and only on `main`.

The self-hosted runner (Linux, for example Ubuntu 24.04) needs:

- Docker, with the runner's user in the `docker` group. The release job registers QEMU in the host's
  binfmt to build the arm64 images.
- `git`, `curl`, `jq`, `openssl`, `tar` and the GitHub CLI `gh` (release and *Pinned versions* jobs).
- The Chromium libraries for the portal test, installed once with `sudo npx playwright install-deps chromium`,
  unless the runner's user can run `sudo` without a password.

.NET, Go, Node.js, Playwright's Chromium, Trivy and cosign are downloaded by the jobs and kept in the runner's
tool cache. Containers and images made by the CI are removed at the end of each job. One runner is enough
(jobs then queue); the end-to-end test listens on fixed ports of 127.0.0.1 (14000, 15000 and 18052 to 18444),
so two runners on the same host must not run it at the same time. They do not clash with an EasyCert
installation on the same host.

## Keeping dependencies current

| What | How you hear about it |
|---|---|
| NuGet packages, .NET SDK (`global.json`), GitHub Actions, Go and npm test tools | Dependabot pull request (`.github/dependabot.yml`), weekly or monthly |
| Base images (.NET, Go, distroless), pinned by digest | Dependabot pull request, daily: a rebuilt image is an update too |
| Known vulnerabilities in any dependency | Dependabot alert, and a security-update pull request |
| acme-dns and chisel versions (`ARG` in the Dockerfiles), gitleaks version of the CI | Issue opened by `.github/workflows/pinned-versions.yml`, weekly |
| acme-dns's Go modules, Ubuntu packages of the images | Upgraded at every image build; CI runs weekly and fails on a fixable vulnerability |

The SDK in `global.json` also decides the .NET runtime bundled in the self-contained agent, so its
Dependabot pull requests are how the agent gets runtime security fixes: merge them, then tag a release.

To receive all of this, in the repository settings enable **Dependency graph**, **Dependabot alerts** and
**Dependabot security updates** (Settings → Code security), and *watch* the repository (at least
*Issues*, *Pull requests* and *Security alerts*). GitHub notifies about failed scheduled workflows the user
who last changed their schedule.

### Container base images

The core and portal images do not run on Microsoft's `aspnet` image directly. They take the .NET
runtime from it, but cut the Ubuntu 26.04 root filesystem themselves with
[chisel](https://github.com/canonical/chisel), using the same slices: no shell, no package manager.
The packages come from the Ubuntu archive at build time, so an Ubuntu security fix reaches the next
build the day it is published, without waiting for the base image to be rebuilt. Rebuild (or tag a
release) to pick them up. `CHISEL_VERSION` and `CHISEL_RELEASES_COMMIT` (slice definitions and the
archive signing keys) are pinned in the Dockerfiles; the weekly *Pinned versions* workflow says when to
update them.

acme-dns is a static Go binary on distroless `static`: no libc, no shell.

## Releases

Push a tag `vX.Y.Z`. `.github/workflows/release.yml` then:

1. runs the tests, publishes the agent for `win-x64`, `win-arm64` (with the Windows windows), `linux-x64`,
   `linux-arm64`;
2. puts the packages in the core image (portal downloads, one-line Linux installation) and signs the agent
   update manifest with `AGENT_UPDATE_SIGNING_KEY` (`tools/make-agent-update.sh`);
3. builds the images for amd64 and arm64 with SBOM and provenance, pushes them to
   `ghcr.io/nicolafilippetto/easycert-{core,web,acme-dns}` (the core image contains the signed agent update), scans and
   signs them;
4. creates the GitHub release with the agents, manifest and `SHA256SUMS`.

### One-time repository setup

1. **Update signing key**: `tools/new-update-signing-key.sh /some/private/folder`, store the private key as the
   Actions secret `AGENT_UPDATE_SIGNING_KEY`, append the public key to `src/EasyCert.Agent/update-signing-keys.pem`,
   commit, and delete the private key file. Without it, releases work but agents do not self-update.
2. **Image signing** while the repository is private (keyless signing would publish the repository identity in
   the public Sigstore log): `cosign generate-key-pair` and store `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` as
   secrets; publish `cosign.pub` with the release notes. Public repositories sign keyless automatically.
3. **Settings → Code security**: enable Dependabot alerts and security updates, secret scanning and push
   protection, private vulnerability reporting; CodeQL and dependency review work once the repository is
   public (or with GitHub Code Security).
4. Protect `main`: require the CI checks and pull request reviews.

Verify a released image:

```bash
cosign verify ghcr.io/nicolafilippetto/easycert-core:<version> \
  --certificate-identity-regexp 'https://github.com/nicolafilippetto/EasyCert/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/nicolafilippetto/easycert-core:<version> --owner nicolafilippetto
```

Releases made while the repository was private are signed with the project key instead of keyless: verify them
with `cosign verify --key cosign.pub ghcr.io/nicolafilippetto/easycert-core:<version>`.

The images of a fork are named after the fork's owner: set `EASYCERT_IMAGE_PREFIX=ghcr.io/<owner>/easycert`
in `.env`.
