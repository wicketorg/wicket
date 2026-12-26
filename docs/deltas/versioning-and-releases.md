---
status: active
---
# Versioning and releases

## Goal
Establish a SemVer versioning scheme, runtime version reporting, and an automated, verifiable release pipeline that publishes static binaries to GitHub Releases and multi-arch container images to GHCR (`ghcr.io/wicketorg/wicket`).

Out of scope: `site/` navigation or homepage release links (`site/` already ingests `docs/` automatically), Homebrew / `.deb` / `.rpm` OS packages, Docker Hub mirroring, Windows or Intel Mac (`darwin/amd64`) binaries, SBOMs, GPG or standalone Cosign bundles, and bumping private `web/package.json` or `site/package.json`.

## Users

### Jobs to be done
- Maintainer: cut repeatable, verified releases from `main` with clear upgrade notes and no long-lived signing keys.
- Self-hoster: install, verify, and upgrade Wicket from pre-built binaries or GHCR container images, and inspect the running server version without exposing it to unauthenticated scanners.
- Contributor / Developer: build locally from source with a clear `dev` version fallback and follow documented release steps.

### User stories
1. As a self-hoster, I want to run `wicket version` on a binary or container, so that I can confirm the exact version, commit, and build date.
2. As a self-hoster, I want to see the running server version in authenticated Settings (and not on `/healthz`), so that I know when to upgrade without exposing version info to unauthenticated callers.
3. As a self-hoster, I want to download a pre-built static binary from GitHub Releases or pull a multi-arch image from `ghcr.io/wicketorg/wicket`, and verify its checksum and build provenance, so that I can install and upgrade safely.
4. As a maintainer, I want pushing a `vX.Y.Z` tag from `main` to validate the tag and `CHANGELOG.md`, run full CI and security gates, and publish signed binaries and container images automatically, so that releases are repeatable and safe.
5. As a contributor, I want local builds to default cleanly to `dev` and release instructions to live in `CONTRIBUTING.md`, so that development and release procedures are predictable.

### Experience

CLI output:

```text
$ wicket version
wicket v0.1.0 (commit abc1234, built 2026-12-26T00:00:00Z)

$ ./bin/wicket version   # local untagged build
wicket dev (commit abc1234-dirty, built unknown)
```

Settings UI:
- Authenticated Settings displays a read-only server version row (for example, `Server version: v0.1.0`) from `GetProfile`.

Artifact verification:

```sh
sha256sum -c checksums.txt --ignore-missing
gh attestation verify wicket_v0.1.0_linux_amd64.tar.gz --repo wicketorg/wicket
gh attestation verify oci://ghcr.io/wicketorg/wicket:v0.1.0 --repo wicketorg/wicket
```

## Decisions

### Interfaces

Versioning scheme:
- SemVer tags `vMAJOR.MINOR.PATCH` starting at `v0.1.0`, with optional `-alpha.N` or `-rc.N` pre-release suffixes.
- During `0.x`: minor bumps may include features or breaking changes (documented in `CHANGELOG.md`); patch bumps are backward-compatible fixes.
- Strict SemVer applies from `v1.0.0`.

CLI subcommand (joins `serve`, `recover`, and `healthcheck`):

```text
Usage:
  wicket version
```

- Prints one line to stdout with version, commit, and build date.
- Error cases: rejects unexpected positional arguments or unknown flags with a non-zero exit code and usage error on stderr.

Protobuf (`proto/wicket/v1/client.proto`):

```protobuf
message GetProfileResponse {
  string display_name = 1;
  string public_url = 2;
  string key_id = 3;
  string server_version = 4;
}
```

- `/healthz` stays unchanged (HTTP 200 OK only, no version body or header).

Build metadata injection (`internal/version`, `Makefile`, and `Dockerfile`):

```go
package version

var (
	Version = "dev"
	Commit  = ""
	Date    = "unknown"
)

func Info() (version, commit, date string)
func String() string
```

```dockerfile
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
```

- When `Commit` is unset, `Info()` falls back to `runtime/debug.ReadBuildInfo()` (`vcs.revision` and `vcs.modified`), else `"unknown"`.
- `Makefile` `build` target accepts optional `VERSION`, `COMMIT`, and `BUILD_DATE` variables and only passes `-X` `-ldflags` to `github.com/wicketorg/wicket/internal/version` when the variable is non-empty (so local `make build` keeps `Commit == ""` and uses `debug.ReadBuildInfo()`). In `Dockerfile`, `.dockerignore` excludes `.git`, so `ARG COMMIT=unknown` is passed explicitly.

Release artifacts and changelog contract:

| Artifact | Location / Naming | Tags / Rules |
| --- | --- | --- |
| Linux amd64 archive | GitHub Release: `wicket_<version>_linux_amd64.tar.gz` | Static `CGO_ENABLED=0` binary + `checksums.txt` (SHA-256) |
| Linux arm64 archive | GitHub Release: `wicket_<version>_linux_arm64.tar.gz` | Static `CGO_ENABLED=0` binary + `checksums.txt` (SHA-256) |
| macOS arm64 archive | GitHub Release: `wicket_<version>_darwin_arm64.tar.gz` | Static `CGO_ENABLED=0` binary + `checksums.txt` (SHA-256) |
| Container image | `ghcr.io/wicketorg/wicket` (`linux/amd64`, `linux/arm64`) | Stable: `vX.Y.Z`, `vX.Y`, `latest`; pre-release: `vX.Y.Z-<pre>` only (never moves `vX.Y` or `latest`) |
| Release notes | `CHANGELOG.md` (Keep a Changelog format) | Exact-match heading `## [<tag>] - YYYY-MM-DD` (literal `<tag>`, including pre-releases) extracted verbatim up to the next `## [` heading or link reference (`^\[.*\]: `); workflow fails if missing or empty |

### Data model
Not relevant: versioning and release automation do not add or change persistent database tables or migrations.

### Data flow

```mermaid
flowchart TD
    Tag["Tag push v*"] --> Verify

    subgraph Gate["Read-only verify and build jobs"]
        Verify["verify: full checkout (fetch-depth: 0) + fetch origin/main<br/>Validate strict SemVer tag on origin/main, extract CHANGELOG.md section<br/>Upload release-notes artifact; run make gen diff, make lint, make test, make test-e2e, make audit-code"]
        BuildBin["build-binaries: build web/dist, cross-compile static Go binaries<br/>(GOTOOLCHAIN=local, CGO_ENABLED=0), pack .tar.gz + checksums.txt<br/>Upload release-binaries artifact"]
        BuildImg["build-image: export single-arch linux/amd64 and linux/arm64 OCI .tar files<br/>Trivy scan each .tar via trivy image --input (fail on HIGH/CRITICAL)<br/>Upload oci-images artifact"]
        Verify --> BuildBin
        Verify --> BuildImg
    end

    Verify -->|"any failure"| Abort["Abort workflow (nothing published)"]
    BuildBin -->|"any failure"| Abort
    BuildImg -->|"any failure"| Abort

    BuildBin --> PubRel
    BuildImg --> PubRel
    BuildBin --> PubImg
    BuildImg --> PubImg

    subgraph Publish["Publish jobs (no checkout, no npm or go build execution)"]
        PubRel["publish-release: download release-binaries + release-notes artifacts<br/>Attest archives via actions/attest-build-provenance<br/>Create GitHub Release (prerelease flag if tag has hyphen)"]
        PubImg["publish-image: download scanned single-arch OCI .tar artifacts<br/>Push arches + assemble multi-arch OCI index to ghcr.io/wicketorg/wicket via crane<br/>Attest multi-arch index digest via actions/attest-build-provenance (push-to-registry: true)"]
    end
```

- Both publish jobs depend on `verify`, `build-binaries`, and `build-image` succeeding, so a Trivy failure on either architecture (or any build/test failure) aborts before anything is published.

### Technology
- Pure-Go `internal/version` package populated via `-ldflags` (`Version`, `Commit`, `Date`) with `runtime/debug.ReadBuildInfo()` fallback (`dev` when untagged).
- Plain GitHub Actions workflow (`.github/workflows/release.yml`) using tool versions from `mise.toml` (including `crane` for OCI push and multi-arch index assembly), `GOTOOLCHAIN=local` on Go release builds, `docker/setup-buildx-action` (single-arch `type=oci,dest=...` exports in `build-image`), `actions/attest-build-provenance` (with `subject-name: ghcr.io/wicketorg/wicket`, multi-arch index `subject-digest`, and `push-to-registry: true` for container images), and `gh release create`. Pin all third-party actions by full commit SHA with a version comment, matching `docs/reference/ci.md`.
- Split `Makefile` `audit` into `audit-code` (`govulncheck`, `osv-scanner`, `gitleaks`, `trivy config`) and `audit-image` (`docker build` + `trivy image`), with `audit` calling both, so `verify` runs `make audit-code` without duplicating the `linux/amd64` Docker build that `build-image` already performs and scans.
- Pin all `Dockerfile` `FROM` base images by multi-arch OCI index / manifest list `@sha256:` digest (`node:26-alpine3.25@sha256:...`, `golang:1.27-alpine3.25@sha256:...`, `alpine:3.25@sha256:...`); Dependabot's existing `docker` ecosystem keeps digest-pinned base images updated.
- Rejected: GoReleaser, because a 3-target `CGO_ENABLED=0` Go build that embeds `web/dist` needs no extra release tool or config layer.
- Rejected: `release-please`, because it requires a PAT or GitHub App token and adds automated release PR churn.
- Rejected: Docker Hub, because it requires separate credentials and imposes unauthenticated pull rate limits.
- Rejected: GPG signing, because it requires storing and rotating long-lived private keys while OIDC build provenance attestations provide stronger verification without secrets.

### Security and privacy
- Top-level `permissions: {}` in `.github/workflows/release.yml` (deny-by-default), with minimal per-job scopes:

| Job | Permissions | Runs build code or repo checkout? |
| --- | --- | --- |
| `verify` | `contents: read` | Yes (`fetch-depth: 0`, fetches `origin/main`, runs `make audit-code`) |
| `build-binaries` | `contents: read` | Yes (`GOTOOLCHAIN=local`, `CGO_ENABLED=0`) |
| `build-image` | `contents: read` | Yes (exports and Trivy-scans both single-arch OCI `.tar` files) |
| `publish-release` | `contents: write`, `id-token: write`, `attestations: write` | No checkout, no build (downloads artifacts, attests, publishes) |
| `publish-image` | `packages: write`, `id-token: write`, `attestations: write` | No checkout, no build (downloads scanned `.tar` files, pushes via `crane`, attests) |

- Zero stored secrets: uses built-in `GITHUB_TOKEN` and GitHub OIDC. Set `persist-credentials: false` on every checkout in read-only jobs; publish jobs do not run `actions/checkout`.
- Strict tag and changelog validation in `verify`: tag must match `^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|rc)\.[0-9]+)?$`, `git merge-base --is-ancestor HEAD origin/main` must succeed, and the literal `## [<tag>] - YYYY-MM-DD` section in `CHANGELOG.md` must exist with a non-empty body.
- Pre-publish gates: `make audit-code` (`govulncheck`, `osv-scanner`, `gitleaks`, `trivy config`) and per-architecture Trivy image scans (`trivy image --input`, fail on HIGH or CRITICAL) run before either publish job starts.
- Keyless SLSA v1.0 provenance via GitHub Artifact Attestations (`actions/attest-build-provenance`, Sigstore Fulcio/Rekor) plus `checksums.txt` (SHA-256).
- Repository tag protection: configure a GitHub tag ruleset on `v*` restricting creation, update, and deletion to maintainers (Step 3).
- Fingerprinting protection: version is never exposed on unauthenticated `/healthz` or public HTTP headers. It is only available via local CLI, server startup logs, and the authenticated `GetProfile` RPC.

### Observability
- Server startup logs emit structured `slog` attributes for `version` and `commit` (both single-listener and ACME modes).
- Release workflow run status in GitHub Actions and `gh attestation verify` output provide the release health and verification signals.

### Performance
Not relevant: release builds run offline in CI, and embedding version metadata adds negligible overhead to binary size or runtime.

### Delivery
- Deploy order:
  1. Deliver runtime version metadata, digest-pinned `Dockerfile`, and build flags (step 1) and the release workflow plus release/CI docs (step 2) as one commit per step on the feature branch, and merge to `main`.
  2. Configure the `v*` tag protection ruleset, commit the `## [v0.1.0] - YYYY-MM-DD` section in `CHANGELOG.md` on `main` per `CONTRIBUTING.md`, push the `v0.1.0` tag, set `ghcr.io/wicketorg/wicket` package visibility to Public in GitHub Packages (one-time manual step), and verify binary archives, container pull, and attestations (step 3).
  3. Switch `docker-compose.yml` and `docs/how-to/deploy.md` to pull `ghcr.io/wicketorg/wicket` and download GitHub Release binaries (step 4, only after `v0.1.0` is live so `docker compose up` never breaks).
- Flag: Not relevant: release automation and version metadata have no runtime feature toggle.
- Rollback: Triggered by a failed release workflow, a failed `gh attestation verify`, or broken startup/healthcheck on the published binary or image. Never delete or re-point a published SemVer tag (that breaks checksums and attestations). Mark a broken GitHub Release with a warning or pre-release status and roll forward with a patch release (`vX.Y.(Z+1)`).
- Repo rules (`AGENTS.md`): "Strict linting", "Deterministic tests", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Documentation".

## Steps
- [x] 1. Add runtime version metadata, `wicket version` CLI, startup log, `GetProfile` field with Settings UI, digest-pinned `Dockerfile`, and build args (MR)
  - Done when: `wicket version` prints version, commit, and build date (`dev` locally via `debug.ReadBuildInfo()`) and rejects extra args/flags; `wicket serve` logs `version` and `commit` at startup; `/healthz` stays unchanged; authenticated `GetProfile` returns `server_version` and Settings UI displays it; `Makefile` passes `-X` flags only when `VERSION`/`COMMIT`/`BUILD_DATE` are non-empty and splits `audit` into `audit-code` + `audit-image`; `Dockerfile` accepts version/commit/date build args and pins all `FROM` images by multi-arch `@sha256:` index digest; `docs/reference/configuration.md` documents `wicket version` (stories 1, 2, 5).
  - Checks: `make gen && make lint && make test && make test-e2e && make build && make site-lint && make site-build && make audit`
- [ ] 2. Add release workflow, `CHANGELOG.md`, `CONTRIBUTING.md`, `AGENTS.md` pointer, and CI docs (MR)
  - Needs: 1
  - Done when: `.github/workflows/release.yml` uses top-level `permissions: {}` and split read-only build/verify jobs (`fetch-depth: 0`, fetches `origin/main`, validates strict SemVer tags on `origin/main`, extracts non-empty literal `## [<tag>] - YYYY-MM-DD` from `CHANGELOG.md`, runs CI and `make audit-code`, builds static binaries with `GOTOOLCHAIN=local`, exports and Trivy-scans single-arch `linux/amd64` and `linux/arm64` OCI `.tar` files) gating no-checkout publish jobs that publish `.tar.gz` archives + `checksums.txt` to GitHub Releases and push + assemble the multi-arch GHCR index via `crane` (pinned in `mise.toml`) with SLSA build provenance attestations (`push-to-registry: true` on the index digest); `CHANGELOG.md` is initialized with `## [Unreleased]`; `CONTRIBUTING.md` (release process), `AGENTS.md` (pointing to `CONTRIBUTING.md`), and `docs/reference/ci.md` are updated (stories 4, 5).
  - Checks: `make gen && make lint && make test && make site-lint && make site-build`
- [ ] 3. Protect `v*` tags, cut `v0.1.0`, make GHCR package public, and verify published artifacts (manual)
  - Needs: 1 deployed, 2 deployed
  - Done when: GitHub tag ruleset protects `v*` tags for maintainers only; a release-prep commit on `main` moves `[Unreleased]` to `## [v0.1.0] - YYYY-MM-DD` in `CHANGELOG.md` per `CONTRIBUTING.md`; the `v0.1.0` tag is pushed on `main` and the release workflow succeeds; `ghcr.io/wicketorg/wicket` is publicly pullable without auth; the downloaded binary runs `wicket version` showing `v0.1.0`; the container runs and passes healthcheck; `gh attestation verify` passes for both binary archive and GHCR image (stories 1, 3, 4).
- [ ] 4. Switch `docker-compose.yml` and deploy docs to published releases and delete this plan (MR)
  - Needs: 1, 2, 3
  - Done when: `docker-compose.yml` uses `ghcr.io/wicketorg/wicket:latest` (with at most a `# build: .` comment); `docs/how-to/deploy.md` documents installing, upgrading, and verifying via GitHub Releases binaries and GHCR images (story 3); useful decisions and references moved to code comments or the MR description; deferred work has issues; this file deleted.
  - Checks: `make gen && make lint && make test && make site-lint && make site-build`
