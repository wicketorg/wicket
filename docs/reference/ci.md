---
title: Continuous integration
description: GitHub Actions triggers, CI jobs, site deployment, security settings, and Dependabot configuration.
order: 3
---

GitHub Actions runs CI from `.github/workflows/ci.yml`, deploys the website from `.github/workflows/deploy-site.yml`, and publishes releases from `.github/workflows/release.yml`. Dependabot is configured in `.github/dependabot.yml`.

## Triggers

| Event | Jobs |
| --- | --- |
| Push to `main` | `check`, `audit`, `proverif` |
| Pull request | `check`, `audit`, `proverif` |
| Daily at 06:00 UTC | `audit` |
| Manual (`workflow_dispatch`) | `check`, `audit`, `proverif` |

A new run cancels an older run for the same branch or pull request. Scheduled runs are not cancelled.

## Jobs

`check` and `audit` run on `ubuntu-latest`, stop after 20 minutes, and get Go, Node.js, and trivy versions from `mise.toml`. `proverif` runs on `ubuntu-latest` and stops after 20 minutes.

| Job | Steps | Run locally |
| --- | --- | --- |
| `check` | Install Rust WASM toolchain (`wasm32-unknown-unknown` and `wasm-pack` via `scripts/install-wasm-tools.sh`), install web and site dependencies, check generated code is up to date, build WASM, lint, test, E2E test (`-race -timeout 5m`), build, site lint, site build | `cd web && npm ci && cd ../site && npm ci && cd ..`, then `make gen && git status`, `make wasm`, `make lint`, `make test`, `make test-e2e`, `make build`, `make site-lint`, `make site-build` |
| `audit` | govulncheck, osv-scanner (`web/package-lock.json`, `site/package-lock.json`, and `crypto-core/Cargo.lock`), gitleaks (full history), trivy config, docker build, trivy image | `make audit` |
| `proverif` | Install ProVerif 2.05 via `opam` (OCaml `4.14.2`, caching `~/.opam`), verify committed `hax` extraction artifacts (`formal/proverif/generated/*.pvl` and vendored `formal/proverif/hax_prooflibs/*.pvl` from `pereq-dev/hax` commit `9eb0656b8b`), and run `make proverif` (`formal/proverif/check.sh`), diffing full `RESULT` output against `formal/proverif/expected_results.txt` (77 checks across 5 unified models) | `make proverif` (or `make hax` after editing `crypto-core/crates/proto/`) |

Note: While this repository includes automated ProVerif symbolic models, they have not yet been extensively human-reviewed.

The generated-code check fails if `make gen` changes or adds any file.

## Website deployment

`.github/workflows/deploy-site.yml` builds `site/dist` and deploys it to the `wicket-chat` Cloudflare Worker with Static Assets (configured in `site/wrangler.json`).

| Item | Value |
| --- | --- |
| Triggers | Push to `main` matching `site/**`, `docs/**` (excluding `docs/deltas/**`), `Makefile`, `mise.toml`, or `.github/workflows/deploy-site.yml`; manual (`workflow_dispatch`, deploys only from `main`) |
| Concurrency | `group: deploy-site`, `cancel-in-progress: false` (active deploys are not cancelled) |
| Runner and timeout | `ubuntu-latest`; `build` 15 minutes, `deploy` 10 minutes |
| `build` job | Checkout, install Node.js from `mise.toml`, restore `~/.npm` cache, `npm ci` in `site/`, `make site-lint`, `make site-build`, upload `site/dist` artifact (no secrets) |
| `deploy` job | Sparse-checkout `site/wrangler.json` and `site/.npmrc`, download `site/dist` artifact, deploy via `cloudflare/wrangler-action` (`wrangler deploy` in `site/`) |
| Token permissions | `contents: read` |
| Secrets | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` (`deploy` job only) |

## Releases

`.github/workflows/release.yml` builds, scans, attests, and publishes static binaries to GitHub Releases and multi-arch container images to `ghcr.io/wicketorg/wicket`.

| Item | Value |
| --- | --- |
| Triggers | Tag push matching `v*` |
| Concurrency | `group: release-${{ github.ref }}`, `cancel-in-progress: false` |
| Top-level permissions | `{}` (deny-by-default; scoped per job) |
| Runner | `ubuntu-latest` |
| Publish gates | `publish-release` and `publish-image` run only after `verify`, `build-binaries`, and `build-image` all succeed |
| Attestations | Keyless SLSA provenance via `actions/attest-build-provenance` (Sigstore Fulcio/Rekor) on `.tar.gz` archives and on the multi-arch container image index (`push-to-registry: true`) |
| Tool versions | Go, Node.js, trivy, and `crane` from `mise.toml` (`verify` passes the validated `crane` version to `publish-image`) |

| Job | Timeout | Permissions | Purpose |
| --- | --- | --- | --- |
| `verify` | 20 min | `contents: read` | Full checkout (`fetch-depth: 0`), fetch `origin/main`, validate strict SemVer tag (`^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha\|rc)\.[0-9]+)?$`) reachable from `origin/main`, extract exact non-empty `## [<tag>] - YYYY-MM-DD` section from `CHANGELOG.md` via `scripts/extract-changelog.sh`, upload `release-notes`, run `make gen` diff check, `make lint`, `make test`, `make test-e2e`, `make site-lint`, `make site-build`, `make audit-code` |
| `build-binaries` | 20 min | `contents: read` | Build `web/dist`, cross-compile static `linux/amd64`, `linux/arm64`, and `darwin/arm64` binaries (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `-trimpath -buildvcs=false`, version metadata via `-ldflags`), archive `wicket_<tag>_<os>_<arch>.tar.gz` and `checksums.txt` (SHA-256), upload `release-binaries` |
| `build-image` | 30 min | `contents: read` | Set up QEMU and Buildx, export single-arch `linux/amd64` and `linux/arm64` OCI `.tar` files (`--provenance=false --sbom=false`), unpack and run `trivy image --input <dir> --severity HIGH,CRITICAL --exit-code 1` on each, upload `oci-images` |
| `publish-release` | 10 min | `contents: write`, `id-token: write`, `attestations: write` | No checkout or build. Download `release-notes` and `release-binaries`, attest `dist/*.tar.gz`, create GitHub Release with `gh release create` (adds `--prerelease` if tag contains `-`) |
| `publish-image` | 10 min | `packages: write`, `id-token: write`, `attestations: write` | No checkout or build. Download `oci-images`, install pinned `crane`, log in to `ghcr.io` with `GITHUB_TOKEN`, unpack and push `<tag>-amd64` and `<tag>-arm64`, assemble and push multi-arch OCI index (`vX.Y.Z`, plus `vX.Y` and `latest` for stable releases only), attest the index digest with `push-to-registry: true` |

## Security

| Item | Value |
| --- | --- |
| Token permissions | `contents: read` in `ci.yml` and `deploy-site.yml`; `{}` top-level with minimal per-job scopes in `release.yml` |
| Secrets | None in `ci.yml` or `release.yml` (uses built-in `GITHUB_TOKEN` and OIDC); `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in `deploy-site.yml` |
| Action references | Full commit SHA, with the version in a comment |
| Checkout credentials | Not stored (`persist-credentials: false`); release publish jobs do not run `actions/checkout` |

## Dependabot

| Ecosystem | Directory |
| --- | --- |
| `github-actions` | `/` |
| `gomod` | `/` |
| `npm` | `/web` |
| `npm` | `/site` |
| `docker` | `/` |

| Item | Value |
| --- | --- |
| Version updates | Weekly |
| Cooldown | 7 days after release, the same as `min-release-age` in `web/.npmrc` and `site/.npmrc` |
| Grouping | Minor and patch updates in one pull request per ecosystem. Each major update gets its own pull request |
| Security updates | Immediately when an advisory is published. No cooldown |

Dependabot does not read `mise.toml`. Update the Go, Node.js, trivy, and crane versions in `mise.toml` manually.

## Repository settings

These settings are not in the repository files. Find them in **Settings > Advanced Security**.

| Setting | Value |
| --- | --- |
| Dependabot alerts | On |
| Dependabot security updates | On |
