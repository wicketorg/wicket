---
title: Continuous integration
description: GitHub Actions triggers, CI jobs, site deployment, security settings, and Dependabot configuration.
order: 3
---

GitHub Actions runs CI from `.github/workflows/ci.yml`, publishes releases and deploys the website from `.github/workflows/release.yml`, and provides a manual website deploy workflow in `.github/workflows/deploy-site.yml`. Dependabot is configured in `.github/dependabot.yml`.

## Triggers

| Event | Jobs |
| --- | --- |
| Push to `main` | `changes`, `check`, `test-e2e`, `site`, `audit`, `proverif`, `ci` |
| Pull request | `changes`, `audit`, `ci`, plus `check`, `test-e2e`, `site`, `proverif` as matched by changed paths |
| Daily at 06:00 UTC | `changes`, `audit`, `ci` |
| Manual (`workflow_dispatch`) | `changes`, `check`, `test-e2e`, `site`, `audit`, `proverif`, `ci` |

A new run cancels an older run for the same branch or pull request. Scheduled runs are not cancelled.

## Jobs

`changes`, `check`, `test-e2e`, `site`, `audit`, and `proverif` run on `ubuntu-latest`. `changes` stops after 5 minutes, `site` after 10 minutes, and the remaining jobs after 20 minutes. Go, Node.js, and trivy versions come from `mise.toml`; the Rust toolchain version comes from `crypto-core/rust-toolchain.toml` (installed and cached via `.github/actions/setup-rust-wasm`). Large dependency, audit Go, and BuildKit caches are saved only on `main` (and scheduled runs for `audit`) and restored read-only on pull requests so PRs do not evict shared caches.

| Job | Steps | Run locally |
| --- | --- | --- |
| `changes` | On pull requests, classifies changed paths into `code`, `site`, and `proverif` outputs so unchanged subsystems skip heavy jobs; defaults all outputs to `true` on `push`, `schedule`, and `workflow_dispatch` | - |
| `check` | Set up pinned Rust/WASM via `.github/actions/setup-rust-wasm`, restore the shared `deps-*` cache (saved on `push` to `main`), install web dependencies, check generated code is up to date, and run `make lint test build` (which builds WASM once) | `cd web && npm ci && cd ..`, then `make gen && git status`, `make lint test build` |
| `test-e2e` | Set up pinned Rust/WASM via `.github/actions/setup-rust-wasm`, restore the shared `deps-*` cache, install web dependencies, and run E2E tests (`-race -timeout 5m`) in parallel with `check` | `make test-e2e` |
| `site` | Install site dependencies, run Astro/Biome checks, and build `site/dist` in parallel with `check` | `cd site && npm ci && cd ..`, then `make site-lint`, `make site-build` |
| `audit` | Restore the `audit-*` Go cache (saved on `push` to `main` and `schedule`), run `make audit-code` (govulncheck, osv-scanner on `web/package-lock.json`, `site/package-lock.json`, and `crypto-core/Cargo.lock`, gitleaks, trivy config); when `code` changed or on `schedule`, build `wicket:audit` (`linux/amd64`) via `docker/build-push-action` with BuildKit GHA cache (rebuilding the `runtime` stage with `no-cache-filters: runtime`; saving cache only outside pull requests) and scan it with `trivy image` | `make audit` |
| `proverif` | Restore and save compiled `proverif` 2.05 binary (`~/.cache/proverif-2.05`, keyed by Ubuntu release, saved right after install) and pinned `hax` (`pereq-dev/hax` commit `9eb0656b8b`), verify `make hax` leaves `formal/proverif/generated` clean (`git diff --exit-code`), and run `make proverif` (`formal/proverif/check.sh`) | `make proverif` (or `make hax` after editing `crypto-core/crates/proto/`) |
| `ci` | Required merge-gate aggregator (`if: always()`); succeeds when every upstream job (`changes`, `check`, `test-e2e`, `site`, `audit`, `proverif`) succeeded or was skipped by path filters, and fails if any job failed or was cancelled | - |

Note: While this repository includes automated ProVerif symbolic models, they have not yet been extensively human-reviewed.

The generated-code check fails if `make gen` changes or adds any file.

## Website deployment

The `wicket-chat` Cloudflare Worker with Static Assets (configured in `site/wrangler.json`) is deployed automatically by `.github/workflows/release.yml` (`publish-site` job) on non-prerelease `v*` tags (including `0.x` releases such as `v0.2.0`; tags with a `-` pre-release suffix such as `-alpha.N` or `-rc.N` are skipped).

`.github/workflows/deploy-site.yml` provides a manual fallback to build `site/dist` and deploy it to Cloudflare Workers without cutting a new release.

| Item | Value |
| --- | --- |
| Triggers | Manual (`workflow_dispatch`, deploys only from `main` or a non-prerelease `v*` tag) |
| Concurrency | `group: deploy-site`, `cancel-in-progress: false` (shared with `release.yml` `publish-site`; active deploys are not cancelled) |
| Runner and timeout | `ubuntu-latest`; `build` 15 minutes, `deploy` 10 minutes |
| `build` job | Checkout, install Node.js from `mise.toml`, restore `~/.npm` cache, `npm ci` in `site/`, `make site-lint`, `make site-build`, upload `site-dist` artifact (no secrets) |
| `deploy` job | Sparse-checkout `site/wrangler.json` and `site/.npmrc`, download `site-dist` artifact, deploy via `cloudflare/wrangler-action` (`wrangler deploy` in `site/`) |
| Token permissions | `contents: read` |
| Secrets | `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID` (`deploy` job only) |

## Releases

`.github/workflows/release.yml` builds, scans, attests, and publishes static binaries to GitHub Releases, multi-arch container images to `ghcr.io/wicketorg/wicket`, and the website to Cloudflare Workers (for non-prerelease tags).

| Item | Value |
| --- | --- |
| Triggers | Tag push matching `v*` |
| Concurrency | `group: release-${{ github.ref }}`, `cancel-in-progress: false` (`publish-site` also uses `group: deploy-site`) |
| Top-level permissions | `{}` (deny-by-default; scoped per job) |
| Runner | `ubuntu-latest` |
| Publish gates | `publish-release`, `publish-image`, and `publish-site` run only after `verify`, `build-binaries`, and `build-image` all succeed (`publish-site` runs only when the tag is not a pre-release) |
| Attestations | Keyless SLSA provenance via `actions/attest-build-provenance` (Sigstore Fulcio/Rekor) on `.tar.gz` archives and on the multi-arch container image index (`push-to-registry: true`) |
| Tool versions | Go, Node.js, trivy, and `crane` from `mise.toml` (`verify` passes the validated `crane` version to `publish-image`) |

| Job | Timeout | Permissions | Purpose |
| --- | --- | --- | --- |
| `verify` | 20 min | `contents: read` | Full checkout (`fetch-depth: 0`), fetch `origin/main`, validate strict SemVer tag (`^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha\|rc)\.[0-9]+)?$`) reachable from `origin/main`, extract exact non-empty `## [<tag>] - YYYY-MM-DD` section from `CHANGELOG.md` via `scripts/extract-changelog.sh`, upload `release-notes`, run `make gen` diff check, `make lint`, `make test`, `make test-e2e`, `make site-lint`, `make site-build`, upload `site-dist` (non-prerelease tags only), `make audit-code` |
| `build-binaries` | 20 min | `contents: read` | Build `web/dist`, cross-compile static `linux/amd64`, `linux/arm64`, and `darwin/arm64` binaries (`CGO_ENABLED=0`, `GOTOOLCHAIN=local`, `-trimpath -buildvcs=false`, version metadata via `-ldflags`), archive `wicket_<tag>_<os>_<arch>.tar.gz` and `checksums.txt` (SHA-256), upload `release-binaries` |
| `build-image` | 30 min | `contents: read` | Set up QEMU and Buildx, export single-arch `linux/amd64` and `linux/arm64` OCI `.tar` files (`--provenance=false --sbom=false`), unpack and run `trivy image --input <dir> --severity HIGH,CRITICAL --exit-code 1` on each, upload `oci-images` |
| `publish-release` | 10 min | `contents: write`, `id-token: write`, `attestations: write` | No checkout or build. Download `release-notes` and `release-binaries`, attest `dist/*.tar.gz`, create GitHub Release with `gh release create` (adds `--prerelease` if tag contains `-`) |
| `publish-image` | 10 min | `packages: write`, `id-token: write`, `attestations: write` | No checkout or build. Download `oci-images`, install pinned `crane`, log in to `ghcr.io` with `GITHUB_TOKEN`, unpack and push `<tag>-amd64` and `<tag>-arm64`, assemble and push multi-arch OCI index (`vX.Y.Z`, plus `vX.Y` and `latest` for stable releases only), attest the index digest with `push-to-registry: true` |
| `publish-site` | 10 min | `contents: read` | Runs only on non-prerelease tags. Sparse-checkout `site/wrangler.json` and `site/.npmrc`, download `site-dist`, deploy to Cloudflare Workers via `cloudflare/wrangler-action` (`wrangler deploy` in `site/`) |

## Security

| Item | Value |
| --- | --- |
| Token permissions | `contents: read` in `ci.yml` and `deploy-site.yml`; `{}` top-level with minimal per-job scopes in `release.yml` |
| Secrets | None in `ci.yml` (uses built-in `GITHUB_TOKEN`); `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in `deploy-site.yml` (`deploy` job only) and `release.yml` (`publish-site` job only) |
| Action references | Full commit SHA, with the version in a comment |
| Checkout credentials | Not stored (`persist-credentials: false`); `publish-release` and `publish-image` do not run `actions/checkout`, and `publish-site` sparse-checkouts only `site/wrangler.json` and `site/.npmrc` |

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
