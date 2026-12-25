---
title: Continuous integration
description: GitHub Actions triggers, CI jobs, site deployment, security settings, and Dependabot configuration.
order: 3
---

GitHub Actions runs CI from `.github/workflows/ci.yml` and deploys the website from `.github/workflows/deploy-site.yml`. Dependabot is configured in `.github/dependabot.yml`.

## Triggers

| Event | Jobs |
| --- | --- |
| Push to `main` | `check`, `audit` |
| Pull request | `check`, `audit` |
| Daily at 06:00 UTC | `audit` |
| Manual (`workflow_dispatch`) | `check`, `audit` |

A new run cancels an older run for the same branch or pull request. Scheduled runs are not cancelled.

## Jobs

Both jobs run on `ubuntu-latest`, stop after 20 minutes, and get tool versions from `mise.toml`.

| Job | Steps | Run locally |
| --- | --- | --- |
| `check` | Install web and site dependencies, check that generated code is up to date, lint, test, E2E test, build, site lint, site build | `cd web && npm ci && cd ../site && npm ci && cd ..`, then `make gen && git status`, `make lint`, `make test`, `make test-e2e`, `make build`, `make site-lint`, `make site-build` |
| `audit` | govulncheck, osv-scanner (`web/package-lock.json` and `site/package-lock.json`), gitleaks (full history), trivy config, docker build, trivy image | `make audit` |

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

## Security

| Item | Value |
| --- | --- |
| Token permissions | `contents: read` |
| Secrets | None in `ci.yml`; `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in `deploy-site.yml` |
| Action references | Full commit SHA, with the version in a comment |
| Checkout credentials | Not stored (`persist-credentials: false`) |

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

Dependabot does not read `mise.toml`. Update the Go, Node.js and trivy versions in `mise.toml` manually.

## Repository settings

These settings are not in the repository files. Find them in **Settings > Advanced Security**.

| Setting | Value |
| --- | --- |
| Dependabot alerts | On |
| Dependabot security updates | On |
