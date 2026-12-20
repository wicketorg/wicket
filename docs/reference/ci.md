---
title: Continuous integration
description: GitHub Actions triggers, CI jobs, security settings, and Dependabot configuration.
order: 3
---

GitHub Actions runs CI from `.github/workflows/ci.yml`. Dependabot is configured in `.github/dependabot.yml`.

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

## Security

| Item | Value |
| --- | --- |
| Token permissions | `contents: read` |
| Secrets | None |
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
