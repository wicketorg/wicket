# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

During `0.x`, minor releases may include features or breaking changes (documented
here), and patch releases are backward-compatible fixes. Strict SemVer applies
starting at `v1.0.0`.

## [Unreleased]

## [v0.1.0] - 2026-12-26

### Added
- Self-hosted, decentralized 1-on-1 and group chat in a single static Go binary (`CGO_ENABLED=0`) with embedded React 19 PWA and pure-Go SQLite storage.
- Passkey (WebAuthn) authentication, one-time first-run setup, and passkey recovery (`wicket recover`).
- Out-of-band contact linking via invite links and hybrid post-quantum peer authentication.
- Automatic Let's Encrypt TLS (`--domain`), reverse-proxy support (`--client-ip-header`, `--trusted-proxies`), and Docker / Fly.io deployment configs.
- Runtime version reporting (`wicket version`, startup logs, and authenticated Settings UI) and verifiable GitHub Releases + GHCR multi-arch container images with SLSA build provenance attestations.

[Unreleased]: https://github.com/wicketorg/wicket/compare/v0.1.0...HEAD
[v0.1.0]: https://github.com/wicketorg/wicket/releases/tag/v0.1.0
