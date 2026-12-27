# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

During `0.x`, minor releases may include features or breaking changes (documented
here), and patch releases are backward-compatible fixes. Strict SemVer applies
starting at `v1.0.0`.

## [Unreleased]

Target release: `v0.2.0` (breaking release).

### Added
- Browser-to-browser end-to-end encryption powered by a Rust/WebAssembly cryptographic core (`crypto-core/`) using hybrid post-quantum PQXDH + Double Ratchet (`pqxdh-dr-v1`, X25519 + ML-KEM-768 + AES-256-GCM) for 1-on-1 messages and Ed25519-signed Sender Keys (`sender-key-v1`) distributed pairwise over Double Ratchet (`sk-dist-v1`) for group messages.
- Browser-side verification of `OwnerE2EEBinding`, signed one-time prekeys (`opk_sig`), and incoming DM `SignedEnvelope`s, plus TOFU identity/server-key pinning with rollback guards in MK-encrypted `ratchet_states`.
- Per-group symmetric Metadata Keys encrypting group names on the wire and in server storage, rotated by the removing actor on member removal with a never-overwrite guard, plus bounded 3-chain / 7-day previous Sender Key retention for offline backlog decryption.
- Single owner encryption identity with an Encrypted History Vault (`messages.vault_*`), encrypted local contact nicknames (`peers.encrypted_nickname`), compare-and-swap encrypted ratchet state (`ratchet_states`), and 256-byte inner plaintext bucket padding (enforced client-side and server-side).
- Printable Recovery Kit (grouped text + `wicket-recovery:v1:` QR code), WebAuthn Level 3 PRF passkey fast-unlock, and one-time ephemeral X25519 device pairing (`wicket-pair-v2:` QR and copyable code, 2-minute server-enforced single-use session, out-of-band SAS confirmation before sealing the Master Key, zero plaintext Master Key in QR/URI or server relay).
- Server-side KEK/DEK at-rest encryption (AES-256-GCM with row-bound natural-key AAD and HMAC-SHA256 blind indexes) for server private keys, peer URLs, remote and group display names, invite labels, embedded-URL protobuf columns, and `events` rows (migrations 00007 and 00008), plus `wicket keygen` and `wicket rotate-kek`.
- Verifiable dual-signed server signing-key rotation (`K1 -> K2`) with a 7-day grace period, pending 1-on-1 invite revocation on rotation, `control_outbox` fan-out to contacts and group-only peers, offline `GetServerKey` rotation-chain catch-up, stable identity-bound E2EE AAD across rotations, `OwnerE2EEBinding` re-signing, `wicket rotate-key` CLI command, and PWA Settings `Rotate server key` with step-up passkey authentication.
- Automated formal verification in GitHub Actions CI: ProVerif 2.05 (`formal/proverif/`, `hax`-extracted and symbolic models, 10 models / 74 checks), plus native Go/TypeScript stateful model-based property tests, known-answer tests, differential tests, property-based fuzzing, and hardened untrusted-server E2E assertions.
- Canonical encryption specification in `docs/reference/encryption-protocol.md`.

### Changed
- **Breaking**: v0.2.0 servers cannot exchange messages or group events with v0.1.x peers (E2EE-only wire protocol; legacy plaintext fields are reserved and removed). Upgrade all linked servers together.
- **Breaking**: Wicket now requires `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE` (64 hex chars / 32 bytes) for `wicket serve`, `wicket recover`, and `wicket rotate-key`, and fails fast on startup if the key is missing, malformed, or mismatched. Docker Compose (`docker-compose.yml`) mounts `./kek.key` via `secrets:`, and Fly.io deployments must set the `WICKET_KEY_ENCRYPTION_KEY` secret. `make dev-backend` and `scripts/dev-instance.sh` supply a local development KEK automatically.
- **Breaking**: A fresh SQLite database is required; v0.2.0 refuses v0.1.x databases (schema versions 1 and 2) cleanly without modifying them.
- **Breaking**: `DMRequest` now exchanges `shared_group_ids` instead of plaintext group names; browsers resolve decrypted group names locally.
- Group state folding now resolves rotated server keys across `peer_keys` for historical snapshots and events, and accepts out-of-order group events within the freshness window.
- `pending_sender_key_distributions` enforces a 30-day unacked retention window and a 64-row unacked cap per `(sender_peer_id, group_id)`.
- Building from source now requires Rust with the `wasm32-unknown-unknown` target and `wasm-pack` (`make wasm`).

### Removed
- **Breaking**: Legacy plaintext wire and storage fields (`messages.body`, `messages.content_type`, `conversations.name`, `group_events.group_name`, `group_invites.group_name`, and `DMRequest.shared_group_names`).

## [v0.1.0] - 2026-12-26

### Added
- Self-hosted, decentralized 1-on-1 and group chat in a single static Go binary (`CGO_ENABLED=0`) with embedded React 19 PWA and pure-Go SQLite storage.
- Passkey (WebAuthn) authentication, one-time first-run setup, and passkey recovery (`wicket recover`).
- Out-of-band contact linking via invite links and hybrid post-quantum peer authentication.
- Automatic Let's Encrypt TLS (`--domain`), reverse-proxy support (`--client-ip-header`, `--trusted-proxies`), and Docker / Fly.io deployment configs.
- Runtime version reporting (`wicket version`, startup logs, and authenticated Settings UI) and verifiable GitHub Releases + GHCR multi-arch container images with SLSA build provenance attestations.

[Unreleased]: https://github.com/wicketorg/wicket/compare/v0.1.0...HEAD
[v0.1.0]: https://github.com/wicketorg/wicket/releases/tag/v0.1.0
