---
title: How Wicket works
description: Personal servers, browser-to-browser end-to-end encryption, key hierarchy, at-rest encryption, verifiable key rotation, and federated delivery.
order: 1
---

## One server for each person

Each person runs their own Wicket server. The server holds one account, the contacts, and encrypted messages. There is no central service, directory, or search. Two people can chat only after they link their servers.

```text
 Alice's browser            Bob's browser
  (E2EE plaintext)          (E2EE plaintext)
        |                          |
  Alice's server  <---HTTPS--->  Bob's server
   (ciphertext)                   (ciphertext)
```

The browser talks only to its own server. Servers send signed envelopes holding ciphertext to each other.

## Browser-to-browser end-to-end encryption

Starting in v0.2.0, Wicket encrypts message content between browsers rather than between servers. Message decryption keys live only on the owner's devices. Neither the Wicket server nor any TLS-terminating proxy (such as Cloudflare) can read message bodies, content types, group names, or local contact nicknames.

Routing metadata (such as conversation IDs, peer IDs, timestamps, and group membership rosters) remains readable to the server so it can paginate threads, schedule retries, and fold group state.

Every message's inner plaintext packs the content type and body together and is padded to 256-byte buckets before encryption (enforced both in the browser and on the server) to reduce coarse size leakage. Associated authenticated data (AAD) binds ciphertexts to a stable owner identity fingerprint rather than rotating server signing key IDs or domain names so sessions survive both key rotations and future domain changes.

**Trust boundary:** Wicket's cryptographic core runs in the browser as Rust compiled to WebAssembly (`crypto-core/`, built with `wasm-pack` and split into `crypto-core-proto` and `crypto-core-wasm`). While message bodies, group names, and local nicknames stay hidden from servers and proxies, **server signing keys are the initial root of identity trust** until out-of-band safety numbers are added. A compromised peer server could substitute a different E2EE identity before first contact, so the browser verifies `OwnerE2EEBinding`, signed one-time prekeys (`opk_sig`), and incoming DM `SignedEnvelope`s against the pinned peer server key and pins each contact's identity with trust-on-first-use (TOFU) plus rollback guards in Master-Key-encrypted `ratchet_states`.

Note: While this repository includes automated formal verification - ProVerif 2.05 models combining `hax`-extracted protocol logic and symbolic models (`formal/proverif/`), complemented by native Go and TypeScript stateful model-based property tests in `make test` - these models have not yet been extensively human-reviewed.

For exact byte layouts, domain-separation strings, KDF inputs, and AAD values, see [Encryption protocol](../reference/encryption-protocol.md).

### PQXDH and Double Ratchet for 1-on-1 chats

Each owner publishes a pre-key bundle bound to their server's pinned signing key through a signed `OwnerE2EEBinding`, with each one-time prekey signed by the owner's Ed25519 identity key (`opk_sig`). When Alice starts a 1-on-1 conversation with Bob, her browser fetches Bob's bundle, verifies the server signature, `opk_sig`, and Bob's Ed25519 signed prekey signature, checks or records Bob's TOFU pin, and runs a hybrid post-quantum PQXDH handshake combining X25519 and ML-KEM-768.

After the initial handshake, messages move through a Double Ratchet session (`pqxdh-dr-v1`). The INIT header carries Alice's `OwnerE2EEBinding` so Bob's browser verifies it on receipt, and skipped message keys use bounded FIFO eviction (`MAX_SKIP = 1000`) so lost packets cannot wedge a session. Each message uses a unique key that is deleted after decryption, giving forward secrecy and post-compromise security against compromised session state or captured network traffic. If both peers start a session at the same time, the peer with the smaller signing key ID wins the tie-break.

### Sender Keys and Metadata Keys for groups

Full-mesh group chats (up to 50 members) encrypt each message once with a per-sender symmetric Sender Key (`sender-key-v1`) rather than encrypting separately for each recipient, signed per message with the sender's Ed25519 device identity key. Each member distributes their Sender Key pairwise over Double Ratchet sessions (`sk-dist-v1`). Each group also has a symmetric Metadata Key that encrypts the group name on the wire and in storage; invitees receive it inside their group invite.

Sender Keys ratchet forward on every message for forward secrecy, and receivers retain up to 3 previous chains for 7 days so offline backlog messages still decrypt across rotations. When a member leaves or is removed, remaining members generate fresh Sender Keys and the removing actor rotates the group Metadata Key (with a never-overwrite guard on `metaKeyVersion`), preventing the removed member from reading future messages or renames. Sender Keys also rotate periodically after 100 messages or 7 days, and on server signing-key rotation.

## Single owner identity and Encrypted History Vault

Each Wicket server has one owner Master Key (`MK`) and one E2EE identity, not separate identities per device. This hides how many devices you use and keeps group session counts bounded to the number of members.

- Your identity keys, History Vault key, ratchet-state key, and local contact nickname key all derive deterministically from `MK`.
- The server stores your ratchet state, Sender Keys, and group Metadata Keys encrypted under `MK` with compare-and-swap (CAS) version guards so multiple unlocked browsers stay synchronized without overwriting each other.
- Every sent or received message is also sealed into your Encrypted History Vault (`messages.vault_*`) under `MK`, while transit ciphertexts carry the ratcheted wire payload. This lets a new or recovered device restore full history even though transit message keys are deleted immediately after decryption.
- Unlock options separate daily convenience from durable recovery:
  - The printable **Recovery Kit** encodes `MK` directly (text and QR code) and is the ground truth that survives device loss and `wicket recover`.
  - **WebAuthn PRF** fast-unlock wraps `MK` with a supported passkey so returning browsers can unlock without typing the kit.
  - **One-time ephemeral device pairing** (`wicket-pair-v2:`): the new device generates an ephemeral X25519 keypair and asks the server for a single-use 2-minute `session_id` without sending `ephemeral_pub` to the server. It shows a QR code and copyable pairing code out of band. The already-unlocked device displays a short confirmation code (SAS) derived from `(session_id, ephemeral_pub)` that the user matches on both screens before sealing `MK` to `ephemeral_pub` and relaying the ciphertext through the server. Neither the pairing code nor the server ever holds `MK` in plaintext.
  - After unlock, the browser caches a non-extractable `CryptoKey` in IndexedDB.

## Passkeys, not passwords

You sign in with a passkey (WebAuthn). The server keeps only your public key, so a database leak does not expose a password. For sensitive actions, such as changing passkeys or rotating the server signing key, Wicket asks for a recent passkey sign-in.

Passkey login only authenticates you to your server; it does not replace your Recovery Kit for decrypting history unless WebAuthn PRF fast-unlock is enabled. If you lose all passkeys, recovery requires server access. See [Recover access](../how-to/recover-access.md).

## Invites link servers

An invite is similar to:

```text
https://alice.example.com/invite#<token>:<fingerprint>
```

| Part | Purpose |
| --- | --- |
| `alice.example.com` | Where to find the server. |
| `<token>` | A random, single-use secret that proves that Alice invited you. Alice's server stores only its SHA-256 hash. |
| `<fingerprint>` | The SHA-256 hash of the public key of Alice's server. |

The token and fingerprint are in the URL fragment (after `#`), so the browser does not send them in requests or `Referer` headers.

When Bob accepts the invite:

1. Bob's server sends a signed request with the token and its own public key to Alice's server.
2. Alice's server checks the signature, confirms that Bob's server serves that key at its URL, and uses the token.
3. Alice's server sends a signed response with its public key.
4. Bob's server checks that the key matches the fingerprint in the invite.
5. Each server stores (pins) the key of the other.

The fingerprint is the reason to send invites through a channel that you trust. It ties the invite to one server key, so nobody can take the place of Alice's server, even with control of DNS or the network.

## Signed messages between servers

Each server has a hybrid signing key, `mldsa65-ed25519-v1`. It combines ML-DSA-65, a post-quantum algorithm, with Ed25519, a classical algorithm. A signature is valid only if both parts are valid. If one algorithm is broken in the future, the other still protects the link.

Each peer key ID binds both the algorithm suite and public key: `base64url(SHA-256(suite_id || "\x00" || public_key))`. When a server calls `GetServerKey`, it sends a random 32-byte nonce and checks that the response includes a valid proof-of-possession signature over the server's `base_url` and nonce.

Each message between servers is in a signed envelope. The receiving server checks the signature against the pinned key (or a verified rotated key) and refuses unverified keys.

## Verifiable server signing-key rotation

Operators and owners can rotate a server's signing key (`K1 -> K2`) without forcing contacts to re-link. The server generates `K2` and produces a `KeyRotationStatement` with two signatures over the same transcript: one by `K1` proving continuity and one by `K2` proving possession. If an owner E2EE identity exists, the server also re-signs `OwnerE2EEBinding` with `K2`.

When a rotation happens:

1. The server revokes any pending 1-on-1 invites and queues `RotateKey` notifications in `control_outbox` for all 1-on-1 contacts and group-only peers.
2. Each receiving peer verifies that `K1` matches its pinned key and checks both signatures. On success, it pins `K2`, sets a 7-day grace period on `K1`, and adds a quiet verified notice to the conversation (`"<contact>'s server key changed (verified)"`). Messages signed by `K1` after the grace period expires are rejected.
3. If a peer was offline and misses `RotateKey`, its next message from `K2` triggers a singleflight `GetServerKey` call. The rotating server returns the ordered `rotation_chain`, allowing the peer to verify the path from its pinned key to `K2` and catch up automatically.

Group state folding resolves rotated keys across `peer_keys` so historical group snapshots and events signed by `K1` remain valid after rotation. Unverified key changes remain refused.

## Server at-rest encryption (KEK/DEK)

Separately from browser-to-browser E2EE, Wicket encrypts server-side secrets and sensitive metadata at rest in SQLite without requiring CGO or SQLCipher:

- The operator provides a 32-byte Key Encryption Key (`KEK`) through `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE`. Wicket keeps the `KEK` in memory only and refuses to start if it is missing, malformed, or cannot unwrap the database key.
- The `KEK` wraps a random internal Data Encryption Key (`DEK`) stored in `server_dek`.
- The `DEK` encrypts server signing private keys, peer URLs, remote self-asserted display names, group invite and event display names, invite labels, `events` payloads, and protobuf columns that embed peer URLs (such as snapshots, invite proofs, and `control_outbox` payloads) using AES-256-GCM with row-bound natural-key AAD.
- Columns that require exact lookup (such as peer URLs) store an HMAC-SHA256 blind index derived from the `DEK` instead of plaintext.
- Running `wicket rotate-kek` unwraps the `DEK` with the old `KEK` and re-wraps it with the new `KEK`, so operators can rotate the `KEK` without re-encrypting every row.

## Delivery when a server is offline

Your server uses two durable SQLite queues backed by bounded worker pools (8 workers each):

- The message `outbox` delivers 1-on-1 and group chat messages. It retries with exponential backoff and jitter for up to 24 hours. For group messages, each recipient has its own delivery status so one offline server does not block the others, and you can retry only failed recipients.
- The `control_outbox` delivers signed control calls (group invites, membership events, direct message requests, pairwise Sender Key distributions, and `RotateKey` notifications). It retries with exponential backoff and jitter for up to 7 days.

Both queues cap in-flight deliveries at 2 per peer so one slow server cannot block delivery to others. Delivery errors shown in the UI are mapped to fixed local strings based on the transport status code rather than raw remote error text.

Errors that cannot succeed on retry (such as `Unimplemented` from an older server or `FailedPrecondition` for a rejected request) fail immediately without waiting out the retry window. See [Lifetimes and limits](../reference/lifetimes.md).

## Federated group chat

Groups use a full-mesh topology with no central relay. When you send a group message, your server sends a signed copy directly to every other active member's server. Groups are capped at 50 members.

### Three-stage peer verification

A group roster carries compact key ID fingerprints (about 43 bytes each) instead of full ML-DSA-65 public keys (about 2 KB each). This keeps signed group snapshots small while still binding each member to a single key.

Every remote server moves through up to three trust stages on your server:

1. Pending verification (`group_pending_peers`): learned from an owner- or admin-signed group snapshot, with an expected key ID and no stored public key yet. Keeping unverified entries out of the `peers` table prevents an inviter from poisoning known peers. A background poller calls `GetServerKey` (with `singleflight` deduplication and a 30-second negative cache, up to 10 attempts) until the key verifies or the entry expires.
2. Verified group-only peer (`peers` with `is_contact = 0`): promoted after `GetServerKey` succeeds with a valid proof-of-possession signature and matching key ID and URL. This lets the peer exchange group events, Sender Key distributions, and group messages, but not 1-on-1 messages. You can block or unblock any group-only peer locally; blocked peers are rejected before handlers process their requests.
3. 1-on-1 contact (`peers` with `is_contact = 1`): promoted after an out-of-band contact invite or an accepted in-app direct message request. Display names claimed by a peer itself (from 1-on-1 linking, signed `MEMBER_JOINED`, or signed DM requests) are never overwritten by third-party group snapshot claims.

### Deterministic state fold

Groups use a ranked role hierarchy: `owner > admin > member`. Only the owner can demote or remove an admin, and the owner cannot be removed or step down.

Each group stores a verified owner- or admin-signed base snapshot and an append-only log of signed membership events (`MEMBER_JOINED`, `MEMBER_REMOVED`, `MEMBER_LEFT`, `MEMBER_PROMOTED`, `ADMIN_DEMOTED`, `ADMIN_STEPPED_DOWN`, `GROUP_RENAMED`, and `INVITE_REVOKED`). Every event carries a content-addressed `event_id` and an inner `event_signature`, and must pass timestamp freshness bounds (up to +5 minutes ahead of local time and -7 days behind the envelope timestamp, and not older than the base snapshot). Out-of-order events within that window are accepted and ordered deterministically by `(timestamp_unix_ms, event_id)`.

Every server computes the same roster and roles with one uniform fold:

1. Start from the base snapshot (the creator's initial snapshot or a verified snapshot chained via `prev_snapshot_hash` to the prior base snapshot hash).
2. Apply all verified events not already listed in the snapshot's `included_event_ids` and not older than `snapshot_at_unix_ms`, ordered by `(timestamp_unix_ms, event_id)`.
3. Re-check each event's actor authorization and role rank during the fold.

When post-snapshot events reach 200, owners and admins compact the group state into a new signed snapshot carrying at most 200 recent `included_event_ids`, set `snapshot_at_unix_ms` as the single cutoff, link `prev_snapshot_hash`, and prune older events. The snapshot also carries unexpired `consumed_invite_ids` so revoked or used invites cannot be replayed, and the fold rejects `MEMBER_JOINED` events whose invite `issued_at_unix_ms` precedes the member's latest removal.

The client renders group system notices locally from structured `SystemEvent` data rather than trusting stored or remote prose.

### Consent-based invites and DM requests

You cannot be added to a group without accepting a signed, single-use invite from an existing 1-on-1 contact. Owners and admins can revoke pending invites before they are accepted (`INVITE_REVOKED`), and removing a member automatically revokes any pending invites for that member.

Likewise, group-only peers cannot send 1-on-1 messages directly. To start a private chat, one peer sends a direct message request referencing an active shared group. Pending requests expire after 30 days and can be cancelled by the sender before acceptance. Accepting re-checks that the peers still share an active group and promotes both servers to 1-on-1 contacts. Declining records the decision locally, sends no network response, and silently ignores repeat requests. If both peers send requests at the same time, both servers accept automatically.

## One binary

The Go server includes the web app (a React PWA that you can install) and uses a pure-Go SQLite database. You deploy one file and one data directory, with no external database or services.
