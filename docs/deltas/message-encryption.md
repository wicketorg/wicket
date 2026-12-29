---
status: active
---
# Message encryption, at-rest encryption, and server key rotation

## Goal
Deliver holistic v0.2.0 security for Wicket: true browser-to-browser end-to-end encryption (E2EE) for direct and group messages, operator-managed at-rest encryption (KEK/DEK) for server-side secrets and peer URLs, and verifiable server signing-key rotation (absorbing `docs/deltas/key-rotation.md` in full). Ships as a clean v0.2.0 breaking change (E2EE-only wire protocol, fresh database, no legacy v0.1.x plaintext migration).

Out of scope: Shamir M-of-N split paper recovery, optional owner passphrase unlock, traffic-analysis/mixnet metadata hiding or outer RPC tunneling, MLS membership replacement (`docs/deltas/group-membership-protocol.md`), >7-day group membership catch-up (`docs/deltas/group-sync.md`), file attachments (`docs/deltas/file-attachments.md`), client-side message search (`docs/deltas/message-search.md`), pinned notes (`docs/deltas/pinned-notes.md`), and domain migration (`docs/deltas/domain-migration.md`).

## Users

### Jobs to be done
- Owner: chat 1-on-1 and in groups with confidence that neither the Wicket server nor any TLS-terminating proxy (such as Cloudflare) can read message contents, group names, or contact nicknames; unlock seamlessly across devices and recover full history after device loss.
- Operator: protect server signing keys and peer URLs at rest in backups and volume snapshots, and rotate the server signing key (routinely or after suspected compromise) without forcing contacts to re-link.
- Remote peer: verify a contact's E2EE identity against their pinned server signing key, accept verified server key rotations without re-linking, and reject tampered or unverified key changes.

### User stories
1. As an owner, I want all 1-on-1 and group message bodies, content types, group names, and local contact nicknames encrypted end-to-end between browsers, so that my server and reverse proxies only see ciphertext.
2. As an owner, I want forward secrecy and post-compromise security on message transit for both DMs and groups, so that a compromised session state cannot decrypt past or future network traffic.
3. As an owner, I want a printable Recovery Kit (paper/PDF + QR), WebAuthn PRF fast-unlock where supported, and QR device-to-device pairing, so that I can unlock daily without friction, pair new devices, and restore full encrypted chat history after device loss or `wicket recover`.
4. As an operator, I want a required Key Encryption Key (`WICKET_KEY_ENCRYPTION_KEY` or `_FILE`) wrapping an internal DEK with `wicket keygen` and `wicket rotate-kek`, so that database backups and snapshots do not expose server private keys or peer URLs.
5. As an operator or owner, I want to rotate the server signing key via CLI (`wicket rotate-key`) or PWA Settings (with step-up passkey auth), so that all contacts and group peers verify the new key automatically with a 7-day grace period and offline catch-up.
6. As a remote peer, I want to accept a rotated server key only when dual-signed by both the old and new keys, and see a quiet verified notice in chat, so that no attacker can silently swap a contact's identity.

### Experience
- Unlock & setup: first setup generates the owner Master Key and presents a printable Recovery Kit screen (grouped 256-bit key + QR) with explicit confirmation before continuing; enables WebAuthn PRF fast-unlock when supported and caches a non-extractable `CryptoKey` in IndexedDB.
- Pairing a new device: existing unlocked device displays a short-lived QR code; new device scans it to transfer the Master Key over an ephemeral local channel without touching the server in plaintext.
- Calm encryption indicators: subtle lock status in conversation headers; no noisy key-verification banners during normal use.
- Undecryptable or locked states: locked browser shows a non-blocking unlock prompt (PRF / QR / Recovery Kit); an undecryptable message renders an inline fallback notice ("Unable to decrypt message") without crashing the thread.
- Server key rotation: PWA Settings exposes a "Rotate server key" action gated by step-up passkey authentication; verified remote rotations render a quiet chat event: `"<contact>'s server key changed (verified)"`. Unverified key changes remain refused with `"Contact key changed; remove the contact and link again"`.

## Decisions

### Interfaces

#### PeerService (`wicket.v1`)

```protobuf
service PeerService {
  // Existing RPCs updated to carry encrypted payloads/names:
  rpc DeliverMessage(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverGroupMessage(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverGroupInvite(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverGroupEvent(SignedEnvelope) returns (SignedEnvelope);
  rpc GetServerKey(GetServerKeyRequest) returns (GetServerKeyResponse);

  // New RPCs:
  rpc FetchPreKeyBundle(SignedEnvelope) returns (SignedEnvelope);
  rpc DeliverSenderKeyDistribution(SignedEnvelope) returns (SignedEnvelope);
  rpc RotateKey(SignedEnvelope) returns (SignedEnvelope);
}

message EncryptedPayload {
  string cipher_suite = 1; // "pqxdh-dr-v1" | "sender-key-v1" | "sk-dist-v1"
  bytes header = 2;        // ratchet DH/PQ header or sender-key chain_id + iteration
  bytes nonce = 3;         // 12-byte AES-256-GCM nonce
  bytes ciphertext = 4;    // AEAD ciphertext of padded InnerPlaintext
}

message DeliverMessageRequest {
  string message_id = 1;
  EncryptedPayload payload = 2; // replaces plaintext content_type and body (removed in Step 5)
  int64 sent_at_unix_ms = 3;
}

message DeliverGroupMessageRequest {
  string group_id = 1;
  string message_id = 2;
  EncryptedPayload payload = 3; // replaces plaintext content_type and body (removed in Step 5)
  int64 sent_at_unix_ms = 4;
}

message DeliverSenderKeyDistributionRequest {
  string group_id = 1;
  string distribution_id = 2;
  EncryptedPayload payload = 3; // pairwise "sk-dist-v1" carrying Sender Key + group Metadata Key
  int64 sent_at_unix_ms = 4;
}

message DeliverGroupInviteRequest {
  GroupInviteProof proof = 1;
  string inviter_base_url = 2;
  string inviter_display_name = 3;
  GroupSnapshot snapshot = 4;                   // carries encrypted_name under group Metadata Key
  EncryptedPayload encrypted_metadata_key = 5;  // pairwise-encrypted group Metadata Key for invitee
}

message DeliverGroupEventRequest {
  // Same canonical fields as v0.1.x, with bytes encrypted_name (under group Metadata Key)
  // replacing string group_name for GROUP_RENAMED events (plaintext removed in Step 5).
}

message OwnerE2EEBinding {
  bytes identity_x25519_pub = 1;
  bytes identity_mlkem768_pub = 2;
  bytes identity_ed25519_pub = 3; // signs PreKeyBundle.signed_prekey_sig
  string signing_key_id = 4;
  bytes server_signature = 5;     // signed by active server signing key
}

message PreKeyBundle {
  OwnerE2EEBinding identity_binding = 1;
  bytes signed_prekey_x25519_pub = 2;
  bytes signed_prekey_mlkem768_pub = 3;
  bytes signed_prekey_sig = 4;    // Ed25519 signature by identity_binding.identity_ed25519_pub
  uint32 onetime_prekey_id = 5;   // optional if pool depleted
  bytes onetime_prekey_x25519_pub = 6;
  bytes onetime_prekey_mlkem768_pub = 7;
}

message KeyRotationStatement {
  string suite_id = 1;
  string old_key_id = 2;
  bytes new_public_key = 3;
  int64 rotated_at_unix_ms = 4;
  bytes old_signature = 5; // continuity proof by K1
  bytes new_signature = 6; // possession proof by K2
}

message RotateKeyRequest {
  KeyRotationStatement statement = 1;
  OwnerE2EEBinding re_signed_binding = 2; // optional if owner E2EE identity exists
}

message RotateKeyResponse {
  int64 accepted_at_unix_ms = 1;
}

message GetServerKeyResponse {
  string suite_id = 1;
  bytes public_key = 2;
  string base_url = 3;
  bytes signature = 4;
  repeated KeyRotationStatement rotation_chain = 5; // ordered oldest -> newest
  OwnerE2EEBinding owner_e2ee_binding = 6;
}
```

#### ClientService (`wicket.v1`)

```protobuf
service ClientService {
  // New E2EE & key management RPCs:
  rpc PutKeyVault(PutKeyVaultRequest) returns (PutKeyVaultResponse);
  rpc GetKeyVault(GetKeyVaultRequest) returns (GetKeyVaultResponse);
  rpc UploadPreKeyBundle(UploadPreKeyBundleRequest) returns (UploadPreKeyBundleResponse);
  rpc FetchPeerPreKeyBundle(FetchPeerPreKeyBundleRequest) returns (FetchPeerPreKeyBundleResponse);
  rpc GetRatchetState(GetRatchetStateRequest) returns (GetRatchetStateResponse);
  rpc PutRatchetState(PutRatchetStateRequest) returns (PutRatchetStateResponse);
  rpc SaveMessageVaultCiphertext(SaveMessageVaultCiphertextRequest) returns (SaveMessageVaultCiphertextResponse);
  rpc SendSenderKeyDistribution(SendSenderKeyDistributionRequest) returns (SendSenderKeyDistributionResponse);
  rpc ListPendingSenderKeyDistributions(ListPendingSenderKeyDistributionsRequest) returns (ListPendingSenderKeyDistributionsResponse);
  rpc AckSenderKeyDistribution(AckSenderKeyDistributionRequest) returns (AckSenderKeyDistributionResponse);
  rpc UpdateEncryptedContactName(UpdateEncryptedContactNameRequest) returns (UpdateEncryptedContactNameResponse);
  // Step-up passkey auth required.
  rpc RotateServerKey(RotateServerKeyRequest) returns (RotateServerKeyResponse);

  // Updated messaging & group RPCs (additive in Step 4; legacy plaintext removed in Step 5):
  // - SendMessageRequest carries EncryptedPayload transit_payload + bytes vault_nonce + bytes vault_ciphertext.
  // - Message / ListMessages / SubscribeEvents / SaveMessageVaultCiphertext carry EncryptedPayload +
  //   bytes vault_nonce + bytes vault_ciphertext.
  // - SubscribeEventsResponse adds SenderKeyDistributionReceived for live sk-dist-v1 wakeups.
  // - Conversation, CreateGroupRequest, RenameGroupRequest, GroupInvite, and SystemEvent (group rename)
  //   carry encrypted group name bytes instead of plaintext strings; DMRequest replaces
  //   shared_group_names with repeated string shared_group_ids (browser resolves decrypted names locally).
  // - CreateGroupRequest (for initial invitees) and InviteToGroupRequest carry per-invitee
  //   EncryptedPayload encrypted_metadata_key; GroupInvite returns it to the invitee's browser.
  // - Contact carries bytes encrypted_nickname (local E2EE nickname) alongside remote self-asserted display_name.
}

message PutRatchetStateRequest {
  string session_id = 1;       // peer_id (DM) or conversation_id (group sender key)
  int64 expected_version = 2;  // CAS guard; 0 for initial creation
  bytes ciphertext = 3;        // AES-256-GCM under owner Master Key
  bytes nonce = 4;
}

message PutRatchetStateResponse {
  int64 version = 1;
}
```

#### CLI and Environment

```text
WICKET_KEY_ENCRYPTION_KEY=<64-hex-chars (32 bytes)>
WICKET_KEY_ENCRYPTION_KEY_FILE=<path to file containing 64-hex-chars>

wicket keygen
wicket rotate-kek --db <path> --old-key-file <path> --new-key-file <path>
wicket rotate-key --db <path>
```

#### Error cases

| Condition | Layer / RPC | Error / Behavior |
|---|---|---|
| Missing, malformed, or wrong KEK | Server startup / CLI | Fail fast on startup with actionable error; never start without valid KEK |
| `PutRatchetState` version mismatch | `ClientService.PutRatchetState` | `FailedPrecondition`; browser reloads latest state, merges, and retries |
| Unknown `key_id` on inbound peer RPC | `PeerService` | Trigger singleflight `GetServerKey` catch-up; accept if valid chain links pinned key to `key_id`, else `Unauthenticated` |
| Invalid `KeyRotationStatement` signature or unlinked `old_key_id` | `PeerService.RotateKey` / catch-up | `InvalidArgument` / `PermissionDenied`; keep pinned key unchanged |
| Expired grace period (`now > valid_until`) | `PeerService` | `Unauthenticated`; reject messages signed by retired key |
| Undecryptable payload or AAD mismatch | Browser E2EE engine | Reject ciphertext, increment decrypt-error counter, render inline fallback notice |
| Skipped message keys exceed `MAX_SKIP` | Browser Double Ratchet | Reject message with bounded DoS error without exhausting memory |
| `RotateServerKey` without recent passkey step-up | `ClientService.RotateServerKey` | `PermissionDenied` (step-up required) |

### Data model

Pure-Go `modernc.org/sqlite` with WAL mode, `busy_timeout=5000`, `foreign_keys=ON`, single-writer pool (`BEGIN IMMEDIATE`), multi-reader pool (`query_only=ON`), Goose migrations, and `sqlc` queries.

| Table | Key columns / changes (v0.2.0) | Encryption / Ownership |
|---|---|---|
| `server_dek` | `id (CHECK id=1)`, `wrapped_dek BLOB`, `nonce BLOB`, `kek_fingerprint TEXT`, `updated_at` | Internal 256-bit DEK wrapped by operator KEK via AES-256-GCM |
| `server_keys` | `private_key_ciphertext BLOB`, `private_key_nonce BLOB`, `retired_at INTEGER` (replaces plaintext `private_key`) | Server DEK |
| `server_key_rotations` | `id`, `old_key_id TEXT UNIQUE`, `new_key_id TEXT UNIQUE`, `statement_proto BLOB`, `created_at` | Server-owned signed rotation chain for `GetServerKey` catch-up |
| `peer_keys` | Add `valid_until INTEGER` (nullable; set to `now + 7d` on rotation) | Server-owned peer verification state |
| `peers` | `base_url_ciphertext BLOB`, `base_url_nonce BLOB`, `base_url_blind_index BLOB UNIQUE`, `display_name_ciphertext BLOB`, `display_name_nonce BLOB`, `encrypted_nickname BLOB` (replaces plaintext `base_url` and `display_name` in Step 1; adds `encrypted_nickname` in Step 4) | `base_url` and remote self-asserted `display_name` encrypted by Server DEK (with HMAC-SHA256 blind index on `base_url`); local `encrypted_nickname` encrypted by Owner Master Key |
| `group_pending_peers` | `base_url_ciphertext BLOB`, `base_url_nonce BLOB`, `base_url_blind_index BLOB` (replaces plaintext `base_url`) | Server DEK |
| `group_invites` | `encrypted_name BLOB` (replaces plaintext `group_name` in Step 5), `encrypted_metadata_key BLOB`, DEK-encrypted `proof`, `snapshot`, `inviter_base_url`, and `invitee_base_url` (with nonces) | `encrypted_name` under group Metadata Key; `encrypted_metadata_key` pairwise E2EE; URLs and embedded-URL blobs encrypted by Server DEK |
| `owner_key_vault` | `id (CHECK id=1)`, `identity_binding_proto BLOB`, `prf_wrapped_master_key BLOB`, `prf_salt BLOB`, `prf_credential_id BLOB`, `updated_at` | Owner browser (opaque to server except public `identity_binding_proto`) |
| `owner_prekeys` | `id`, `key_type TEXT` (`signed` / `onetime`), `prekey_id INTEGER`, `public_bundle BLOB`, `consumed_at INTEGER` | Public pre-key material served by `FetchPreKeyBundle` |
| `ratchet_states` | `session_id TEXT PRIMARY KEY`, `version INTEGER NOT NULL`, `ciphertext BLOB`, `nonce BLOB`, `updated_at` | Owner Master Key; atomic CAS update on `version` (stores DM ratchets, Sender Keys, and group Metadata Keys) |
| `pending_sender_key_distributions` | `distribution_id TEXT PRIMARY KEY`, `group_id TEXT`, `sender_peer_id INTEGER`, `payload_proto BLOB`, `created_at`, `acked_at INTEGER` | Opaque pairwise `sk-dist-v1` payloads persisted for offline browser catch-up until acked |
| `messages` | `cipher_suite TEXT`, `transit_header BLOB`, `transit_nonce BLOB`, `transit_ciphertext BLOB`, `vault_nonce BLOB`, `vault_ciphertext BLOB` (additive in Step 4; removes plaintext `body` and `content_type` in Step 5) | `transit_*` is E2EE wire payload; `vault_*` is Owner Master Key encrypted history |
| `conversations` | `encrypted_name BLOB` (replaces plaintext `name` in Step 5), DEK-encrypted `base_snapshot` (with nonce) | `encrypted_name` encrypted under group Metadata Key (recovered via `ratchet_states`); `base_snapshot` encrypted by Server DEK |
| `group_events` | `encrypted_name BLOB` (replaces plaintext `group_name` in Step 5), DEK-encrypted `target_base_url` and `invite_proof` (with nonces) | `encrypted_name` under group Metadata Key; URL and invite proof encrypted by Server DEK |
| `control_outbox` | Extend `rpc_type` CHECK constraint to include `'rotate_key'` and `'deliver_sender_key_distribution'`; DEK-encrypt `payload` (with nonce) | Server DEK; 7-day retry queue |
| `events` | `payload BLOB` contains only opaque encrypted payloads and routing metadata | Zero plaintext |

### Data flow

#### 1. DM send/receive (PQXDH + Double Ratchet + CAS + History Vault)

```mermaid
sequenceDiagram
    participant A as Alice Browser
    participant SA as Alice Server
    participant SB as Bob Server
    participant B as Bob Browser

    alt First message (no session)
        A->>SA: ClientService.FetchPeerPreKeyBundle(peer_id)
        SA->>SB: PeerService.FetchPreKeyBundle (SignedEnvelope)
        SB-->>SA: PreKeyBundle + OwnerE2EEBinding
        SA-->>A: PreKeyBundle
        A->>A: Verify server sig on binding; run PQXDH (X25519 + ML-KEM-768)
    end
    A->>A: Pad plaintext (256B bucket), ratchet encrypt (transit), Master Key encrypt (vault)
    A->>SA: PutRatchetState(session_id, expected_version, ciphertext)
    SA-->>A: version + 1 (or FailedPrecondition -> reload & retry)
    A->>SA: SendMessage(transit_payload, vault_nonce, vault_ciphertext)
    SA->>SA: Store opaque message + enqueue outbox (24h retry)
    SA->>SB: PeerService.DeliverMessage(transit_payload)
    SB->>SB: Store opaque incoming message + emit SubscribeEvents
    SB-->>B: SubscribeEvents(MessageCreated with transit_payload)
    B->>B: Double Ratchet decrypt + re-encrypt into History Vault
    B->>SB: PutRatchetState(CAS) + SaveMessageVaultCiphertext(message_id, vault_nonce, vault_ciphertext)
```

#### 2. Group Sender Key distribution and rotation on removal

```mermaid
sequenceDiagram
    participant Admin as Admin Browser
    participant SAdmin as Admin Server
    participant Peer as Remaining Peer Server
    participant PBrowser as Remaining Peer Browser

    Admin->>SAdmin: RemoveGroupMember(conversation_id, removed_peer)
    SAdmin->>Peer: control_outbox -> DeliverGroupEvent(MEMBER_REMOVED)
    Admin->>Admin: Generate fresh Sender Key + rotated group Metadata Key
    loop Each remaining member (contacts and is_contact=0 group peers)
        Admin->>Admin: Encrypt Sender Key + Metadata Key over pairwise Double Ratchet
        Admin->>SAdmin: ClientService.SendSenderKeyDistribution(group_id, peer_id, sk-dist-v1)
        SAdmin->>Peer: control_outbox -> PeerService.DeliverSenderKeyDistribution(sk-dist-v1)
    end
    Peer->>Peer: Persist in pending_sender_key_distributions + emit SenderKeyDistributionReceived
    Peer-->>PBrowser: SubscribeEvents(SenderKeyDistributionReceived) or ListPendingSenderKeyDistributions
    PBrowser->>PBrowser: Decrypt Sender Key + Metadata Key, store in CAS ratchet_states
    PBrowser->>Peer: ClientService.AckSenderKeyDistribution(distribution_id)
    Admin->>Admin: Encrypt next group message once under new Sender Key (FS per-msg ratchet)
    Admin->>SAdmin: SendMessage(sender-key-v1 payload, vault_nonce, vault_ciphertext)
    SAdmin->>Peer: outbox -> DeliverGroupMessage(sender-key-v1)
```

#### 3. Server signing-key rotation (`K1 -> K2`) and offline catch-up

```mermaid
sequenceDiagram
    participant Op as Operator CLI / PWA (step-up)
    participant S1 as Rotating Server
    participant P1 as Online Peer Server
    participant P2 as Offline Peer Server

    Op->>S1: wicket rotate-key / ClientService.RotateServerKey
    S1->>S1: Generate K2, dual-sign statement (K1 + K2), retire K1, store in server_key_rotations
    S1->>S1: Re-sign OwnerE2EEBinding with K2 (if present)
    S1->>S1: Enqueue RotateKey in control_outbox for all contacts + group-only peers (is_contact=0)
    S1->>P1: PeerService.RotateKey(statement, re_signed_binding)
    P1->>P1: Verify K1==pinned, verify K1 & K2 sigs, pin K2, set K1 valid_until=now+7d
    P1->>P1: Emit quiet chat event "<contact>'s server key changed (verified)"
    Note over S1,P2: P2 was offline and misses RotateKey
    S1->>P2: DeliverMessage signed by K2 (unknown key_id)
    P2->>S1: Singleflight GetServerKey()
    S1-->>P2: K2 + rotation_chain + owner_e2ee_binding
    P2->>P2: Validate chain from pinned K1 -> K2, pin K2, set K1 valid_until=now+7d, accept message
```

#### 4. Browser key unlock and recovery lifecycle

```mermaid
stateDiagram-v2
    [*] --> Locked
    Locked --> Unlocked: IndexedDB non-extractable CryptoKey found
    Locked --> UnlockingPRF: Passkey login with WebAuthn PRF
    UnlockingPRF --> Unlocked: Unwrap Master Key from owner_key_vault, cache in IndexedDB
    Locked --> PairingQR: Scan QR from unlocked device
    PairingQR --> Unlocked: Receive Master Key locally, cache in IndexedDB
    Locked --> RecoveringKit: Enter or scan printable Recovery Kit
    RecoveringKit --> Unlocked: Derive Master Key, cache in IndexedDB, decrypt History Vault
    Unlocked --> Locked: Sign out or clear browser storage
```

### Technology
- Backend (Go 1.27): stdlib only (`crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/cipher`, `crypto/hkdf`, `crypto/hmac`, `crypto/sha256`). Zero new Go dependencies; `CGO_ENABLED=0` preserved.
- Frontend (browser): evergreen Chrome, Safari, and Firefox WebCrypto (`AES-256-GCM`, `HKDF-SHA256`, `X25519`) and IndexedDB for non-extractable key caching; `@noble/post-quantum` (pure JS ML-KEM-768, zero dependencies); lightweight pure-JS QR encode/decode; `fast-check` (devDependency). All npm packages must satisfy `web/.npmrc` (`min-release-age=7`, `ignore-scripts=true`).
- Formal verification CI: `proverif` installed and executed in a dedicated GitHub Actions job.

### Security and privacy
- Trust boundary: message decryption keys live exclusively on the owner's devices. The Wicket server and any TLS-terminating proxy never see plaintext message bodies, content types, group names, or local contact nicknames.
  - Rejected: server-held message keys, because they expose plaintext to TLS-terminating proxies (e.g. Cloudflare) and a compromised server.
  - Rejected: browser-to-server tunnel with server-side plaintext, because it has nearly the same UX complexity with weaker security.
- Protocol: Hybrid-PQ PQXDH + Double Ratchet (X25519 + ML-KEM-768 + AES-256-GCM + HKDF-SHA256) for 1-on-1 DMs; Sender Keys distributed over pairwise Double Ratchet sessions for groups (<=50 members), ratcheted per message (FS) and rotated on member removal/leave or periodically (PCS).
  - Rejected: MLS (RFC 9420), because full-mesh P2P lacks a central ordered Delivery Service, MLS requires a heavy browser WASM stack, and it would force replacing or paralleling Wicket's existing hardened group membership engine.
  - Rejected: static hybrid-PQ KEM without ratcheting, because it lacks automatic transit forward secrecy and post-compromise security.
- Single owner encryption identity + Encrypted History Vault: one E2EE identity per Wicket server (hides device count and bounds group sessions to <=50), with CAS-serialized encrypted ratchet state on the server and an Encrypted History Vault under the owner's Master Key so new/recovered devices restore history while transit FS/PCS protects against network and peer compromise.
  - Rejected: per-device ratchet sessions, because they expose device lists and cause N x M fan-out.
  - Rejected: local-only FS without History Vault, because it prevents Recovery Kit history restore.
- Metadata & AAD binding: inner plaintext encodes `content_type` (extensible for attachments/notes) and `body`, padded to 256-byte buckets. Group names on the wire (`GroupSnapshot`, `group_events`) and in `conversations.encrypted_name` are encrypted with a per-group symmetric **Metadata Key** (distributed pairwise alongside Sender Keys and in `DeliverGroupInviteRequest`, rotated on member removal, and persisted in `ratchet_states` under the Owner Master Key so Recovery Kit restore works automatically even for offline `GROUP_RENAMED` events). Local contact nicknames (`peers.encrypted_nickname`) are encrypted under the Owner Master Key, while remote self-asserted `peers.display_name` is DEK-encrypted at rest as a fallback for offline peer creation. Routing metadata (`conversation_id`, `peer_id`, timestamps, membership rosters) stays server-readable for pagination, outbox, and fold. AEAD AAD binds to `key_id` (not `base_url`) to remain compatible with `domain-migration.md`.
- Unlock & recovery: printable Recovery Kit (paper/PDF + QR) is the universal ground truth and survives `wicket recover` and domain moves; WebAuthn PRF is a convenience fast-unlock wrapper; QR transfer pairs new devices without exposing the Master Key to the server.
  - Rejected: social recovery across contacts (network/social failure modes); Shamir split paper and passphrase (deferred post-v0.2.0).
- At-rest encryption: required operator KEK (`WICKET_KEY_ENCRYPTION_KEY[_FILE]`, memory-only) wraps an internal DEK via AES-256-GCM to encrypt `server_keys.private_key`, remote self-asserted `peers.display_name`, peer URLs (`peers`, `group_pending_peers`, `group_invites`, `group_events`), and protobuf BLOB columns that embed peer URLs (`conversations.base_snapshot`, `group_invites.proof`, `group_invites.snapshot`, `group_events.invite_proof`, `control_outbox.payload`), with HMAC-SHA256 blind indexes for URL lookups. `wicket rotate-kek` re-wraps the DEK without re-encrypting rows. `make dev-backend`, `scripts/dev-instance.sh`, and unit/E2E test harnesses supply a local dev/test KEK automatically.
  - Rejected: SQLCipher / custom SQLite VFS, because SQLCipher requires CGO (violating `AGENTS.md`) and custom VFS risks WAL corruption.
- Server signing-key rotation: dual-signed `K1 -> K2` statement (continuity by `K1`, possession by `K2`), 7-day grace period, `control_outbox` fan-out to both contacts and `is_contact = 0` group peers, `GetServerKey` rotation chain catch-up on unknown `key_id`, rotated-key identity resolution across `peer_keys` for `group_events.actor_key_id` and `GroupSnapshot.signer_key_id` in group fold, and automatic re-signing of `OwnerE2EEBinding` with `K2`.
  - Rejected: pre-rotation commitment, because it adds a third offline secret alongside the Recovery Kit and KEK.

### Observability
- Structured `slog` events and counters (strictly never logging plaintext, keys, or nonces):
  - `kek_startup_error`: missing, malformed, or mismatched KEK on startup.
  - `rotate_key_triggered`, `rotate_key_fanout_result`, `rotate_key_catchup_result`: rotation lifecycle and peer catch-up success/failure counts.
  - `ratchet_cas_conflict_total`: CAS retry rate on `PutRatchetState` (detects multi-device contention).
  - `prekey_pool_low`: warning when unconsumed one-time pre-keys drop below threshold.
  - `outbox_permanent_failure_total` / `control_outbox_permanent_failure_total`: detects peer interoperability or signature regressions.
  - Client-side structured decrypt error counters (exposed in diagnostics, never containing message content).
- Per-step verification signals: each step emits its corresponding structured log/counter verified in unit and E2E tests.

### Performance
- Payload limits: 256-byte bucket padding and single-encrypt Sender Keys keep DM and 50-member group payloads well within `peerclient.MaxBodyBytes` (128 KB) and `clientMaxBody` (256 KB).
- Browser responsiveness: decrypt message history in async chunks so scrolling/loading threads does not block the UI thread.
- SQLite concurrency: all Go cryptographic operations (DEK unwrap, blind index HMAC, signature verify) run outside `BEGIN IMMEDIATE` write transactions.
- Resource footprint: pure-Go stdlib crypto and small JS crypto footprint fit comfortably within a 256 MB RAM VPS / Fly.io instance.

### Delivery
- Deploy order: clean v0.2.0 breaking cut (fresh DB, E2EE-only wire protocol, documented in `CHANGELOG.md`). Operators generate and configure `WICKET_KEY_ENCRYPTION_KEY` (or `_FILE`) via `wicket keygen` before starting v0.2.0.
- Flag: Not relevant: clean v0.2.0 cut with no v0.1.x production deployments.
- Rollback: per `CONTRIBUTING.md`, never delete or re-point published SemVer tags. If observability signals trigger (KEK startup failures, elevated `outbox`/`control_outbox` permanent failures, or client decrypt failure spikes), mark the GitHub Release with a warning and roll forward with a patch release (`v0.2.1`).
- Environment limits: evergreen Chrome/Safari/Firefox (WebCrypto + IndexedDB), 256 MB RAM VPS / Fly.io footprint, `proverif` CI job in GitHub Actions.
- Repo rules: `AGENTS.md` ("Strict linting", "Deterministic tests", "No-CGO SQLite", "Codegen", "npm security", "Commit-per-step workflow", "Releases", "Documentation") and `CONTRIBUTING.md` ("Versioning", "Prepare and cut a release", "Rollback").

## Verification

A 5-layer automated verification stack proves protocol security, cross-language interoperability, and untrusted-server invariants, anchored to a single reference specification (`docs/reference/encryption-protocol.md`) for all domain-separation strings, KDF inputs, and AAD layouts:

1. **Audited primitives & Known-Answer Tests (KATs)**: NIST FIPS 203 ML-KEM-768, RFC 5869 HKDF-SHA256, RFC 7748 X25519, and Wycheproof AES-256-GCM test vectors run in both Go (`go test`) and TypeScript (Vitest).
2. **ProVerif symbolic formal model**: a `.pv` model in the repo verified in a dedicated GitHub Actions CI job proves secrecy and authentication properties for Wicket's key hierarchy, Recovery Kit separation, `mldsa65-ed25519-v1` -> `OwnerE2EEBinding` binding, PQXDH + Double Ratchet wrapper, and Sender Key rotation on member removal.
3. **Cross-language differential testing**: an independent Go reference oracle executes identical protocol transcripts against the browser TypeScript implementation (via JSON test vectors / harness) across randomized bursts, out-of-order deliveries, drops, duplicates, simultaneous session init, and group member removals/rotations.
4. **Stateful property-based fuzzing**: `fast-check` in Vitest and Go `testing.F` assert post-eviction confidentiality (removed group member cannot decrypt post-rotation messages), AAD and ciphertext tamper rejection, post-decrypt message-key deletion / replay rejection, and `MAX_SKIP` DoS bounds.
5. **Full-stack untrusted-server/proxy E2E assertions**: Go E2E suite (`make test-e2e`) inspects raw SQLite database bytes and captured HTTP/Connect wire payloads to assert zero plaintext leakage (message bodies, group names, contact nicknames, server private keys, peer URLs), KEK startup enforcement and `wicket rotate-kek`, Recovery Kit restore of full history, and server signing-key rotation continuity (online fan-out + offline `GetServerKey` catch-up + grace period expiry).

## Documentation
- `docs/reference/encryption-protocol.md` (new): canonical specification for key hierarchy, domain-separation strings, KDF inputs, AAD layouts, PQXDH/Double Ratchet, Sender Keys, group Metadata Key, KEK/DEK, and `RotateKey` (ships in Step 1).
- `docs/reference/ci.md`: document the ProVerif CI job (ships in Step 1).
- `docs/README.md`: index `docs/reference/encryption-protocol.md` (ships in Step 1).
- `docs/reference/configuration.md`: document `WICKET_KEY_ENCRYPTION_KEY`, `WICKET_KEY_ENCRYPTION_KEY_FILE`, `wicket keygen`, and `wicket rotate-kek` in Step 1, and `wicket rotate-key` in Step 2.
- `docs/reference/lifetimes.md`: document the 7-day key-rotation grace period (`peer_keys.valid_until`) in Step 2, and QR pairing token TTL and `MAX_SKIP` / pre-key pool limits in Step 5.
- `docs/how-to/deploy.md`, `docs/how-to/develop.md`, `docs/how-to/recover-access.md`, `docs/how-to/group-chat.md`: update for KEK setup, Recovery Kit, QR device pairing, key rotation, and E2EE group behavior (ships in Step 6).
- `docs/explanation/how-wicket-works.md`: explain the browser-to-browser E2EE trust boundary, History Vault, and at-rest KEK/DEK model (ships in Step 6).
- `CHANGELOG.md` and `docs/deltas/roadmap.md`: document v0.2.0 breaking changes and updated roadmap status (ships in Step 6).

## Steps
- [x] 1. Protocol spec, ProVerif formal model + CI job, and server at-rest KEK/DEK layer (MR)
  - Done when: `docs/reference/encryption-protocol.md` defines exact domain-separation strings, KDF inputs, and AAD layouts and is indexed in `docs/README.md`; `docs/reference/ci.md` documents the ProVerif CI job and the ProVerif model passes in CI; `docs/reference/configuration.md` documents KEK env vars and `wicket keygen`/`wicket rotate-kek`; server requires `WICKET_KEY_ENCRYPTION_KEY[_FILE]` (with dev/test defaults in `make dev-backend`, `scripts/dev-instance.sh`, and unit/E2E test harnesses), encrypts `server_keys.private_key`, `peers.display_name`, peer URLs (with blind indexes), and embedded-URL protobuf BLOBs (`conversations.base_snapshot`, `group_invites.proof`, `group_invites.snapshot`, `group_events.invite_proof`, `control_outbox.payload`) via wrapped DEK, and `wicket keygen` / `wicket rotate-kek` pass tests (story 4).
  - Checks: `make gen && make lint && make test && make test-e2e` and ProVerif CI check
- [x] 2. Server signing-key rotation (`RotateKey`, `control_outbox`, catch-up, CLI + PWA step-up) (MR)
  - Needs: 1
  - Done when: `wicket rotate-key`, step-up-gated `ClientService.RotateServerKey`, and the PWA Settings "Rotate server key" button generate `K2`, store dual-signed `K1 -> K2` statement, define `OwnerE2EEBinding` in proto with a no-op re-sign hook (wired in Step 4), fan out via `control_outbox` to contacts and `is_contact = 0` group peers; peers verify valid statements, reject forged ones, honor 7-day grace period (`valid_until`), catch up offline via `GetServerKey` chain on unknown `key_id`, resolve rotated `peer_keys` for `group_events.actor_key_id` and `GroupSnapshot.signer_key_id` in group fold, and emit the verified chat event; `docs/reference/configuration.md` and `docs/reference/lifetimes.md` document `wicket rotate-key` and the 7-day grace period (stories 5, 6).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [x] 3. Core E2EE crypto engine (TypeScript) + independent Go reference oracle + KATs, differential, and property fuzz tests (MR)
  - Needs: 1
  - Done when: PQXDH, Double Ratchet, Sender Keys, group Metadata Key, History Vault, and 256-byte bucket padding match `docs/reference/encryption-protocol.md`; NIST/RFC/Wycheproof KATs, Go-vs-TS differential transcripts (bursts, reorders, drops, duplicates, simultaneous init, group removals), and `fast-check` / `testing.F` property tests (eviction confidentiality, AAD tamper, replay, `MAX_SKIP`) all pass deterministically (stories 1, 2).
  - Checks: `make lint && make test` and repeated stress runs (`go test -race -shuffle=on -count=10` and repeated Vitest runs)
- [x] 4. Additive protobuf contracts, SQLite schema, and server E2EE APIs (MR)
  - Needs: 2
  - Done when: `PeerService` (`FetchPreKeyBundle`, `DeliverSenderKeyDistribution`, additive encrypted fields) and `ClientService` (`PutKeyVault`, `GetKeyVault`, `UploadPreKeyBundle`, `FetchPeerPreKeyBundle`, CAS `GetRatchetState`/`PutRatchetState`, `SaveMessageVaultCiphertext`, `SendSenderKeyDistribution`, `ListPendingSenderKeyDistributions`, `AckSenderKeyDistribution`, `SenderKeyDistributionReceived` on `SubscribeEventsResponse`, `UpdateEncryptedContactName`, per-invitee `encrypted_metadata_key` on `CreateGroupRequest`/`InviteToGroupRequest`/`GroupInvite`) plus `owner_key_vault`, `owner_prekeys`, `ratchet_states`, `pending_sender_key_distributions`, `peers.encrypted_nickname`, and additive encrypted columns are implemented and wired to Step 2's `OwnerE2EEBinding` hook, while keeping legacy plaintext fields intact so `web/` and `e2e/` still compile and pass (stories 1, 2, 3).
  - Checks: `make gen && make lint && make test && make test-e2e`
- [x] 5. Browser E2EE integration, Recovery Kit, WebAuthn PRF, QR pairing, encrypted UI, and legacy plaintext removal (MR)
  - Needs: 3, 4
  - Done when: browser generates Master Key, renders printable Recovery Kit (grouped key + QR), supports WebAuthn PRF fast-unlock, caches non-extractable `CryptoKey` in IndexedDB, pairs new devices via QR, encrypts/decrypts DM and group messages, group names (via group Metadata Key), and contact nicknames (`peers.encrypted_nickname`) with chunked history decryption and calm locked/undecryptable states; `docs/reference/lifetimes.md` documents QR pairing TTL and `MAX_SKIP`/pre-key limits; legacy plaintext proto fields and SQLite columns (`messages.body`, `messages.content_type`, `conversations.name`, `group_events.group_name`, `group_invites.group_name`, `DMRequest.shared_group_names`) are removed and existing `e2e/` tests are updated (using Step 3's Go oracle) to pass (stories 1, 2, 3).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [x] 6. Untrusted-server E2E suite, Diataxis documentation, `CHANGELOG.md`, and `roadmap.md` update (MR)
  - Needs: 1, 2, 3, 4, 5
  - Done when: E2E tests assert zero plaintext in raw SQLite bytes and captured wire payloads, KEK enforcement/rotation, Recovery Kit full-history restore, and signing-key rotation continuity; all remaining docs listed in Documentation, `CHANGELOG.md`, and `docs/deltas/roadmap.md` are updated (stories 1-6).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`
- [ ] 7. Delete this plan (MR)
  - Needs: 1, 2, 3, 4, 5, 6
  - Done when: useful decisions (including `Rejected:` notes) and references moved to code comments or the MR description; deferred work (such as Shamir split paper recovery and optional passphrase unlock) has issues; this file is deleted.
  - Checks: `make lint && make test`

## Overlaps
- `docs/deltas/key-rotation.md`: absorbed in full (KEK at-rest encryption and server signing-key rotation `RotateKey`) and deleted when this plan was activated. Agreed: merge.
- `docs/deltas/group-membership-protocol.md`: decoupled (Sender Keys keep Wicket's existing snapshot/fold engine). Agreed: accepted with a note.
- `docs/deltas/group-sync.md`: `GroupSnapshot` and `DeliverGroupEvent` carry `encrypted_name`, and Sender Keys catch up over pairwise Double Ratchet; `actor_key_id` resolution must handle rotated server keys. Agreed: order (`group-sync` after this plan).
- `docs/deltas/file-attachments.md`: attachment blobs and per-file encryption keys ride inside `EncryptedPayload`. Agreed: order (`file-attachments` after this plan).
- `docs/deltas/message-search.md`: browser-to-browser E2EE precludes server-side SQLite FTS5 and requires client-side search. Agreed: order (`message-search` after this plan) with a note.
- `docs/deltas/pinned-notes.md`: pinned note content encrypts under the group E2EE key like group names. Agreed: order (`pinned-notes` after this plan).
- `docs/deltas/domain-migration.md`: AEAD AAD binds to `key_id` (not `base_url`), and WebAuthn PRF re-enables after Recovery Kit unlock on the new domain. Agreed: accepted with a note.

## References
- https://csrc.nist.gov/pubs/fips/203/final: NIST FIPS 203 (ML-KEM-768) parameter set and KAT specification.
- https://signal.org/docs/specifications/pqxdh/: Signal PQXDH initial hybrid post-quantum key agreement specification.
- https://signal.org/docs/specifications/doubleratchet/: Signal Double Ratchet algorithm and `MAX_SKIP` bounds.
- https://w3c.github.io/webauthn/#prf-extension: W3C WebAuthn Level 3 PRF extension used for passkey fast-unlock.
- https://bblanche.gitlabpages.inria.fr/proverif/: ProVerif symbolic protocol verifier used in CI.
