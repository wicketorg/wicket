# Implicit & Semi-Explicit State Machines Inventory

Supporting audit for [explicit-state-machines.md](../explicit-state-machines.md) (the delta plan wins on any conflict). See [diagrams.md](diagrams.md) for the tiered visual Mermaid map.

Comprehensive audit of all 48 implicit and semi-explicit state machines across the Wicket codebase (Go backend, SQLite schema/queries, Rust/WASM crypto-core, TypeScript/React libraries, and UI components).

**Definition used for this audit:**
- **Implicit state machine:** A lifecycle, protocol, or workflow whose states and/or valid transitions are encoded via combinations of booleans, nullable fields, timestamps (`*_at`), counters, sentinel values, or scattered conditionals instead of a closed state type with centralized transition guards.
- **Semi-explicit state machine:** A status enum/union/column exists, but transitions are scattered across call sites/SQL queries or combined with auxiliary flags/nullable columns that create hidden substates or allow impossible combinations.

---

## Summary Index

| # | Tier | Name | Layer | Primary Locations |
|---|---|---|---|---|
| 1 | Tier 3 | App Background Worker & Shutdown Lifecycle | Backend Core | `internal/server/app.go`, `cli.go` |
| 2 | Tier 2 | Server Initialization, Onboarding & Recovery | Backend Auth | `internal/auth/auth_service.go`, `tokens.go`, `profile.go` |
| 3 | Tier 2 | Auth Token Lifecycle (`auth_tokens`) | Backend Auth | `internal/auth/tokens.go`, `auth_service.go`, `auth.sql` |
| 4 | Tier 2 | Owner Session & Step-Up Privilege (`sessions`) | Backend Auth | `internal/auth/service.go`, `interceptor.go`, `auth.sql` |
| 5 | Tier 2 | WebAuthn In-Memory Challenge Store | Backend Auth | `internal/auth/challenges.go` |
| 6 | Tier 3 | Server DEK / KEK Wrapping & Offline Rotation | Backend Storage | `internal/store/store.go`, `internal/atrest/atrest.go` |
| 7 | Tier 4 | Server Serve & Proxy Listener Mode | Backend Config | `internal/server/cli.go` |
| 8 | Tier 2 | Local Server Signing Key Lifecycle (`server_keys`) | Backend Peer | `internal/peer/keys.go`, `rotation.go`, `identity.sql` |
| 9 | Tier 2 | Pinned Peer Signing Key Lifecycle (`peer_keys`) | Backend Transport | `internal/peertransport/keys.go`, `rotation.go`, `peers.sql` |
| 10 | Tier 2 | 1-on-1 Contact Invite Lifecycle (`invites`) | Backend Peer | `internal/peer/service.go`, `invites.sql` |
| 11 | Tier 2 | Peer Verification, Trust/Block & Display-Name Lifecycle | Backend Peer/Group | `internal/controloutbox/worker.go`, `internal/peer/service.go`, `peers.sql` |
| 12 | Tier 2 | Inbound Peer Auth & Unknown-Key Resolution Pipeline | Backend Transport | `internal/peertransport/auth.go`, `internal/peer/rotation.go` |
| 13 | Tier 2 | Remote Server-Key 3-Cache State Machine | Backend Transport | `internal/peerclient/server_key.go`, `internal/peertransport/auth.go` |
| 14 | Tier 3 | Outbound Delivery Engine In-Flight Scheduling | Backend Transport | `internal/peertransport/delivery.go` |
| 15 | Tier 1 | Outgoing Message & Per-Recipient Delivery Lifecycle | Backend Messaging | `internal/messaging/service.go`, `outbox.go`, `internal/group/service.go` |
| 16 | Tier 1 | Group Membership, Role & Snapshot Compaction | Backend Group | `internal/group/fold.go`, `service.go`, `peer.go` |
| 17 | Tier 2 | Group Invite Lifecycle (`group_invites`) | Backend Group | `internal/group/service.go`, `peer.go`, `groups.sql` |
| 18 | Tier 2 | DM Request Lifecycle (`dm_requests`) | Backend Group | `internal/group/dm_request.go`, `dm_requests.sql` |
| 19 | Tier 3 | Control Outbox Task Lifecycle (`control_outbox`) | Backend Queue | `internal/controloutbox/worker.go`, `control_outbox.sql` |
| 20 | Tier 3 | Event Stream Cursor & Session-Watch Lifecycle | Backend Events | `internal/events/stream.go`, `broker.go`, `internal/store/prune.go` |
| 21 | Tier 1 | Double Ratchet Session Lifecycle (Go + Rust) | E2EE / Crypto-Core | `internal/e2ee/doubleratchet.go`, `crypto-core/crates/wasm/src/ratchet.rs` |
| 22 | Tier 1 | PQXDH Handshake Mode (OPK vs SPK-Only) | E2EE / Crypto-Core | `internal/e2ee/pqxdh.go`, `crypto-core/crates/proto/src/lib.rs` |
| 23 | Tier 1 | Sender Key Chain, Receiver Store & Group Meta Keys | E2EE / Crypto-Core | `crypto-core/crates/wasm/src/sender_key.rs`, `internal/e2ee/senderkey.go` |
| 24 | Tier 1 | Backend Device Pairing Session (In-Memory) | Backend E2EE | `internal/e2eeserver/pairing.go`, `service.go` |
| 25 | Tier 1 | Owner Key Vault & PRF Wrapping (`owner_key_vault`) | Backend E2EE | `internal/e2eeserver/service.go`, `e2ee.sql`, `00005_e2ee_storage.sql` |
| 26 | Tier 1 | Owner PreKey Pool & Per-Peer OPK Cooldown | Backend E2EE | `internal/e2eeserver/service.go`, `e2ee.sql`, `00005_e2ee_storage.sql` |
| 27 | Tier 3 | Ratchet State Storage & Prefix-Based Ownership | Backend E2EE | `internal/e2eeserver/service.go`, `e2ee.sql` |
| 28 | Tier 1 | Pending Sender Key Distribution Lifecycle (Backend) | Backend E2EE | `internal/e2eeserver/service.go`, `e2ee.sql`, `internal/store/prune.go` |
| 29 | Tier 1 | Message E2EE / History Vault Storage States | Backend E2EE | `internal/e2eeserver/service.go`, `e2ee.sql`, `00005/00009` migrations |
| 30 | Tier 3 | Event Stream Connection, Backoff & Resync | Frontend Lib | `web/src/lib/events.ts` |
| 31 | Tier 1 | E2EE Vault Boot, Setup, Lock/Unlock & Recovery Kit | Frontend Lib | `web/src/lib/e2ee/context.tsx`, `manager.ts`, `storage.ts` |
| 32 | Tier 1 | Client Device Pairing Session (v2) | Frontend Lib | `web/src/lib/e2ee/manager.ts`, `context.tsx` |
| 33 | Tier 2 | Per-Message Decryption & History Vault Backfill | Frontend Lib | `web/src/lib/e2ee/manager.ts`, `hooks.ts` |
| 34 | Tier 1 | Client DM Pairwise Session & OPK Replenishment | Frontend Lib | `web/src/lib/e2ee/manager.ts` |
| 35 | Tier 1 | Client Group Key Rotation & Membership Echo Suppression | Frontend Lib | `web/src/lib/e2ee/manager.ts` |
| 36 | Tier 1 | Client Pending Sender Key Distribution Cache & Drain | Frontend Lib | `web/src/lib/e2ee/manager.ts`, `storage.ts` |
| 37 | Tier 2 | Peer TOFU Pin & Ratchet Version Rollback-Floor | Frontend Lib | `web/src/lib/e2ee/manager.ts`, `storage.ts` |
| 38 | Tier 1 | Cached Message Status & Delivery Monotonicity | Frontend Lib | `web/src/lib/messages.ts` |
| 39 | Tier 3 | Crypto-Core WASM Singleton Initialization | Frontend Lib | `web/src/lib/e2ee/wasmLoader.ts` |
| 40 | Tier 2 | Async Decryption React Hooks (5 Sibling Hooks) | Frontend Lib | `web/src/lib/e2ee/hooks.ts` |
| 41 | Tier 1 | Auth, Routing & E2EE Setup Gate | Frontend UI | `web/src/App.tsx` |
| 42 | Tier 1 | E2EE Unlock / Pairing / Recovery Banner | Frontend UI | `web/src/components/UnlockBanner.tsx` |
| 43 | Tier 1 | Device Pairing Approval & QR Scanner Workflow | Frontend UI | `web/src/pages/SettingsPage.tsx` |
| 44 | Tier 4 | Cross-Section Step-Up Re-Auth & Key Rotation Focus | Frontend UI | `web/src/pages/SettingsPage.tsx` |
| 45 | Tier 4 | Group Members Panel Multi-Confirmation & Rotation Recovery (persisted warning state in Tier 1) | Frontend UI | `web/src/components/GroupMembersPanel.tsx` |
| 46 | Tier 4 | Invite Lifecycle & Linked Contact Row Actions | Frontend UI | `web/src/pages/ContactsPage.tsx` |
| 47 | Tier 4 | Message Inspection Overlays & Double-Tap Gesture | Frontend UI | `web/src/pages/ChatPage.tsx` |
| 48 | Tier 4 | Chat Thread Auto-Scroll / Stick-to-Bottom | Frontend UI | `web/src/pages/ChatPage.tsx` |

---

## Section 1: Auth, Server Lifecycle & Storage

### 1. App Background Worker & Shutdown Lifecycle (Tier 3)
- **Locations:** `internal/server/app.go:116-123` (`App` fields), `396-502` (`StartBackground`, `SignalBackgroundStop`, `WaitBackground`, `StopBackground`, `Close`, `close`); `internal/server/cli.go:327-334, 370-395, 439-503` (`shutdownGracefully`).
- **State representation:** Guarded by `App.bgMu`: `bgStarted bool`, `bgStopped bool`, `bgTimedOut bool`, `bgCancel context.CancelFunc`, `bgWaitDone chan struct{}`, `bgWG sync.WaitGroup`. Separately guarded by `App.closeOnce` (`sync.OnceValue(a.close)`).
- **Inferred states & transitions:**
  - `NotStarted` (`!bgStarted && !bgStopped`) -> `StartBackground` -> `Running` (`bgStarted && !bgStopped`, `bgCancel != nil`).
  - `NotStarted` -> `SignalBackgroundStop` / `Close` -> `StoppedBeforeStart` (`!bgStarted && bgStopped`; later `StartBackground` is a no-op).
  - `Running` -> `SignalBackgroundStop` -> `Stopping` (`bgStarted && bgStopped`, calls `bgCancel()` and `Broker.Close()`).
  - `Stopping` -> `WaitBackground` succeeds -> `StoppedClean` (`bgWaitDone` closed).
  - `Stopping` -> `WaitBackground` hits `ctx.Done()` -> `StopTimedOut` (`bgTimedOut = true`; `close()` skips waiting again).
  - Any -> `Close()` -> `Closed` (stops workers, closes idle peer connections, closes SQLite store).
- **Risks / smells:** 6+ states encoded across 3 booleans, 2 nullable handles, and `sync.OnceValue`. Calling `WaitBackground(ctx)` while `Running` (before `SignalBackgroundStop`) blocks until timeout and permanently sets `bgTimedOut = true`, causing `Close()` to skip waiting. `bgTimedOut` is never cleared if `bgWaitDone` closes immediately after timeout.

### 2. Server Initialization, Owner Onboarding & Recovery (Tier 2)
- **Locations:** `internal/auth/auth_service.go:25-60` (`GetAuthStatus`), `62-286` (`BeginSetup`, `FinishSetup`), `288-322` (`BeginLogin`); `internal/auth/tokens.go:35-139, 155-196`; `internal/auth/profile.go:50-73, 219-277`; DB: `server_identity` (`00001_initial.sql:3-10`, `identity.sql:1-20`), `passkeys` (`00001_initial.sql:22-30`, `auth.sql:21-23`), `auth_tokens` (`00001_initial.sql:41-50`, `auth.sql:76-83`).
- **State representation:** Split across 3 tables: `COUNT(*) FROM passkeys` (`0` vs `> 0`), `server_identity` row existence + nullable `server_identity.initialized_at`, and unused unexpired `auth_tokens` (`setup`|`recovery`).
- **Inferred states & transitions:**
  - `Uninitialized` (`CountPasskeys == 0`, no `server_identity`) -> `EnsureBootstrapToken` -> `BeginSetup(setup)` + `FinishSetup(!isRecovery)` -> `Initialized`.
  - `Initialized` -> `EnsureEnvRecoveryToken` / `CreateRecoveryTokenForStore` -> `InitializedWithRecovery`.
  - `InitializedWithRecovery` -> `BeginSetup(recovery)` + `FinishSetup(isRecovery)` (consumes token, deletes all passkeys/sessions, inserts replacement passkey/session) -> `Initialized`.
  - `Initialized` -> `DeletePasskey` checks `count <= 1` (`profile.go:248`) to prevent returning to `Uninitialized`.
- **Risks / smells:** Dual source of truth (`CountPasskeys > 0` in most handlers vs `server_identity` row existence in `UpdateDisplayName` at `profile.go:62-66`). `server_identity.initialized_at` is written via `COALESCE` (`identity.sql:10`) and never read as a guard. Recovery in `FinishSetup` (`auth_service.go:239-256`) tolerates `sql.ErrNoRows` on `GetServerIdentity` without ensuring a row exists.

### 3. Auth Token Lifecycle (`auth_tokens`) (Tier 2)
- **Locations:** `00001_initial.sql:41-50`, `internal/store/queries/auth.sql:66-96`, `internal/auth/tokens.go:15-196`, `internal/auth/auth_service.go:62-151, 205-225`.
- **State representation:** `kind` (`setup`|`recovery`), nullable `expires_at`, nullable `used_at`, `created_at`.
- **Inferred states & transitions:** `Active` (`used_at IS NULL && (expires_at IS NULL || expires_at > nowMs)`) -> `Expired` (`expires_at <= nowMs`) | `Consumed` (`used_at IS NOT NULL`) | `Deleted` (`DeleteUnusedAuthTokensByKind` for `setup` tokens on restart).
- **Risks / smells:** Validity predicates repeated in 4 places (`HasUnusedAuthToken`, `ConsumeAuthToken`, `BeginSetup`, `warnIfExpired`). Expired/used rows double as persistent tombstones so env tokens are not re-inserted across restarts (`tokens.go:53-57, 118-123`), but `DeleteUnusedAuthTokensByKind` only preserves expired setup tombstones if the same env token is still set.

### 4. Owner Session & Step-Up Privilege (`sessions`) (Tier 2)
- **Locations:** `00001_initial.sql:32-39`, `internal/store/queries/auth.sql:36-64`, `internal/auth/service.go:31-38, 228-295`, `internal/auth/interceptor.go:28-60`, `internal/auth/auth_service.go:240-260, 360-464`, `internal/auth/profile.go:95-294`.
- **State representation:** `created_at`, `expires_at` (30d), `last_seen_at` (7d idle max, 5m touch throttle), step-up window (`nowMs - created_at <= 5m`), HTTP cookie `wicket_session`, `SessionChangeNotifier`.
- **Inferred states & transitions:** `Active+StepUpFresh` -> `Active+StepUpStale` -> `IdleExpired` (row stays in DB) -> `HardExpired` (cleaned by `DeleteExpiredSessions`) | `Revoked` (deleted on logout, login replacement, passkey add/delete, sign-out-everywhere, recovery).
- **Risks / smells:** `requireStepUp` (`service.go:276-295`) checks only `created_at` and relies on an implicit precondition that `SessionInterceptor` already checked expiry and idle timeout. `DeleteExpiredSessions` (`auth.sql:62-64`) ignores `IdleExpired` rows.

### 5. WebAuthn In-Memory Challenge Store (Tier 2)
- **Locations:** `internal/auth/challenges.go:15-149`; callers in `auth_service.go:130-185, 310-345`, `profile.go:125-175`.
- **State representation:** `challengeStore.entries map[string]challengeEntry` with `kind` (`challengeSetup`|`challengeLogin`|`challengeAddPasskey`), `expiresAt`, `clientKey`, and setup-only fields (`authTokenID`, `isRecovery`, `displayName`).
- **Inferred states & transitions:** `Pending` -> `Expired` (lazy prune) | `Evicted` (per-client limit 3, global limit 1024) | `Consumed` (deleted on `consume`).
- **Risks / smells:** `challengeSetup` hides two distinct ceremonies (`isRecovery` false vs true) in one struct. `consume` deletes the entry before WebAuthn/DB validation finishes, so transient errors burn the challenge.

### 6. Server DEK / KEK Wrapping & Offline Rotation (`server_dek`) (Tier 3)
- **Locations:** `00003_at_rest_encryption.sql:8-14`, `internal/store/queries/identity.sql:22-34`, `internal/atrest/atrest.go:100-143`, `internal/store/store.go:198-446`, `internal/server/cli.go:258-315`.
- **State representation:** Singleton `server_dek` row (`id = 1`, `wrapped_dek`, `nonce`, `kek_fingerprint`, `updated_at`), Goose schema `version`, and configured `kek`/`prevKEK`.
- **Inferred states & transitions:**
  - Startup (`loadOrInitDEKCipher`): `Uninitialized` (`sql.ErrNoRows`) -> `Initialized`; `Active` (`kek` unwraps); `PendingStartupRotation` (`kek` fails with `ErrDecryptFailed`, `prevKEK` unwraps -> re-wrap + `UpdateServerDEK`); `Mismatch` (fatal).
  - Offline CLI (`RotateKEK`): `AlreadyRotated` (`oldKEK` fails, `newKEK` succeeds -> cleanup only) OR `PreCheckpoint` (`wal_checkpoint(TRUNCATE)` with `busy == 0`) -> `Committed` -> `PostCommitCleanup`.
- **Risks / smells:** State inferred via trial decryption (`ErrDecryptFailed`) and `sql.ErrNoRows`. Partial post-commit failure (WAL checkpoint or `chmodSidecars`) leaves a cleanup window handled only via warnings and idempotent re-run.

### 7. Server Serve & Proxy Listener Mode (Tier 4)
- **Locations:** `internal/server/cli.go:46-57, 196-219, 329-395, 681-698`.
- **State representation:** Combinations of `Domain`, `TLSCert`, `TLSKey`, `Listen`.
- **Inferred states & transitions:** `ACME` (`:80/:443`) | `ManualTLS` | `PlainHTTP_H2C`.
- **Risks / smells:** Mode is re-derived independently in `ParseServeConfig`, `runServe`, `serveSingleListener`, `runHealthcheck`, and `healthcheckTarget`. `runHealthcheck` skips the `(tlsCert == "") != (tlsKey == "")` and `domain != "" && useTLS` checks.

---

## Section 2: Peers, Invites, Key Rotation & Transport

### 8. Local Server Signing Key Lifecycle (`server_keys`, `server_key_rotations`) (Tier 2)
- **Locations:** `00001_initial.sql:12-20`, `00003_at_rest_encryption.sql:15-26`, `00004_server_key_rotation.sql:8-17`, `identity.sql:35-78`, `internal/peer/keys.go:16-100`, `internal/peer/rotation.go:63-315`, `internal/group/peer.go:1032-1122`.
- **State representation:** `server_keys.is_active` (`0`|`1`) + nullable `retired_at` (+ `KeyRotationGracePeriod`) + linked rows in `server_key_rotations`.
- **Inferred states & transitions:** `Uninitialized` -> `Active` (`is_active=1, retired_at IS NULL`) -> `Retired/Grace` (`is_active=0, retired_at + grace >= now`) -> `Expired` (`retired_at + grace < now`). Rotation also revokes pending invites, re-signs `owner_key_vault` binding, and enqueues `rotate_key` in `control_outbox`.
- **Risks / smells:** No DB `CHECK` forbidding `(is_active=1, retired_at IS NOT NULL)` or `(is_active=0, retired_at IS NULL)`. No partial unique index enforces one active key per `suite_id`; queries rely on `ORDER BY id DESC LIMIT 1` and app-level CAS (`cur.ID != oldKey.ID`).

### 9. Pinned Peer Signing Key Lifecycle (`peer_keys`) (Tier 2)
- **Locations:** `00001_initial.sql:59-68`, `00004_server_key_rotation.sql:19`, `peers.sql:61-82, 113-171`, `internal/peertransport/keys.go:15-88`, `internal/peertransport/rotation.go:38-167`, `internal/peertransport/auth.go:195-635`, `internal/peer/rotation.go:317-570`, `internal/group/peer.go:1032-1122`.
- **State representation:** Nullable `peer_keys.valid_until` compared against `nowMs`.
- **Inferred states & transitions:** `Active` (`valid_until IS NULL`) -> `GracePeriod` (`valid_until >= nowMs`, set to `nowMs + 7d` via `ApplyVerifiedRotationTx`) -> `Expired` (`valid_until < nowMs`, kept as tombstone).
- **Risks / smells:** No DB constraint enforces one `valid_until IS NULL` active key per `(peer_id, suite_id)`. `ApplyVerifiedRotation` currently inserts `hop.NewKeyID` with `valid_until IS NULL` before retiring `hop.OldKeyID` in a second loop (write order must be reversed before adding the partial unique index). `ResolveActivePeerKey` (`peertransport/keys.go:22-36`) and `ListContacts` (`peers.sql:61-82`) independently fall back to the newest row even if expired. Rotation transitions trigger from 3 scattered paths (`PeerService.RotateKey`, inbound `Authenticator.Verify` -> `tryRotationCatchup`, outbound `SignedPeerCallWithResolver` -> `performRotationCatchup`).

### 10. 1-on-1 Contact Invite Lifecycle (`invites`) (Tier 2)
- **Locations:** `00001_initial.sql:70-82`, `00008_encrypt_display_names_and_event_uid.sql:13-26`, `invites.sql:1-43`, `internal/peer/service.go:244-380, 560-715, 1138-1156`, `internal/peer/rotation.go:216`.
- **State representation:** `expires_at`, nullable `consumed_at`, nullable `consumed_by_peer_id`, nullable `revoked_at`.
- **Inferred states & transitions:** `Pending` -> `Expired` (`expires_at <= nowMs`) | `Consumed` (`AcceptInvite`) | `Revoked` (`RevokeInvite` or `RotateServerKey`).
- **Risks / smells:** No DB `CHECK` prevents both `consumed_at` and `revoked_at` being non-NULL. `RevokeInviteByPublicID` and `RevokePendingInvites` omit `AND expires_at > ?` (allowing `Expired` -> `Revoked`). Check precedence differs between `lookupValidInvite` (`Revoked` -> `Consumed` -> `Expired`) and `RevokeInvite` (`Consumed` -> `Revoked`, ignores `Expired`). `ON DELETE SET NULL` on `consumed_by_peer_id` can leave `consumed_at IS NOT NULL` with `consumed_by_peer_id IS NULL`.

### 11. Peer Verification, Trust/Block & Display-Name Lifecycle (`group_pending_peers`, `peers`) (Tier 2)
- **Locations:** `00001_initial.sql:48-68`, `00002_group_chat.sql:3-6, 134-146`, `00003_at_rest_encryption.sql:29-45`, `00008:99-115`, `peers.sql:1-217`, `groups.sql:235-299`, `internal/controloutbox/worker.go:576-898, 938-1114`, `internal/peer/service.go:382-740, 895-985, 1085-1199`, `internal/group/service.go:915-955, 2682-2798`, `internal/group/peer.go:810-955, 1132-1197`, `internal/group/dm_request.go:1278-1337`.
- **State representation:**
  - `group_pending_peers`: `attempts`, `next_attempt_at`, `created_at` + in-memory `Worker.pendingInFlight` (`worker.go:228`).
  - `peers`: `is_contact (0|1)`, `is_blocked (0|1)`, `display_name_self_asserted (0|1)`, nullable `display_name_ciphertext`/`display_name_nonce`, `consecutive_failures`.
- **Inferred states & transitions:**
  - Verification: `Pending` (retried up to 10 attempts / 7d; `ErrServerKeyCached` reschedules without incrementing `attempts`) -> `Verified Group-Only` (or directly via `bootstrapUnknownJoiner`) | `Abandoned/Deleted`.
  - Trust: `Group-Only (0,0)` <-> `Blocked Group-Only (0,1)` (`SetPeerBlocked`); `Group-Only` <-> `Contact (1,0)` (`UpsertPeer`/`PromotePeerToContact` / `DowngradePeerToGroupOnly` on `RemoveContact` if still in a group, else `Deleted`).
  - Display-name provenance: `Unset` -> `Roster-supplied` (`self_asserted=0`) -> `Self-asserted` (`self_asserted=1`) -> `Contact-owned` (`is_contact=1`, immutable to group/DM traffic).
- **Risks / smells:** Impossible DB state `(is_contact=1, is_blocked=1)` has no `CHECK` constraint. `UpsertPeer` unconditionally clears `is_blocked = 0` on conflict. 3 separate promotion paths must maintain pin-conflict and materialization invariants. `consecutive_failures` is mutated by two independent workers (`messaging.OutboxWorker` and `controloutbox.Worker`).

### 12. Inbound Peer Auth & Unknown-Key Resolution Pipeline (Tier 2)
- **Locations:** `internal/peertransport/auth.go:34-57, 144-635`; parallel path in `internal/peer/rotation.go:317-510`.
- **State representation:** `VerifiedPeer.Bootstrapped bool`, `VerifyOptions` (`AllowPendingPromotion`, `OnUnknownKey`), `promoteGroup`/`catchupGroup` (`singleflight.Group`), plus 6 local branch variables in `PeerService.RotateKey` (`hasOldKey`, `caughtUpViaChain`, `caughtUpPeerID`, `caughtUpPeerPublicID`, `caughtUpPeerBaseURL`, `caughtUpBlocked`, `caughtUpLimiterKey`).
- **Inferred states & transitions:** `KnownKey` (`Active`/`Grace` -> verify -> block/rate limit; `Expired` -> reject) | `UnknownKey` -> `PendingPromotion` | `RotationCatchup` | `Bootstrapped` -> `Verified`.
- **Risks / smells:** `VerifiedPeer.Bootstrapped = true` bypasses suite and signature verification in `Authenticator.Verify` (`auth.go:164-180`), relying on `OnUnknownKey` callbacks. `PeerService.RotateKey` duplicates this resolution flow with ad-hoc local variables.

### 13. Remote Server-Key 3-Cache State Machine (Tier 2)
- **Locations:** `internal/peerclient/server_key.go:62-425`, `internal/peertransport/auth.go:637-684` (`CheckPreDialCache`, `IsCachedKeyMismatch`).
- **State representation:** 3 separate TTL maps under `negMu` (`negCache`, `mismatchCache`, `posCache`) + `singleflight.Group`.
- **Inferred states & transitions:** `Uncached` -> `InFlight` -> `PositiveCached` | `NegativeCached` | `MismatchCached` -> `Uncached` (30s TTL lazy eviction).
- **Risks / smells:** `setNegative` does not clear `posCache`, allowing simultaneous positive and negative entries for the same URL. `CheckPreDialCache` relies on implicit map-check precedence (`negCache` -> `mismatchCache` -> `posCache`).

### 14. Outbound Delivery Engine In-Flight Scheduling (Tier 3)
- **Locations:** `internal/peertransport/delivery.go:163-370`.
- **State representation:** `inFlight map[int64]struct{}`, `inFlightPerPeer map[int64]int`, `wakeCh`, `doneCh`, plus external DB row state and `Deliver`'s `progressed bool` return.
- **Inferred states & transitions:** `Scheduled` -> `Due` -> `InFlight` -> `Finished`.
- **Risks / smells:** `inFlight` and `inFlightPerPeer` must stay manually synchronized; terminal vs retry outcomes are hidden behind an untyped `bool`.

---

## Section 3: Messaging, Groups, DM Requests & Queues

### 15. Outgoing Message & Per-Recipient Delivery Lifecycle (`messages`, `message_deliveries`, `outbox`) (Tier 1)
- **Locations:** `00001_initial.sql:113-147`, `00002_group_chat.sql:15-17, 102-111`, `00006_remove_legacy_plaintext.sql:63-86`; `messaging.sql:165-204, 330-343`, `message_deliveries.sql:1-88`, `outbox.sql:1-55`; `internal/messaging/service.go:138-589`, `internal/messaging/outbox.go:230-711`, `internal/group/service.go:2530-2645` (`settlePendingDeliveriesTx`).
- **State representation:** `messages` (`direction`, `status`, `error_message`, `is_system`, `sender_peer_id`), `message_deliveries` (group per-peer `status`), `outbox` (row presence, `attempts`, `next_attempt_at`, `created_at` + `maxRetryWindow`).
- **Inferred states & transitions:**
  - DM outgoing: `Pending` -> `Retrying` -> `Sent` | `Failed` (-> `Pending` via `RetryMessage`).
  - Group outgoing: Aggregate `messages.status` derived from `CountMessageDeliveriesByStatus` (`pending > 0` => `pending`; else `failed > 0 || delivered == 0` => `failed`; else `sent`), hiding partial-delivery substates. `RetryMessage` can run while `messages.status='pending'` if `failed_count > 0`. Group leave/removal settles pending deliveries via `settlePendingDeliveriesTx`.
  - Incoming / system: `direction='incoming', status='received'` (terminal).
- **Risks / smells:** Triple source of truth with no DB invariant. Aggregate status logic duplicated in 3 places (`messaging/outbox.go:530-544`, `group/service.go:2589-2603`, `messaging/service.go:426-447`). `UpdateMessageStatus` has no `WHERE status = ...` guard. Schema permits impossible direction/status/is_system combinations. `backoffServerKeyDecrypt` (`messaging/outbox.go:680-700`) ignores `maxRetryWindow` (hidden unbounded-retry substate).

### 16. Group Membership, Role & Snapshot Compaction (`conversations`, `conversation_members`, `group_events`) (Tier 1)
- **Locations:** `00002_group_chat.sql:8-14, 41-68`, `00006:11-22`, `groups.sql:1-141`, `messaging.sql:40-46, 145-163`, `internal/group/fold.go:68-564`, `internal/group/service.go:200-343, 456-777, 1020-2528, 2864-3224`, `internal/group/peer.go:349-808, 1405-1776`.
- **State representation:** Event log (`conversations.base_snapshot_ciphertext`/`base_snapshot_hash` + `group_events`) folded into `FoldedState` + materialized `conversations.kind`/`own_role`/`left_at` + `conversation_members.role` (remote verified peers only) + `group_pending_peers`.
- **Inferred states & transitions:** Local membership: `NonExistent` -> `Active (owner|admin|member)` -> `Left/Removed` (`left_at IS NOT NULL, own_role=''`) -> `Rejoined`. Roles: `member` <-> `admin`, succession to `owner` on sole-owner leave. Compaction advances `base_snapshot_*` and prunes older `group_events`.
- **Risks / smells:** Dual source of truth (client RPCs authorize against materialized columns before folding; `DeliverGroupEvent` folds first). Schema allows `(kind='group', left_at IS NULL, own_role='')`, `(left_at IS NOT NULL, own_role='owner')`, or `kind='dm'` with group columns set. Self is absent from `conversation_members`, forcing manual `+ CASE WHEN c.left_at IS NULL THEN 1 ELSE 0 END` counts. `reconcileAdminSnapshot` (`peer.go:1674-1745`) has a hidden re-insert-own-join substate when `group_pending_peers` is non-empty.

### 17. Group Invite Lifecycle (`group_invites`, `group_consumed_invites`) (Tier 2)
- **Locations:** `00002_group_chat.sql:19-39, 70-76`, `00008:33-64`, `groups.sql:143-233`, `internal/group/service.go:639-911, 1020-1434, 1791-1865, 2005-2177, 3424-3470`, `internal/group/peer.go:34-332, 650-738, 1300-1399`.
- **State representation:** `direction` (`incoming`|`outgoing`), `status` (`pending`|`accepted`|`declined`|`expired`|`revoked`), `expires_at`, partial unique index on `(group_id, invitee_key_id) WHERE status = 'pending'`, plus `group_consumed_invites` and `control_outbox`.
- **Inferred states & transitions:** Outgoing: `pending` -> `accepted` | `revoked` | `expired`. Incoming: `pending` -> `accepted` | `declined` | `revoked` | `expired`.
- **Risks / smells:** Virtual `expired` state synthesized at read time (`groupInviteProtoFromPlaintext`, `service.go:3433-3436`) without updating SQLite, leaving stale `pending` rows holding the partial unique index until a later write. `UpdateGroupInviteStatus` (`groups.sql:194-198`) lacks `WHERE status = 'pending'`. `onDeliverGroupInvitePermanentFailure` (`peer.go:1374`) overloads `expired` for transport failure. Schema permits `outgoing` + `declined`.

### 18. DM Request Lifecycle (`dm_requests`) (Tier 2)
- **Locations:** `00002_group_chat.sql:78-92`, `dm_requests.sql:1-97`, `internal/group/dm_request.go:25-1208`.
- **State representation:** `direction` (`incoming`|`outgoing`), `status` (`pending`|`accepted`|`declined`|`cancelled`|`expired`), `expires_at` (`0` = no expiry), coupled with `peers.is_contact`/`is_blocked`, `conversations`, `control_outbox`.
- **Inferred states & transitions:** Outgoing: `pending` -> `accepted` | `declined` | `cancelled` | `expired`. Incoming: `pending` (repeat request mutates `request_id` in place via `RefreshPendingDMRequest`) -> `accepted` | `declined` | `expired`.
- **Risks / smells:** Any historical `incoming` + `declined` row silently drops all future incoming DM requests (`dm_request.go:825-835`) as a hidden persistent-ignore state. `UpdateDMRequestStatus` has no `WHERE status = 'pending'` guard. No partial unique index prevents duplicate pending rows per `(peer_id, direction)`. Transport failure overloads `declined` (`dm_request.go:1182`). Schema allows `incoming` + `cancelled`.

### 19. Control Outbox Task Lifecycle (`control_outbox`) (Tier 3)
- **Locations:** `00005_e2ee_storage.sql:70-96`, `control_outbox.sql:1-86`, `internal/store/fair_queue.go:34-60, 127-169`, `internal/controloutbox/worker.go:199-574, 1127-1415`, `internal/group/peer.go:1447-1519`.
- **State representation:** Row presence + `rpc_type`, `group_id`, `event_type`, `attempts`, `next_attempt_at`, `max_retry_until`, `last_error`, plus `DeliveryEngine` in-memory sets.
- **Inferred states & transitions:** `Due` -> `InFlight` -> `BackedOff` -> `Deleted` (`markSucceeded`, `failPermanent`, `deleteOrphan`, or `DeleteGroupControlOutboxOnLeave`/`ForPeer`).
- **Risks / smells:** `backoffServerKeyDecrypt` (`worker.go:1322-1342`) ignores `max_retry_until`, skips `consecutive_failures`, and does not notify `Observer`. `UpsertControlOutbox` resets `attempts=0` on conflict. Pruning rules in SQL duplicate `shouldDeliverGroupEvent`.

### 20. Event Stream Cursor & Session-Watch Lifecycle (`events`, `Broker`) (Tier 3)
- **Locations:** `00008:117-125`, `events.sql:1-36`, `internal/events/stream.go:53-266`, `internal/events/broker.go:15-147`, `internal/store/prune.go:47-123`.
- **State representation:** `afterID`/`cursor` (`0` = tail / `StreamReady`), `bounds.MinID`/`MaxID` (`0` = empty), channels (`notifyCh`, `ephemeralCh`, `sessionChangeCh`), `recheck` ticker, `b.done`.
- **Inferred states & transitions:** `Subscribing` -> `CursorValidation` -> `SessionPreCheck` -> `StreamingReady` -> `Draining` <-> `Waiting` -> `Terminated`.
- **Risks / smells:** Overloaded `0` sentinel. Prune checks duplicated with slightly different predicates in `isCursorPrunedOrStale` (`stream.go:256-266`) vs `drainEvents` (`stream.go:216`). `Broker.Close()` does not reject new `Subscribe*()` calls. `ephemeralCh` silently drops when full.

---

## Section 4: E2EE & Crypto-Core (Go + Rust/WASM)

### 21. Double Ratchet Session Lifecycle (Go + Rust) (Tier 1)
- **Locations:** Go: `internal/e2ee/doubleratchet.go:24-30, 229-303, 344-576, 654-836`; Rust: `crypto-core/crates/wasm/src/ratchet.rs:62-68, 199-561, 563-736`.
- **State representation:** 4 orthogonal optional/bool fields (`HasDHr`/`dhr_pub`, `HasCKs`/`cks`, `HasCKr`/`ckr`, `PendingInit`/`pending_init`), `Ns`/`Nr`/`PN`, sentinel `AcceptedInitOPKID == 0`, `AcceptedInitFingerprints` (FIFO max 16), skipped keys (Go duplicates `Skipped` map + `SkippedOrder` slice; Rust uses `VecDeque<SkippedEntry>`). Wire `Header.Flags` (`0x00`|`0x01`) coupled with `InitExt`.
- **Inferred states & transitions:** `InitiatorPendingInit` (`dhr=Some, cks=Some, ckr=None, pending_init=Some`) | `ResponderAwaitingFirstMsg` (`all None`) -> `Established` (`dhr=Some, cks=Some, ckr=Some, pending_init=None`) -> `ChainExhausted` (`ns == u32::MAX` or `nr == u32::MAX`).
- **Risks / smells:** 16 representable combinations for 3 valid phases; deserializers do not validate cross-field invariants. Go/Rust divergence: on skipped-key decrypt, Go calls `RecordAcceptedInit` (`doubleratchet.go:467-471`) while Rust returns early without recording (`ratchet.rs:463-466`); Rust `new_responder` can pre-seed fingerprints while Go cannot.

### 22. PQXDH Handshake Mode (OPK-Present vs SPK-Only Fallback) (Tier 1)
- **Locations:** Go: `internal/e2ee/pqxdh.go:63-66, 127-131, 160-171, 245-259`; Rust: `crypto-core/crates/proto/src/lib.rs:703-712, 799-825, 922-946`.
- **State representation:** Magic sentinel `onetime_prekey_id == 0` vs `!= 0`.
- **Inferred states & transitions:** `4-DH+OPK-KEM` (verifies `opk_sig`) vs `3-DH+SPK-KEM` (SPK-only fallback).
- **Risks / smells:** Couples handshake mode across `PQXDHInitiate`, `PQXDHRespond`, `InitExt`, `owner_prekeys` (`prekey_id=0`), and Double Ratchet B2 replay checks; `onetime_prekey_id == 0` silently ignores non-empty OPK key buffers.

### 23. Sender Key Chain, Multi-Chain Receiver Store & Group Metadata Keys (Tier 1)
- **Locations:** Rust: `crypto-core/crates/proto/src/lib.rs:58-60, 1076-1081, 1197-1224`, `crypto-core/crates/wasm/src/sender_key.rs:197-345, 401-646`; Go: `internal/e2ee/senderkey.go:24-89, 251-297, 377-498`.
- **State representation:** `SenderKeyState` (`iteration`, `created_at_unix_ms`, `skipped`); `SenderKeyReceiverStore` (`current: Option`, `previous: VecDeque<PrevChainEntry>` max 3 / 7d TTL, `highest_meta_key_version`, `meta_keys: BTreeMap`).
- **Inferred states & transitions:** Sender: `Active` -> `RotationDue` (advisory 100 msgs / 7d) -> `Exhausted` (`u32::MAX`). Receiver: `Empty` -> `Active` -> `ActiveWithRetired`. Meta keys: monotonic write-once version map.
- **Risks / smells:** `should_rotate_sender_key` is advisory only. Rust `record_meta_key` (`sender_key.rs:447-466`) omits `check_meta_key_version_monotonic` (unlike `install_distribution` and Go `GroupMetaKeyStore.Install`). `deserialize` accepts `current=None` with non-empty `previous` or inconsistent `highest_meta_key_version`. Re-receiving a `chain_id` in `previous` silently returns `Ok(())`.

### 24. Backend Device Pairing Session (In-Memory) (Tier 1)
- **Locations:** `internal/e2eeserver/service.go:92-93`, `internal/e2eeserver/pairing.go:25-190`.
- **State representation:** Map membership `pairingSessions[sessionID]` + `{ expiresAt, creatorSessionID, submitted, payload }`.
- **Inferred states & transitions:** `Nonexistent` -> `AwaitingPayload` -> `PayloadSubmitted` -> `Consumed` | `Cancelled` | `Expired` (lazy prune).
- **Risks / smells:** `submitted` and `payload` can disagree. `creatorSessionID == 0` sentinel silently disables ownership enforcement (`pairing.go:129, 163`). No background sweeper for expired payloads.

### 25. Owner Key Vault & PRF Wrapping (`owner_key_vault`) (Tier 1)
- **Locations:** `00005_e2ee_storage.sql:8-15`, `e2ee.sql:1-50`, `internal/e2eeserver/service.go:166-341, 1428-1456`, `internal/peer/rotation.go:222`.
- **State representation:** Singleton row (`id = 1`) existence + 3 nullable PRF columns (`prf_wrapped_master_key`, `prf_salt`, `prf_credential_id`) + `identity_binding_proto.signing_key_id` vs active server key.
- **Inferred states & transitions:** `Uninitialized` -> `InitializedNoPRF` <-> `InitializedWithPRF`, with orthogonal `BindingStale` substate re-signed on `PutKeyVault` or `RotateServerKey`.
- **Risks / smells:** No DB `CHECK` enforcing all-or-nothing PRF columns. `UpsertOwnerKeyVault` lacks SQL-level identity-immutability protection. `PutKeyVault` uses a two-stage `stepUpChecked` boolean spanning outside and inside `WithTx`.

### 26. Owner PreKey Pool & Per-Peer OPK Cooldown (`owner_prekeys`) (Tier 1)
- **Locations:** `00005_e2ee_storage.sql:17-27`, `00009:4`, `e2ee.sql:52-104`, `internal/e2eeserver/service.go:88-90, 346-598, 1464-1505`.
- **State representation:** Single table with `key_type ('signed'|'onetime')`, `prekey_id = 0` sentinel for signed, nullable `consumed_at`, dual `opk_sig` (column + proto blob), plus in-memory `opkLastFetch map[int64]time.Time` (24h window, max 4096).
- **Inferred states & transitions:** SPK `Absent` <-> `Active`; OPK `Absent` -> `Available` -> `Consumed` (retained forever to preserve unique index); peer quota `Eligible` -> `Claimed` -> `Cooldown` (or rolled back via `releaseOPKQuota`).
- **Risks / smells:** Two distinct lifecycles multiplexed in one table without type-column `CHECK`s. Unbounded growth of consumed OPKs. Dual source of truth for `opk_sig`. Non-atomic in-memory cooldown resets on restart.

### 27. Ratchet State Storage & Prefix-Based Ownership (`ratchet_states`) (Tier 3)
- **Locations:** `00005_e2ee_storage.sql:29-40`, `e2ee.sql:106-126`, `internal/e2eeserver/service.go:738-888`.
- **State representation:** Row absence vs `version >= 1` (`expected_version == 0` = create), `session_id` prefixes (`dm:`, `group-meta:`, `group-sk-self:`, `group-sk-peer:`, `peer-pin:*`, `owner-prekeys`) mapped to nullable `peer_id`/`conversation_id`.
- **Inferred states & transitions:** `Absent` -> `Created(v=1)` -> `Version(N)` -> `CascadeDeleted`.
- **Risks / smells:** `resolveRatchetStateOwner` only runs on create and silently returns `(NULL, NULL)` on `sql.ErrNoRows`, leaving early-written rows permanently orphaned from cascade deletes. No DB `CHECK` forbids both FKs being non-NULL. Missing-row and CAS-conflict return identical `CodeFailedPrecondition`.

### 28. Pending Sender Key Distribution Lifecycle (Backend) (Tier 1)
- **Locations:** `00005_e2ee_storage.sql:42-53, 70-96`, `e2ee.sql:132-186`, `internal/e2eeserver/service.go:924-1272, 1312-1377`, `internal/store/prune.go:16-17, 68-76`.
- **State representation:** `pending_sender_key_distributions` (`acked_at` nullable + `created_at` with 14d/30d TTLs); outbound via `control_outbox` (`deliver_sender_key_distribution`).
- **Inferred states & transitions:** Inbound: `Absent` -> `Pending` -> `Acked` -> `Pruned` (14d) OR `Pending` -> `Expired/Pruned` (30d).
- **Risks / smells:** Once an `Acked` row is pruned at 14d, a late retry with the same `distribution_id` is re-inserted as new and emits a duplicate SSE event. `COALESCE(acked_at, ?)` makes repeated acks indistinguishable from first ack.

### 29. Message E2EE / History Vault Storage States (`messages`) (Tier 1)
- **Locations:** `00005_e2ee_storage.sql:57-63`, `00009:2-3`, `e2ee.sql:128-131`, `internal/e2eeserver/service.go:890-922`.
- **State representation:** Nullable column groups `(transit_header, transit_nonce, transit_ciphertext)`, `(vault_nonce, vault_ciphertext)`, `(signed_envelope_ciphertext, signed_envelope_nonce)`, `cipher_suite`.
- **Inferred states & transitions:** `TransitOnly` -> `SaveMessageVaultCiphertext` -> `Vaulted`.
- **Risks / smells:** No DB `CHECK` enforces all-or-nothing pairing within each group. `UpdateMessageVaultCiphertext` overwrites unconditionally with no CAS guard.

---

## Section 5: Frontend Libraries (`web/src/lib/`)

### 30. Event Stream Connection, Backoff & Resync Lifecycle (Tier 3)
- **Locations:** `web/src/lib/events.ts:26-28, 224-468` (`useEventStream`).
- **State representation:** `status` (`connecting`|`connected`|`reconnecting`|`offline`), 6 effect-local closures (`controller`, `sleepController`, `afterEventId`, `retryDelayMs`, `needsResync`, `hasConnectedOnce`), callback refs, browser `online`/`offline`/`visibilitychange` events.
- **Inferred states & transitions:** `disabled` | `offline` <-> `connecting`/`reconnecting` -> `connected` -> `reauthenticating` | `backing_off` -> `terminated`.
- **Risks / smells:** `enabled` flipping `true -> false` leaves stale `status`. `online`/`offline` listeners race with the `for await` loop. Omitting `onUnauthenticated` silently exits the loop forever without updating `status`.

### 31. E2EE Vault Boot, Setup, Lock/Unlock & Recovery Kit Lifecycle (Tier 1)
- **Locations:** `web/src/lib/e2ee/context.tsx:24-446`, `web/src/lib/e2ee/manager.ts:290-295, 412-423, 888-1071, 1264-1299`, `web/src/lib/e2ee/storage.ts:36-45, 341-434`.
- **State representation:** `E2EEProvider` (`status: checking|needs_setup|locked|unlocked`, `vault`, `setupKit`, `setupError`, `retryCount`, `inflightBootRef`, `mountedRef`) + `E2EEManager` (`masterKey`, `identity`, `localSigningKeyId`, `localBindingProto`, `setupKitConfirmed`, `inflightInit`).
- **Inferred states & transitions:** `checking` -> `needs_setup (initializing | awaiting_kit_confirmation | error)` -> `unlocked` <-> `locked`.
- **Risks / smells:** Dual source of truth between React `status` and `E2EEManager` (direct `manager.lock()`/`unlockWithMasterKey()` does not update React `status`). `"needs_setup"` conflates 3 substates. Concurrent unlock or `boot()` can finish after `signOut()` and flip `status` back to `"unlocked"`. `runInitializeNewVault` saves `masterKey` to `keyCache` before `putKeyVault`, leaving orphaned keys on non-`FailedPrecondition` errors.

### 32. Client Device Pairing Session (v2) (Tier 1)
- **Locations:** `web/src/lib/e2ee/manager.ts:296-305, 1095-1240`, `web/src/lib/e2ee/context.tsx:98, 283-351`.
- **State representation:** `activePairingSession`, `pairingStartSeq`, `inflightPairingUnlock`, `pairingError`.
- **Inferred states & transitions:** `idle` -> `starting` -> `active` -> `unlocking` | `expired` | `cancelled/superseded` -> `idle`.
- **Risks / smells:** Supersession relies on manual `pairingStartSeq` checks after each `await`. Expiration is lazy (`getActivePairingSession()` returns expired sessions). `claimActivePairingSession` awaits the RPC before checking `inflightPairingUnlock`, racing with SSE push claims.

### 33. Per-Message Decryption & History Vault Backfill (Tier 2)
- **Locations:** `web/src/lib/e2ee/manager.ts:306, 321-342, 429-444, 2741-2948`, `web/src/lib/e2ee/hooks.ts:36-102, 378-393`.
- **State representation:** `decryptedMessages` Map, `undecryptableMessages` Set, `inflightDecrypts` Map, `inflightVaultRechecks` Map, `pendingVaultSaves` Map, `decryptErrorCount`.
- **Inferred states & transitions:** `locked` | `unprocessed` -> `decrypting` -> `decrypted_persisted` | `decrypted_pending_vault_save` | `permanently_undecryptable` | `unprocessed` (transient error).
- **Risks / smells:** Fragmented across 5 collections. `pendingVaultSaves` has no background/reconnect flush (only retries on a subsequent cache-hit `decryptMessage` call for the same message).

### 34. Client DM Pairwise Session & OPK Consumption/Replenishment (Tier 1)
- **Locations:** `web/src/lib/e2ee/manager.ts:308-319, 348, 1611-2300`.
- **State representation:** Server-encrypted CAS blobs (`dm:<peerId>`, `owner-prekeys`), in-memory `pendingOpkConsumes`, `peerIdentityCache`, `peerServerKeyCache`.
- **Inferred states & transitions:** `no_session` -> `initiator_pending_init` | `responder_active` -> `active_session` (with simultaneous-init tie-break via `shouldInitiatorWin`).
- **Risks / smells:** `pendingOpkConsumes` is memory-only. `replenishOneTimePreKeys` (`manager.ts:2250-2294`) commits new OPKs to `owner-prekeys` before `uploadPreKeyBundle`; if upload fails, local count is already above threshold so replenishment will not retry.

### 35. Client Group Key Rotation & Membership Echo Suppression (Tier 1)
- **Locations:** `web/src/lib/e2ee/manager.ts:184-200, 346-350, 391-409, 2302-2650, 3390-3555`.
- **State representation:** In-memory `pendingSenderKeyRotation`, `pendingMetaKeyRotation`, `processedMembershipEventIds`, `handledSelfRemovalCounts`, `groupMetaKeys` + persisted `group-meta:<groupId>` (`pendingMetaKeyRotation`) and `group-sk-self:<groupId>` (`lastRotatedServerKeyId`).
- **Inferred states & transitions:** `steady` -> `rotation_pending` (time/iteration, departed member, server key rotation, local/remote removal) -> `steady` (`rotateGroupKeys`).
- **Risks / smells:** Persistence asymmetry (`pendingMetaKeyRotation` persisted; `pendingSenderKeyRotation` and `handledSelfRemovalCounts` memory-only). Stale `handledSelfRemovalCounts` on a missed SSE event can suppress a future removal of a re-added peer. `rotateGroupKeys` clears pending flags even when `distributeSenderKeyToMembers` swallows per-member errors (`manager.ts:2507-2510, 3546-3549`).

### 36. Client Pending Sender Key Distribution Two-Phase Cache & Drain (Tier 1)
- **Locations:** `web/src/lib/e2ee/manager.ts:331-334, 3018-3217`, `web/src/lib/e2ee/storage.ts:41, 544-614`.
- **State representation:** `sealedPendingDistributions` Map + IndexedDB `pending-distributions` + pagination cursor closures + return union `"applied" | "discarded" | "retry"`.
- **Inferred states & transitions:** `unprocessed` -> `decrypted_cached` -> `installed` -> `acked` (`applied`) | `discarded` | `retry`.
- **Risks / smells:** No per-`distributionId` in-flight lock; concurrent SSE push, `syncAfterUnlock`, and `decryptGroupTransitMessage` retry fallback can race and run `decryptPairwisePayload` twice before `saveCachedDistribution` completes.

### 37. Peer TOFU Pin & Ratchet Version Rollback-Floor (Tier 2)
- **Locations:** `web/src/lib/e2ee/manager.ts:319, 351, 468-544, 1301-1610`, `web/src/lib/e2ee/storage.ts:39-40, 436-542`.
- **State representation:** 4 layers: `manager.pinnedPeers`/`localRatchetVersions`, `storage.ts` `memoryPins`/`memoryVersions`, IndexedDB `peer-pins`/`ratchet-versions`, server `peer-pin:<peerId>` & `version`.
- **Inferred states & transitions:** `unpinned` -> `pinned(v1)` -> `pinned(key_rotated)` | `rollback_or_tamper_error` | `reset`.
- **Risks / smells:** Silent fallback to in-memory maps on IndexedDB errors (`storage.ts:447-470, 500-526`) can create split-brain rollback floors across tabs/reloads.

### 38. Cached Message Status & Delivery Monotonicity (Tier 1)
- **Locations:** `web/src/lib/messages.ts:56-236`.
- **State representation:** TanStack Query cached `Message` (`status`, `deliveredCount`, `pendingCount`, `failedCount`, `errorMessage`).
- **Inferred states & transitions:** `PENDING` -> `SENT` | `FAILED` (-> `PENDING` when `allowRetryTransition: true`).
- **Risks / smells:** `shouldKeepExistingStatus` is only enforced in `upsertMessageInCache` for `incoming.status === PENDING`; `updateMessageStatusInCache` (`L149-185`) and `updateMessageDeliveryInCache` (`L191-236`) overwrite blindly, allowing out-of-order SSE events to regress `SENT` to `PENDING` or lower counts.

### 39. Crypto-Core WASM Singleton Initialization (Tier 3)
- **Locations:** `web/src/lib/e2ee/wasmLoader.ts:49-143`.
- **State representation:** Module-level `loadPromise` and `initialized`.
- **Inferred states & transitions:** `unloaded` -> `loading` -> `ready` (or back to `unloaded` on error).
- **Risks / smells:** Synchronous `getCryptoCoreWasm()` throws at runtime if called before `loadCryptoCoreWasm()` resolves; readiness is not encoded in types.

### 40. Async Decryption React Hooks (5 Sibling Hooks) (Tier 2)
- **Locations:** `web/src/lib/e2ee/hooks.ts:36-376` (`useDecryptedMessages`, `useDecryptedGroupNames`, `useDecryptedInviteNames`, `useDecryptedContactNames`, `useDecryptedSystemEventNames`).
- **State representation:** Per-hook `useState<Map<string, string>>`, input refs, string-concatenated `sig`, effect-local `cancelled`, plus `status` and `version` from `useE2EE()`.
- **Inferred states & transitions:** `empty` -> `seeded_locked`/`seeded_cached` -> `decrypting_async` -> `populated` | `cancelled`.
- **Risks / smells:** Global `version` bump on any `E2EEManager.emit()` cancels and restarts all 5 mounted hooks even on unrelated changes. `useDecryptedMessages` streams chunks while the other 4 buffer until completion.

---

## Section 6: Frontend Pages & UI Components

### 41. Auth, Routing & E2EE Setup Gate (`App.tsx`) (Tier 1)
- **Locations:** `web/src/App.tsx:128-159, 161-320, 337-423`.
- **State representation:** `authStatusQuery`, `e2ee.status`, `e2ee.setupKit`, `e2ee.setupError`, `signingOut`, `useEventStream({ enabled: true })`, plus imperative `setQueryData(queryKeys.authStatus, ...)` in 4 files (`App.tsx`, `LoginPage.tsx`, `SetupPage.tsx`, `SettingsPage.tsx`).
- **Inferred states & transitions:** `loading_auth` -> `auth_error` | `needs_setup` | `unauthenticated` | `authenticated` (`e2ee_generating` | `e2ee_kit_ready` | `e2ee_setup_error` | `app_shell`).
- **Risks / smells:** `setupKit` silently shadows `setupError` if both are non-null (`App.tsx:270-303`). `useEventStream({ enabled: true })` runs unconditionally even during `e2ee.status === "needs_setup"`.

### 42. E2EE Unlock / Pairing / Recovery Banner (`UnlockBanner.tsx`) (Tier 1)
- **Locations:** `web/src/components/UnlockBanner.tsx:21-424`.
- **State representation:** `mode` (`choose`|`pair`|`recovery`), `codeInput`, `busy`, `error`, `notice`, `pairingSession`, `pairingNowMs`, `pairingCopied`, `startReqIdRef`, `cancelPairingRef`, `e2ee.pairingError`.
- **Inferred states & transitions:** `checking`/`hidden` | `locked` -> `choose_idle` -> `prf_unlocking` | `pair_starting` -> `pair_active` -> `pair_checking` | `pair_expired` | `pair_start_failed` | `recovery_editing` -> `recovery_submitting`.
- **Risks / smells:** Single `busy` shared across 4 async actions. `handleCheckPairing` (`L136-156`) does not check `startReqIdRef`, so cancelling while in-flight lets completion mutate `mode="choose"`. Status-change reset (`L77-87`) omits `codeInput`.

### 43. Device Pairing Approval & QR Scanner Workflow (`SettingsPage.tsx`) (Tier 1)
- **Locations:** `web/src/pages/SettingsPage.tsx:104-295, 981-991, 1066-1231`.
- **State representation:** `pairingPanelOpen`, `pairingInput`, `pendingPairing`, `pairingNowMs`, `pairingBusy`, `pairingScanning`, `pairingVideoRef`, `pairingStreamRef`, `scanRequestIdRef`, shared `e2eeNotice`/`e2eeError`.
- **Inferred states & transitions:** `closed` -> `input_idle` -> `camera_scanning` | `verifying_code` -> `preview_active` -> `approving` | `preview_expired` -> `closed`.
- **Risks / smells:** Panel is not gated on `e2ee.status === "unlocked"`. "Close" button (`L1072`) is enabled during `pairingBusy` with no cancellation check in `preparePairingFromCode` or `handleApprovePairing`. Camera `MediaStream` cleanup relies on manual `scanRequestIdRef` checks across async steps.

### 44. Cross-Section Step-Up Re-Auth & Server Key Rotation Focus (`SettingsPage.tsx`) (Tier 4)
- **Locations:** `web/src/pages/SettingsPage.tsx:37-43, 95-120, 297-360, 405-672, 976-1065, 1233-1274, 1425-1431`.
- **State representation:** Single `stepUp: StepUpRequest | null` slot, `stepUpMutation`, `confirmDeleteId`, `confirmRotateServerKey`, `restoreRotateFocusRef`, `prfBusy`, `recoveryKitView`, `confirmResetFreshness`, `resetFreshnessBusy`, `sessionError`, `logoutMutation`.
- **Inferred states & transitions:** `idle` -> `prompting(section)` -> `verifying_passkey` -> `retrying_original_action` -> `idle`. Server key sub-machine coordinates focus via `restoreRotateFocusRef` + `useEffect` (`L538-552`).
- **Risks / smells:** Second step-up silently overwrites active one without running `returnFocus`. Encryption sub-panels share `e2eeNotice`/`e2eeError` with no mutual exclusion or auto-reset when E2EE locks. `logoutMutation` encodes partial `e2ee.signOut()` failure inside `onSuccess`.

### 45. Group Members Panel Multi-Confirmation & Key-Rotation Recovery (`GroupMembersPanel.tsx`) (Tier 4; persisted warning in Tier 1)
- **Locations:** `web/src/components/GroupMembersPanel.tsx:46-1093`.
- **State representation:** `renameDraft`/`renameDirty`, `inviteContactId`, 4 independent confirmation states (`confirmPromotePeerId`, `confirmRemovePeerId`, `confirmStepDown`, `confirmLeave` + `successorPeerId`), `actionError`, `statusNotice`, `rotationWarning`, 12 mutations collapsed into `isBusy`.
- **Inferred states & transitions:** `idle` -> `confirming_*` -> `mutating` -> `idle` | `rotation_failed_warning` -> `retrying_rotation`.
- **Risks / smells:** Partial mutual exclusion lets multiple confirmations open simultaneously. Mutations leave confirmations open on error. Critical `rotationWarning` retry state is lost when the panel unmounts on close (`L33`).

### 46. Invite Lifecycle & Linked Contact Row Actions (`ContactsPage.tsx`) (Tier 4)
- **Locations:** `web/src/pages/ContactsPage.tsx:35-210, 218-675`.
- **State representation:** Redeem (`inviteInput`, `connectingHost`, `redeemError`, `redeemMutation`), Create/Revoke (`inviteLabel`, `createdInvite`, `inviteActionStatus`, `copiedTarget`, `inviteError`, `confirmRevokeId`), Contacts (`confirmRemoveId`, `contactError`, `editingNicknameId`, `nicknameDraft`).
- **Risks / smells:** `editingNicknameId` and `confirmRemoveId` allow simultaneous rename and remove on the same row. Inline rename stays open and submittable if E2EE locks. `createdInvite`/`inviteActionStatus`/`copiedTarget` must be reset in lockstep in 3 places.

### 47. Message Inspection Overlays & Double-Tap Gesture (`ChatPage.tsx`) (Tier 4)
- **Locations:** `web/src/pages/ChatPage.tsx:76-80, 407-487, 587-595, 1344-1398`.
- **State representation:** `openMenu`, `detailsMessageId`, `membersOpen`, `lastTapRef`.
- **Inferred states & transitions:** `idle` -> `tap_pending` -> `menu_open` -> `details_open` -> `idle`.
- **Risks / smells:** No mutual exclusion between `openMenu`, `detailsMessageId`, and `membersOpen` (forcing `GroupMembersPanel.tsx:88` to query the DOM for `[role="dialog"][aria-modal="true"]` on Escape). If the target message leaves the cache, `openMenu` stays non-null while rendering `null`, keeping document listeners attached.

### 48. Chat Thread Auto-Scroll / Stick-to-Bottom (`ChatPage.tsx`) (Tier 4)
- **Locations:** `web/src/pages/ChatPage.tsx:582-624, 636-643`.
- **State representation:** `sendScrollCount`, `previousNewestIdRef`, `handledSendScrollCountRef`, `isNearBottomRef`, `bottomRef`.
- **Inferred states & transitions:** `initial_load` -> `stick_to_bottom` <-> `scrolled_up`.
- **Risks / smells:** Reconstructed from 4 refs + 1 synthetic counter reconciled in `useEffect`. Empty initial conversation leaves `previousNewestIdRef` null so the first later message is treated as `isInitialLoad` even if the user scrolled.
