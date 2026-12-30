---
status: active
---
# Explicit State Machines Refactor

## Goal

Replace all 48 implicit and semi-explicit state machines across Wicket's Go backend, SQLite schema, Rust/WASM crypto-core, and TypeScript/React frontend with explicit state types, centralized transition guards, and database invariants across 4 MRs (ordered Tier 1 -> Tier 2 -> Tier 3 -> Tier 4). Fix the concrete correctness and security bugs directly surfaced by each tier's refactor with regression tests.

Out of scope: new product features (tracked in `ROADMAP.md`), backward compatibility with `v0.1.x` databases/peers or unreleased `v0.2.0` E2EE blobs (`v0.2.0` is an unreleased breaking release), introducing external state-machine libraries (such as XState), and user-facing documentation changes.

## Users

### Jobs to be done
- Wicket maintainers: modify E2EE, messaging, group, auth, transport, and UI lifecycles with compiler-checked state types, centralized transition guards, and SQLite invariants so impossible states and cross-layer races cannot slip through review.
- Self-hosted end users: unlock E2EE vaults, pair devices, rotate group keys, exchange messages, and interact with UI confirmations reliably without stuck states, status regressions, or security edge cases.

### User stories
1. As a Wicket maintainer, I want cross-layer E2EE, pairing, sender-key, ratchet, message delivery, and group membership lifecycles modeled as explicit state types with single-owner transitions, so that concurrent events cannot produce split-brain or invalid states.
2. As a Wicket maintainer, I want SQLite `CHECK` constraints, partial unique indexes, and guarded `WHERE status = ...` updates on core domain tables, so that impossible combinations (such as a peer being both a contact and blocked, or an invite being both consumed and revoked) are rejected at the storage boundary.
3. As a Wicket maintainer, I want transport, worker, stream, and UI widget lifecycles modeled with closed enums or discriminated unions, so that shutdown ordering, backoff bounds, and modal mutual exclusion are enforced by the compiler and deterministic tests.
4. As a self-hosted end user, I want device pairing, vault unlock, group key rotation, and message status updates to recover cleanly from transient errors and out-of-order events, so that sessions never wedge or lose security guarantees.

## Decisions

### Interfaces

Use native closed state types with pure transition functions and explicit error returns in each language. No external state-machine libraries.

Rejected: adopting XState or another external state-machine library, because native Go enums, Rust tagged enums, and TypeScript discriminated unions with pure transition helpers give compile-time exhaustiveness with zero new dependencies.

#### Go backend (typed states, guarded transitions, `Observer` parity)

```go
// Explicit auth outcome replaces VerifiedPeer.Bootstrapped bool.
type InboundAuthOutcome interface{ inboundAuthOutcome() }

type AuthVerified struct{ Peer VerifiedPeer }
type AuthBootstrapped struct{ Peer VerifiedPeer; Source string }
type AuthRejected struct{ Reason AuthRejectReason; Err error }

// Explicit server-key 3-cache entry replaces 3 independent TTL maps.
type ServerKeyCacheEntry struct {
    Kind      ServerKeyCacheKind // Positive | Negative | Mismatch
    Key       *ServerKeyRecord   // non-nil only when Kind == Positive
    ExpiresAt time.Time
}

// Explicit worker/engine delivery outcome replaces untyped progressed bool.
type DeliveryOutcome uint8
const (
    DeliverySucceeded DeliveryOutcome = iota
    DeliveryRetry
    DeliveryServerKeyBackoff
    DeliveryPermanentFailure
    DeliveryOrphaned
)

// Explicit app background lifecycle replaces bgStarted/bgStopped/bgTimedOut bools.
type BackgroundState uint8
const (
    BgNotStarted BackgroundState = iota
    BgRunning
    BgStoppedBeforeStart
    BgStopping
    BgStoppedClean
    BgStopTimedOut
)

// Observer parity for server-key decrypt backoff on controloutbox.Observer
// (producer-prefixed, infallible, synchronous, no ctx - matching AGENTS.md).
type Observer interface {
    ControlOutboxTaskDelivered(taskID, peerID int64, rpcType string)
    ControlOutboxAttemptFailed(taskID, peerID int64, rpcType string, permanent bool, err error)
    ControlOutboxServerKeyDecryptBackoff(taskID, peerID int64, rpcType string, nextAttemptAt time.Time, exhausted bool)
}
```

#### Rust / WASM crypto-core (tagged phase enum + monotonic guards)

```rust
// Replaces 4 orthogonal Option/bool fields (16 combinations -> 3 valid phases).
pub enum RatchetPhase {
    InitiatorPendingInit {
        dhr_pub: [u8; 32],
        cks: ChainKey,
        pending_init: InitExt,
    },
    ResponderAwaitingFirstMsg,
    Established {
        dhr_pub: [u8; 32],
        cks: ChainKey,
        ckr: ChainKey,
    },
}

// Deserializers validate phase invariants and return Err(ProtoError::InvalidState).
// Wire encodings remain compliant with docs/reference/encryption-protocol.md (RatchetPhase
// and PQXDH mode stay internal unless the protocol spec is updated in the same MR).
// Double Ratchet skipped-key decrypt records accepted init fingerprints in both Go and Rust.
// SenderKeyReceiverStore::record_meta_key enforces monotonic version checks identically
// to install_distribution and Go GroupMetaKeyStore::Install.
// PQXDH handshake mode uses an explicit enum (WithOneTimePreKey(Opk) | SignedPreKeyOnly)
// instead of magic onetime_prekey_id == 0.
```

#### TypeScript / React frontend (discriminated unions + single-owner reducers)

```ts
// E2EEManager owns VaultState and emits snapshots to E2EEProvider (single source of truth).
export type VaultState =
  | { phase: "checking" }
  | { phase: "needs_setup"; substate: "generating" }
  | { phase: "needs_setup"; substate: "awaiting_kit_confirm"; kit: RecoveryKit }
  | { phase: "needs_setup"; substate: "error"; error: Error }
  | { phase: "locked"; pairing: PairingClientState }
  | { phase: "unlocked" };

export type PairingClientState =
  | { phase: "idle" }
  | { phase: "starting"; seq: number }
  | { phase: "active"; seq: number; session: PairingSession }
  | { phase: "unlocking"; seq: number; session: PairingSession }
  | { phase: "expired"; seq: number }
  | { phase: "error"; seq: number; message: string };

// Pure monotonic transition for cached message status & delivery counts.
export function mergeMessageStatus(
  current: MessageStatusSnapshot,
  incoming: MessageStatusSnapshot,
  opts?: { allowRetryTransition?: boolean },
): MessageStatusSnapshot;

// Narrow UI modals/confirmations use single discriminated unions (mutual exclusion by type).
export type ChatOverlay =
  | { kind: "none" }
  | { kind: "menu"; messageId: string; anchor: Rect }
  | { kind: "details"; messageId: string }
  | { kind: "members" };
```

### Data model

Add forward Goose migrations starting at `00010_` (split cleanly across Tier 1, Tier 2, and Tier 3 MRs: `00010_`, `00011_`, `00012_`) that enforce storage invariants via SQLite `CHECK` constraints, partial unique indexes, and guarded `UPDATE ... WHERE` transitions. Existing `00009` development databases are normalized and migrated cleanly in place; `v0.1.x` databases remain refused by `v0.2.0`.

| Tier | Table(s) | Invariants & guarded transitions |
|---|---|---|
| Tier 1 | `owner_key_vault` | `CHECK` enforcing all-or-nothing PRF columns (all 3 NULL or all 3 non-NULL); identity immutability guard on upsert. |
| Tier 1 | `owner_prekeys` | `CHECK` tying `key_type` (`signed` vs `onetime`) to valid `prekey_id` and `consumed_at` rules; single source of truth for `opk_sig`. |
| Tier 1 | `messages`, `message_deliveries`, `outbox` | `CHECK` on valid `(direction, status, is_system)` tuples and all-or-nothing transit/vault/envelope column groups; guarded `UPDATE` status transitions (`WHERE status = ...`); centralized aggregate status computation; CAS guard on vault backfill writes. |
| Tier 1 | `conversations` | `CHECK` coupling `kind`, `own_role`, and `left_at` (active group requires non-empty `own_role`; left group requires `own_role = ''`; DM forbids group-only columns). |
| Tier 1 | `pending_sender_key_distributions` | Explicit ack transition distinguishing first ack from repeated ack; bounded replay protection aligned with prune window. |
| Tier 2 | `peers` | `CHECK (NOT (is_contact = 1 AND is_blocked = 1))`; explicit promotion/block transitions that do not silently clear `is_blocked` on upsert. |
| Tier 2 | `server_keys` | `CHECK ((is_active = 1 AND retired_at IS NULL) OR (is_active = 0 AND retired_at IS NOT NULL))`; partial unique index enforcing at most one active key per `suite_id`. |
| Tier 2 | `peer_keys` | Partial unique index enforcing at most one active (`valid_until IS NULL`) key per `(peer_id, suite_id)`; rotation retires old/intermediate keys before inserting the new active key; explicit resolution rejects expired fallback when an active/grace key is required. |
| Tier 2 | `invites` | `CHECK (NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL))`; revoke queries require `expires_at > ?` so `Expired -> Revoked` is forbidden. |
| Tier 2 | `group_invites`, `dm_requests` | `CHECK` forbidding impossible `(direction, status)` pairs (e.g. `outgoing`+`declined`, `incoming`+`cancelled`); guarded `UPDATE ... WHERE status = 'pending'`; partial unique index on pending `dm_requests(peer_id, direction)`; separate transport-failure handling from user decline/expiry. |
| Tier 2 | `auth_tokens`, `sessions` | Centralized token/session validity predicates; `DeleteExpiredSessions` cleans idle-expired rows; `requireStepUp` verifies session validity (expiry + idle) in addition to `created_at`. |
| Tier 3 | `ratchet_states` | `CHECK (NOT (peer_id IS NOT NULL AND conversation_id IS NOT NULL))`; distinct error codes for missing-row vs CAS version conflict; backfill/resolve owner cleanly so early rows are not orphaned from cascade deletes. |

### Data flow

Cross-layer lifecycles follow single-owner state progression: the core domain owner validates transitions and emits immutable state snapshots outward to React state, SSE subscribers, and SQLite.

```mermaid
flowchart LR
    subgraph VaultFlow["Single-Owner E2EE Vault & Pairing"]
        EM["E2EEManager (owns VaultState & PairingClientState)"]
        EP["E2EEProvider (subscribes to snapshots)"]
        UI["App & UnlockBanner (renders discriminated union)"]
        EM -->|"typed state snapshot"| EP
        EP --> UI
        UI -->|"intent (unlock, pair, signOut)"| EM
    end

    subgraph DistFlow["Serialized Sender-Key Distribution & Rotation"]
        Lock["Per-distributionId in-flight lock"]
        Cache["Sealed IndexedDB cache"]
        Store["Rust SenderKeyReceiverStore (monotonic meta keys)"]
        Ack["Backend Ack RPC"]
        Lock --> Cache --> Store --> Ack
    end
```

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Retrying: transient error within window
    Retrying --> Retrying: backoff or server-key decrypt backoff within window
    Pending --> Sent: all recipients delivered
    Retrying --> Sent: all recipients delivered
    Pending --> Failed: permanent error or window exhausted
    Retrying --> Failed: permanent error or window exhausted
    Failed --> Pending: explicit RetryMessage
```

Key flow invariants enforced by the refactor:
- **OPK replenishment ordering:** upload new OPKs via `uploadPreKeyBundle` before committing the updated pool to `owner-prekeys` (or roll back on upload failure) so failed uploads always retry.
- **Group key rotation persistence:** persist `pendingSenderKeyRotation` alongside `pendingMetaKeyRotation`, and only clear pending rotation flags after distribution succeeds for all target members.
- **Serialized distribution drain:** guard each `distributionId` with an in-flight lock across SSE push, post-unlock sync, and group-decrypt retry so a pairwise DM ratchet payload is never decrypted twice concurrently.
- **Monotonic message cache updates:** route `upsertMessageInCache`, `updateMessageStatusInCache`, and `updateMessageDeliveryInCache` through one monotonic reducer so out-of-order SSE events cannot regress `SENT` to `PENDING` or decrease delivery counts.
- **Auth & sign-out fencing:** generation/epoch tokens fence in-flight `boot()`, unlock, and pairing claims against `signOut()` or cancellation so stale completions cannot overwrite newer state.

### Technology

Not relevant: stays on the existing Go, SQLite, Rust/WASM, and TypeScript/React stack with no new dependencies or state-machine libraries.

### Security and privacy

Each tier MR fixes the concrete security and correctness bugs surfaced by making its state machines explicit, with dedicated regression tests:

| Tier | Bug / security risk | Explicit state-machine fix |
|---|---|---|
| Tier 1 | Double Ratchet deserializers accept impossible 4-optional combinations; Go/Rust diverge on skipped-key `RecordAcceptedInit`. | Closed 3-phase `RatchetPhase` enum with strict deserializer validation and Go/Rust parity on skipped-key init recording. |
| Tier 1 | Rust `SenderKeyReceiverStore::record_meta_key` skips monotonicity check; `deserialize` allows `current=None` with non-empty `previous`. | Enforce `check_meta_key_version_monotonic` in `record_meta_key` and cross-field invariant checks in `deserialize`. |
| Tier 1 | Backend pairing `creatorSessionID == 0` sentinel silently disables ownership checks; expired payloads linger in memory. | Require non-zero owner session ID on creation/access and run periodic expiry sweep for pairing sessions. |
| Tier 1 | `replenishOneTimePreKeys` commits new OPKs locally before `uploadPreKeyBundle` succeeds, halting future replenishment on failure. | Upload prekey bundle before committing local `owner-prekeys` state (or roll back on failure). |
| Tier 1 | Concurrent SSE push, unlock sync, and decrypt fallback can double-decrypt the same DM sender-key distribution. | Serialize processing per `distributionId` with an in-flight lock before pairwise decryption. |
| Tier 1 | `rotateGroupKeys` clears pending rotation flags even on partial distribution failure; `pendingSenderKeyRotation` is memory-only. | Persist pending sender-key rotation and retain pending flags whenever any member distribution fails. |
| Tier 1 | `updateMessageStatusInCache` and `updateMessageDeliveryInCache` allow out-of-order SSE events to regress status or counts. | Enforce monotonic status and delivery count merging across all message cache mutators. |
| Tier 1 | Messaging outbox `backoffServerKeyDecrypt` ignores `maxRetryWindow`, creating an unbounded retry loop. | Enforce `maxRetryWindow` consistently in `backoffServerKeyDecrypt` (and in control outbox in Tier 3). |
| Tier 2 | `VerifiedPeer.Bootstrapped = true` bypasses signature verification in `Authenticator.Verify`. | Replace boolean with explicit `InboundAuthOutcome` union so signature-verified and bootstrapped paths are distinct types. |
| Tier 2 | `peers` allows impossible `(is_contact=1, is_blocked=1)`; `UpsertPeer` silently clears `is_blocked`. | Add SQLite `CHECK` constraint and explicit trust/block transition helpers. |
| Tier 2 | `invites` allows `Expired -> Revoked` and simultaneous `consumed_at` + `revoked_at`. | Add SQLite mutual-exclusion `CHECK` and `AND expires_at > ?` guard on revoke queries. |
| Tier 2 | `group_invites` and `dm_requests` allow unguarded status overwrites and duplicate pending `dm_requests`. | Add `WHERE status = 'pending'` guards, direction/status `CHECK`s, and pending partial unique index on `dm_requests`. |
| Tier 2 | `requireStepUp` checks only `created_at`, assuming prior middleware validated session expiry and idle timeout. | Verify full session validity (hard expiry + idle timeout + step-up window) inside `requireStepUp`. |
| Tier 2 | `serverKeyFetcher` `setNegative` does not clear `posCache`, allowing simultaneous positive and negative cache entries. | Consolidate into a single typed cache map per URL so setting one state overwrites any previous state atomically. |

### Observability

- Keep existing structured logging and `Observer` patterns (per `AGENTS.md`).
- Add `Observer` notification parity on `controloutbox` `backoffServerKeyDecrypt` (`ControlOutboxServerKeyDecryptBackoff`) so retry and exhaustion transitions are deterministically observable in tests and telemetry. (`internal/messaging` continues using synchronous `DrainDue` tests without adding an unneeded observer.)
- Emit structured warning logs whenever a deserializer, transition guard, or SQLite invariant rejects an unexpected/invalid state transition.
- Working signal per step: all automated unit, integration, migration, and E2E suites pass with zero unexpected transition-rejection warnings.

### Performance

Not relevant: replacing implicit flags and scattered conditionals with explicit state types, transition guards, and SQLite `CHECK` constraints does not change hot-path algorithms or complexity.

### Delivery

- Deploy order: single-binary self-hosted deploy (`v0.2.0` breaking release). Per `CHANGELOG.md`, `v0.1.x` databases are refused and require a fresh DB; forward Goose migrations starting at `00010_` upgrade existing `00009` dev databases cleanly on startup.
- Flag: Not relevant: internal state-machine refactor in an unreleased `v0.2.0` release; no feature flags.
- Rollback: roll forward with a patch release per `CONTRIBUTING.md` (never delete or re-point published SemVer tags). Rollback trigger signals: spike in structured transition-rejection warnings, E2EE decrypt error counters, or outbox permanent-failure spikes.
- Repo rules: follow `AGENTS.md` (strict linting, deterministic tests, no-CGO SQLite, `make gen`, commit-per-step workflow, documentation sync) and `CONTRIBUTING.md` (SemVer and roll-forward rollback policy).

## Verification

Verification is 100% automated per tier MR. No manual QA steps are needed because every state transition, SQLite constraint, concurrency race, and UI interaction is deterministically testable via unit/integration tests, `Observer` hooks, injected clocks, and E2E harnesses.

| Layer | Automated verification | What it proves |
|---|---|---|
| Go backend & SQLite | `go test -race -shuffle=on -count=10 <modified packages>` + `make test` | Valid/invalid transitions, guarded SQL updates, `CHECK` constraints and partial unique indexes reject impossible states, `00009 -> 00010+` migration cleanliness, no data races. |
| Rust / WASM crypto-core | `make lint && make test` (includes `make wasm`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`) + `make hax && make proverif` whenever `crypto-core/crates/proto` changes | `RatchetPhase` deserializer invariants, Go/Rust parity on skipped-key `RecordAcceptedInit`, `record_meta_key` monotonicity, PQXDH explicit mode enum. |
| Frontend TypeScript / React | `cd web && node --run test` (repeated parallel runs on modified suites) + `make lint` | Exhaustive discriminated unions, single-owner vault/pairing transitions, per-`distributionId` lock, OPK upload-before-commit, monotonic message cache, modal mutual exclusion. |
| End-to-end & build | `make gen && make lint && make test && make test-e2e && make build` | Full cross-layer flows (vault setup/unlock, device pairing, group rotation, message delivery, key rotation) compile cleanly (`CGO_ENABLED=0`) and pass with zero warnings. |

## Documentation

Not relevant: internal state-machine refactor with no user-facing or `AGENTS.md` documentation changes (any Tier 1-3 MR that alters a wire or storage layout documented in `docs/reference/encryption-protocol.md` updates that spec in the same MR, per `AGENTS.md`).

## Steps

- [x] 1. Tier 1: Refactor cross-layer E2EE, pairing, sender-key, ratchet, message delivery, and group membership state machines (MR)
  - Done when:
    - All Tier 1 lifecycles have explicit state types and single-owner transition guards: Vault/Unlock (SQLite + `E2EEManager` + `E2EEProvider` + setup/unlock UI), Device Pairing v2 (backend + manager + unlock/settings UI), Group Key Rotation & Sender Key Distribution (Rust + backend + client + persisted rotation-warning state in `E2EEManager`), Double Ratchet & PQXDH (Go + Rust + OPK replenishment), Outgoing Message & Per-Recipient Delivery (backend + frontend monotonic cache), and Group Membership/Role/Fold.
    - Forward Goose migration `00010_` enforces Tier 1 SQLite invariants (`owner_key_vault`, `owner_prekeys`, `messages`, `conversations`) and upgrades `00009` fixtures cleanly; `docs/reference/encryption-protocol.md` is updated in the same MR if any documented wire or storage layout changes.
    - All Tier 1 bugs listed under Security and privacy have regression tests and pass under `-race -shuffle=on -count=10` and repeated Vitest runs (proving User stories 1, 2, 4).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`; `make hax && make proverif` if `crypto-core/crates/proto` changed; `-count=10` stress runs on modified Go tests and repeated parallel runs on modified Vitest suites.

- [x] 2. Tier 2: Refactor domain and security state machines (MR)
  - Needs: 1
  - Done when:
    - All Tier 2 lifecycles have explicit state types and guarded transitions: Peer Verification/Trust/Block & Display-Name provenance, Local/Peer Signing Key Rotation & Inbound Auth (`InboundAuthOutcome` + single typed server-key cache), Server Onboarding/Auth Tokens/Sessions/WebAuthn Challenges, 1-on-1 & Group Invites + DM Requests, Per-Message Decryption & History Vault Backfill (with scoped hook invalidation and pending-save flush), and Peer TOFU Pin & Ratchet Version Rollback-Floor.
    - Forward Goose migration `00011_` enforces Tier 2 SQLite invariants (`peers`, `server_keys`, `peer_keys`, `invites`, `group_invites`, `dm_requests`, `auth_tokens`, `sessions`) and upgrades cleanly.
    - All Tier 2 bugs listed under Security and privacy have regression tests and pass stress runs (proving User stories 2, 4).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`; `-count=10` stress runs on modified Go tests and repeated parallel runs on modified Vitest suites.

- [x] 3. Tier 3: Refactor infrastructure, transport, and worker lifecycles (MR)
  - Needs: 2
  - Done when:
    - All Tier 3 lifecycles have explicit state types and guards: Event Stream (backend cursor/broker + frontend reconnect/backoff/unauthenticated handling), Control Outbox (with `maxRetryWindow` and `Observer` parity on `backoffServerKeyDecrypt`) & Outbound `DeliveryEngine` (`DeliveryOutcome`), App Background Worker & Shutdown (`BackgroundState`), Server DEK/KEK Wrapping & Offline Rotation, `ratchet_states` Ownership & CAS errors (with DB `CHECK`), and Crypto-Core WASM Loader readiness.
    - Forward Goose migration `00012_` enforces the `ratchet_states` `CHECK` constraint and upgrades cleanly; deterministic tests cover shutdown ordering, backoff exhaustion, stream disable/unauth handling, and `ratchet_states` ownership without bare `time.Sleep` (proving User story 3).
  - Checks: `make gen && make lint && make test && make test-e2e && make build`; `-count=10` stress runs on modified Go tests and repeated parallel runs on modified Vitest suites.

- [ ] 4. Tier 4: Refactor narrow local UI and CLI listener state machines and delete this plan (MR)
  - Needs: 1, 2, 3
  - Done when:
    - All Tier 4 lifecycles use explicit discriminated unions or config enums: Settings step-up re-auth & key-rotation focus, Group Members Panel mutually exclusive confirmations & rendering of persisted rotation warning, Contacts Page invite & row actions, Chat Page mutually exclusive overlays/double-tap & auto-scroll, and Server Serve/Proxy listener mode (unified across serve and healthcheck) (proving User stories 3, 4).
    - Useful decisions and references moved to code comments or the MR description; deferred work has issues; this file and `docs/deltas/explicit-state-machines/` deleted.
  - Checks: `make lint && make test && make test-e2e && make build`; repeated parallel runs on modified Vitest suites and `-count=10` on modified Go CLI tests.

## References

- [explicit-state-machines/inventory.md](explicit-state-machines/inventory.md): full 48-item audit with exact file/line locations, current implicit representations, inferred transitions, tier mapping, and per-machine risks across Tiers 1-4.
- [explicit-state-machines/diagrams.md](explicit-state-machines/diagrams.md): tiered visual Mermaid state-diagram map grouping all 48 machines from Tier 1 to Tier 4.
- [docs/reference/encryption-protocol.md](../reference/encryption-protocol.md): canonical E2EE protocol specification governing Double Ratchet, PQXDH, Sender Keys, Group Metadata Keys, and Device Pairing v2 invariants.
- [CHANGELOG.md](../../CHANGELOG.md): documents `v0.2.0` unreleased breaking-release scope and fresh-DB policy from `v0.1.x`.
- [CONTRIBUTING.md](../../CONTRIBUTING.md): defines SemVer release and roll-forward rollback policy referenced in Delivery.
