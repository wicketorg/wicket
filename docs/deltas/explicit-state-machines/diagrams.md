# Wicket Implicit State Machines - Visual Map

Supporting visual map for [explicit-state-machines.md](../explicit-state-machines.md) (the delta plan wins on any conflict). See [inventory.md](inventory.md) for the full 48-item audit with line references.

All 48 implicit and semi-explicit state machines in Wicket, grouped and ordered from **broadest / highest-priority** (cross-layer security and delivery backbones) to **narrowest / lowest-priority** (local UI widgets and config modes).

> **Legend for smells in this doc:**
> - **Dual/Triple Source of Truth:** Same logical state stored in 2+ places without atomic synchronization.
> - **Impossible State Representable:** Orthogonal booleans/nullables allow combinations that should never exist.
> - **Hidden Substate:** Distinct operational phase collapsed into another state or tracked via an ad-hoc flag/ref.
> - **Unguarded Transition:** State mutation does not verify the expected prior state.

---

## Priority Overview

| Tier | Scope & Priority | Flows Covered |
|---|---|---|
| **Tier 1** | Cross-layer security, E2EE & core messaging backbones | Vault/Unlock, Device Pairing, Sender Key Rotation, Double Ratchet/PQXDH, Message Delivery, Group Membership/Fold |
| **Tier 2** | High-impact domain & security lifecycles | Peer Verification/Trust, Key Rotation & Inbound Auth, Auth/Onboarding/Sessions, Invites & DM Requests, Message Decrypt/Backfill, TOFU Rollback-Floor |
| **Tier 3** | Infrastructure, transport & worker lifecycles | SSE Stream (Backend + Frontend), Control Outbox & DeliveryEngine, App Shutdown & DEK/KEK, Ratchet Ownership & WASM Init |
| **Tier 4** | Narrow local UI & config state machines | Settings Step-Up/Focus, GroupMembersPanel Confirmations, ContactsPage Rows, ChatPage Overlays & Auto-Scroll, CLI Listener Mode |

---

## Tier 1: Cross-Layer & Core Backbone State Machines (Broadest / Highest Priority)

### 1. E2EE Vault Boot, Setup, Lock/Unlock & Recovery
Spans **4 layers**: SQLite `owner_key_vault` -> `E2EEManager` -> `E2EEProvider` (`context.tsx`) -> `App.tsx` + `UnlockBanner.tsx`.

```mermaid
stateDiagram-v2
    [*] --> Checking: Auth authenticated

    state "needs_setup (3 hidden substates)" as NeedsSetup {
        [*] --> Generating: !setupKit && !setupError
        Generating --> AwaitingKitConfirm: setupKit != null (setupKitConfirmed=false)
        Generating --> SetupError: setupError != null
        SetupError --> Generating: retrySetup()
    }

    Checking --> NeedsSetup: No server vault
    Checking --> Unlocked: Cache hit / already unlocked
    Checking --> Locked: Cache miss / putKeyVault race / error

    NeedsSetup --> Unlocked: confirmRecoveryKit()
    NeedsSetup --> Locked: signOut()

    state "locked (UnlockBanner modes)" as Locked {
        [*] --> ChooseIdle
        ChooseIdle --> PrfUnlocking: PRF passkey
        ChooseIdle --> PairStarting: Start pairing
        ChooseIdle --> RecoveryEditing: Enter recovery key
        PairStarting --> PairActive: session created
        PairStarting --> PairStartFailed: RPC error
        PairActive --> PairChecking: Manual claim / SSE push
        PairActive --> PairExpired: 1s timer >= expiresAt
        PairExpired --> PairStarting: Regenerate
        RecoveryEditing --> RecoverySubmitting: Submit
    }

    Locked --> Unlocked: PRF / Pairing / Recovery succeeds
    Unlocked --> Locked: signOut() / manager.lock()
```

- **Key locations:** `internal/e2eeserver/service.go:208-341`, `web/src/lib/e2ee/context.tsx:24-446`, `web/src/lib/e2ee/manager.ts:888-1071`, `web/src/App.tsx:161-320`, `web/src/components/UnlockBanner.tsx:21-424`.
- **Top risks:**
  - **Dual source of truth:** `E2EEProvider.status` vs `E2EEManager` (`masterKey`, `identity`, `setupKitConfirmed`). Direct `manager.lock()` does not update React `status`.
  - **Race:** In-flight `boot()` or unlock can finish after `signOut()` and flip `status` back to `"unlocked"`.
  - **Partial DB/cache state:** `owner_key_vault` has no `CHECK` tying the 3 PRF columns together; `runInitializeNewVault` caches `masterKey` in IndexedDB before `putKeyVault` succeeds.
  - **UI shadow/race:** `App.tsx` checks `setupKit` before `setupError`; `UnlockBanner.handleCheckPairing` ignores `startReqIdRef` after cancel.

---

### 2. Device Pairing (v2) End-to-End
Spans **4 separate implicit machines**: Backend `pairingSessions` map -> New-device `E2EEManager` -> New-device `UnlockBanner` -> Existing-device `SettingsPage` (with QR camera scanner).

```mermaid
flowchart LR
    subgraph NewDevice["New Device (UnlockBanner + E2EEManager)"]
        ND_Idle["idle"] --> ND_Start["starting (++pairingStartSeq)"]
        ND_Start --> ND_Active["active (URI + SAS)"]
        ND_Active --> ND_Unlock["unlocking (inflightPairingUnlock)"]
        ND_Active --> ND_Exp["expired (lazy check)"]
    end

    subgraph Backend["Backend (e2eeserver/pairing.go)"]
        BE_None["Nonexistent"] --> BE_Wait["AwaitingPayload (submitted=false)"]
        BE_Wait --> BE_Sub["PayloadSubmitted (submitted=true)"]
        BE_Sub --> BE_Done["Consumed / Deleted"]
        BE_Wait --> BE_Exp["Expired / Cancelled"]
        BE_Sub --> BE_Exp
    end

    subgraph Approver["Approver Device (SettingsPage)"]
        AP_Closed["closed"] --> AP_Input["input_idle"]
        AP_Input --> AP_Scan["camera_scanning (MediaStream)"]
        AP_Scan --> AP_Verify["verifying_code"]
        AP_Input --> AP_Verify
        AP_Verify --> AP_Preview["preview_active (SAS)"]
        AP_Preview --> AP_Approve["approving"]
        AP_Preview --> AP_Exp["preview_expired"]
        AP_Approve --> AP_Closed
    end

    ND_Start -.->|CreatePairingSession| BE_Wait
    AP_Approve -.->|SubmitPairingPayload| BE_Sub
    BE_Sub -.->|SSE PairingPayloadSubmitted| ND_Unlock
    ND_Unlock -.->|ClaimPairingSession| BE_Done
```

- **Key locations:** `internal/e2eeserver/pairing.go:25-190`, `web/src/lib/e2ee/manager.ts:1095-1240`, `web/src/components/UnlockBanner.tsx:21-424`, `web/src/pages/SettingsPage.tsx:104-295`.
- **Top risks:**
  - Backend: `creatorSessionID == 0` silently disables ownership enforcement; expired payloads sit in memory until another pairing RPC triggers lazy pruning.
  - Client manager: `claimActivePairingSession` awaits network RPC *before* checking `inflightPairingUnlock`, racing with SSE push claims.
  - Approver UI: "Close" button stays enabled during `pairingBusy` with no cancellation guard; panel is not closed if E2EE locks.

---

### 3. Group Key Rotation & Sender Key Distribution
Spans **4 layers**: Rust `SenderKeyReceiverStore` -> Backend `pending_sender_key_distributions` + `control_outbox` + `PruneEvents` -> Client `E2EEManager` + IndexedDB `pending-distributions` -> `GroupMembersPanel` `rotationWarning`.

```mermaid
stateDiagram-v2
    state "Sender Side (E2EEManager)" as Sender {
        [*] --> Steady
        Steady --> RotationPending: 100 msgs / 7d / member removed / server key rotated
        RotationPending --> Distributing: rotateGroupKeys()
        Distributing --> Steady: Clears pending flags even on partial failure!
    }

    state "Backend Inbound (pending_sender_key_distributions)" as BackendDist {
        [*] --> Pending: DeliverSenderKeyDistribution (acked_at=NULL)
        Pending --> Acked: AckSenderKeyDistribution (acked_at=now)
        Acked --> Pruned14d: PruneEvents (>14d)
        Pending --> Expired30d: PruneEvents (>30d)
    }

    state "Receiver Side (E2EEManager + Rust Store)" as Receiver {
        [*] --> Unprocessed
        Unprocessed --> DecryptedCached: DM decrypt, save to IndexedDB sealed cache
        DecryptedCached --> Installed: install_distribution (moves current to previous, max 3, 7d)
        Installed --> AckedClient: Ack RPC + delete cache
        Unprocessed --> Discarded: Permanent error
    }
```

- **Key locations:** `crypto-core/crates/wasm/src/sender_key.rs:197-646`, `internal/e2eeserver/service.go:924-1377`, `internal/store/prune.go:68-76`, `web/src/lib/e2ee/manager.ts:2302-2650, 3018-3217, 3390-3555`, `web/src/components/GroupMembersPanel.tsx:75-77`.
- **Top risks:**
  - **Missing lock:** No per-`distributionId` lock on the client allows concurrent SSE push + `syncAfterUnlock` + group-decrypt retry to double-decrypt the same DM ratchet payload.
  - **Silent drop:** `rotateGroupKeys` clears `pendingSenderKeyRotation`/`pendingMetaKeyRotation` even when `distributeSenderKeyToMembers` swallows per-member errors; `pendingSenderKeyRotation` and `handledSelfRemovalCounts` are memory-only.
  - **Crypto-core:** Rust `SenderKeyReceiverStore::record_meta_key` skips the monotonicity check; `deserialize` allows `current=None` with non-empty `previous`.
  - **Replay after prune:** Pruning an `Acked` row after 14d lets a late retry re-insert it as brand new.

---

### 4. Double Ratchet & PQXDH Session Lifecycle
Spans **Go reference + Rust/WASM + `E2EEManager` + `owner_prekeys`**.

```mermaid
stateDiagram-v2
    [*] --> NoSession
    NoSession --> InitiatorPendingInit: PQXDHInitiate (OPK id!=0 uses 4-DH+OPK, id==0 uses 3-DH+SPK)
    NoSession --> ResponderAwaitingFirstMsg: PQXDHRespond

    InitiatorPendingInit --> InitiatorPendingInit: encrypt() (flags=0x01, InitExt attached)
    InitiatorPendingInit --> Established: first decrypt() with new DHr (clears pending_init)

    ResponderAwaitingFirstMsg --> Established: first decrypt() (runs dh_ratchet, records init fingerprint)

    Established --> Established: encrypt() (flags=0x00) / decrypt() / dh_ratchet()
    Established --> ChainExhausted: ns == u32 MAX or nr == u32 MAX
    ChainExhausted --> Established: dh_ratchet() resets ns=0
```

- **Key locations:** `internal/e2ee/doubleratchet.go:229-576`, `crypto-core/crates/wasm/src/ratchet.rs:199-561`, `internal/e2ee/pqxdh.go:63-259`, `crypto-core/crates/proto/src/lib.rs:703-946`, `internal/e2eeserver/service.go:346-598`, `web/src/lib/e2ee/manager.ts:1611-2300`.
- **Top risks:**
  - **16 states for 3 phases:** 4 orthogonal optional/bool fields (`dhr_pub`, `cks`, `ckr`, `pending_init`); deserializers do not validate cross-field invariants.
  - **Go/Rust divergence:** On skipped-key decrypt, Go calls `RecordAcceptedInit` while Rust returns early without recording.
  - **OPK replenishment bug:** Client `replenishOneTimePreKeys` commits new OPKs locally *before* `uploadPreKeyBundle` succeeds; on upload failure, local count is already above threshold so replenishment will not retry.
  - **Magic `0` sentinel:** `onetime_prekey_id == 0` couples handshake mode, `owner_prekeys` table multiplexing, and B2 replay checks.

---

### 5. Outgoing Message & Per-Recipient Delivery Lifecycle
Spans **`messages` + `message_deliveries` + `outbox` + `OutboxWorker` + frontend TanStack Query cache**.

```mermaid
stateDiagram-v2
    [*] --> Pending: SendMessage (insert messages + message_deliveries + outbox)
    Pending --> Retrying: Transient error (attempts++, next_attempt_at)
    Retrying --> Retrying: Transient error (< maxRetryWindow)
    Retrying --> ServerKeyBackoff: backoffServerKeyDecrypt (ignores maxRetryWindow!)
    ServerKeyBackoff --> Retrying: Next attempt

    Pending --> Sent: All recipients delivered (outbox deleted)
    Retrying --> Sent: All recipients delivered
    Pending --> Failed: Permanent error / maxRetryWindow
    Retrying --> Failed: Permanent error / maxRetryWindow

    Failed --> Pending: RetryMessage (upsert outbox)
    Pending --> Pending: Group partial retry (failed_count > 0) / leave settle
```

- **Key locations:** `internal/messaging/service.go:138-589`, `internal/messaging/outbox.go:230-711`, `internal/group/service.go:2530-2645`, `web/src/lib/messages.ts:56-236`.
- **Top risks:**
  - **Triple source of truth:** `messages.status`, `message_deliveries.status`, and `outbox` row presence have no DB-level invariant; aggregate status logic is duplicated in 3 Go files.
  - **Unbounded retry substate:** `backoffServerKeyDecrypt` ignores `maxRetryWindow`.
  - **Frontend regression:** `updateMessageStatusInCache` and `updateMessageDeliveryInCache` skip `shouldKeepExistingStatus`, allowing out-of-order SSE events to regress `SENT` back to `PENDING`.

---

### 6. Group Membership, Role & Snapshot Compaction
Spans **event-sourced log (`group_events` + `base_snapshot_*`) + materialized tables (`conversations`, `conversation_members`, `group_pending_peers`)**.

```mermaid
stateDiagram-v2
    [*] --> NonExistent
    NonExistent --> ActiveMember: CreateGroup / RespondGroupInvite(accept)

    state ActiveMember {
        Member --> Admin: MEMBER_PROMOTED
        Admin --> Member: ADMIN_DEMOTED / ADMIN_STEPPED_DOWN (>=2 admins)
        Member --> Owner: Sole owner left (nominated/fallback successor)
        Admin --> Owner: Sole owner left (nominated/fallback successor)
    }

    ActiveMember --> LeftOrRemoved: LeaveGroup / MEMBER_REMOVED (left_at=now, own_role='')
    LeftOrRemoved --> ActiveMember: Re-invited & accepted (left_at=NULL)
```

- **Key locations:** `internal/group/fold.go:68-564`, `internal/group/service.go:200-343, 2864-3224`, `internal/group/peer.go:349-808, 1521-1776`.
- **Top risks:**
  - **Dual source of truth:** Client RPCs authorize against materialized `conversations.own_role`/`left_at`, while `DeliverGroupEvent` folds the event log first.
  - **Impossible DB states:** Schema allows `(kind='group', left_at IS NULL, own_role='')` or `(left_at IS NOT NULL, own_role='owner')`.
  - **Asymmetric self representation:** Local user is omitted from `conversation_members`, requiring manual `+1` math across SQL and Go.

---

## Tier 2: High-Impact Domain & Security State Machines

### 7. Peer Verification, Trust/Block & Display-Name Lifecycle
```mermaid
stateDiagram-v2
    [*] --> PendingVerification: group_pending_peers (max 10 attempts / 7d)
    PendingVerification --> GroupOnly: Server key verified (or bootstrapUnknownJoiner)
    PendingVerification --> Abandoned: Permanent error / pin conflict / exhausted

    GroupOnly --> GroupOnlyBlocked: SetPeerBlocked(true) (is_contact=0, is_blocked=1)
    GroupOnlyBlocked --> GroupOnly: SetPeerBlocked(false)
    GroupOnly --> Contact: PromotePeerToContact / UpsertPeer (is_contact=1, is_blocked=0)
    Contact --> GroupOnly: RemoveContact (if still in any group)
    Contact --> Deleted: RemoveContact (if not in any group)
```

- **Key locations:** `internal/controloutbox/worker.go:576-1114`, `internal/peer/service.go:382-740, 895-985`, `internal/group/service.go:915-955, 2682-2798`, `internal/store/queries/peers.sql:1-217`.
- **Orthogonal display-name provenance:** `Unset` -> `ThirdPartyAsserted (self_asserted=0)` -> `SelfAsserted (self_asserted=1)` -> `ContactOwned (is_contact=1)`.
- **Top risks:** Schema allows impossible `(is_contact=1, is_blocked=1)`; 3 separate promotion paths; `peers.consecutive_failures` mutated by two independent workers.

---

### 8. Server & Peer Signing Key Rotation + Inbound Unknown-Key Auth
```mermaid
stateDiagram-v2
    state "Local server_keys" as LocalKey {
        [*] --> L_Active: is_active=1, retired_at=NULL
        L_Active --> L_Grace: RotateServerKey (is_active=0, retired_at=now)
        L_Grace --> L_Expired: now > retired_at + grace
    }

    state "Pinned peer_keys" as PeerKey {
        [*] --> P_Active: valid_until=NULL
        P_Active --> P_Grace: ApplyVerifiedRotationTx (valid_until=now+7d)
        P_Grace --> P_Expired: now > valid_until (tombstone)
    }

    state "Inbound Authenticator.Verify" as AuthPipe {
        [*] --> KnownKey: Found in peer_keys
        [*] --> UnknownKey: Not found
        UnknownKey --> PendingPromo: AllowPendingPromotion
        UnknownKey --> RotationCatchup: sender_base_url matches (3-cache fetch)
        UnknownKey --> Bootstrapped: OnUnknownKey (skips sig verify!)
    }
```

- **Key locations:** `internal/peer/keys.go`, `internal/peer/rotation.go`, `internal/peertransport/keys.go`, `internal/peertransport/rotation.go`, `internal/peertransport/auth.go:144-684`, `internal/peerclient/server_key.go:62-425`.
- **Top risks:**
  - No DB `CHECK` linking `server_keys.is_active` to `retired_at`, and no partial unique index for a single active key on either `server_keys` or `peer_keys`.
  - `VerifiedPeer.Bootstrapped = true` bypasses signature verification in `Authenticator.Verify`; `PeerService.RotateKey` duplicates the pipeline with 6 local branch variables.
  - `serverKeyFetcher` 3-cache (`posCache`, `negCache`, `mismatchCache`): `setNegative` does not clear `posCache`.

---

### 9. Server Initialization, Auth Tokens, Sessions & WebAuthn Challenges
```mermaid
stateDiagram-v2
    state "Server Onboarding" as Onboard {
        [*] --> Uninitialized: CountPasskeys == 0
        Uninitialized --> Initialized: FinishSetup(setup)
        Initialized --> InitializedWithRecovery: CreateRecoveryToken
        InitializedWithRecovery --> Initialized: FinishSetup(recovery)
    }

    state "Owner Session (sessions)" as Sess {
        [*] --> ActiveFresh: age <= 5m (step-up OK)
        ActiveFresh --> ActiveStale: age > 5m (step-up required)
        ActiveStale --> IdleExpired: idle > 7d (row stays in DB)
        ActiveFresh --> HardExpired: age > 30d
        ActiveStale --> HardExpired: age > 30d
        ActiveFresh --> Revoked: Logout / recovery / passkey change
        ActiveStale --> Revoked: Logout / recovery / passkey change
    }
```

- **Key locations:** `internal/auth/auth_service.go`, `internal/auth/tokens.go`, `internal/auth/service.go`, `internal/auth/profile.go`, `internal/auth/challenges.go`.
- **Top risks:**
  - Dual initialization check (`CountPasskeys > 0` vs `server_identity` row in `UpdateDisplayName`).
  - `requireStepUp` only checks `created_at` (assumes `SessionInterceptor` already checked expiry/idle); `DeleteExpiredSessions` never cleans `IdleExpired` rows.
  - `auth_tokens` expired rows double as env-token tombstones; `challengeStore.consume` deletes before WebAuthn/DB validation completes.

---

### 10. Invites (1-on-1 & Group) and DM Requests
```mermaid
stateDiagram-v2
    state "1-on-1 invites (timestamps only)" as OneOnOne {
        [*] --> I_Pending: consumed_at=NULL, revoked_at=NULL
        I_Pending --> I_Consumed: AcceptInvite
        I_Pending --> I_Revoked: RevokeInvite / RotateServerKey
        I_Pending --> I_Expired: now >= expires_at
        I_Expired --> I_Revoked: Bug - revoke queries omit expires_at > now
    }

    state "group_invites & dm_requests (status column)" as GroupDM {
        [*] --> GD_Pending: status='pending'
        GD_Pending --> GD_Accepted: accept / mutual DM collision
        GD_Pending --> GD_Declined: decline (or DM transport fail!)
        GD_Pending --> GD_RevokedOrCancelled: revoke / cancel
        GD_Pending --> GD_Expired: expire (or group invite transport fail!)
    }
```

- **Key locations:** `internal/peer/service.go:244-380`, `internal/group/service.go:639-911`, `internal/group/dm_request.go:25-1208`, `invites.sql`, `groups.sql`, `dm_requests.sql`.
- **Top risks:**
  - `invites`: no `CHECK` prevents both `consumed_at` and `revoked_at` non-NULL.
  - `group_invites`: read-time virtual `expired` leaves stale `pending` rows holding the partial unique index; `UpdateGroupInviteStatus` lacks `WHERE status = 'pending'`.
  - `dm_requests`: historical `incoming`+`declined` row silently drops all future incoming requests; no partial unique index on pending `(peer_id, direction)`; `UpdateDMRequestStatus` is unguarded.

---

### 11. Per-Message Decryption & History Vault Backfill
```mermaid
stateDiagram-v2
    [*] --> Locked: !manager.isUnlocked()
    [*] --> Unprocessed: Unlocked
    Unprocessed --> Decrypting: inflightDecrypts(key)
    Decrypting --> DecryptedPersisted: Vault hit or transit decrypt + save OK
    Decrypting --> DecryptedPendingVaultSave: Transit decrypt OK, vault save failed
    DecryptedPendingVaultSave --> DecryptedPersisted: Only on future cache-hit decryptMessage()
    Decrypting --> PermanentlyUndecryptable: isPermanentDecryptError
    Decrypting --> Unprocessed: Transient error
```

- **Key locations:** `web/src/lib/e2ee/manager.ts:321-342, 2741-2948`, `web/src/lib/e2ee/hooks.ts:36-376`, `internal/e2eeserver/service.go:890-922`.
- **Top risks:** Fragmented across 5 client collections; `pendingVaultSaves` has no background/reconnect flush; server `UpdateMessageVaultCiphertext` overwrites unconditionally; global `version` bump cancels and restarts all 5 decryption React hooks on unrelated emissions.

---

### 12. Peer TOFU Pin & Ratchet Version Rollback-Floor
- **Key locations:** `web/src/lib/e2ee/manager.ts:468-544, 1301-1610`, `web/src/lib/e2ee/storage.ts:436-542`.
- **States:** `unpinned` -> `pinned (v1)` -> `pinned (key_rotated)` | `rollback_or_tamper_error` | `reset` (`resetLocalFreshnessMarks`).
- **Top risks:** 4-layer cache (`manager` maps + `storage.ts` fallback maps + IndexedDB + server); silent fallback to in-memory maps on IndexedDB errors can split-brain rollback floors across tabs/reloads.

---

## Tier 3: Infrastructure, Transport & Worker Lifecycles

### 13. Event Stream (Backend Cursor/Broker + Frontend Reconnect/Backoff)
```mermaid
stateDiagram-v2
    state "Backend SubscribeEvents" as BE_SSE {
        [*] --> Subscribing
        Subscribing --> CursorValidation: afterID==0 (tail) or bounds check
        CursorValidation --> StreamingReady: SendHeaders + StreamReady
        StreamingReady --> Draining
        Draining --> Waiting: Caught up
        Waiting --> Draining: notifyCh
        Waiting --> Terminated: ctx cancel / broker close / session revoked
    }

    state "Frontend useEventStream" as FE_SSE {
        [*] --> Connecting
        Connecting --> Connected: First message / StreamReady
        Connected --> Reauthenticating: ConnectError(Unauthenticated)
        Reauthenticating --> Reconnecting: Still signed in
        Reauthenticating --> Stopped: Signed out (or missing callback!)
        Connected --> Reconnecting: Stream error / EOF
        Reconnecting --> Offline: navigator.onLine == false
        Offline --> Reconnecting: window online event
        Reconnecting --> Connected: Backoff timer, reconnect OK
    }
```

- **Key locations:** `internal/events/stream.go:53-266`, `internal/events/broker.go:15-147`, `web/src/lib/events.ts:224-468`.
- **Top risks:** Backend overloads `0` sentinel and `Broker.Close()` does not reject new subscriptions. Frontend `enabled: true -> false` leaves stale `status`, `online`/`offline` listeners race with the `for await` loop, and omitting `onUnauthenticated` silently kills the loop.

---

### 14. Control Outbox & Outbound Delivery Engine
- **Key locations:** `internal/controloutbox/worker.go:199-574, 1127-1415`, `internal/peertransport/delivery.go:163-370`.
- **States:** `Scheduled` (`next_attempt_at > now`) -> `Due` -> `InFlight` (`inFlight` + `inFlightPerPeer` maps) -> `BackedOff` | `Deleted` (succeeded / permanent fail / orphan / pruned).
- **Top risks:** `backoffServerKeyDecrypt` ignores `max_retry_until`, skips `consecutive_failures`, and skips `Observer`; `DeliveryEngine` hides terminal vs retry behind `progressed bool`.

---

### 15. App Background Worker Shutdown & Server DEK/KEK Wrapping
- **App Shutdown** (`internal/server/app.go:116-123, 396-502`): `NotStarted` -> `Running` | `StoppedBeforeStart` -> `Stopping` -> `StoppedClean` | `StopTimedOut` -> `Closed`. Calling `WaitBackground` before `SignalBackgroundStop` permanently sets `bgTimedOut = true`.
- **Server DEK/KEK** (`internal/store/store.go:198-446`): `Uninitialized` -> `Active` / `PendingStartupRotation` / `AlreadyRotated` -> `Committed` -> `PostCommitCleanup`. State inferred via trial decryption (`ErrDecryptFailed`).

---

### 16. Ratchet State Prefix Ownership & Crypto-Core WASM Singleton
- **`ratchet_states` Ownership** (`internal/e2eeserver/service.go:738-888`): `Absent` -> `Created(v=1)` -> `Version(N)` -> `CascadeDeleted`. `resolveRatchetStateOwner` runs only on `expected_version == 0` and falls back to `(NULL, NULL)` on `ErrNoRows`, permanently orphaning early-written rows from cascade delete.
- **WASM Loader** (`web/src/lib/e2ee/wasmLoader.ts:49-143`): `unloaded` -> `loading` -> `ready`. Synchronous `getCryptoCoreWasm()` throws at runtime if called before load completes.

---

## Tier 4: Narrow / Local UI & Config State Machines (Lowest Priority)

### 17. SettingsPage Cross-Section Step-Up & Server Key Rotation Focus
- **Locations:** `web/src/pages/SettingsPage.tsx:37-43, 95-120, 518-672`.
- **States:** `idle` -> `prompting(section)` -> `verifying_passkey` -> `retrying_original_action` -> `idle`; server key rotation coordinates focus via `restoreRotateFocusRef` + `useEffect`.
- **Risks:** Single `stepUp` slot silently overwrites an active step-up without running `returnFocus`; encryption sub-panels share `e2eeNotice`/`e2eeError` without mutual exclusion.

### 18. GroupMembersPanel Multi-Confirmation & Rotation Warning
- **Locations:** `web/src/components/GroupMembersPanel.tsx:46-459`.
- **States:** 4 independent confirmation states (`confirmPromotePeerId`, `confirmRemovePeerId`, `confirmStepDown`, `confirmLeave`) + `rotationWarning` retry state + 12 mutations collapsed into `isBusy`.
- **Risks:** Multiple confirmations can be open at once; `rotationWarning` is silently lost when the panel unmounts on close.

### 19. ContactsPage Invite & Linked Contact Row Actions
- **Locations:** `web/src/pages/ContactsPage.tsx:35-210`.
- **States:** Redeem (`idle` -> `connecting(host)`), Create invite (`none` -> `creating` -> `created_ready` -> `copied`/`shared`), Row (`editing_nickname` and `confirming_remove` independent).
- **Risks:** User can simultaneously rename and remove the same contact; inline rename stays open if E2EE locks.

### 20. ChatPage Message Overlays, Double-Tap & Auto-Scroll
- **Locations:** `web/src/pages/ChatPage.tsx:407-643, 1344-1398`.
- **Overlays:** `idle` -> `tap_pending` (300ms) -> `menu_open` -> `details_open` -> `idle`; no mutual exclusion with `membersOpen` (forcing DOM query on Escape in `GroupMembersPanel.tsx:88`).
- **Auto-Scroll:** `initial_load` -> `stick_to_bottom` <-> `scrolled_up` via 4 refs + `sendScrollCount`.

### 21. Server Serve / Proxy Listener Mode
- **Locations:** `internal/server/cli.go:46-57, 196-219, 681-698`.
- **States:** `ACME` | `ManualTLS` | `PlainHTTP_H2C` derived from `Domain`/`TLSCert`/`TLSKey`/`Listen` in 4 separate places (`runHealthcheck` skips mutual-exclusion checks).
