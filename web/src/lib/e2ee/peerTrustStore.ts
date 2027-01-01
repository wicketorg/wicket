import { base64Decode, base64Encode, equalBytes } from "./bytes";
import type { OwnerIdentityPublicKeys } from "./keys";
import type { KeyCache } from "./storage";

export interface SerializedPeerPinServerKey {
  suiteId: string;
  publicKey: string;
}

export interface SerializedPeerPin {
  version: 1;
  peerId: string;
  ownerIdentityId: string;
  identityX25519Pub: string;
  identityMlkem768Pub: string;
  identityEd25519Pub: string;
  serverKeyId: string;
  serverSuiteId: string;
  serverPublicKey: string;
  serverKeys: Record<string, SerializedPeerPinServerKey>;
}

export interface LocalPeerPinState {
  version: bigint;
  record: SerializedPeerPin;
}

export type PeerTofuPinState =
  | { phase: "unpinned" }
  | {
      phase: "pinned";
      version: bigint;
      record: SerializedPeerPin;
    };

export type PeerTofuPinRejectReason =
  | "missing_or_rolled_back"
  | "version_rollback"
  | "identity_mismatch"
  | "server_key_mismatch";

export interface PeerTofuPinCandidate {
  ownerIdentityId: string;
  identityPublic: OwnerIdentityPublicKeys;
  serverKeyId: string;
  serverSuiteId: string;
  serverPublicKey: Uint8Array;
}

export type PeerTofuPinTransition =
  | {
      action: "create_initial";
      nextVersion: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "verified_unchanged";
      version: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "rotate_server_key";
      expectedVersion: bigint;
      nextVersion: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "reject";
      reason: PeerTofuPinRejectReason;
      message: string;
    };

export type RatchetVersionFloorState =
  { phase: "untracked" } | { phase: "tracked"; floor: bigint };

export type RatchetVersionCheckResult =
  | { ok: true; nextState: RatchetVersionFloorState }
  | {
      ok: false;
      reason: "missing_state" | "version_rollback";
      message: string;
    };

export function evaluateRatchetVersionFloor(
  sessionId: string,
  localState: RatchetVersionFloorState,
  remoteExists: boolean,
  remoteVersion: bigint,
): RatchetVersionCheckResult {
  if (!remoteExists) {
    if (localState.phase === "tracked" && localState.floor > 0n) {
      return {
        ok: false,
        reason: "missing_state",
        message: `Encrypted session state rollback detected or state missing for ${sessionId} (expected version >= ${localState.floor}). If you restored the server from a backup, reset local sync state in Settings.`,
      };
    }
    return { ok: true, nextState: localState };
  }
  if (localState.phase === "tracked" && remoteVersion < localState.floor) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `Encrypted session state rollback detected for ${sessionId} (server version ${remoteVersion}, local floor ${localState.floor}). If you restored the server from a backup, reset local sync state in Settings.`,
    };
  }
  return { ok: true, nextState: { phase: "tracked", floor: remoteVersion } };
}

function samePeerPinIdentity(
  a: SerializedPeerPin,
  b: SerializedPeerPin,
): boolean {
  return (
    a.ownerIdentityId === b.ownerIdentityId &&
    a.identityX25519Pub === b.identityX25519Pub &&
    a.identityMlkem768Pub === b.identityMlkem768Pub &&
    a.identityEd25519Pub === b.identityEd25519Pub
  );
}

export function evaluatePeerTofuPinTransition(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
  candidate: PeerTofuPinCandidate,
  hasExistingSession: boolean,
): PeerTofuPinTransition {
  if (remoteState.phase === "unpinned") {
    if (localState.phase === "pinned" || hasExistingSession) {
      return {
        action: "reject",
        reason: "missing_or_rolled_back",
        message: `TOFU pin missing or rolled back for peer ${peerId}.`,
      };
    }
    const record: SerializedPeerPin = {
      version: 1,
      peerId,
      ownerIdentityId: candidate.ownerIdentityId,
      identityX25519Pub: base64Encode(candidate.identityPublic.x25519),
      identityMlkem768Pub: base64Encode(candidate.identityPublic.mlkem768),
      identityEd25519Pub: base64Encode(candidate.identityPublic.ed25519),
      serverKeyId: candidate.serverKeyId,
      serverSuiteId: candidate.serverSuiteId,
      serverPublicKey: base64Encode(candidate.serverPublicKey),
      serverKeys: {
        [candidate.serverKeyId]: {
          suiteId: candidate.serverSuiteId,
          publicKey: base64Encode(candidate.serverPublicKey),
        },
      },
    };
    return { action: "create_initial", nextVersion: 1n, record };
  }

  const stored = remoteState.record;
  if (localState.phase === "pinned") {
    if (remoteState.version < localState.version) {
      return {
        action: "reject",
        reason: "version_rollback",
        message: `TOFU pin rollback detected for peer ${peerId}.`,
      };
    }
    if (!samePeerPinIdentity(stored, localState.record)) {
      return {
        action: "reject",
        reason: "identity_mismatch",
        message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
      };
    }
  }
  if (
    stored.ownerIdentityId !== candidate.ownerIdentityId ||
    !equalBytes(
      base64Decode(stored.identityX25519Pub),
      candidate.identityPublic.x25519,
    ) ||
    !equalBytes(
      base64Decode(stored.identityMlkem768Pub),
      candidate.identityPublic.mlkem768,
    ) ||
    !equalBytes(
      base64Decode(stored.identityEd25519Pub),
      candidate.identityPublic.ed25519,
    )
  ) {
    return {
      action: "reject",
      reason: "identity_mismatch",
      message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
    };
  }

  const existingServerKey =
    stored.serverKeys?.[candidate.serverKeyId] ??
    (localState.phase === "pinned"
      ? localState.record.serverKeys?.[candidate.serverKeyId]
      : undefined);
  if (existingServerKey) {
    if (
      existingServerKey.suiteId !== candidate.serverSuiteId ||
      !equalBytes(
        base64Decode(existingServerKey.publicKey),
        candidate.serverPublicKey,
      )
    ) {
      return {
        action: "reject",
        reason: "server_key_mismatch",
        message: `Peer server key mismatch for ${peerId} (TOFU pin mismatch).`,
      };
    }
    return {
      action: "verified_unchanged",
      version: remoteState.version,
      record: stored,
    };
  }

  const updated: SerializedPeerPin = {
    ...stored,
    serverKeyId: candidate.serverKeyId,
    serverSuiteId: candidate.serverSuiteId,
    serverPublicKey: base64Encode(candidate.serverPublicKey),
    serverKeys: {
      ...stored.serverKeys,
      [candidate.serverKeyId]: {
        suiteId: candidate.serverSuiteId,
        publicKey: base64Encode(candidate.serverPublicKey),
      },
    },
  };
  return {
    action: "rotate_server_key",
    expectedVersion: remoteState.version,
    nextVersion: remoteState.version + 1n,
    record: updated,
  };
}

export function validatePeerTofuPinIntact(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
):
  | { ok: true }
  | { ok: false; reason: PeerTofuPinRejectReason; message: string } {
  if (localState.phase === "unpinned") {
    return { ok: true };
  }
  if (remoteState.phase === "unpinned") {
    return {
      ok: false,
      reason: "missing_or_rolled_back",
      message: `TOFU pin missing or rolled back for peer ${peerId}.`,
    };
  }
  if (remoteState.version < localState.version) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `TOFU pin rollback detected for peer ${peerId}.`,
    };
  }
  if (!samePeerPinIdentity(remoteState.record, localState.record)) {
    return {
      ok: false,
      reason: "identity_mismatch",
      message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
    };
  }
  return { ok: true };
}

export function validatePeerPinServerKey(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
  keyId: string,
  suiteId: string,
  publicKey: Uint8Array,
  hasExistingSession: boolean,
):
  | { ok: true }
  | { ok: false; reason: PeerTofuPinRejectReason; message: string } {
  if (remoteState.phase === "unpinned") {
    if (localState.phase === "pinned" || hasExistingSession) {
      return {
        ok: false,
        reason: "missing_or_rolled_back",
        message: `TOFU pin missing or rolled back for peer ${peerId}.`,
      };
    }
    return { ok: true };
  }
  if (
    localState.phase === "pinned" &&
    remoteState.version < localState.version
  ) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `TOFU pin rollback detected for peer ${peerId}.`,
    };
  }
  const pinnedKey =
    remoteState.record.serverKeys?.[keyId] ??
    (localState.phase === "pinned"
      ? localState.record.serverKeys?.[keyId]
      : undefined);
  if (
    pinnedKey &&
    (pinnedKey.suiteId !== suiteId ||
      !equalBytes(base64Decode(pinnedKey.publicKey), publicKey))
  ) {
    return {
      ok: false,
      reason: "server_key_mismatch",
      message: `Peer server key mismatch for ${peerId} (TOFU pin mismatch).`,
    };
  }
  return { ok: true };
}

/**
 * Owns local peer TOFU pins and ratchet version floors, persisting to
 * {@link KeyCache} before mutating in-memory maps so storage errors never
 * produce split-brain state across tabs or reloads.
 */
export class PeerTrustStore {
  private readonly keyCache: KeyCache;
  private readonly pinnedPeers = new Map<string, LocalPeerPinState>();
  private readonly localRatchetVersions = new Map<string, bigint>();

  constructor(keyCache: KeyCache) {
    this.keyCache = keyCache;
  }

  private updateRatchetVersionCache(
    sessionId: string,
    version: bigint,
  ): bigint {
    const current = this.localRatchetVersions.get(sessionId);
    if (current !== undefined && current >= version) {
      return current;
    }
    this.localRatchetVersions.set(sessionId, version);
    return version;
  }

  private updatePeerPinCache(
    peerId: string,
    entry: LocalPeerPinState,
    overwriteEqualVersion: boolean,
  ): LocalPeerPinState {
    const current = this.pinnedPeers.get(peerId);
    if (
      current !== undefined &&
      (overwriteEqualVersion
        ? current.version > entry.version
        : current.version >= entry.version)
    ) {
      return current;
    }
    this.pinnedPeers.set(peerId, entry);
    return entry;
  }

  async loadRatchetVersionFloor(
    sessionId: string,
  ): Promise<RatchetVersionFloorState> {
    const mem = this.localRatchetVersions.get(sessionId);
    if (mem !== undefined) {
      return { phase: "tracked", floor: mem };
    }
    const stored = await this.keyCache.loadRatchetVersion?.(sessionId);
    if (stored === null || stored === undefined) {
      const current = this.localRatchetVersions.get(sessionId);
      if (current !== undefined) {
        return { phase: "tracked", floor: current };
      }
      return { phase: "untracked" };
    }
    const floor = this.updateRatchetVersionCache(sessionId, stored);
    return { phase: "tracked", floor };
  }

  async saveRatchetVersionFloor(
    sessionId: string,
    version: bigint,
  ): Promise<void> {
    const prev = this.localRatchetVersions.get(sessionId);
    if (prev !== undefined && version < prev) {
      console.warn(
        "[e2ee] ignored non-monotonic ratchet version floor update",
        {
          sessionId,
          previousFloor: prev.toString(),
          attemptedFloor: version.toString(),
        },
      );
      return;
    }
    // Persist to IndexedDB before updating in-memory state so a storage
    // error never creates a split-brain floor across tabs/reloads.
    await this.keyCache.saveRatchetVersion?.(sessionId, version);
    this.updateRatchetVersionCache(sessionId, version);
  }

  async loadPeerPinState(peerId: string): Promise<PeerTofuPinState> {
    const memPin = this.pinnedPeers.get(peerId);
    if (memPin) {
      return {
        phase: "pinned",
        version: memPin.version,
        record: memPin.record,
      };
    }
    const stored = await this.keyCache.loadPeerPin?.(peerId);
    if (!stored) {
      const current = this.pinnedPeers.get(peerId);
      if (current) {
        return {
          phase: "pinned",
          version: current.version,
          record: current.record,
        };
      }
      return { phase: "unpinned" };
    }
    const entry: LocalPeerPinState = {
      version: BigInt(stored.version),
      record: {
        version: 1,
        peerId,
        ownerIdentityId: stored.ownerIdentityId,
        identityX25519Pub: stored.identityX25519Pub,
        identityMlkem768Pub: stored.identityMlkem768Pub,
        identityEd25519Pub: stored.identityEd25519Pub,
        serverKeyId: "",
        serverSuiteId: "",
        serverPublicKey: "",
        serverKeys: stored.serverKeys,
      },
    };
    const winning = this.updatePeerPinCache(peerId, entry, false);
    return {
      phase: "pinned",
      version: winning.version,
      record: winning.record,
    };
  }

  async savePeerPinState(
    peerId: string,
    version: bigint,
    record: SerializedPeerPin,
  ): Promise<void> {
    // Persist to IndexedDB before updating in-memory state so a storage
    // error never creates a split-brain TOFU pin across tabs/reloads.
    await this.keyCache.savePeerPin?.(peerId, {
      version: version.toString(),
      ownerIdentityId: record.ownerIdentityId,
      identityX25519Pub: record.identityX25519Pub,
      identityMlkem768Pub: record.identityMlkem768Pub,
      identityEd25519Pub: record.identityEd25519Pub,
      serverKeys: record.serverKeys,
    });
    this.updatePeerPinCache(peerId, { version, record }, true);
  }

  async resetFreshnessMarks(): Promise<void> {
    // Clear persistent IndexedDB stores before clearing in-memory caches so
    // a persistence failure never causes split-brain between memory and storage.
    await this.keyCache.clearPeerPins?.();
    this.pinnedPeers.clear();
    await this.keyCache.clearRatchetVersions?.();
    this.localRatchetVersions.clear();
  }

  clearInMemory(): void {
    this.pinnedPeers.clear();
    this.localRatchetVersions.clear();
  }
}
