// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import { base64Encode } from "./bytes";
import {
  evaluatePeerTofuPinTransition,
  evaluateRatchetVersionFloor,
  type PeerTofuPinCandidate,
  type PeerTofuPinState,
  PeerTrustStore,
  type SerializedPeerPin,
  validatePeerPinServerKey,
  validatePeerTofuPinIntact,
} from "./peerTrustStore";
import { createMemoryKeyCache, type LocalPeerPinRecord } from "./storage";

function deferred<T = void>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
} {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function makeCandidate(
  overrides?: Partial<PeerTofuPinCandidate>,
): PeerTofuPinCandidate {
  return {
    ownerIdentityId: "oid-alice",
    identityPublic: {
      x25519: new Uint8Array(32).fill(1),
      mlkem768: new Uint8Array(32).fill(2),
      ed25519: new Uint8Array(32).fill(3),
    },
    serverKeyId: "sk-1",
    serverSuiteId: "mldsa65-ed25519-v1",
    serverPublicKey: new Uint8Array(32).fill(4),
    ...overrides,
  };
}

function makePinRecord(
  peerId: string,
  candidate = makeCandidate(),
): SerializedPeerPin {
  return {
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
}

describe("PeerTrustStore persistence-before-mutation", () => {
  it("does not update in-memory ratchet floor when keyCache.saveRatchetVersion fails, and ignores non-monotonic updates", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);

    const origSave = keyCache.saveRatchetVersion;
    keyCache.saveRatchetVersion = vi.fn(async () => {
      throw new Error("quota exceeded");
    });

    await expect(store.saveRatchetVersionFloor("dm:p1", 5n)).rejects.toThrow(
      "quota exceeded",
    );
    const loadSpy = vi.spyOn(keyCache, "loadRatchetVersion");
    expect(await store.loadRatchetVersionFloor("dm:p1")).toEqual({
      phase: "untracked",
    });
    expect(loadSpy).toHaveBeenCalledWith("dm:p1");

    keyCache.saveRatchetVersion = origSave;
    await store.saveRatchetVersionFloor("dm:p1", 5n);
    expect(await store.loadRatchetVersionFloor("dm:p1")).toEqual({
      phase: "tracked",
      floor: 5n,
    });

    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const saveSpy = vi.spyOn(keyCache, "saveRatchetVersion");
    await store.saveRatchetVersionFloor("dm:p1", 3n);
    expect(saveSpy).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalledTimes(1);
    expect(await store.loadRatchetVersionFloor("dm:p1")).toEqual({
      phase: "tracked",
      floor: 5n,
    });
    warnSpy.mockRestore();
  });

  it("does not update in-memory peer pin when keyCache.savePeerPin fails, and serves cached pins after success", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const record = makePinRecord("peer-1");

    const origSave = keyCache.savePeerPin;
    keyCache.savePeerPin = vi.fn(async () => {
      throw new Error("idb write failed");
    });

    await expect(store.savePeerPinState("peer-1", 1n, record)).rejects.toThrow(
      "idb write failed",
    );
    expect(await store.loadPeerPinState("peer-1")).toEqual({
      phase: "unpinned",
    });

    keyCache.savePeerPin = origSave;
    await store.savePeerPinState("peer-1", 1n, record);

    const loadSpy = vi.spyOn(keyCache, "loadPeerPin");
    const loaded = await store.loadPeerPinState("peer-1");
    expect(loaded).toEqual({ phase: "pinned", version: 1n, record });
    expect(loadSpy).not.toHaveBeenCalled();

    // clearInMemory forces next load to re-hydrate from keyCache.
    store.clearInMemory();
    const rehydrated = await store.loadPeerPinState("peer-1");
    expect(rehydrated.phase).toBe("pinned");
    expect(loadSpy).toHaveBeenCalledWith("peer-1");
  });

  it("resetFreshnessMarks keeps in-memory state intact if persistent clear fails", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const record = makePinRecord("peer-1");

    await store.savePeerPinState("peer-1", 2n, record);
    await store.saveRatchetVersionFloor("dm:peer-1", 7n);

    const origClearPins = keyCache.clearPeerPins;
    keyCache.clearPeerPins = vi.fn(async () => {
      throw new Error("clear pins failed");
    });

    await expect(store.resetFreshnessMarks()).rejects.toThrow(
      "clear pins failed",
    );
    expect((await store.loadPeerPinState("peer-1")).phase).toBe("pinned");
    expect(await store.loadRatchetVersionFloor("dm:peer-1")).toEqual({
      phase: "tracked",
      floor: 7n,
    });

    keyCache.clearPeerPins = origClearPins;
    await store.resetFreshnessMarks();
    expect(await store.loadPeerPinState("peer-1")).toEqual({
      phase: "unpinned",
    });
    expect(await store.loadRatchetVersionFloor("dm:peer-1")).toEqual({
      phase: "untracked",
    });
  });
});

describe("PeerTrustStore monotonic post-await cache updates", () => {
  it("does not regress ratchet floor when a slower saveRatchetVersionFloor completes after a higher version", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const slowSave = deferred();
    const origSave = keyCache.saveRatchetVersion?.bind(keyCache);

    keyCache.saveRatchetVersion = vi.fn(
      async (sessionId: string, version: bigint) => {
        if (version === 1n) {
          await slowSave.promise;
        }
        await origSave?.(sessionId, version);
      },
    );

    const slow = store.saveRatchetVersionFloor("dm:p1", 1n);
    await store.saveRatchetVersionFloor("dm:p1", 2n);
    slowSave.resolve();
    await slow;

    expect(await store.loadRatchetVersionFloor("dm:p1")).toEqual({
      phase: "tracked",
      floor: 2n,
    });
  });

  it("does not regress ratchet floor when a cold-cache loadRatchetVersionFloor resolves after a concurrent save", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const slowLoad = deferred<bigint | null>();

    const loadSpy = vi.fn(async () => slowLoad.promise);
    keyCache.loadRatchetVersion = loadSpy;

    const loadPromise = store.loadRatchetVersionFloor("dm:p1");
    await store.saveRatchetVersionFloor("dm:p1", 2n);
    slowLoad.resolve(1n);

    expect(await loadPromise).toEqual({
      phase: "tracked",
      floor: 2n,
    });
    expect(await store.loadRatchetVersionFloor("dm:p1")).toEqual({
      phase: "tracked",
      floor: 2n,
    });
    expect(loadSpy).toHaveBeenCalledTimes(1);
  });

  it("does not regress peer pin when a slower savePeerPinState completes after a higher version", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const recordV1 = makePinRecord(
      "peer-1",
      makeCandidate({ serverKeyId: "sk-1" }),
    );
    const recordV2 = makePinRecord(
      "peer-1",
      makeCandidate({ serverKeyId: "sk-2" }),
    );
    const slowSave = deferred();
    const origSave = keyCache.savePeerPin?.bind(keyCache);

    keyCache.savePeerPin = vi.fn(
      async (peerId: string, record: LocalPeerPinRecord) => {
        if (record.version === "1") {
          await slowSave.promise;
        }
        await origSave?.(peerId, record);
      },
    );

    const slow = store.savePeerPinState("peer-1", 1n, recordV1);
    await store.savePeerPinState("peer-1", 2n, recordV2);
    slowSave.resolve();
    await slow;

    expect(await store.loadPeerPinState("peer-1")).toEqual({
      phase: "pinned",
      version: 2n,
      record: recordV2,
    });
  });

  it("does not regress peer pin when a cold-cache loadPeerPinState resolves after a concurrent save", async () => {
    const keyCache = createMemoryKeyCache();
    const store = new PeerTrustStore(keyCache);
    const recordV1 = makePinRecord(
      "peer-1",
      makeCandidate({ serverKeyId: "sk-1" }),
    );
    const recordV2 = makePinRecord(
      "peer-1",
      makeCandidate({ serverKeyId: "sk-2" }),
    );
    const slowLoad = deferred<LocalPeerPinRecord | null>();

    const loadSpy = vi.fn(async () => slowLoad.promise);
    keyCache.loadPeerPin = loadSpy;

    const loadPromise = store.loadPeerPinState("peer-1");
    await store.savePeerPinState("peer-1", 2n, recordV2);
    slowLoad.resolve({
      version: "1",
      ownerIdentityId: recordV1.ownerIdentityId,
      identityX25519Pub: recordV1.identityX25519Pub,
      identityMlkem768Pub: recordV1.identityMlkem768Pub,
      identityEd25519Pub: recordV1.identityEd25519Pub,
      serverKeys: recordV1.serverKeys,
    });

    expect(await loadPromise).toEqual({
      phase: "pinned",
      version: 2n,
      record: recordV2,
    });
    expect(await store.loadPeerPinState("peer-1")).toEqual({
      phase: "pinned",
      version: 2n,
      record: recordV2,
    });
    expect(loadSpy).toHaveBeenCalledTimes(1);
  });
});

describe("PeerTrustStore pure evaluators", () => {
  it("evaluates ratchet version floor transitions and rollback rejections", () => {
    expect(
      evaluateRatchetVersionFloor("dm:p1", { phase: "untracked" }, false, 0n),
    ).toEqual({ ok: true, nextState: { phase: "untracked" } });

    expect(
      evaluateRatchetVersionFloor("dm:p1", { phase: "untracked" }, true, 4n),
    ).toEqual({ ok: true, nextState: { phase: "tracked", floor: 4n } });

    expect(
      evaluateRatchetVersionFloor(
        "dm:p1",
        { phase: "tracked", floor: 4n },
        false,
        0n,
      ),
    ).toMatchObject({ ok: false, reason: "missing_state" });

    expect(
      evaluateRatchetVersionFloor(
        "dm:p1",
        { phase: "tracked", floor: 4n },
        true,
        3n,
      ),
    ).toMatchObject({ ok: false, reason: "version_rollback" });
  });

  it("evaluates TOFU pin creation, server key rotation, and all rejection cases", () => {
    const candidate = makeCandidate();
    const created = evaluatePeerTofuPinTransition(
      "peer-1",
      { phase: "unpinned" },
      { phase: "unpinned" },
      candidate,
      false,
    );
    expect(created.action).toBe("create_initial");
    if (created.action !== "create_initial") {
      throw new Error("expected create_initial");
    }

    const pinnedState: PeerTofuPinState = {
      phase: "pinned",
      version: created.nextVersion,
      record: created.record,
    };

    expect(
      evaluatePeerTofuPinTransition(
        "peer-1",
        pinnedState,
        pinnedState,
        candidate,
        true,
      ),
    ).toMatchObject({ action: "verified_unchanged", version: 1n });

    // Missing remote pin with existing session or local pin must reject.
    expect(
      evaluatePeerTofuPinTransition(
        "peer-1",
        { phase: "unpinned" },
        { phase: "unpinned" },
        candidate,
        true,
      ),
    ).toMatchObject({ action: "reject", reason: "missing_or_rolled_back" });

    // Server key rotation preserves old key_id while adding new key_id.
    const rotatedCandidate = makeCandidate({
      serverKeyId: "sk-2",
      serverPublicKey: new Uint8Array(32).fill(9),
    });
    const rotated = evaluatePeerTofuPinTransition(
      "peer-1",
      pinnedState,
      pinnedState,
      rotatedCandidate,
      true,
    );
    expect(rotated.action).toBe("rotate_server_key");
    if (rotated.action !== "rotate_server_key") {
      throw new Error("expected rotate_server_key");
    }
    expect(rotated.nextVersion).toBe(2n);
    expect(rotated.record.serverKeys["sk-1"]).toBeDefined();
    expect(rotated.record.serverKeys["sk-2"]).toBeDefined();

    // Version rollback, identity mismatch, and server key mismatch all reject.
    expect(
      evaluatePeerTofuPinTransition(
        "peer-1",
        { phase: "pinned", version: 2n, record: rotated.record },
        pinnedState,
        candidate,
        true,
      ),
    ).toMatchObject({ action: "reject", reason: "version_rollback" });

    expect(
      evaluatePeerTofuPinTransition(
        "peer-1",
        pinnedState,
        pinnedState,
        makeCandidate({ ownerIdentityId: "oid-mallory" }),
        true,
      ),
    ).toMatchObject({ action: "reject", reason: "identity_mismatch" });

    expect(
      evaluatePeerTofuPinTransition(
        "peer-1",
        pinnedState,
        pinnedState,
        makeCandidate({ serverPublicKey: new Uint8Array(32).fill(99) }),
        true,
      ),
    ).toMatchObject({ action: "reject", reason: "server_key_mismatch" });
  });

  it("validates pin integrity and incoming DM server keys", () => {
    const candidate = makeCandidate();
    const record = makePinRecord("peer-1", candidate);
    const local: PeerTofuPinState = { phase: "pinned", version: 2n, record };
    const remote: PeerTofuPinState = { phase: "pinned", version: 2n, record };

    expect(validatePeerTofuPinIntact("peer-1", local, remote)).toEqual({
      ok: true,
    });
    expect(
      validatePeerTofuPinIntact("peer-1", local, { phase: "unpinned" }),
    ).toMatchObject({ ok: false, reason: "missing_or_rolled_back" });
    expect(
      validatePeerTofuPinIntact("peer-1", local, {
        phase: "pinned",
        version: 1n,
        record,
      }),
    ).toMatchObject({ ok: false, reason: "version_rollback" });

    expect(
      validatePeerPinServerKey(
        "peer-1",
        local,
        remote,
        "sk-1",
        candidate.serverSuiteId,
        candidate.serverPublicKey,
        true,
      ),
    ).toEqual({ ok: true });
    expect(
      validatePeerPinServerKey(
        "peer-1",
        local,
        remote,
        "sk-1",
        candidate.serverSuiteId,
        new Uint8Array(32).fill(77),
        true,
      ),
    ).toMatchObject({ ok: false, reason: "server_key_mismatch" });
  });
});
