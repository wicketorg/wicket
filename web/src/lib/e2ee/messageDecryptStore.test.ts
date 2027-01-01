// @vitest-environment node
import { describe, expect, it, vi } from "vitest";
import {
  type DecryptedMessageResult,
  MessageDecryptStore,
  type PendingVaultSave,
  UNDECRYPTABLE_TEXT,
  type VaultSaveFlushDeps,
} from "./messageDecryptStore";

function makePendingSave(
  conversationId: string,
  messageId: string,
): PendingVaultSave {
  return {
    conversationId,
    messageId,
    vaultNonce: new Uint8Array([1, 2, 3]),
    vaultCiphertext: new Uint8Array([4, 5, 6]),
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("MessageDecryptStore", () => {
  it("tracks per-message phases, cached text, and guarded decrypting transitions", () => {
    const store = new MessageDecryptStore();

    expect(store.getPhase("c1", "m1")).toBe("unprocessed");
    expect(store.getCachedText("c1", "m1")).toBeUndefined();
    expect(store.isUndecryptable("c1", "m1")).toBe(false);
    expect(store.getPendingVaultSaveCount()).toBe(0);

    const p1 = Promise.resolve<DecryptedMessageResult>({
      ok: true,
      text: "hi",
    });
    const p2 = Promise.resolve<DecryptedMessageResult>({
      ok: true,
      text: "other",
    });
    expect(store.setDecrypting("c1", "m1", p1)).toBe(true);
    expect(store.setDecrypting("c1", "m1", p2)).toBe(false);
    expect(store.getPhase("c1", "m1")).toBe("decrypting");
    expect(store.getCachedText("c1", "m1")).toBeUndefined();

    // Deleting with a mismatched promise is a no-op.
    store.deleteIfDecrypting("c1", "m1", p2);
    expect(store.getPhase("c1", "m1")).toBe("decrypting");

    store.deleteIfDecrypting("c1", "m1", p1);
    expect(store.getPhase("c1", "m1")).toBe("unprocessed");

    store.setDecryptedPersisted("c1", "m1", "persisted text");
    expect(store.getCachedText("c1", "m1")).toBe("persisted text");

    store.setPermanentlyUndecryptable("c1", "m2");
    expect(store.isUndecryptable("c1", "m2")).toBe(true);
    expect(store.getCachedText("c1", "m2")).toBe(UNDECRYPTABLE_TEXT);
  });

  it("transitionAllToLocked preserves pending vault saves without plaintext and drops other states", () => {
    const store = new MessageDecryptStore();
    const pending1 = makePendingSave("c1", "m-pending");
    const pending2 = makePendingSave("c1", "m-already-locked");

    store.setDecryptedPendingVaultSave("c1", "m-pending", "secret", pending1);
    store.setDecryptedPendingVaultSave(
      "c1",
      "m-already-locked",
      "secret2",
      pending2,
    );
    store.transitionAllToLocked();
    // Add non-pending states after first lock to verify second lock preserves
    // already-locked pending saves while dropping everything else.
    store.setDecryptedPersisted("c1", "m-persisted", "plain");
    store.setPermanentlyUndecryptable("c1", "m-bad");
    store.setDecrypting(
      "c1",
      "m-inflight",
      Promise.resolve({ ok: true, text: "x" }),
    );

    store.transitionAllToLocked();

    expect(store.getPhase("c1", "m-pending")).toBe("locked_pending_vault_save");
    expect(store.getCachedText("c1", "m-pending")).toBeUndefined();
    expect(store.getPhase("c1", "m-already-locked")).toBe(
      "locked_pending_vault_save",
    );
    expect(store.getPendingVaultSaveCount()).toBe(2);
    expect(store.getPhase("c1", "m-persisted")).toBe("unprocessed");
    expect(store.getPhase("c1", "m-bad")).toBe("unprocessed");
    expect(store.getPhase("c1", "m-inflight")).toBe("unprocessed");

    store.clear();
    expect(store.getPendingVaultSaveCount()).toBe(0);
    expect(store.getPhase("c1", "m-pending")).toBe("unprocessed");
  });

  it("coalesces concurrent flushSinglePendingSave calls and retries after transient save errors", async () => {
    const store = new MessageDecryptStore();
    const pending = makePendingSave("c1", "m1");
    store.setDecryptedPendingVaultSave("c1", "m1", "hello", pending);

    const gate = deferred<void>();
    const saveCiphertext = vi.fn(() => gate.promise);
    const onSaveError = vi.fn();
    const deps: VaultSaveFlushDeps = {
      getEpoch: () => 1,
      isUnlocked: () => true,
      saveCiphertext,
      decryptPendingSave: async () => "hello",
      onSaveError,
    };

    const first = store.flushSinglePendingSave("c1", "m1", deps);
    const second = store.flushSinglePendingSave("c1", "m1", deps);
    expect(first).toBe(second);
    expect(saveCiphertext).toHaveBeenCalledTimes(1);

    gate.reject(new Error("transient outage"));
    expect(await first).toBe(false);
    expect(onSaveError).toHaveBeenCalledTimes(1);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_pending_vault_save");
    expect(store.getPendingVaultSaveCount()).toBe(1);

    // Retry now succeeds and transitions to decrypted_persisted.
    deps.saveCiphertext = vi.fn(async () => {});
    expect(await store.flushSinglePendingSave("c1", "m1", deps)).toBe(true);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_persisted");
    expect(store.getCachedText("c1", "m1")).toBe("hello");
    expect(store.getPendingVaultSaveCount()).toBe(0);
  });

  it("fences flush completion on epoch change and does not downgrade decrypted_persisted on concurrent promote", async () => {
    const store = new MessageDecryptStore();
    const pending = makePendingSave("c1", "m1");
    store.setDecryptedPendingVaultSave("c1", "m1", "secret", pending);
    store.transitionAllToLocked();

    let epoch = 1;
    const saveGate = deferred<void>();
    const deps: VaultSaveFlushDeps = {
      getEpoch: () => epoch,
      isUnlocked: () => true,
      saveCiphertext: () => saveGate.promise,
      decryptPendingSave: async () => "secret",
      onSaveError: vi.fn(),
    };

    const flushPromise = store.flushSinglePendingSave("c1", "m1", deps);

    // Lock + re-unlock bumps epoch before the in-flight save resolves.
    epoch = 2;
    store.transitionAllToLocked();
    saveGate.resolve();
    expect(await flushPromise).toBe(true);
    // Epoch 1's completion must not overwrite epoch 2's locked_pending_vault_save.
    expect(store.getPhase("c1", "m1")).toBe("locked_pending_vault_save");

    // Now flush under epoch 2 and verify promoteLockedPendingToDecrypted does
    // not downgrade decrypted_persisted.
    deps.saveCiphertext = async () => {};
    expect(await store.flushSinglePendingSave("c1", "m1", deps)).toBe(true);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_persisted");
    expect(store.getCachedText("c1", "m1")).toBe("secret");

    expect(
      store.promoteLockedPendingToDecrypted("c1", "m1", "stale text"),
    ).toBe("already_persisted");
    expect(store.getPhase("c1", "m1")).toBe("decrypted_persisted");
    expect(store.getCachedText("c1", "m1")).toBe("secret");
  });

  it("drops locked_pending_vault_save if decryptPendingSave fails after vault save in the same epoch", async () => {
    const store = new MessageDecryptStore();
    store.setDecryptedPendingVaultSave(
      "c1",
      "m1",
      "secret",
      makePendingSave("c1", "m1"),
    );
    store.transitionAllToLocked();

    const ok = await store.flushSinglePendingSave("c1", "m1", {
      getEpoch: () => 3,
      isUnlocked: () => true,
      saveCiphertext: async () => {},
      decryptPendingSave: async () => {
        throw new Error("corrupt vault ciphertext");
      },
      onSaveError: vi.fn(),
    });

    expect(ok).toBe(true);
    expect(store.getPhase("c1", "m1")).toBe("unprocessed");
    expect(store.getPendingVaultSaveCount()).toBe(0);
  });

  it("flushAllPendingSaves flushes pending entries and stops early if vault locks mid-batch", async () => {
    const store = new MessageDecryptStore();
    store.setDecryptedPendingVaultSave(
      "c1",
      "m1",
      "one",
      makePendingSave("c1", "m1"),
    );
    store.setDecryptedPendingVaultSave(
      "c1",
      "m2",
      "two",
      makePendingSave("c1", "m2"),
    );
    store.setDecryptedPersisted("c1", "m3", "already done");

    let unlocked = true;
    const saved: string[] = [];
    const flushed = await store.flushAllPendingSaves({
      getEpoch: () => 1,
      isUnlocked: () => unlocked,
      saveCiphertext: async (req) => {
        saved.push(req.messageId);
        // Simulate locking after the first message completes.
        unlocked = false;
      },
      decryptPendingSave: async () => "",
      onSaveError: vi.fn(),
    });

    expect(flushed).toBe(1);
    expect(saved).toEqual(["m1"]);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_persisted");
    expect(store.getPhase("c1", "m2")).toBe("decrypted_pending_vault_save");
  });

  it("clears inflightVaultSaves on settle even when epoch advances without clear or lock", async () => {
    const store = new MessageDecryptStore();
    store.setDecryptedPendingVaultSave(
      "c1",
      "m1",
      "secret",
      makePendingSave("c1", "m1"),
    );

    let epoch = 1;
    const gate = deferred<void>();
    const saveCiphertext = vi.fn(() => gate.promise);
    const deps: VaultSaveFlushDeps = {
      getEpoch: () => epoch,
      isUnlocked: () => true,
      saveCiphertext,
      decryptPendingSave: async () => "secret",
      onSaveError: vi.fn(),
    };

    const firstFlush = store.flushSinglePendingSave("c1", "m1", deps);
    // Advance epoch without calling transitionAllToLocked() or clear().
    epoch = 2;
    gate.resolve();
    expect(await firstFlush).toBe(true);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_pending_vault_save");

    // Subsequent flush must not return the settled epoch-1 promise.
    const retrySave = vi.fn(async () => {});
    deps.saveCiphertext = retrySave;
    const secondFlush = store.flushSinglePendingSave("c1", "m1", deps);
    expect(secondFlush).not.toBe(firstFlush);
    expect(await secondFlush).toBe(true);
    expect(retrySave).toHaveBeenCalledTimes(1);
    expect(store.getPhase("c1", "m1")).toBe("decrypted_persisted");
  });
});
