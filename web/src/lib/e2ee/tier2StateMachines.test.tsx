import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  FetchPeerPreKeyBundleResponseSchema,
  GetKeyVaultResponseSchema,
  GetRatchetStateResponseSchema,
  GroupInviteSchema,
  ListContactsResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  SendMessageResponseSchema,
  SystemEventSchema,
} from "../../gen/wicket/v1/client_pb";
import {
  type EncryptedPayload,
  EncryptedPayloadSchema,
} from "../../gen/wicket/v1/peer_pb";
import { createMockClients } from "../../test/mockClients";
import { ApiProvider, type ClientApiClient } from "../api";
import { base64Encode, CIPHER_SUITE_PQXDH_DR } from "./bytes";
import { E2EEProvider } from "./context";
import { isPermanentDecryptError } from "./decryptErrors";
import {
  useDecryptedContactNames,
  useDecryptedGroupNames,
  useDecryptedInviteNames,
  useDecryptedMessages,
  useDecryptedSystemEventNames,
} from "./hooks";
import {
  E2EEManager,
  ENCRYPTED_PREVIEW_LOCKED,
  evaluatePeerTofuPinTransition,
  evaluateRatchetVersionFloor,
  UNDECRYPTABLE_TEXT,
  validatePeerPinServerKey,
  validatePeerTofuPinIntact,
} from "./manager";
import {
  createIndexedDbKeyCache,
  createMemoryKeyCache,
  KeyCachePersistenceError,
  type LocalPeerPinRecord,
} from "./storage";
import { makeSeededRng } from "./test-helpers";

function createIdGenerator(prefix: string): () => string {
  let n = 0;
  return () => `${prefix}-${++n}`;
}

async function wirePeerBundle(
  senderMock: ReturnType<typeof createMockClients>,
  receiverMock: ReturnType<typeof createMockClients>,
  receiverPeerId: string,
): Promise<void> {
  const receiverKey = await receiverMock.getServerKey();
  const upload = receiverMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
  const vault = await receiverMock.client.getKeyVault();
  const binding = vault.identityBinding;
  if (!binding) {
    throw new Error(`missing identityBinding for ${receiverPeerId}`);
  }
  const opk = upload?.onetimePrekeys?.[0];
  senderMock.client.fetchPeerPreKeyBundle.mockResolvedValue(
    create(FetchPeerPreKeyBundleResponseSchema, {
      bundle: {
        identityBinding: {
          identityX25519Pub: binding.identityX25519Pub,
          identityMlkem768Pub: binding.identityMlkem768Pub,
          identityEd25519Pub: binding.identityEd25519Pub,
          signingKeyId: binding.signingKeyId,
          serverSignature: binding.serverSignature,
        },
        signedPrekeyX25519Pub:
          upload?.signedPrekeyX25519Pub ?? new Uint8Array(0),
        signedPrekeyMlkem768Pub:
          upload?.signedPrekeyMlkem768Pub ?? new Uint8Array(0),
        signedPrekeySig: upload?.signedPrekeySig ?? new Uint8Array(0),
        onetimePrekeyId: opk?.prekeyId ?? 0,
        onetimePrekeyX25519Pub: opk?.x25519Pub ?? new Uint8Array(0),
        onetimePrekeyMlkem768Pub: opk?.mlkem768Pub ?? new Uint8Array(0),
        onetimePrekeySig: opk?.opkSig ?? new Uint8Array(0),
      },
    }),
  );
  senderMock.client.listContacts.mockResolvedValue(
    create(ListContactsResponseSchema, {
      contacts: [
        create(ContactSchema, {
          id: receiverPeerId,
          keyId: receiverKey.keyId,
          publicKey: receiverKey.publicKey,
          suiteId: receiverKey.suiteId,
        }),
      ],
    }),
  );
}

async function setupDmPair(seedBase: number) {
  const aliceMock = createMockClients({ serverKeySeed: seedBase });
  const bobMock = createMockClients({ serverKeySeed: seedBase + 1 });
  const aliceKey = await aliceMock.getServerKey();
  const bobKey = await bobMock.getServerKey();
  const aliceCache = createMemoryKeyCache();
  const bobCache = createMemoryKeyCache();
  const alice = new E2EEManager({
    client: aliceMock.client as unknown as ClientApiClient,
    keyCache: aliceCache,
    rng: makeSeededRng(seedBase + 10),
    generateId: createIdGenerator(`a${seedBase}`),
    localSigningKeyId: aliceKey.keyId,
  });
  const bob = new E2EEManager({
    client: bobMock.client as unknown as ClientApiClient,
    keyCache: bobCache,
    rng: makeSeededRng(seedBase + 20),
    generateId: createIdGenerator(`b${seedBase}`),
    localSigningKeyId: bobKey.keyId,
  });
  await alice.initializeNewVault();
  await bob.initializeNewVault();
  await wirePeerBundle(aliceMock, bobMock, "bob-peer");
  await wirePeerBundle(bobMock, aliceMock, "alice-peer");

  aliceMock.client.sendMessage.mockImplementation(async (req) =>
    create(SendMessageResponseSchema, {
      message: create(MessageSchema, {
        id: req.messageId ?? "",
        conversationId: req.conversationId ?? "",
        direction: MessageDirection.OUTGOING,
        transitPayload: req.transitPayload,
        vaultNonce: req.vaultNonce ?? new Uint8Array(0),
        vaultCiphertext: req.vaultCiphertext ?? new Uint8Array(0),
        status: MessageStatus.PENDING,
      }),
    }),
  );

  const aliceConv = create(ConversationSchema, {
    id: "conv-dm",
    kind: "dm",
    peer: {
      id: "bob-peer",
      keyId: bobKey.keyId,
      publicKey: bobKey.publicKey,
      suiteId: bobKey.suiteId,
    },
  });

  const makeIncomingDM = async (
    id: string,
    transitPayload: EncryptedPayload,
  ) => {
    const signedEnvelope = await aliceKey.signDeliverMessage({
      messageId: id,
      payload: transitPayload,
    });
    return create(MessageSchema, {
      id,
      conversationId: "conv-dm",
      direction: MessageDirection.INCOMING,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      transitPayload,
      signedEnvelope,
      status: MessageStatus.RECEIVED,
    });
  };

  return {
    aliceMock,
    bobMock,
    aliceCache,
    bobCache,
    alice,
    bob,
    aliceConv,
    makeIncomingDM,
  };
}

describe("Tier 2 Machine #33: Per-Message Decryption & History Vault Backfill", () => {
  it("tracks explicit message decryption states and flushes pendingVaultSaves explicitly and on unlock", async () => {
    const { bobMock, bobCache, alice, bob, aliceConv, makeIncomingDM } =
      await setupDmPair(4100);
    const sent1 = await alice.encryptAndSendMessage(aliceConv, "first msg");
    const sent2 = await alice.encryptAndSendMessage(aliceConv, "second msg");
    const in1 = await makeIncomingDM(
      sent1?.id ?? "",
      sent1?.transitPayload as EncryptedPayload,
    );
    const in2 = await makeIncomingDM(
      sent2?.id ?? "",
      sent2?.transitPayload as EncryptedPayload,
    );

    expect(bob.getMessageDecryptState("conv-dm", in1.id)).toBe("unprocessed");
    expect(bob.getPendingVaultSaveCount()).toBe(0);

    // 1. Vault save fails -> transitions to decrypted_pending_vault_save.
    bobMock.client.saveMessageVaultCiphertext.mockRejectedValueOnce(
      new Error("offline"),
    );
    const res1 = await bob.decryptMessage(in1);
    expect(res1.ok).toBe(true);
    expect(res1.text).toBe("first msg");
    expect(bob.getMessageDecryptState("conv-dm", in1.id)).toBe(
      "decrypted_pending_vault_save",
    );
    expect(bob.getPendingVaultSaveCount()).toBe(1);

    // 2. Explicit flushPendingVaultSaves (e.g. on reconnect) flushes without another decryptMessage call.
    const flushed1 = await bob.flushPendingVaultSaves();
    expect(flushed1).toBe(1);
    expect(bob.getMessageDecryptState("conv-dm", in1.id)).toBe(
      "decrypted_persisted",
    );
    expect(bob.getPendingVaultSaveCount()).toBe(0);
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(2);

    // 3. Second message fails vault save, then vault locks -> drops plaintext, retains ciphertext-only pending save.
    bobMock.client.saveMessageVaultCiphertext.mockRejectedValueOnce(
      new Error("offline-2"),
    );
    const res2 = await bob.decryptMessage(in2);
    expect(res2.ok).toBe(true);
    expect(res2.text).toBe("second msg");
    expect(bob.getMessageDecryptState("conv-dm", in2.id)).toBe(
      "decrypted_pending_vault_save",
    );

    const savedMasterKey = await bobCache.load();
    expect(savedMasterKey).not.toBeNull();
    const bobVault = await bobMock.client.getKeyVault();

    bob.lock();
    expect(bob.getCachedMessageText("conv-dm", in2.id)).toBeUndefined();
    expect(bob.getMessageDecryptState("conv-dm", in2.id)).toBe(
      "locked_pending_vault_save",
    );
    expect(bob.getPendingVaultSaveCount()).toBe(1);

    // 4. Unlocking + syncAfterUnlock automatically flushes the locked_pending_vault_save!
    await bob.unlockWithMasterKey(
      savedMasterKey as Uint8Array,
      bobVault.identityBinding,
    );
    bob.syncAfterUnlock();

    await waitFor(() => {
      expect(bob.getPendingVaultSaveCount()).toBe(0);
    });
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(4);
    expect(bob.getMessageDecryptState("conv-dm", in2.id)).toBe(
      "decrypted_persisted",
    );
    expect(bob.getCachedMessageText("conv-dm", in2.id)).toBe("second msg");
  });

  it("clears pending vault saves on signOut and marks permanently undecryptable messages explicitly", async () => {
    const { bobMock, alice, bob, aliceConv, makeIncomingDM } =
      await setupDmPair(4200);
    const sent = await alice.encryptAndSendMessage(aliceConv, "drop on logout");
    const incoming = await makeIncomingDM(
      sent?.id ?? "",
      sent?.transitPayload as EncryptedPayload,
    );

    bobMock.client.saveMessageVaultCiphertext.mockRejectedValueOnce(
      new Error("offline"),
    );
    await bob.decryptMessage(incoming);
    expect(bob.getPendingVaultSaveCount()).toBe(1);

    const badMsg = create(MessageSchema, {
      id: "missing-transit",
      conversationId: "conv-dm",
      direction: MessageDirection.INCOMING,
    });
    const badRes = await bob.decryptMessage(badMsg);
    expect(badRes).toEqual({ ok: false, text: UNDECRYPTABLE_TEXT });
    expect(bob.getMessageDecryptState("conv-dm", "missing-transit")).toBe(
      "permanently_undecryptable",
    );
    expect(bob.isMessageUndecryptable("conv-dm", "missing-transit")).toBe(true);

    await bob.signOut();
    expect(bob.getPendingVaultSaveCount()).toBe(0);
    expect(bob.getMessageDecryptState("conv-dm", incoming.id)).toBe(
      "unprocessed",
    );
    expect(bob.getMessageDecryptState("conv-dm", "missing-transit")).toBe(
      "unprocessed",
    );
  });

  it("does not downgrade decrypted_persisted or fire duplicate vault save when flushPendingVaultSaves completes concurrently with decryptMessage", async () => {
    const { bobMock, bobCache, alice, bob, aliceConv, makeIncomingDM } =
      await setupDmPair(4250);
    const sent = await alice.encryptAndSendMessage(aliceConv, "race test msg");
    const incoming = await makeIncomingDM(
      sent?.id ?? "",
      sent?.transitPayload as EncryptedPayload,
    );

    // Fail OPK consume writes (owner-prekeys) and initial vault save so both a
    // pending OPK consume and a pending vault save survive across lock/unlock.
    const origPutRatchet =
      bobMock.client.putRatchetState.getMockImplementation();
    let failOwnerPrekeysPut = true;
    bobMock.client.putRatchetState.mockImplementation(async (req) => {
      if (failOwnerPrekeysPut && req.sessionId === "owner-prekeys") {
        throw new Error("offline-opk");
      }
      if (!origPutRatchet) {
        throw new Error("missing putRatchetState mock");
      }
      return origPutRatchet(req);
    });
    bobMock.client.saveMessageVaultCiphertext.mockRejectedValueOnce(
      new Error("offline-vault"),
    );

    const initial = await bob.decryptMessage(incoming);
    expect(initial).toMatchObject({ ok: true, text: "race test msg" });
    expect(bob.getMessageDecryptState("conv-dm", incoming.id)).toBe(
      "decrypted_pending_vault_save",
    );

    const savedMasterKey = (await bobCache.load()) as Uint8Array;
    const bobVault = await bobMock.client.getKeyVault();
    bob.lock();
    expect(bob.getMessageDecryptState("conv-dm", incoming.id)).toBe(
      "locked_pending_vault_save",
    );

    await bob.unlockWithMasterKey(savedMasterKey, bobVault.identityBinding);
    failOwnerPrekeysPut = false;

    // Hold decryptMessage inside flushPendingOpkConsumes while
    // flushPendingVaultSaves finishes transitioning the message to
    // decrypted_persisted.
    let signalOpkEntered!: () => void;
    const opkEntered = new Promise<void>((resolve) => {
      signalOpkEntered = resolve;
    });
    let releaseOpk!: () => void;
    const opkGate = new Promise<void>((resolve) => {
      releaseOpk = resolve;
    });
    const origGetRatchet =
      bobMock.client.getRatchetState.getMockImplementation();
    bobMock.client.getRatchetState.mockImplementation(async (req) => {
      if (req.sessionId === "owner-prekeys") {
        signalOpkEntered();
        await opkGate;
      }
      if (!origGetRatchet) {
        throw new Error("missing getRatchetState mock");
      }
      return origGetRatchet(req);
    });

    const decryptPromise = bob.decryptMessage(incoming);
    await opkEntered;

    const flushed = await bob.flushPendingVaultSaves();
    expect(flushed).toBe(1);
    expect(bob.getMessageDecryptState("conv-dm", incoming.id)).toBe(
      "decrypted_persisted",
    );
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(2);

    releaseOpk();
    const res = await decryptPromise;
    expect(res).toMatchObject({ ok: true, text: "race test msg" });
    expect(bob.getMessageDecryptState("conv-dm", incoming.id)).toBe(
      "decrypted_persisted",
    );
    expect(bob.getPendingVaultSaveCount()).toBe(0);
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(2);
  });
});

describe("Tier 2 Machine #37: Peer TOFU Pin & Ratchet Version Rollback-Floor", () => {
  const originalIndexedDb = globalThis.indexedDB;

  afterEach(() => {
    Object.defineProperty(globalThis, "indexedDB", {
      value: originalIndexedDb,
      configurable: true,
      writable: true,
    });
  });

  it("evaluates pure ratchet version floor and peer TOFU pin transitions exhaustively", () => {
    expect(
      evaluateRatchetVersionFloor("dm:p1", { phase: "untracked" }, false, 0n),
    ).toEqual({ ok: true, nextState: { phase: "untracked" } });

    expect(
      evaluateRatchetVersionFloor("dm:p1", { phase: "untracked" }, true, 3n),
    ).toEqual({ ok: true, nextState: { phase: "tracked", floor: 3n } });

    const missing = evaluateRatchetVersionFloor(
      "dm:p1",
      { phase: "tracked", floor: 2n },
      false,
      0n,
    );
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.reason).toBe("missing_state");
    }

    const rollback = evaluateRatchetVersionFloor(
      "dm:p1",
      { phase: "tracked", floor: 5n },
      true,
      4n,
    );
    expect(rollback.ok).toBe(false);
    if (!rollback.ok) {
      expect(rollback.reason).toBe("version_rollback");
    }

    const idPub = {
      x25519: new Uint8Array(32).fill(1),
      mlkem768: new Uint8Array(32).fill(2),
      ed25519: new Uint8Array(32).fill(3),
    };
    const srvKey1 = new Uint8Array(32).fill(4);
    const srvKey2 = new Uint8Array(32).fill(5);

    const initial = evaluatePeerTofuPinTransition(
      "peer-1",
      { phase: "unpinned" },
      { phase: "unpinned" },
      {
        ownerIdentityId: "oid-1",
        identityPublic: idPub,
        serverKeyId: "sk-1",
        serverSuiteId: "suite-1",
        serverPublicKey: srvKey1,
      },
      false,
    );
    expect(initial.action).toBe("create_initial");
    if (initial.action !== "create_initial") {
      throw new Error("expected create_initial");
    }

    const pinnedState = {
      phase: "pinned" as const,
      version: initial.nextVersion,
      record: initial.record,
    };

    const rotated = evaluatePeerTofuPinTransition(
      "peer-1",
      pinnedState,
      pinnedState,
      {
        ownerIdentityId: "oid-1",
        identityPublic: idPub,
        serverKeyId: "sk-2",
        serverSuiteId: "suite-1",
        serverPublicKey: srvKey2,
      },
      true,
    );
    expect(rotated.action).toBe("rotate_server_key");

    const swapped = evaluatePeerTofuPinTransition(
      "peer-1",
      pinnedState,
      pinnedState,
      {
        ownerIdentityId: "oid-1",
        identityPublic: idPub,
        serverKeyId: "sk-1",
        serverSuiteId: "suite-1",
        serverPublicKey: srvKey2,
      },
      true,
    );
    expect(swapped.action).toBe("reject");
    if (swapped.action === "reject") {
      expect(swapped.reason).toBe("server_key_mismatch");
    }

    const intactRollback = validatePeerTofuPinIntact(
      "peer-1",
      { phase: "pinned", version: 3n, record: initial.record },
      { phase: "pinned", version: 2n, record: initial.record },
    );
    expect(intactRollback.ok).toBe(false);

    const dmServerKeyMismatch = validatePeerPinServerKey(
      "peer-1",
      pinnedState,
      pinnedState,
      "sk-1",
      "suite-1",
      srvKey2,
      true,
    );
    expect(dmServerKeyMismatch.ok).toBe(false);
  });

  it("throws KeyCachePersistenceError on IndexedDB failure instead of silently falling back to memory", async () => {
    const failingIndexedDb = {
      open: vi.fn(() => {
        const req: {
          error: Error | null;
          onerror: (() => void) | null;
          onsuccess: (() => void) | null;
          onupgradeneeded: (() => void) | null;
        } = {
          error: new Error("IDB quota exceeded"),
          onerror: null,
          onsuccess: null,
          onupgradeneeded: null,
        };
        queueMicrotask(() => {
          req.onerror?.();
        });
        return req;
      }),
    };
    Object.defineProperty(globalThis, "indexedDB", {
      value: failingIndexedDb,
      configurable: true,
      writable: true,
    });

    const cache = createIndexedDbKeyCache();
    const pinRecord: LocalPeerPinRecord = {
      version: "1",
      ownerIdentityId: "oid-1",
      identityX25519Pub: base64Encode(new Uint8Array(32).fill(1)),
      identityMlkem768Pub: base64Encode(new Uint8Array(32).fill(2)),
      identityEd25519Pub: base64Encode(new Uint8Array(32).fill(3)),
      serverKeys: {},
    };

    await expect(cache.savePeerPin?.("peer-1", pinRecord)).rejects.toThrow(
      KeyCachePersistenceError,
    );
    try {
      await cache.loadPeerPin?.("peer-1");
      throw new Error("expected loadPeerPin to reject");
    } catch (err) {
      expect(err).toBeInstanceOf(KeyCachePersistenceError);
      // Regression: IndexedDB errors for peer-pins contain "TOFU pin" in their
      // message and must still be classified as transient (not permanent).
      expect(isPermanentDecryptError(err)).toBe(false);
    }
    await expect(cache.clearPeerPins?.()).rejects.toThrow(
      KeyCachePersistenceError,
    );

    await expect(cache.saveRatchetVersion?.("dm:peer-1", 2n)).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(cache.loadRatchetVersion?.("dm:peer-1")).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(cache.clearRatchetVersions?.()).rejects.toThrow(
      KeyCachePersistenceError,
    );
  });

  it("rejects corrupted peer-pins and ratchet-versions IndexedDB records with KeyCachePersistenceError instead of hanging", async () => {
    const stores = new Map<string, Map<string, unknown>>([
      [
        "peer-pins",
        new Map<string, unknown>([
          [
            "peer-missing-keys",
            {
              version: "1",
              ownerIdentityId: "oid-1",
              identityX25519Pub: "a",
              identityMlkem768Pub: "b",
              identityEd25519Pub: "c",
            },
          ],
          [
            "peer-bad-version",
            {
              version: "not-a-number",
              ownerIdentityId: "oid-1",
              identityX25519Pub: "a",
              identityMlkem768Pub: "b",
              identityEd25519Pub: "c",
              serverKeys: {},
            },
          ],
          [
            "peer-bad-server-key",
            {
              version: "1",
              ownerIdentityId: "oid-1",
              identityX25519Pub: "a",
              identityMlkem768Pub: "b",
              identityEd25519Pub: "c",
              serverKeys: { sk1: { suiteId: 123 } },
            },
          ],
        ]),
      ],
      [
        "ratchet-versions",
        new Map<string, unknown>([
          ["dm:empty", ""],
          ["dm:non-string", 123],
        ]),
      ],
    ]);

    const fakeDb = {
      close: vi.fn(),
      transaction: (storeName: string) => ({
        objectStore: () => {
          const map = stores.get(storeName) ?? new Map<string, unknown>();
          return {
            get: (key: string) => {
              const req: {
                result: unknown;
                error: Error | null;
                onsuccess: (() => void) | null;
                onerror: (() => void) | null;
              } = {
                result: map.get(key),
                error: null,
                onsuccess: null,
                onerror: null,
              };
              queueMicrotask(() => {
                req.onsuccess?.();
              });
              return req;
            },
            put: (value: unknown, key: string) => {
              map.set(key, value);
              const req: {
                result: unknown;
                error: Error | null;
                onsuccess: (() => void) | null;
                onerror: (() => void) | null;
              } = {
                result: key,
                error: null,
                onsuccess: null,
                onerror: null,
              };
              queueMicrotask(() => {
                req.onsuccess?.();
              });
              return req;
            },
          };
        },
      }),
    };

    Object.defineProperty(globalThis, "indexedDB", {
      value: {
        open: vi.fn(() => {
          const req: {
            result: typeof fakeDb;
            error: Error | null;
            onsuccess: (() => void) | null;
            onerror: (() => void) | null;
            onupgradeneeded: (() => void) | null;
          } = {
            result: fakeDb,
            error: null,
            onsuccess: null,
            onerror: null,
            onupgradeneeded: null,
          };
          queueMicrotask(() => {
            req.onsuccess?.();
          });
          return req;
        }),
      },
      configurable: true,
      writable: true,
    });

    const cache = createIndexedDbKeyCache();
    await expect(cache.loadPeerPin?.("peer-missing-keys")).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(cache.loadPeerPin?.("peer-bad-version")).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(cache.loadPeerPin?.("peer-bad-server-key")).rejects.toThrow(
      KeyCachePersistenceError,
    );

    await expect(cache.saveRatchetVersion?.("dm:empty", 2n)).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(cache.loadRatchetVersion?.("dm:empty")).rejects.toThrow(
      KeyCachePersistenceError,
    );
    await expect(
      cache.saveRatchetVersion?.("dm:non-string", 2n),
    ).rejects.toThrow(KeyCachePersistenceError);
  });

  it("does not update in-memory ratchet floors or TOFU pins when keyCache persistence fails", async () => {
    // 1. TOFU pin persistence failure: in-memory pinnedPeers must remain empty
    // so a retry still consults keyCache.loadPeerPin instead of reading a
    // split-brain in-memory pin.
    const pair1 = await setupDmPair(4300);
    const origSavePeerPin = pair1.aliceCache.savePeerPin;
    pair1.aliceCache.savePeerPin = vi
      .fn()
      .mockRejectedValueOnce(
        new KeyCachePersistenceError("peer-pins", "write", "IDB write failed"),
      )
      .mockImplementation(async (peerId, record) => {
        await origSavePeerPin?.(peerId, record);
      });

    await expect(
      pair1.alice.encryptAndSendMessage(pair1.aliceConv, "fail pin write"),
    ).rejects.toThrow(KeyCachePersistenceError);

    const loadPeerPinSpy = vi.spyOn(pair1.aliceCache, "loadPeerPin");
    await pair1.alice.encryptAndSendMessage(pair1.aliceConv, "retry pin write");
    expect(loadPeerPinSpy).toHaveBeenCalledWith("bob-peer");

    // 2. Ratchet floor persistence failure: in-memory localRatchetVersions
    // must remain empty for dm:bob-peer so a retry still consults
    // keyCache.loadRatchetVersion instead of reading a split-brain floor.
    const pair2 = await setupDmPair(4350);
    const origSaveRatchet = pair2.aliceCache.saveRatchetVersion;
    pair2.aliceCache.saveRatchetVersion = vi
      .fn()
      .mockRejectedValueOnce(
        new KeyCachePersistenceError(
          "ratchet-versions",
          "write",
          "IDB write failed",
        ),
      )
      .mockImplementation(async (sessionId, version) => {
        await origSaveRatchet?.(sessionId, version);
      });

    await expect(
      pair2.alice.encryptAndSendMessage(pair2.aliceConv, "fail ratchet write"),
    ).rejects.toThrow(KeyCachePersistenceError);

    const loadRatchetSpy = vi.spyOn(pair2.aliceCache, "loadRatchetVersion");
    await pair2.alice.encryptAndSendMessage(
      pair2.aliceConv,
      "retry ratchet write",
    );
    expect(loadRatchetSpy).toHaveBeenCalledWith("dm:bob-peer");
  });

  it("does not clear in-memory freshness marks if clearPeerPins fails", async () => {
    const { alice, aliceConv, aliceCache } = await setupDmPair(4400);
    await alice.encryptAndSendMessage(aliceConv, "establish pin");
    expect(await aliceCache.loadPeerPin?.("bob-peer")).not.toBeNull();

    const clearErr = new KeyCachePersistenceError(
      "peer-pins",
      "clear",
      "IDB clear failed",
    );
    aliceCache.clearPeerPins = vi.fn().mockRejectedValueOnce(clearErr);

    await expect(alice.resetLocalFreshnessMarks()).rejects.toThrow(
      KeyCachePersistenceError,
    );

    // In-memory pinnedPeers and localRatchetVersions must remain intact, so
    // sending another message serves both from memory without falling back to
    // keyCache reads.
    const loadPeerPinSpy = vi.spyOn(aliceCache, "loadPeerPin");
    const loadRatchetSpy = vi.spyOn(aliceCache, "loadRatchetVersion");
    await alice.encryptAndSendMessage(aliceConv, "after failed reset");
    expect(loadPeerPinSpy).not.toHaveBeenCalled();
    expect(loadRatchetSpy).not.toHaveBeenCalled();
  });

  it("reloads and surfaces explicit rollback diagnostics when a ratchet state row is deleted between getRatchetState and putRatchetState", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { alice, aliceConv, aliceMock } = await setupDmPair(4420);
      await alice.encryptAndSendMessage(aliceConv, "establish session");

      const origGet = aliceMock.client.getRatchetState.getMockImplementation();
      const origPut = aliceMock.client.putRatchetState.getMockImplementation();
      if (!origGet || !origPut) {
        throw new Error("missing ratchet state mock implementations");
      }

      let dmRowDeleted = false;
      let dmPutAttempts = 0;

      aliceMock.client.getRatchetState.mockImplementation(async (req) => {
        if (req.sessionId === "dm:bob-peer" && dmRowDeleted) {
          return create(GetRatchetStateResponseSchema, {
            exists: false,
            version: 0n,
          });
        }
        return origGet(req);
      });

      aliceMock.client.putRatchetState.mockImplementation(async (req) => {
        if (req.sessionId === "dm:bob-peer") {
          dmPutAttempts += 1;
          if (dmPutAttempts === 1) {
            dmRowDeleted = true;
            throw new ConnectError("ratchet state not found", Code.NotFound);
          }
        }
        return origPut(req);
      });

      await expect(
        alice.encryptAndSendMessage(aliceConv, "after server delete"),
      ).rejects.toThrow(
        /Encrypted session state rollback detected or state missing for dm:bob-peer.*reset local sync state in Settings/i,
      );
      expect(dmPutAttempts).toBe(1);
    } finally {
      warnSpy.mockRestore();
    }
  });

  it("reloads and surfaces explicit TOFU-tampering diagnostics when a peer-pin row is deleted between getRatchetState and putRatchetState during server key rotation", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { alice, aliceConv, aliceMock, aliceCache, bobMock } =
        await setupDmPair(4440);
      await alice.encryptAndSendMessage(aliceConv, "establish pin");

      const existingPin = await aliceCache.loadPeerPin?.("bob-peer");
      const bobVault = await bobMock.client.getKeyVault();
      const bobBinding = bobVault.identityBinding;
      if (!existingPin || !bobBinding) {
        throw new Error("missing bob pin or identityBinding");
      }
      const rotatedCandidate = {
        ownerIdentityId: existingPin.ownerIdentityId,
        identityPublic: {
          x25519: bobBinding.identityX25519Pub,
          mlkem768: bobBinding.identityMlkem768Pub,
          ed25519: bobBinding.identityEd25519Pub,
        },
        serverKeyId: "sk-rotated-2",
        serverSuiteId: "mldsa65-ed25519-v1",
        serverPublicKey: new Uint8Array(32).fill(9),
      };

      const origGet = aliceMock.client.getRatchetState.getMockImplementation();
      const origPut = aliceMock.client.putRatchetState.getMockImplementation();
      if (!origGet || !origPut) {
        throw new Error("missing ratchet state mock implementations");
      }

      // Test on a fresh device (empty local peer-pin cache, no existing DM
      // session reported) to prove we neither leak raw Code.NotFound nor
      // silently recreate the deleted peer-pin row.
      const aliceMasterKey = await aliceCache.load();
      const aliceVault = await aliceMock.client.getKeyVault();
      if (!aliceMasterKey) {
        throw new Error("missing alice master key");
      }
      const freshAlice = new E2EEManager({
        client: aliceMock.client as unknown as ClientApiClient,
        keyCache: createMemoryKeyCache(),
        rng: makeSeededRng(4445),
        generateId: createIdGenerator("fresh-a"),
      });
      await freshAlice.unlockWithMasterKey(
        aliceMasterKey,
        aliceVault.identityBinding,
      );

      let pinRowDeleted = false;
      let pinPutAttempts = 0;

      aliceMock.client.getRatchetState.mockImplementation(async (req) => {
        if (req.sessionId === "peer-pin:bob-peer" && pinRowDeleted) {
          return create(GetRatchetStateResponseSchema, {
            exists: false,
            version: 0n,
          });
        }
        return origGet(req);
      });

      aliceMock.client.putRatchetState.mockImplementation(async (req) => {
        if (req.sessionId === "peer-pin:bob-peer") {
          pinPutAttempts += 1;
          if (pinPutAttempts === 1) {
            pinRowDeleted = true;
            throw new ConnectError("ratchet state not found", Code.NotFound);
          }
        }
        return origPut(req);
      });

      const verifyAndPinPeer = (
        freshAlice as unknown as {
          verifyAndPinPeer: (
            peerId: string,
            candidate: typeof rotatedCandidate,
            options?: { hasExistingSession?: boolean },
          ) => Promise<void>;
        }
      ).verifyAndPinPeer.bind(freshAlice);

      await expect(
        verifyAndPinPeer("bob-peer", rotatedCandidate, {
          hasExistingSession: false,
        }),
      ).rejects.toThrow(/TOFU pin missing or rolled back for peer bob-peer/i);
      expect(pinPutAttempts).toBe(1);
    } finally {
      warnSpy.mockRestore();
    }
  });
});

function AllFiveHooksProbe({
  messages,
  conversations,
  invites,
  contacts,
  renameMsgs,
}: {
  messages: readonly ReturnType<typeof create<typeof MessageSchema>>[];
  conversations: readonly ReturnType<
    typeof create<typeof ConversationSchema>
  >[];
  invites: readonly ReturnType<typeof create<typeof GroupInviteSchema>>[];
  contacts: readonly ReturnType<typeof create<typeof ContactSchema>>[];
  renameMsgs: readonly ReturnType<typeof create<typeof MessageSchema>>[];
}) {
  const m = useDecryptedMessages(messages);
  const g = useDecryptedGroupNames(conversations);
  const inv = useDecryptedInviteNames(invites, contacts);
  const c = useDecryptedContactNames(contacts);
  const sys = useDecryptedSystemEventNames("g1", renameMsgs);
  return (
    <div>
      <span data-testid="msg">{m.get("m1") ?? ""}</span>
      <span data-testid="grp">{g.get("g1") ?? ""}</span>
      <span data-testid="inv">{inv.get("inv1") ?? ""}</span>
      <span data-testid="cnt">{c.get("peer-a") ?? ""}</span>
      <span data-testid="sys">{sys.get("sys1") ?? ""}</span>
    </div>
  );
}

function SystemEventProbe({
  groupId,
  renameMsgs,
}: {
  groupId: string;
  renameMsgs: readonly ReturnType<typeof create<typeof MessageSchema>>[];
}) {
  const labels = useDecryptedSystemEventNames(groupId, renameMsgs);
  return (
    <span data-testid="sys-label">{labels.get("sys-rename-1") ?? ""}</span>
  );
}

describe("Tier 2 Machine #40: Scoped Invalidation in Async Decryption Hooks", () => {
  it("does not cancel or restart unrelated decryption hooks on scoped E2EEManager emits", async () => {
    const mock = createMockClients({ serverKeySeed: 4500 });
    const serverKey = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const manager = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(4501),
      generateId: createIdGenerator("hooks"),
      localSigningKeyId: serverKey.keyId,
    });
    await manager.initializeNewVault();
    manager.confirmSetupKit();

    const msgSpy = vi
      .spyOn(manager, "decryptMessagesChunked")
      .mockImplementation(async (msgs, _chunkSize, onChunk) => {
        const res = new Map<string, string>();
        for (const m of msgs) {
          res.set(m.id, `decrypted-${m.id}`);
        }
        onChunk?.(res);
        return res;
      });
    const groupNameSpy = vi
      .spyOn(manager, "decryptGroupNameBlob")
      .mockImplementation(async (groupId) => `group-${groupId}`);
    const inviteSpy = vi
      .spyOn(manager, "decryptGroupInviteMetadata")
      .mockImplementation(async (inv) => `invite-${inv.inviteId}`);
    const nickSpy = vi
      .spyOn(manager, "decryptNickname")
      .mockImplementation(async (c) => `nick-${c.id}`);

    const messages = [
      create(MessageSchema, {
        id: "m1",
        conversationId: "c1",
        transitPayload: create(EncryptedPayloadSchema, {
          cipherSuite: CIPHER_SUITE_PQXDH_DR,
          ciphertext: new Uint8Array([1, 2, 3]),
        }),
      }),
    ];
    const conversations = [
      create(ConversationSchema, {
        id: "g1",
        kind: "group",
        encryptedName: new Uint8Array([4, 5, 6]),
      }),
    ];
    const invites = [
      create(GroupInviteSchema, {
        inviteId: "inv1",
        groupId: "g-inv",
        encryptedName: new Uint8Array([7, 8, 9]),
      }),
    ];
    const contacts = [
      create(ContactSchema, {
        id: "peer-a",
        displayName: "Peer A",
        encryptedNickname: new Uint8Array([10, 11, 12]),
      }),
    ];
    const renameMsgs = [
      create(MessageSchema, {
        id: "sys1",
        conversationId: "g1",
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "GROUP_RENAMED",
          encryptedNewName: new Uint8Array([13, 14, 15]),
        }),
      }),
    ];

    render(
      <ApiProvider clients={mock.clients}>
        <E2EEProvider options={{ manager, skipAutoInit: true }}>
          <AllFiveHooksProbe
            messages={messages}
            conversations={conversations}
            invites={invites}
            contacts={contacts}
            renameMsgs={renameMsgs}
          />
        </E2EEProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("msg").textContent).toBe("decrypted-m1");
      expect(screen.getByTestId("grp").textContent).toBe("group-g1");
      expect(screen.getByTestId("inv").textContent).toBe("invite-inv1");
      expect(screen.getByTestId("cnt").textContent).toBe("nick-peer-a");
      expect(screen.getByTestId("sys").textContent).toBe("group-g1");
    });

    const initialMsgCalls = msgSpy.mock.calls.length;
    const initialGroupCalls = groupNameSpy.mock.calls.length;
    const initialInviteCalls = inviteSpy.mock.calls.length;
    const initialNickCalls = nickSpy.mock.calls.length;

    // 1. Unrelated emit (setVault / setGroupRotationWarning) must NOT restart any of the 5 hooks.
    await act(async () => {
      manager.setVault(create(GetKeyVaultResponseSchema, { exists: true }));
      await manager.setGroupRotationWarning("g1", "transient warning");
    });

    expect(msgSpy.mock.calls.length).toBe(initialMsgCalls);
    expect(groupNameSpy.mock.calls.length).toBe(initialGroupCalls);
    expect(inviteSpy.mock.calls.length).toBe(initialInviteCalls);
    expect(nickSpy.mock.calls.length).toBe(initialNickCalls);

    // 2. Contact nickname update must NOT restart message or group/invite/system hooks.
    await act(async () => {
      await manager.updateContactNickname("peer-a", "Renamed Peer");
    });

    await waitFor(() => {
      expect(screen.getByTestId("cnt").textContent).toBe("Renamed Peer");
    });
    expect(msgSpy.mock.calls.length).toBe(initialMsgCalls);
    expect(groupNameSpy.mock.calls.length).toBe(initialGroupCalls);
    expect(inviteSpy.mock.calls.length).toBe(initialInviteCalls);

    // 3. Locking transitions hooks to seeded_locked and updates locked previews cleanly.
    const mk = (await cache.load()) as Uint8Array;
    const vault = await mock.client.getKeyVault();
    await act(async () => {
      manager.lock();
    });
    await waitFor(() => {
      expect(screen.getByTestId("msg").textContent).toBe(
        ENCRYPTED_PREVIEW_LOCKED,
      );
      expect(screen.getByTestId("cnt").textContent).toBe("Peer A");
    });

    // 4. Unlocking bumps all scopes and repopulates all 5 hooks.
    await act(async () => {
      await manager.unlockWithMasterKey(mk, vault.identityBinding);
    });
    await waitFor(() => {
      expect(screen.getByTestId("msg").textContent).toBe("decrypted-m1");
      expect(screen.getByTestId("cnt").textContent).toBe("nick-peer-a");
    });
    expect(msgSpy.mock.calls.length).toBeGreaterThan(initialMsgCalls);
    expect(nickSpy.mock.calls.length).toBeGreaterThan(initialNickCalls);
  });

  it("preserves previously decrypted system event rename labels across a group_names re-run while decryption is pending", async () => {
    const mock = createMockClients({ serverKeySeed: 4550 });
    const serverKey = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const manager = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(4551),
      generateId: createIdGenerator("sys-hooks"),
      localSigningKeyId: serverKey.keyId,
    });
    await manager.initializeNewVault();
    manager.confirmSetupKit();

    let resolvePendingDecrypt!: (value: string | null) => void;
    let pendingDecryptEntered!: () => void;
    const enteredPromise = new Promise<void>((resolve) => {
      pendingDecryptEntered = resolve;
    });
    let callCount = 0;
    const decryptSpy = vi
      .spyOn(manager, "decryptGroupNameBlob")
      .mockImplementation(() => {
        callCount += 1;
        if (callCount === 1) {
          return Promise.resolve("Initial Group Name");
        }
        pendingDecryptEntered();
        return new Promise<string | null>((resolve) => {
          resolvePendingDecrypt = resolve;
        });
      });

    const renameMsgs = [
      create(MessageSchema, {
        id: "sys-rename-1",
        conversationId: "g1",
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "GROUP_RENAMED",
          encryptedNewName: new Uint8Array([1, 2, 3]),
        }),
      }),
    ];

    render(
      <ApiProvider clients={mock.clients}>
        <E2EEProvider options={{ manager, skipAutoInit: true }}>
          <SystemEventProbe groupId="g1" renameMsgs={renameMsgs} />
        </E2EEProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("sys-label").textContent).toBe(
        "Initial Group Name",
      );
    });
    expect(decryptSpy).toHaveBeenCalledTimes(1);

    // Trigger a group_names scope bump; re-decryption is now pending.
    await act(async () => {
      await manager.renameGroupEncrypted("g1", "Updated Group Name");
    });
    await enteredPromise;

    // Previously decrypted label must stay visible (no flicker to empty) while pending.
    expect(decryptSpy).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId("sys-label").textContent).toBe(
      "Initial Group Name",
    );

    // Once pending decryption resolves, the label updates.
    await act(async () => {
      resolvePendingDecrypt("Updated Group Name");
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByTestId("sys-label").textContent).toBe(
        "Updated Group Name",
      );
    });
  });
});
