// @vitest-environment node
import { create } from "@bufbuild/protobuf";
import { describe, expect, it, vi } from "vitest";
import {
  ConversationSchema,
  CreateGroupResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  SaveMessageVaultCiphertextResponseSchema,
} from "../../gen/wicket/v1/client_pb";
import { createMockClients } from "../../test/mockClients";
import type { ClientApiClient } from "../api";
import { CIPHER_SUITE_PQXDH_DR, utf8Encode } from "./bytes";
import {
  deriveOwnerIdentity,
  generateMasterKey,
  getOwnerIdentityPublicKeys,
} from "./keys";
import { E2EEManager, type MessageDecryptStore } from "./manager";
import { createMemoryKeyCache } from "./storage";
import { makeSeededRng, makeTestServerKeyPair } from "./test-helpers";
import { UnlockedSession } from "./unlockedSession";
import { encryptVaultMessage } from "./vault";

function isAllZero(bytes: Uint8Array): boolean {
  return bytes.every((b) => b === 0);
}

describe("UnlockedSession", () => {
  it("disposes idempotently, aborts signal, zeroizes key material, and clears all session maps", async () => {
    const rng = makeSeededRng(0x51a7001);
    const masterKey = generateMasterKey(rng);
    const identity = await deriveOwnerIdentity(masterKey);

    expect(isAllZero(masterKey)).toBe(false);
    expect(isAllZero(identity.x25519.privateKey)).toBe(false);
    expect(isAllZero(identity.mlkem768.secretKey)).toBe(false);
    expect(isAllZero(identity.ed25519.privateKey)).toBe(false);

    const session = new UnlockedSession(masterKey, identity);
    expect(session.isDisposed).toBe(false);
    expect(session.signal.aborted).toBe(false);

    let abortEvents = 0;
    session.signal.addEventListener("abort", () => {
      abortEvents += 1;
    });

    session.localBindingProto = new Uint8Array([1, 2, 3]);
    session.inflightOpkReplenish = Promise.resolve();
    session.peerIdentityCache.set("peer-1", {
      ownerIdentityId: "oid-1",
      ed25519Pub: new Uint8Array(32).fill(1),
      serverPublicKey: new Uint8Array(32).fill(2),
      suiteId: "mldsa65-ed25519-v1",
      signingKeyId: "sk-1",
    });
    session.peerServerKeyCache.set("peer-1", {
      publicKey: new Uint8Array(32).fill(3),
      suiteId: "mldsa65-ed25519-v1",
      keyId: "sk-1",
    });
    session.inflightVaultRechecks.set("c1", {
      targetIds: new Set(["m1"]),
      promise: Promise.resolve(new Map()),
    });
    session.inflightDistributions.set("d1", Promise.resolve("applied"));
    session.completedDistributions.set("d1", "applied");
    session.sealedPendingDistributions.set("d1", {
      nonce: new Uint8Array(12).fill(4),
      ciphertext: new Uint8Array(16).fill(5),
    });
    session.groupNames.set("g1", "Core Team");
    const metaKeyBytes = new Uint8Array(32).fill(7);
    session.groupMetaKeys.set("g1", new Map([[1, metaKeyBytes]]));
    session.groupRotationWarnings.set("g1", "Partial rotation");
    session.contactNicknames.set("peer-1", "Alice");

    session.dispose();

    expect(session.isDisposed).toBe(true);
    expect(session.signal.aborted).toBe(true);
    expect(abortEvents).toBe(1);

    expect(isAllZero(session.masterKey)).toBe(true);
    expect(isAllZero(session.identity.x25519.privateKey)).toBe(true);
    expect(isAllZero(session.identity.mlkem768.secretKey)).toBe(true);
    expect(isAllZero(session.identity.ed25519.privateKey)).toBe(true);
    expect(isAllZero(metaKeyBytes)).toBe(true);

    expect(session.localBindingProto).toBeNull();
    expect(session.inflightOpkReplenish).toBeNull();
    expect(session.peerIdentityCache.size).toBe(0);
    expect(session.peerServerKeyCache.size).toBe(0);
    expect(session.inflightVaultRechecks.size).toBe(0);
    expect(session.inflightDistributions.size).toBe(0);
    expect(session.completedDistributions.size).toBe(0);
    expect(session.sealedPendingDistributions.size).toBe(0);
    expect(session.groupNames.size).toBe(0);
    expect(session.groupMetaKeys.size).toBe(0);
    expect(session.groupRotationWarnings.size).toBe(0);
    expect(session.contactNicknames.size).toBe(0);

    // Second dispose call is a no-op.
    expect(() => session.dispose()).not.toThrow();
    expect(abortEvents).toBe(1);
  });
});

describe("E2EEManager UnlockedSession lifecycle", () => {
  it("disposes session on lock, preserves locked_pending_vault_save, and creates a fresh session on re-unlock", async () => {
    const rng = makeSeededRng(0x51a7002);
    const serverKey = await makeTestServerKeyPair(rng);
    const masterKey = generateMasterKey(rng);
    const identity = await deriveOwnerIdentity(masterKey);
    const { binding } = await serverKey.signBinding(
      getOwnerIdentityPublicKeys(identity),
    );

    const clients = createMockClients();
    let failVaultSave = true;
    clients.client.saveMessageVaultCiphertext = vi.fn(async () => {
      if (failVaultSave) {
        throw new Error("transient vault save outage");
      }
      return create(SaveMessageVaultCiphertextResponseSchema, {});
    });
    clients.client.createGroup = vi.fn(async (req) =>
      create(CreateGroupResponseSchema, {
        conversation: create(ConversationSchema, {
          id: req.groupId,
          kind: "group",
          encryptedName: req.encryptedName,
        }),
      }),
    );

    const keyCache = createMemoryKeyCache();
    let idSeq = 0;
    const manager = new E2EEManager({
      client: clients.client as unknown as ClientApiClient,
      keyCache,
      rng,
      generateId: () => `id-${++idSeq}`,
      localSigningKeyId: serverKey.keyId,
    });

    await manager.unlockWithMasterKey(masterKey, binding);
    expect(manager.isUnlocked()).toBe(true);

    // Populate decrypted session caches.
    await manager.updateContactNickname("contact-1", "Bob");
    expect(manager.getCachedContactNickname("contact-1")).toBe("Bob");

    const group = await manager.createGroupEncrypted("Alpha", [], []);
    expect(group?.id).toBeDefined();
    const groupId = group?.id ?? "id-1";
    expect(manager.getCachedGroupName(groupId)).toBe("Alpha");

    await manager.setGroupRotationWarning(groupId, "Retry needed");
    expect(manager.getGroupRotationWarning(groupId)).toBe(
      "Group keys could not be rotated (Retry needed). Retry to revoke access.",
    );

    // Seed a decrypted_pending_vault_save entry and verify lock transitions it
    // to locked_pending_vault_save while dropping plaintext caches.
    const sealed = await encryptVaultMessage(
      masterKey,
      "conv-1",
      "msg-1",
      { contentType: "text/plain", body: utf8Encode("secret payload") },
      rng,
    );
    const pendingSave = {
      conversationId: "conv-1",
      messageId: "msg-1",
      vaultNonce: sealed.nonce,
      vaultCiphertext: sealed.ciphertext,
    };

    // Capture the active session reference to verify disposal + zeroization.
    const internal = manager as unknown as {
      session: UnlockedSession | null;
      messageDecryptStore: MessageDecryptStore;
    };
    const firstSession = internal.session;
    expect(firstSession).not.toBeNull();
    expect(firstSession?.isDisposed).toBe(false);

    internal.messageDecryptStore.setDecryptedPendingVaultSave(
      "conv-1",
      "msg-1",
      "secret payload",
      pendingSave,
    );
    expect(manager.getCachedMessageText("conv-1", "msg-1")).toBe(
      "secret payload",
    );
    expect(manager.getPendingVaultSaveCount()).toBe(1);

    // Lock the vault.
    manager.lock();

    expect(manager.isUnlocked()).toBe(false);
    expect(internal.session).toBeNull();
    expect(firstSession?.isDisposed).toBe(true);
    expect(firstSession?.signal.aborted).toBe(true);
    expect(firstSession && isAllZero(firstSession.masterKey)).toBe(true);
    expect(
      firstSession && isAllZero(firstSession.identity.x25519.privateKey),
    ).toBe(true);
    expect(
      firstSession && isAllZero(firstSession.identity.mlkem768.secretKey),
    ).toBe(true);
    expect(
      firstSession && isAllZero(firstSession.identity.ed25519.privateKey),
    ).toBe(true);

    // Read-only getters return locked defaults cleanly.
    expect(manager.getCachedContactNickname("contact-1")).toBeUndefined();
    expect(manager.getCachedGroupName(groupId)).toBeUndefined();
    expect(manager.getGroupRotationWarning(groupId)).toBeNull();
    await expect(manager.getRecoveryKit()).rejects.toThrow(
      "E2EE vault is locked",
    );

    // Pending vault save survives lock in locked_pending_vault_save state,
    // without exposing plaintext while locked.
    expect(manager.getMessageDecryptState("conv-1", "msg-1")).toBe(
      "locked_pending_vault_save",
    );
    expect(manager.getCachedMessageText("conv-1", "msg-1")).toBeUndefined();
    expect(manager.getPendingVaultSaveCount()).toBe(1);

    // Re-unlock creates a fresh non-disposed session and can flush the
    // preserved pending vault save.
    failVaultSave = false;
    await manager.unlockWithMasterKey(masterKey, binding);

    const secondSession = internal.session;
    expect(manager.isUnlocked()).toBe(true);
    expect(secondSession).not.toBeNull();
    expect(secondSession).not.toBe(firstSession);
    expect(secondSession?.isDisposed).toBe(false);
    expect(secondSession?.signal.aborted).toBe(false);

    const flushed = await manager.flushPendingVaultSaves();
    expect(flushed).toBe(1);
    expect(manager.getPendingVaultSaveCount()).toBe(0);
    expect(manager.getMessageDecryptState("conv-1", "msg-1")).toBe(
      "decrypted_persisted",
    );
    expect(manager.getCachedMessageText("conv-1", "msg-1")).toBe(
      "secret payload",
    );

    // Decrypting the same message now returns the persisted plaintext.
    const msg = create(MessageSchema, {
      id: "msg-1",
      conversationId: "conv-1",
      direction: MessageDirection.INCOMING,
      status: MessageStatus.SENT,
      transitPayload: {
        cipherSuite: CIPHER_SUITE_PQXDH_DR,
        header: new Uint8Array(),
        nonce: new Uint8Array(),
        ciphertext: new Uint8Array(),
      },
    });
    const res = await manager.decryptMessage(msg);
    expect(res).toEqual({ ok: true, text: "secret payload" });
  });
});
