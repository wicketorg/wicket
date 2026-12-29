// @vitest-environment node
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  FetchPeerPreKeyBundleResponseSchema,
  ListContactsResponseSchema,
  ListGroupMembersResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  PendingSenderKeyDistributionSchema,
  SendMessageResponseSchema,
} from "../../gen/wicket/v1/client_pb";
import {
  type EncryptedPayload,
  EncryptedPayloadSchema,
  OwnerE2EEBindingSchema,
  type SignedEnvelope,
  SignedEnvelopeSchema,
} from "../../gen/wicket/v1/peer_pb";
import { createMockClients } from "../../test/mockClients";
import type { ClientApiClient } from "../api";
import {
  CIPHER_SUITE_PQXDH_DR,
  E2EEManager,
  OWNER_PREKEYS_SESSION_ID,
  UNDECRYPTABLE_TEXT,
} from "./index";
import { parseRatchetHeader, serializeRatchetHeader } from "./ratchet";
import { createMemoryKeyCache } from "./storage";
import { makeSeededRng } from "./test-helpers";

function createIdGenerator(prefix: string): () => string {
  let n = 0;
  return () => `${prefix}-${++n}`;
}

async function wirePeerBundle(
  senderMock: ReturnType<typeof createMockClients>,
  peerMock: ReturnType<typeof createMockClients>,
  peerId: string,
  options?: {
    opkIndex?: number;
    tamperBindingSig?: boolean;
    tamperOpkSig?: boolean;
    contactPublicKeyOverride?: Uint8Array;
  },
) {
  const peerKey = await peerMock.getServerKey();
  const upload = peerMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
  const vault = await peerMock.client.getKeyVault();
  const binding = vault.identityBinding;
  if (!binding) {
    throw new Error(`missing identityBinding for ${peerId}`);
  }
  const serverSignature = binding.serverSignature.slice();
  if (options?.tamperBindingSig) {
    serverSignature[serverSignature.length - 1] =
      (serverSignature[serverSignature.length - 1] ?? 0) ^ 0xff;
  }
  const opk =
    options?.opkIndex !== undefined
      ? upload?.onetimePrekeys?.[options.opkIndex]
      : undefined;
  const opkSig = opk?.opkSig ? opk.opkSig.slice() : new Uint8Array(0);
  if (options?.tamperOpkSig && opkSig.byteLength > 0) {
    opkSig[opkSig.length - 1] = (opkSig[opkSig.length - 1] ?? 0) ^ 0xff;
  }

  senderMock.client.fetchPeerPreKeyBundle.mockResolvedValue(
    create(FetchPeerPreKeyBundleResponseSchema, {
      bundle: {
        identityBinding: {
          identityX25519Pub: binding.identityX25519Pub,
          identityMlkem768Pub: binding.identityMlkem768Pub,
          identityEd25519Pub: binding.identityEd25519Pub,
          signingKeyId: binding.signingKeyId,
          serverSignature,
        },
        signedPrekeyX25519Pub:
          upload?.signedPrekeyX25519Pub ?? new Uint8Array(0),
        signedPrekeyMlkem768Pub:
          upload?.signedPrekeyMlkem768Pub ?? new Uint8Array(0),
        signedPrekeySig: upload?.signedPrekeySig ?? new Uint8Array(0),
        onetimePrekeyId: opk?.prekeyId ?? 0,
        onetimePrekeyX25519Pub: opk?.x25519Pub ?? new Uint8Array(0),
        onetimePrekeyMlkem768Pub: opk?.mlkem768Pub ?? new Uint8Array(0),
        onetimePrekeySig: opkSig,
      },
    }),
  );
  senderMock.client.listContacts.mockResolvedValue(
    create(ListContactsResponseSchema, {
      contacts: [
        create(ContactSchema, {
          id: peerId,
          keyId: peerKey.keyId,
          publicKey: options?.contactPublicKeyOverride ?? peerKey.publicKey,
          suiteId: peerKey.suiteId,
        }),
      ],
    }),
  );
  return peerKey;
}

async function setupPair(options?: {
  aliceSeed?: number;
  bobSeed?: number;
  aliceKeySeed?: number;
  bobKeySeed?: number;
  opkIndex?: number;
}) {
  const aliceMock = createMockClients({
    serverKeySeed: options?.aliceKeySeed ?? 2001,
  });
  const bobMock = createMockClients({
    serverKeySeed: options?.bobKeySeed ?? 2002,
  });
  const aliceKey = await aliceMock.getServerKey();
  const bobKey = await bobMock.getServerKey();
  const aliceCache = createMemoryKeyCache();
  const bobCache = createMemoryKeyCache();
  const alice = new E2EEManager({
    client: aliceMock.client as unknown as ClientApiClient,
    keyCache: aliceCache,
    rng: makeSeededRng(options?.aliceSeed ?? 11),
    clock: () => 1_700_000_000_000,
    generateId: createIdGenerator("a"),
    localSigningKeyId: aliceKey.keyId,
  });
  const bob = new E2EEManager({
    client: bobMock.client as unknown as ClientApiClient,
    keyCache: bobCache,
    rng: makeSeededRng(options?.bobSeed ?? 22),
    clock: () => 1_700_000_000_000,
    generateId: createIdGenerator("b"),
    localSigningKeyId: bobKey.keyId,
  });
  await alice.initializeNewVault();
  await bob.initializeNewVault();
  await wirePeerBundle(aliceMock, bobMock, "bob-peer", {
    opkIndex: options?.opkIndex,
  });
  await wirePeerBundle(bobMock, aliceMock, "alice-peer", {
    opkIndex: options?.opkIndex,
  });

  const mockSend = (mock: ReturnType<typeof createMockClients>) => {
    mock.client.sendMessage.mockImplementation(async (req) =>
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
  };
  mockSend(aliceMock);
  mockSend(bobMock);

  const aliceConv = create(ConversationSchema, {
    id: "conv-alice",
    kind: "dm",
    peer: create(ContactSchema, {
      id: "bob-peer",
      keyId: bobKey.keyId,
      displayName: "Bob",
    }),
  });
  const bobConv = create(ConversationSchema, {
    id: "conv-bob",
    kind: "dm",
    peer: create(ContactSchema, {
      id: "alice-peer",
      keyId: aliceKey.keyId,
      displayName: "Alice",
    }),
  });

  const makeIncomingDM = async (
    id: string,
    payload: EncryptedPayload,
    senderKey = aliceKey,
    senderPeerId = "alice-peer",
    overrideEnvelope?: SignedEnvelope | undefined,
    omitEnvelope = false,
  ) =>
    create(MessageSchema, {
      id,
      conversationId: "conv-bob",
      direction: MessageDirection.INCOMING,
      senderPeerId,
      senderKeyId: senderKey.keyId,
      transitPayload: payload,
      signedEnvelope: omitEnvelope
        ? undefined
        : (overrideEnvelope ??
          (await senderKey.signDeliverMessage({
            messageId: id,
            payload,
          }))),
      status: MessageStatus.RECEIVED,
    });

  return {
    aliceMock,
    bobMock,
    aliceKey,
    bobKey,
    aliceCache,
    bobCache,
    alice,
    bob,
    aliceConv,
    bobConv,
    makeIncomingDM,
  };
}

describe("Chunk 3.6: B1 browser verification & TOFU pinning", () => {
  it("rejects missing and empty OwnerE2EEBinding on unlock and cache unlock", async () => {
    const mock = createMockClients({ serverKeySeed: 2101 });
    const key = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(1),
      localSigningKeyId: key.keyId,
    });
    await mgr.initializeNewVault();
    const mk = (await cache.load()) as Uint8Array;
    mgr.lock();

    // Missing binding must be rejected.
    await expect(mgr.unlockWithMasterKey(mk, undefined)).rejects.toThrow(
      /does not match/i,
    );
    expect(await mgr.tryUnlockFromCache(undefined)).toBe(false);

    // Empty binding must be rejected.
    const emptyBinding = create(OwnerE2EEBindingSchema, {
      signingKeyId: key.keyId,
    });
    await expect(mgr.unlockWithMasterKey(mk, emptyBinding)).rejects.toThrow(
      /does not match/i,
    );
    expect(await mgr.tryUnlockFromCache(emptyBinding)).toBe(false);
  });

  it("rejects tampered OwnerE2EEBinding.server_signature on initiator path", async () => {
    const { aliceMock, bobMock, alice, aliceConv } = await setupPair({
      aliceKeySeed: 2111,
      bobKeySeed: 2112,
    });
    await wirePeerBundle(aliceMock, bobMock, "bob-peer", {
      opkIndex: 0,
      tamperBindingSig: true,
    });
    await expect(
      alice.encryptAndSendMessage(aliceConv, "should fail"),
    ).rejects.toThrow();
  });

  it("rejects tampered opk_sig on initiator path", async () => {
    const { aliceMock, bobMock, alice, aliceConv } = await setupPair({
      aliceKeySeed: 2113,
      bobKeySeed: 2114,
    });
    await wirePeerBundle(aliceMock, bobMock, "bob-peer", {
      opkIndex: 0,
      tamperOpkSig: true,
    });
    await expect(
      alice.encryptAndSendMessage(aliceConv, "should fail"),
    ).rejects.toThrow();
  });

  it("rejects tampered OwnerE2EEBinding.server_signature inside responder INIT header", async () => {
    const { alice, bob, aliceConv, makeIncomingDM } = await setupPair({
      aliceKeySeed: 2115,
      bobKeySeed: 2116,
    });
    const sent = await alice.encryptAndSendMessage(aliceConv, "hello");
    const origPayload = sent?.transitPayload;
    if (!origPayload) {
      throw new Error("missing transitPayload");
    }
    const hdr = parseRatchetHeader(origPayload.header);
    if (!hdr.initExt) {
      throw new Error("missing initExt");
    }
    const parsedBinding = fromBinary(
      OwnerE2EEBindingSchema,
      hdr.initExt.ownerE2eeBindingProto,
    );
    const badSig = parsedBinding.serverSignature.slice();
    badSig[badSig.length - 1] = (badSig[badSig.length - 1] ?? 0) ^ 0xff;
    const badBinding = create(OwnerE2EEBindingSchema, {
      ...parsedBinding,
      serverSignature: badSig,
    });
    const badHeader = serializeRatchetHeader({
      ...hdr,
      initExt: {
        ...hdr.initExt,
        ownerE2eeBindingProto: toBinary(OwnerE2EEBindingSchema, badBinding),
      },
    });
    const badPayload = create(EncryptedPayloadSchema, {
      ...origPayload,
      header: badHeader,
    });
    const incoming = await makeIncomingDM(sent?.id ?? "", badPayload);
    const res = await bob.decryptMessage(incoming);
    expect(res.ok).toBe(false);
    expect(res.text).toBe(UNDECRYPTABLE_TEXT);
  });

  it("rejects missing, tampered, and mismatched incoming DM SignedEnvelope", async () => {
    const { alice, bob, aliceKey, aliceConv, makeIncomingDM } = await setupPair(
      {
        aliceKeySeed: 2121,
        bobKeySeed: 2122,
      },
    );
    const sent = await alice.encryptAndSendMessage(aliceConv, "signed dm");
    const payload = sent?.transitPayload;
    if (!payload) {
      throw new Error("missing payload");
    }

    // 1. Missing SignedEnvelope is rejected.
    const missingEnvMsg = await makeIncomingDM(
      "missing-env-id",
      payload,
      aliceKey,
      "alice-peer",
      undefined,
      true,
    );
    expect((await bob.decryptMessage(missingEnvMsg)).ok).toBe(false);

    // 2. Tampered signature is rejected.
    const validEnv = await aliceKey.signDeliverMessage({
      messageId: sent?.id ?? "",
      payload,
    });
    const badSig = validEnv.signature.slice();
    badSig[badSig.length - 1] = (badSig[badSig.length - 1] ?? 0) ^ 0xff;
    const tamperedEnv = create(SignedEnvelopeSchema, {
      ...validEnv,
      signature: badSig,
    });
    const tamperedMsg = await makeIncomingDM(
      "tampered-id",
      payload,
      aliceKey,
      "alice-peer",
      tamperedEnv,
    );
    expect((await bob.decryptMessage(tamperedMsg)).ok).toBe(false);

    // 3. Valid envelope for a different message_id is rejected (use a fresh manager
    //    or distinct message id so undecryptable cache does not mask the check).
    const wrongIdEnv = await aliceKey.signDeliverMessage({
      messageId: "other-message-id",
      payload,
    });
    const mismatchedMsg = await makeIncomingDM(
      "mismatched-msg-id",
      payload,
      aliceKey,
      "alice-peer",
      wrongIdEnv,
    );
    expect((await bob.decryptMessage(mismatchedMsg)).ok).toBe(false);

    // 4. Genuine SignedEnvelope decrypts cleanly.
    const okMsg = await makeIncomingDM(sent?.id ?? "", payload);
    expect(await bob.decryptMessage(okMsg)).toEqual({
      ok: true,
      text: "signed dm",
      contentType: "text/plain",
    });
  });

  it("enforces TOFU pinning and rejects identity key change and pin deletion rollback", async () => {
    const {
      aliceMock,
      bobMock,
      aliceCache,
      alice,
      bob,
      aliceKey,
      aliceConv,
      makeIncomingDM,
    } = await setupPair({
      aliceKeySeed: 2131,
      bobKeySeed: 2132,
    });

    // First message pins Bob on Alice and Alice on Bob.
    const m1 = await alice.encryptAndSendMessage(aliceConv, "first");
    expect(m1?.transitPayload?.cipherSuite).toBe(CIPHER_SUITE_PQXDH_DR);
    const dec1 = await bob.decryptMessage(
      await makeIncomingDM(
        m1?.id ?? "",
        m1?.transitPayload as EncryptedPayload,
      ),
    );
    expect(dec1.ok).toBe(true);
    expect(aliceMock.ratchetStates.has("peer-pin:bob-peer")).toBe(true);
    expect(bobMock.ratchetStates.has("peer-pin:alice-peer")).toBe(true);
    // If a DIFFERENT E2EE identity appears for Bob (even signed by Bob's server!), reject as TOFU mismatch.
    const imposterMock = createMockClients({ serverKeySeed: 2132 }); // same server key!
    const imposter = new E2EEManager({
      client: imposterMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(999),
      localSigningKeyId: (await imposterMock.getServerKey()).keyId,
    });
    await imposter.initializeNewVault();
    await wirePeerBundle(aliceMock, imposterMock, "bob-peer");

    const aliceVault = await aliceMock.client.getKeyVault();
    const aliceReloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(12),
      generateId: createIdGenerator("ar"),
      localSigningKeyId: aliceKey.keyId,
    });
    await aliceReloaded.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    await expect(
      aliceReloaded.encryptAndSendMessage(aliceConv, "imposter target"),
    ).rejects.toThrow(/TOFU|pin mismatch/i);

    // If the server deletes peer-pin:bob-peer while dm:bob-peer exists, reload MUST reject instead of re-pinning!
    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    aliceMock.ratchetStates.delete("peer-pin:bob-peer");
    const aliceAfterDelete = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(13),
      generateId: createIdGenerator("ad"),
      localSigningKeyId: aliceKey.keyId,
    });
    await aliceAfterDelete.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    await expect(
      aliceAfterDelete.encryptAndSendMessage(aliceConv, "after pin delete"),
    ).rejects.toThrow(/pin|rollback|tamper/i);

    // In-memory rollback guard: delete pin without reloading.
    await expect(
      alice.encryptAndSendMessage(aliceConv, "after in-memory delete"),
    ).rejects.toThrow(/pin|rollback|tamper/i);

    // Local IndexedDB/KeyCache high-water mirror: deleting BOTH peer-pin:bob-peer
    // AND dm:bob-peer on the server must still be rejected across a full manager reload!
    aliceMock.ratchetStates.delete("peer-pin:bob-peer");
    aliceMock.ratchetStates.delete("dm:bob-peer");
    const aliceAfterBothDeleted = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(14),
      generateId: createIdGenerator("abd"),
      localSigningKeyId: aliceKey.keyId,
    });
    await aliceAfterBothDeleted.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    await expect(
      aliceAfterBothDeleted.encryptAndSendMessage(
        aliceConv,
        "after both deleted",
      ),
    ).rejects.toThrow(/pin|rollback|tamper/i);
  });

  it("detects TOFU pin deletion across reload for a group-only peer with no DM session", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 2151 });
    const bobMock = createMockClients({ serverKeySeed: 2152 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const aliceCache = createMemoryKeyCache();
    const bobCache = createMemoryKeyCache();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(151),
      generateId: createIdGenerator("gp-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: makeSeededRng(152),
      generateId: createIdGenerator("gp-b"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();
    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    await wirePeerBundle(bobMock, aliceMock, "alice-peer");

    // Pin bob-peer directly via the same pin verification path used by group-only peers.
    const bobVault = await bobMock.client.getKeyVault();
    const bind = bobVault.identityBinding;
    if (!bind) {
      throw new Error("missing bob binding");
    }
    const verifyAndPin = (
      alice as unknown as {
        verifyAndPinPeer: (
          peerId: string,
          candidate: {
            ownerIdentityId: string;
            identityPublic: {
              x25519: Uint8Array;
              mlkem768: Uint8Array;
              ed25519: Uint8Array;
            };
            serverKeyId: string;
            serverSuiteId: string;
            serverPublicKey: Uint8Array;
          },
        ) => Promise<void>;
      }
    ).verifyAndPinPeer.bind(alice);
    await verifyAndPin("bob-group-only", {
      ownerIdentityId: "owner-bob-group-only",
      identityPublic: {
        x25519: bind.identityX25519Pub,
        mlkem768: bind.identityMlkem768Pub,
        ed25519: bind.identityEd25519Pub,
      },
      serverKeyId: bobKey.keyId,
      serverSuiteId: bobKey.suiteId,
      serverPublicKey: bobKey.publicKey,
    });
    expect(aliceMock.ratchetStates.has("peer-pin:bob-group-only")).toBe(true);
    expect(aliceMock.ratchetStates.has("dm:bob-group-only")).toBe(false);

    // Server deletes peer-pin:bob-group-only; reload MUST reject re-pinning.
    aliceMock.ratchetStates.delete("peer-pin:bob-group-only");
    const aliceVault = await aliceMock.client.getKeyVault();
    const aliceReloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(153),
      localSigningKeyId: aliceKey.keyId,
    });
    await aliceReloaded.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    const verifyReloaded = (
      aliceReloaded as unknown as {
        verifyAndPinPeer: typeof verifyAndPin;
      }
    ).verifyAndPinPeer.bind(aliceReloaded);
    await expect(
      verifyReloaded("bob-group-only", {
        ownerIdentityId: "owner-bob-group-only",
        identityPublic: {
          x25519: bind.identityX25519Pub,
          mlkem768: bind.identityMlkem768Pub,
          ed25519: bind.identityEd25519Pub,
        },
        serverKeyId: bobKey.keyId,
        serverSuiteId: bobKey.suiteId,
        serverPublicKey: bobKey.publicKey,
      }),
    ).rejects.toThrow(/pin|rollback/i);
  });

  it("rejects server public key byte swap for the same pinned keyId", async () => {
    const { aliceMock, bobMock, alice, aliceKey, aliceCache, aliceConv } =
      await setupPair({
        aliceKeySeed: 2141,
        bobKeySeed: 2142,
      });
    await alice.encryptAndSendMessage(aliceConv, "initial");

    const bobKey = await bobMock.getServerKey();
    const badPubKey = bobKey.publicKey.slice();
    badPubKey[badPubKey.length - 1] =
      (badPubKey[badPubKey.length - 1] ?? 0) ^ 1;
    await wirePeerBundle(aliceMock, bobMock, "bob-peer", {
      contactPublicKeyOverride: badPubKey,
    });

    const aliceVault = await aliceMock.client.getKeyVault();
    const aliceReloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(14),
      localSigningKeyId: aliceKey.keyId,
    });
    await aliceReloaded.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    await expect(
      aliceReloaded.encryptAndSendMessage(aliceConv, "after swap"),
    ).rejects.toThrow();
  });
});

describe("Chunk 3.6: B2 INIT replay rollback & fatal OPK consume", () => {
  it("rejects replaying an OPK=0 INIT message m1 and does not allow m2 to decrypt twice", async () => {
    const { alice, bob, aliceConv, makeIncomingDM } = await setupPair({
      aliceKeySeed: 2201,
      bobKeySeed: 2202,
      // opkIndex omitted -> onetime_prekey_id == 0
    });
    const m1 = await alice.encryptAndSendMessage(aliceConv, "one");
    const m2 = await alice.encryptAndSendMessage(aliceConv, "two");

    const in1 = await makeIncomingDM(
      m1?.id ?? "",
      m1?.transitPayload as EncryptedPayload,
    );
    const in2 = await makeIncomingDM(
      m2?.id ?? "",
      m2?.transitPayload as EncryptedPayload,
    );

    expect(await bob.decryptMessage(in1)).toEqual({
      ok: true,
      text: "one",
      contentType: "text/plain",
    });
    expect(await bob.decryptMessage(in2)).toEqual({
      ok: true,
      text: "two",
      contentType: "text/plain",
    });

    // Simulate reload (clears in-memory decryptedMessages cache) while keeping server ratchet states.
    const bobVault = await (
      bob as unknown as { client: ClientApiClient }
    ).client.getKeyVault({});
    bob.lock();
    const mk = await bob.keyCache.load();
    await bob.unlockWithMasterKey(mk as Uint8Array, bobVault.identityBinding);

    // Replaying m1 and m2 MUST both fail (no session rollback).
    const replay1 = await bob.decryptMessage(in1);
    expect(replay1.ok).toBe(false);
    expect(replay1.text).toBe(UNDECRYPTABLE_TEXT);

    const replay2 = await bob.decryptMessage(in2);
    expect(replay2.ok).toBe(false);
    expect(replay2.text).toBe(UNDECRYPTABLE_TEXT);
  });

  it("preserves committed INIT plaintext and retries pending OPK consume on failure", async () => {
    const { bobMock, alice, bob, aliceConv, makeIncomingDM } = await setupPair({
      aliceKeySeed: 2211,
      bobKeySeed: 2212,
      opkIndex: 0,
    });
    const m1 = await alice.encryptAndSendMessage(aliceConv, "with-opk");
    const p1 = m1?.transitPayload as EncryptedPayload;
    const usedOpkId =
      parseRatchetHeader(p1.header).initExt?.onetimePreKeyId ?? 0;
    expect(usedOpkId).not.toBe(0);
    const in1 = await makeIncomingDM(m1?.id ?? "", p1);

    // Fail the first OPK consume write on Bob's server.
    let prekeyWriteAttempts = 0;
    const origPut = bobMock.client.putRatchetState.getMockImplementation();
    bobMock.client.putRatchetState.mockImplementation(async (req) => {
      if (req.sessionId === OWNER_PREKEYS_SESSION_ID) {
        prekeyWriteAttempts += 1;
        if (prekeyWriteAttempts === 1) {
          throw new Error("disk full while consuming OPK");
        }
      }
      if (!origPut) {
        throw new Error("missing putRatchetState");
      }
      return origPut(req);
    });

    const dec = await bob.decryptMessage(in1);
    expect(dec).toEqual({
      ok: true,
      text: "with-opk",
      contentType: "text/plain",
    });
    expect(bob.getDecryptErrorCount()).toBeGreaterThanOrEqual(1);
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(1);
    expect(prekeyWriteAttempts).toBe(1);

    // Next decrypt retries and succeeds in consuming the OPK.
    const retry = await bob.decryptMessage(in1);
    expect(retry).toEqual({ ok: true, text: "with-opk" });
    expect(prekeyWriteAttempts).toBe(2);

    const rawPreKeys = await (
      bob as unknown as {
        loadRatchetStateJson: (sessionId: string) => Promise<{
          value: { oneTimePreKeys: Array<{ id: number }> } | null;
        }>;
      }
    ).loadRatchetStateJson(OWNER_PREKEYS_SESSION_ID);
    expect(
      rawPreKeys.value?.oneTimePreKeys.some((k) => k.id === usedOpkId),
    ).toBe(false);
  });

  it("isolates OPK replenishment failure so INIT decrypt still succeeds", async () => {
    const { bobMock, alice, bob, aliceConv, makeIncomingDM } = await setupPair({
      aliceKeySeed: 2215,
      bobKeySeed: 2216,
      opkIndex: 0,
    });
    // Force uploadPreKeyBundle to fail if replenishment triggers.
    bobMock.client.uploadPreKeyBundle.mockRejectedValue(
      new Error("transient replenish failure"),
    );
    // Shrink Bob's stored OPK list below threshold so consuming OPK triggers replenishment.
    const m1 = await alice.encryptAndSendMessage(
      aliceConv,
      "with-opk-replenish",
    );
    const p1 = m1?.transitPayload;
    if (!p1) {
      throw new Error("missing transitPayload");
    }
    const in1 = await makeIncomingDM(m1.id, p1);
    const hdr = parseRatchetHeader(p1.header);
    const usedOpkId = hdr.initExt?.onetimePreKeyId ?? 0;
    expect(usedOpkId).not.toBe(0);
    // Replace bob's prekeys with only the single OPK being consumed so remaining == 0 < threshold.
    const bobVault = await bobMock.client.getKeyVault();
    const bobMk = (await bob.keyCache.load()) as Uint8Array;
    const rawPreKeys = await (
      bob as unknown as {
        loadRatchetStateJson: (sessionId: string) => Promise<{
          version: bigint;
          value: {
            oneTimePreKeys: Array<{ id: number; consumed?: boolean }>;
          } | null;
        }>;
      }
    ).loadRatchetStateJson(OWNER_PREKEYS_SESSION_ID);
    const keepOnly = rawPreKeys.value?.oneTimePreKeys.filter(
      (k) => k.id === usedOpkId,
    );
    expect(keepOnly).toHaveLength(1);
    const savePreKeys = bob as unknown as {
      updateRatchetState: (
        sessionId: string,
        fn: (current: Record<string, unknown> | null) => Promise<{
          next: Record<string, unknown> | null;
          result: undefined;
        }>,
      ) => Promise<void>;
    };
    await savePreKeys.updateRatchetState(
      OWNER_PREKEYS_SESSION_ID,
      async (current) => ({
        next: current ? { ...current, oneTimePreKeys: keepOnly } : null,
        result: undefined,
      }),
    );
    expect(bobVault.exists).toBe(true);
    expect(bobMk.byteLength).toBe(32);

    const dec = await bob.decryptMessage(in1);
    expect(dec).toEqual({
      ok: true,
      text: "with-opk-replenish",
      contentType: "text/plain",
    });
    expect(bob.getDecryptErrorCount()).toBeGreaterThanOrEqual(1);
  });

  it("keeps OPK available for multiple in-flight simultaneous-init messages when local initiator wins", async () => {
    // Pick seeds where Bob's signing_key_id < Alice's signing_key_id so Bob wins tie-break.
    let aliceKeySeed = 2231;
    let bobKeySeed = 2232;
    for (let i = 0; i < 40; i++) {
      const aTest = createMockClients({ serverKeySeed: 2231 + i });
      const bTest = createMockClients({ serverKeySeed: 2271 + i });
      const aKey = await aTest.getServerKey();
      const bKey = await bTest.getServerKey();
      if (bKey.keyId < aKey.keyId) {
        aliceKeySeed = 2231 + i;
        bobKeySeed = 2271 + i;
        break;
      }
      if (aKey.keyId < bKey.keyId) {
        aliceKeySeed = 2271 + i;
        bobKeySeed = 2231 + i;
        break;
      }
    }
    const { alice, bob, aliceKey, bobKey, aliceConv, bobConv, makeIncomingDM } =
      await setupPair({
        aliceKeySeed,
        bobKeySeed,
        opkIndex: 0,
      });
    expect(bobKey.keyId < aliceKey.keyId).toBe(true);

    // Simultaneous initiation: both Alice and Bob send before receiving each other.
    const a1 = await alice.encryptAndSendMessage(aliceConv, "sim-1");
    const a2 = await alice.encryptAndSendMessage(aliceConv, "sim-2");
    await bob.encryptAndSendMessage(bobConv, "bob-local-wins");

    const pa1 = a1?.transitPayload;
    const pa2 = a2?.transitPayload;
    if (!pa1 || !pa2) {
      throw new Error("missing simultaneous init transitPayload");
    }
    const hdr1 = parseRatchetHeader(pa1.header);
    const hdr2 = parseRatchetHeader(pa2.header);
    expect(hdr1.initExt?.onetimePreKeyId).toBeGreaterThan(0);
    expect(hdr2.initExt?.onetimePreKeyId).toBe(hdr1.initExt?.onetimePreKeyId);

    const d1 = await bob.decryptMessage(await makeIncomingDM(a1.id, pa1));
    const d2 = await bob.decryptMessage(await makeIncomingDM(a2.id, pa2));
    expect(d1).toEqual({
      ok: true,
      text: "sim-1",
      contentType: "text/plain",
    });
    expect(d2).toEqual({
      ok: true,
      text: "sim-2",
      contentType: "text/plain",
    });
  });

  it("records error and retains pending vault save when saveMessageVaultCiphertext fails", async () => {
    const { bobMock, alice, bob, aliceConv, makeIncomingDM } = await setupPair({
      aliceKeySeed: 2221,
      bobKeySeed: 2222,
      opkIndex: 0,
    });
    const m1 = await alice.encryptAndSendMessage(aliceConv, "persist me");
    const in1 = await makeIncomingDM(
      m1?.id ?? "",
      m1?.transitPayload as EncryptedPayload,
    );

    bobMock.client.saveMessageVaultCiphertext.mockRejectedValueOnce(
      new Error("vault write failed"),
    );

    const first = await bob.decryptMessage(in1);
    expect(first.ok).toBe(true);
    expect(first.text).toBe("persist me");
    expect(bob.getDecryptErrorCount()).toBe(1);

    // Second call retries the failed vault save cleanly.
    const second = await bob.decryptMessage(in1);
    expect(second.ok).toBe(true);
    expect(second.text).toBe("persist me");
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(2);
  });
});

describe("Chunk 3.6: B7 single-flight decryptMessage", () => {
  it("coalesces concurrent decryptMessage calls for the same group message so both return plaintext", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 2301 });
    const bobMock = createMockClients({ serverKeySeed: 2302 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(301),
      generateId: createIdGenerator("b7a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(302),
      generateId: createIdGenerator("b7b"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();
    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    await wirePeerBundle(bobMock, aliceMock, "alice-peer");

    const bobContact = create(ContactSchema, {
      id: "bob-peer",
      keyId: bobKey.keyId,
      publicKey: bobKey.publicKey,
      suiteId: bobKey.suiteId,
      displayName: "Bob",
    });
    await alice.createGroupEncrypted("Race Group", ["bob-peer"], [bobContact]);
    const groupId =
      aliceMock.client.createGroup.mock.calls[0]?.[0]?.groupId ?? "";
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "bob-peer",
            keyId: bobKey.keyId,
            publicKey: bobKey.publicKey,
            suiteId: bobKey.suiteId,
            isSelf: false,
          },
          { peerId: "", keyId: aliceKey.keyId, isSelf: true },
        ],
      }),
    );
    aliceMock.client.sendMessage.mockImplementation(async (req) =>
      create(SendMessageResponseSchema, {
        message: create(MessageSchema, {
          id: req.messageId ?? "",
          conversationId: groupId,
          direction: MessageDirection.OUTGOING,
          senderKeyId: aliceKey.keyId,
          transitPayload: req.transitPayload,
        }),
      }),
    );

    const sent = await alice.encryptAndSendMessage(
      create(ConversationSchema, { id: groupId, kind: "group" }),
      "hello concurrent",
    );
    const distReq =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: distReq?.distributionId ?? "",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: distReq?.payload,
      }),
    );

    const incoming = create(MessageSchema, {
      id: sent?.id ?? "",
      conversationId: groupId,
      direction: MessageDirection.INCOMING,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      transitPayload: sent?.transitPayload,
    });

    const spy = vi.spyOn(bobMock.client, "saveMessageVaultCiphertext");
    const [r1, r2] = await Promise.all([
      bob.decryptMessage(incoming),
      bob.decryptMessage(incoming),
    ]);
    expect(r1).toEqual({
      ok: true,
      text: "hello concurrent",
      contentType: "text/plain",
    });
    expect(r2).toEqual({
      ok: true,
      text: "hello concurrent",
      contentType: "text/plain",
    });
    expect(bob.getDecryptErrorCount()).toBe(0);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(bob.getCachedMessageText(groupId, sent?.id ?? "")).toBe(
      "hello concurrent",
    );
  });
});
