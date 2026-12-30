// @vitest-environment node
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { describe, expect, it, vi } from "vitest";
import {
  AckSenderKeyDistributionResponseSchema,
  ContactSchema,
  ConversationSchema,
  FetchPeerPreKeyBundleResponseSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListGroupMembersResponseSchema,
  ListPendingSenderKeyDistributionsResponseSchema,
  MessageDirection,
  MessageSchema,
  PendingSenderKeyDistributionSchema,
  SendMessageResponseSchema,
  SystemEventSchema,
} from "../../gen/wicket/v1/client_pb";
import { EncryptedPayloadSchema } from "../../gen/wicket/v1/peer_pb";
import { createMockClients } from "../../test/mockClients";
import type { ClientApiClient } from "../api";
import {
  base64Decode,
  base64Encode,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SK_DIST,
  CONTENT_TYPE_SK_DIST,
  decryptRatchetState,
  deserializeSenderKeyState,
  E2EEManager,
  encodeSenderKeyDistributionBody,
  generateGroupMetaKey,
  SENDER_KEY_MAX_AGE_MS,
  type SerializedSenderKeyState,
  utf8Decode,
} from "./index";
import { createMemoryKeyCache } from "./storage";
import { makeCountingClock, makeSeededRng } from "./test-helpers";

function createIdGenerator(prefix: string): () => string {
  let n = 0;
  return () => `${prefix}-${++n}`;
}

async function wirePeerBundle(
  senderMock: ReturnType<typeof createMockClients>,
  peerMock: ReturnType<typeof createMockClients>,
  peerId: string,
  extraServerKeys?: Array<{
    keyId: string;
    publicKey: Uint8Array;
    suiteId: string;
  }>,
) {
  const peerKey = await peerMock.getServerKey();
  const upload = peerMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
  const vault = await peerMock.client.getKeyVault();
  const binding = vault.identityBinding;
  if (!binding) {
    throw new Error(`missing identityBinding for ${peerId}`);
  }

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
        onetimePrekeyId: 0,
      },
    }),
  );
  senderMock.client.listContacts.mockResolvedValue(
    create(ListContactsResponseSchema, {
      contacts: [
        create(ContactSchema, {
          id: peerId,
          keyId: peerKey.keyId,
          publicKey: peerKey.publicKey,
          suiteId: peerKey.suiteId,
          serverKeys: (extraServerKeys ?? []).map((k) => ({
            keyId: k.keyId,
            publicKey: k.publicKey,
            suiteId: k.suiteId,
          })),
        }),
      ],
    }),
  );
  return peerKey;
}

async function setupGroupPair(options?: {
  clock?: () => number;
  aliceKeySeed?: number;
  bobKeySeed?: number;
}) {
  const aliceMock = createMockClients({
    serverKeySeed: options?.aliceKeySeed ?? 3001,
  });
  const bobMock = createMockClients({
    serverKeySeed: options?.bobKeySeed ?? 3002,
  });
  const aliceKey = await aliceMock.getServerKey();
  const bobKey = await bobMock.getServerKey();
  const aliceCache = createMemoryKeyCache();
  const bobCache = createMemoryKeyCache();
  const alice = new E2EEManager({
    client: aliceMock.client as unknown as ClientApiClient,
    keyCache: aliceCache,
    rng: makeSeededRng(31),
    clock: options?.clock ?? (() => 1_700_000_000_000),
    generateId: createIdGenerator("ga"),
    localSigningKeyId: aliceKey.keyId,
  });
  const bob = new E2EEManager({
    client: bobMock.client as unknown as ClientApiClient,
    keyCache: bobCache,
    rng: makeSeededRng(32),
    clock: options?.clock ?? (() => 1_700_000_000_000),
    generateId: createIdGenerator("gb"),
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
  await alice.createGroupEncrypted("Test Group", ["bob-peer"], [bobContact]);
  const groupId =
    aliceMock.client.createGroup.mock.calls[0]?.[0]?.groupId ?? "";
  const groupConv = create(ConversationSchema, { id: groupId, kind: "group" });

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
  bobMock.client.listGroupMembers.mockResolvedValue(
    create(ListGroupMembersResponseSchema, {
      members: [
        {
          peerId: "alice-peer",
          keyId: aliceKey.keyId,
          publicKey: aliceKey.publicKey,
          suiteId: aliceKey.suiteId,
          isSelf: false,
        },
        { peerId: "", keyId: bobKey.keyId, isSelf: true },
      ],
    }),
  );
  aliceMock.client.listConversations.mockResolvedValue(
    create(ListConversationsResponseSchema, {
      conversations: [groupConv],
    }),
  );
  aliceMock.client.sendMessage.mockImplementation(async (req) =>
    create(SendMessageResponseSchema, {
      message: create(MessageSchema, {
        id: req.messageId ?? "",
        conversationId: req.conversationId ?? groupId,
        direction: MessageDirection.OUTGOING,
        senderKeyId: alice.getLocalSigningKeyId(),
        transitPayload: req.transitPayload,
      }),
    }),
  );
  bobMock.client.sendMessage.mockImplementation(async (req) =>
    create(SendMessageResponseSchema, {
      message: create(MessageSchema, {
        id: req.messageId ?? "",
        conversationId: req.conversationId ?? groupId,
        direction: MessageDirection.OUTGOING,
        senderKeyId: bob.getLocalSigningKeyId(),
        transitPayload: req.transitPayload,
      }),
    }),
  );

  return {
    aliceMock,
    bobMock,
    aliceKey,
    bobKey,
    aliceCache,
    bobCache,
    alice,
    bob,
    groupId,
    groupConv,
  };
}

async function readMetaState(
  mock: ReturnType<typeof createMockClients>,
  cache: ReturnType<typeof createMemoryKeyCache>,
  groupId: string,
): Promise<{ currentVersion: number; keys: Record<string, string> } | null> {
  const rec = mock.ratchetStates.get(`group-meta:${groupId}`);
  if (!rec) {
    return null;
  }
  const mk = (await cache.load()) as Uint8Array;
  const pt = await decryptRatchetState(
    mk,
    `group-meta:${groupId}`,
    rec.version,
    {
      nonce: rec.nonce,
      ciphertext: rec.ciphertext,
    },
  );
  return JSON.parse(utf8Decode(pt)) as {
    currentVersion: number;
    keys: Record<string, string>;
  };
}

describe("Chunk 3.7: B6 server key rotation refresh", () => {
  it("updates localSigningKeyId, refreshes binding, rotates group Sender Keys, and keeps DM/group decrypt working", async () => {
    const {
      aliceMock,
      bobMock,
      aliceKey,
      bobKey,
      aliceCache,
      alice,
      bob,
      groupId,
      groupConv,
    } = await setupGroupPair({
      aliceKeySeed: 3101,
      bobKeySeed: 3102,
    });

    // Establish initial group Sender Key and DM session.
    const preGroupMsg = await alice.encryptAndSendMessage(
      groupConv,
      "before rotation",
    );
    const dist0 = aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(
      await bob.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: dist0?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          payload: dist0?.payload,
        }),
      ),
    ).toBe(true);
    expect(
      (
        await bob.decryptMessage(
          create(MessageSchema, {
            id: preGroupMsg?.id ?? "",
            conversationId: groupId,
            direction: MessageDirection.INCOMING,
            senderPeerId: "alice-peer",
            senderKeyId: aliceKey.keyId,
            transitPayload: preGroupMsg?.transitPayload,
          }),
        )
      ).text,
    ).toBe("before rotation");

    const metaBefore = await readMetaState(aliceMock, aliceCache, groupId);
    expect(metaBefore?.currentVersion).toBe(1);

    // Simulate Alice rotating her server signing key from K1 -> K2.
    const k2Mock = createMockClients({ serverKeySeed: 3199 });
    const k2Key = await k2Mock.getServerKey();
    const oldVault = await aliceMock.client.getKeyVault();
    const oldBinding = oldVault.identityBinding;
    if (!oldBinding) {
      throw new Error("missing alice binding");
    }
    const { binding: k2Binding } = await k2Key.signBinding({
      x25519: oldBinding.identityX25519Pub,
      mlkem768: oldBinding.identityMlkem768Pub,
      ed25519: oldBinding.identityEd25519Pub,
    });
    aliceMock.client.getKeyVault.mockResolvedValue({
      ...oldVault,
      identityBinding: k2Binding,
    });

    // Wire Bob to know Alice's rotated K2 (with K1 retained in serverKeys).
    bobMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "alice-peer",
            keyId: k2Key.keyId,
            publicKey: k2Key.publicKey,
            suiteId: k2Key.suiteId,
            serverKeys: [
              {
                keyId: aliceKey.keyId,
                publicKey: aliceKey.publicKey,
                suiteId: aliceKey.suiteId,
              },
            ],
          }),
        ],
      }),
    );

    // Handle local server key rotation on Alice.
    await alice.handleLocalServerKeyRotated(k2Key.keyId);
    expect(alice.getLocalSigningKeyId()).toBe(k2Key.keyId);

    // Sender Key rotated (new distribution sent), MetaKey version NOT bumped.
    expect(aliceMock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(2);
    const metaAfter = await readMetaState(aliceMock, aliceCache, groupId);
    expect(metaAfter?.currentVersion).toBe(1);

    // Bob receives Alice's post-rotation SK distribution (signed under K2) and decrypts post-rotation group msg.
    const dist1 = aliceMock.client.sendSenderKeyDistribution.mock.calls[1]?.[0];
    expect(
      await bob.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: dist1?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: k2Key.keyId,
          payload: dist1?.payload,
        }),
      ),
    ).toBe(true);

    const postGroupMsg = await alice.encryptAndSendMessage(
      groupConv,
      "after rotation",
    );
    expect(
      await bob.decryptMessage(
        create(MessageSchema, {
          id: postGroupMsg?.id ?? "",
          conversationId: groupId,
          direction: MessageDirection.INCOMING,
          senderPeerId: "alice-peer",
          senderKeyId: k2Key.keyId,
          transitPayload: postGroupMsg?.transitPayload,
        }),
      ),
    ).toEqual({
      ok: true,
      text: "after rotation",
      contentType: "text/plain",
    });

    // Post-rotation DM signed under K2 also decrypts cleanly.
    const postDm = await alice.encryptAndSendMessage(
      create(ConversationSchema, {
        id: "dm-alice",
        kind: "dm",
        peer: create(ContactSchema, { id: "bob-peer", keyId: bobKey.keyId }),
      }),
      "dm after rotation",
    );
    expect(postDm?.transitPayload?.cipherSuite).toBe(CIPHER_SUITE_PQXDH_DR);
    const incomingDm = create(MessageSchema, {
      id: postDm?.id ?? "",
      conversationId: "dm-bob",
      direction: MessageDirection.INCOMING,
      senderPeerId: "alice-peer",
      senderKeyId: k2Key.keyId,
      transitPayload: postDm?.transitPayload,
      signedEnvelope: await k2Key.signDeliverMessage({
        messageId: postDm?.id ?? "",
        payload: postDm?.transitPayload as NonNullable<
          typeof postDm
        >["transitPayload"] &
          object,
      }),
    });
    expect(await bob.decryptMessage(incomingDm)).toEqual({
      ok: true,
      text: "dm after rotation",
      contentType: "text/plain",
    });
  });
});

describe("Chunk 3.7: B8 3-chain / 7-day receiver buffer & metaKeyVersion monotonicity", () => {
  it("decrypts backlog from up to 3 previous chains within 7 days, evicts 4th, expires after 7d, and rejects stale metaKeyVersion", async () => {
    const clock = makeCountingClock(1_700_000_000_000);
    const { aliceMock, aliceKey, alice, bob, groupId, groupConv } =
      await setupGroupPair({
        clock: clock.now,
        aliceKeySeed: 3201,
        bobKeySeed: 3202,
      });

    // Alice sends 1 message on each of 5 sequential chains (C1..C5) while Bob is offline.
    const msgs: Array<
      NonNullable<Awaited<ReturnType<typeof alice.encryptAndSendMessage>>>
    > = [];
    const dists: Array<
      ReturnType<typeof create<typeof PendingSenderKeyDistributionSchema>>
    > = [];
    for (let i = 0; i < 5; i++) {
      if (i > 0) {
        clock.advance(1000);
        await alice.rotateGroupKeys(groupId);
      }
      const m = await alice.encryptAndSendMessage(groupConv, `chain-${i + 1}`);
      if (!m) {
        throw new Error("missing sent msg");
      }
      msgs.push(m);
      const distCall =
        aliceMock.client.sendSenderKeyDistribution.mock.calls[i]?.[0];
      dists.push(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: distCall?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          payload: distCall?.payload,
        }),
      );
    }

    // Bob installs C1..C4 FIRST (before decrypting any messages).
    for (let i = 0; i < 4; i++) {
      const ok = await bob.handleIncomingSenderKeyDistribution(
        dists[i] as (typeof dists)[number],
      );
      expect(ok).toBe(true);
    }

    // All backlog messages from C1, C2, C3 (previous 3 chains) and C4 (current) decrypt cleanly!
    for (let i = 0; i < 4; i++) {
      const dec = await bob.decryptMessage(
        create(MessageSchema, {
          id: msgs[i]?.id ?? "",
          conversationId: groupId,
          direction: MessageDirection.INCOMING,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          transitPayload: msgs[i]?.transitPayload,
        }),
      );
      expect(dec).toEqual({
        ok: true,
        text: `chain-${i + 1}`,
        contentType: "text/plain",
      });
    }

    // Installing C5 evicts C1 (only 3 previous chains kept: C2, C3, C4).
    expect(
      await bob.handleIncomingSenderKeyDistribution(
        dists[4] as (typeof dists)[number],
      ),
    ).toBe(true);

    // Send another message on C1? Instead verify C5 decrypts and test a fresh Bob with C1..C5 installed before reading C1.
    const bob2Mock = createMockClients({ serverKeySeed: 3203 });
    const bob2Key = await bob2Mock.getServerKey();
    const bob2Cache = createMemoryKeyCache();
    const bob2 = new E2EEManager({
      client: bob2Mock.client as unknown as ClientApiClient,
      keyCache: bob2Cache,
      rng: makeSeededRng(323),
      clock: clock.now,
      localSigningKeyId: bob2Key.keyId,
    });
    await bob2.initializeNewVault();
    await wirePeerBundle(aliceMock, bob2Mock, "bob2-peer");
    await wirePeerBundle(bob2Mock, aliceMock, "alice-peer");
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "bob2-peer",
            keyId: bob2Key.keyId,
            publicKey: bob2Key.publicKey,
            suiteId: bob2Key.suiteId,
            isSelf: false,
          },
          { peerId: "", keyId: aliceKey.keyId, isSelf: true },
        ],
      }),
    );

    const msgs2: Array<
      NonNullable<Awaited<ReturnType<typeof alice.encryptAndSendMessage>>>
    > = [];
    const dists2: Array<
      ReturnType<typeof create<typeof PendingSenderKeyDistributionSchema>>
    > = [];
    const baseIdx =
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length;
    for (let i = 0; i < 5; i++) {
      clock.advance(1000);
      await alice.rotateGroupKeys(groupId);
      const m = await alice.encryptAndSendMessage(groupConv, `evict-${i + 1}`);
      if (!m) {
        throw new Error("missing sent msg");
      }
      msgs2.push(m);
      const distCall =
        aliceMock.client.sendSenderKeyDistribution.mock.calls[baseIdx + i]?.[0];
      dists2.push(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: distCall?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          payload: distCall?.payload,
        }),
      );
    }

    // Install all 5 chains on bob2 before reading any backlog.
    for (let i = 0; i < 5; i++) {
      expect(
        await bob2.handleIncomingSenderKeyDistribution(
          dists2[i] as (typeof dists2)[number],
        ),
      ).toBe(true);
    }

    // Evicted chain (index 0) MUST fail; retained chains (1, 2, 3, 4) decrypt within 7 days!
    const evicted = await bob2.decryptMessage(
      create(MessageSchema, {
        id: msgs2[0]?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: msgs2[0]?.transitPayload,
      }),
    );
    expect(evicted.ok).toBe(false);

    const retainedOk = await bob2.decryptMessage(
      create(MessageSchema, {
        id: msgs2[2]?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: msgs2[2]?.transitPayload,
      }),
    );
    expect(retainedOk).toEqual({
      ok: true,
      text: "evict-3",
      contentType: "text/plain",
    });

    // Advance clock past 7 days -> retired chain (index 1) expires!
    clock.advance(SENDER_KEY_MAX_AGE_MS + 1);
    const expired = await bob2.decryptMessage(
      create(MessageSchema, {
        id: msgs2[1]?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: msgs2[1]?.transitPayload,
      }),
    );
    expect(expired.ok).toBe(false);

    // Replaying a stale metaKeyVersion (e.g. dist 0 with v1 when bob2 is at v10) MUST be rejected & acked!
    const staleChainId = new Uint8Array(16).fill(0xaa);
    const staleMetaKeyVersion = 1;
    const staleDistBody = encodeSenderKeyDistributionBody({
      chainId: staleChainId,
      chainKey: new Uint8Array(32).fill(0xbb),
      iteration: 0,
      metaKeyVersion: staleMetaKeyVersion,
      metaKey: new Uint8Array(32).fill(0xcc),
    });
    const stalePayload = await (
      alice as unknown as {
        encryptPairwisePayload: (
          peerId: string,
          peerKeyId: string,
          suite: typeof CIPHER_SUITE_SK_DIST,
          convId: string,
          msgId: string,
          pt: { contentType: string; body: Uint8Array },
        ) => Promise<ReturnType<typeof create<typeof EncryptedPayloadSchema>>>;
      }
    ).encryptPairwisePayload(
      "bob2-peer",
      bob2Key.keyId,
      CIPHER_SUITE_SK_DIST,
      groupId,
      "stale-dist-1",
      { contentType: CONTENT_TYPE_SK_DIST, body: staleDistBody },
    );
    const staleAccepted = await bob2.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: "stale-dist-1",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: stalePayload,
      }),
    );
    expect(staleAccepted).toBe(false);
    expect(bob2Mock.client.ackSenderKeyDistribution).toHaveBeenCalledWith({
      distributionId: "stale-dist-1",
    });
  });
});

describe("Chunk 3.7: B9 remover-only Metadata Key rotation & never-overwrite guard", () => {
  it("does not invent a conflicting metaKeyVersion+1 on non-removing members, and rotates+retries for the remover", async () => {
    const {
      aliceMock,
      bobMock,
      aliceCache,
      bobCache,
      alice,
      bob,
      groupId,
      groupConv,
    } = await setupGroupPair({
      aliceKeySeed: 3301,
      bobKeySeed: 3302,
    });

    // Seed both Alice and Bob at metaKeyVersion = 1.
    await alice.encryptAndSendMessage(groupConv, "seed");
    const dist0 = aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: dist0?.distributionId ?? "",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: (await aliceMock.getServerKey()).keyId,
        payload: dist0?.payload,
      }),
    );
    expect(
      (await readMetaState(aliceMock, aliceCache, groupId))?.currentVersion,
    ).toBe(1);
    expect(
      (await readMetaState(bobMock, bobCache, groupId))?.currentVersion,
    ).toBe(1);

    // Bob is a NON-removing member seeing MEMBER_REMOVED (actorIsSelf: false):
    // Bob rotates his own Sender Key, but MUST NOT invent a conflicting metaKey v2!
    const bobDistBefore =
      bobMock.client.sendSenderKeyDistribution.mock.calls.length;
    await bob.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "ev-rem-charlie",
        conversationId: groupId,
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          actorPeerId: "alice-peer",
          actorIsSelf: false,
          targetPeerId: "charlie-peer",
          targetIsSelf: false,
        }),
      }),
    );
    expect(bobMock.client.sendSenderKeyDistribution.mock.calls.length).toBe(
      bobDistBefore + 1,
    );
    const bobMetaAfter = await readMetaState(bobMock, bobCache, groupId);
    expect(bobMetaAfter?.currentVersion).toBe(1);

    // Alice IS the removing admin (actorIsSelf: true):
    // Simulate a transient failure during removal so pendingMetaKeyRotation is retained.
    aliceMock.client.listGroupMembers.mockRejectedValueOnce(
      new ConnectError("offline", Code.Unavailable),
    );
    const failed = await alice.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "ev-rem-charlie",
        conversationId: groupId,
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          actorIsSelf: true,
          targetPeerId: "charlie-peer",
          targetIsSelf: false,
        }),
      }),
    );
    expect(failed).toBe(false);

    // Retry on reconnect rotates MetaKey to v2 and distributes!
    const aliceDistBeforeRetry =
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length;
    await alice.retryPendingRotations();
    expect(aliceMock.client.sendSenderKeyDistribution.mock.calls.length).toBe(
      aliceDistBeforeRetry + 1,
    );
    const aliceMetaAfter = await readMetaState(aliceMock, aliceCache, groupId);
    expect(aliceMetaAfter?.currentVersion).toBe(2);
  });

  it("rejects overwriting an existing metaKeyVersion with different bytes (same bytes is idempotent)", async () => {
    const {
      aliceMock,
      bobMock,
      aliceCache,
      bobCache,
      aliceKey,
      bobKey,
      alice,
      bob,
      groupId,
      groupConv,
    } = await setupGroupPair({
      aliceKeySeed: 3311,
      bobKeySeed: 3312,
    });
    await alice.encryptAndSendMessage(groupConv, "seed");
    const initDistCall =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    const appliedInit = await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: initDistCall?.distributionId ?? "init-dist",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: initDistCall?.payload,
      }),
    );
    expect(appliedInit).toBe(true);

    const metaBefore = await readMetaState(aliceMock, aliceCache, groupId);
    const v1B64 = metaBefore?.keys["1"];
    if (!v1B64) {
      throw new Error("missing v1 meta key");
    }
    const v1Key = base64Decode(v1B64);

    // Same bytes -> idempotent (no error).
    const saveMeta = (
      alice as unknown as {
        saveGroupMetaKey: (
          groupId: string,
          meta: { version: number; key: Uint8Array },
        ) => Promise<void>;
      }
    ).saveGroupMetaKey.bind(alice);
    await expect(
      saveMeta(groupId, { version: 1, key: v1Key }),
    ).resolves.toBeUndefined();

    // Different bytes for version 1 -> rejected!
    const wrongKey = v1Key.slice();
    wrongKey[0] = (wrongKey[0] ?? 0) ^ 0xff;
    await expect(
      saveMeta(groupId, { version: 1, key: wrongKey }),
    ).rejects.toThrow(/conflict/i);

    // Stored bytes remain untouched.
    const metaAfter = await readMetaState(aliceMock, aliceCache, groupId);
    expect(metaAfter?.keys["1"]).toBe(base64Encode(v1Key));

    // Confirm Bob also rejects a conflicting v1 meta key sent via sk-dist.
    const fakeMeta = generateGroupMetaKey(1, makeSeededRng(77));
    const conflictBody = encodeSenderKeyDistributionBody({
      chainId: new Uint8Array(16).fill(0x55),
      chainKey: new Uint8Array(32).fill(0x66),
      iteration: 0,
      metaKeyVersion: 1,
      metaKey: fakeMeta.key,
    });
    const encryptPairwise = (
      alice as unknown as {
        encryptPairwisePayload: (
          peerId: string,
          peerKeyId: string,
          cipherSuite: typeof CIPHER_SUITE_SK_DIST,
          aadConversationId: string,
          messageId: string,
          plaintext: { contentType: string; body: Uint8Array },
        ) => Promise<ReturnType<typeof create<typeof EncryptedPayloadSchema>>>;
      }
    ).encryptPairwisePayload.bind(alice);
    const conflictPayload = await encryptPairwise(
      "bob-peer",
      bobKey.keyId,
      CIPHER_SUITE_SK_DIST,
      groupId,
      "conflict-v1-dist",
      { contentType: CONTENT_TYPE_SK_DIST, body: conflictBody },
    );
    const conflictAccepted = await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: "conflict-v1-dist",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: conflictPayload,
      }),
    );
    expect(conflictAccepted).toBe(false);
    const bobMetaAfter = await readMetaState(bobMock, bobCache, groupId);
    expect(bobMetaAfter?.keys["1"]).toBe(base64Encode(v1Key));
  });

  it("accepts non-remover sk-dist(v1) after admin advances group MetaKey to v2", async () => {
    const {
      aliceMock,
      bobMock,
      aliceCache,
      aliceKey,
      bobKey,
      alice,
      bob,
      groupId,
      groupConv,
    } = await setupGroupPair({
      aliceKeySeed: 3321,
      bobKeySeed: 3322,
    });

    // Establish initial v1 Sender Keys in both directions.
    await alice.encryptAndSendMessage(groupConv, "alice v1");
    const aDist = aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(
      await bob.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: aDist?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          payload: aDist?.payload,
        }),
      ),
    ).toBe(true);

    await bob.encryptAndSendMessage(groupConv, "bob v1");
    const bDist1 = bobMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(
      await alice.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: bDist1?.distributionId ?? "",
          groupId,
          senderPeerId: "bob-peer",
          senderKeyId: bobKey.keyId,
          payload: bDist1?.payload,
        }),
      ),
    ).toBe(true);

    // Admin Alice advances group MetaKey to v2.
    await alice.rotateGroupKeys(groupId, { rotateMetaKey: true });
    expect(
      (await readMetaState(aliceMock, aliceCache, groupId))?.currentVersion,
    ).toBe(2);

    // Non-remover Bob rotates his Sender Key while still on MetaKey v1.
    const bobDistCountBefore =
      bobMock.client.sendSenderKeyDistribution.mock.calls.length;
    await bob.rotateGroupKeys(groupId, { rotateMetaKey: false });
    const bDist2 =
      bobMock.client.sendSenderKeyDistribution.mock.calls[
        bobDistCountBefore
      ]?.[0];
    expect(
      await alice.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: bDist2?.distributionId ?? "",
          groupId,
          senderPeerId: "bob-peer",
          senderKeyId: bobKey.keyId,
          payload: bDist2?.payload,
        }),
      ),
    ).toBe(true);

    // Alice keeps currentVersion at 2 and can decrypt Bob's new message.
    expect(
      (await readMetaState(aliceMock, aliceCache, groupId))?.currentVersion,
    ).toBe(2);
    const bobMsg2 = await bob.encryptAndSendMessage(groupConv, "bob rotated");
    const dec = await alice.decryptMessage(
      create(MessageSchema, {
        id: bobMsg2?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "bob-peer",
        senderKeyId: bobKey.keyId,
        transitPayload: bobMsg2?.transitPayload,
      }),
    );
    expect(dec).toEqual({
      ok: true,
      text: "bob rotated",
      contentType: "text/plain",
    });
  });

  it("decrypts pre-rotation group message after reload when peer bundle is signed by rotated K2", async () => {
    const {
      aliceMock,
      bobMock,
      bobCache,
      aliceKey,
      bobKey,
      alice,
      bob,
      groupId,
      groupConv,
    } = await setupGroupPair({
      aliceKeySeed: 3331,
      bobKeySeed: 3332,
    });

    const msg1 = await alice.encryptAndSendMessage(
      groupConv,
      "before k2 rotation",
    );
    const dist1 = aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(
      await bob.handleIncomingSenderKeyDistribution(
        create(PendingSenderKeyDistributionSchema, {
          distributionId: dist1?.distributionId ?? "",
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
          payload: dist1?.payload,
        }),
      ),
    ).toBe(true);

    // Rotate Alice's server key K1 -> K2 and expose K2 as current bundle key, K1 in serverKeys.
    const aliceMockK2 = createMockClients({ serverKeySeed: 3399 });
    const k2 = await aliceMockK2.getServerKey();
    const aliceVault = await aliceMock.client.getKeyVault();
    const oldBinding = aliceVault.identityBinding;
    if (!oldBinding) {
      throw new Error("missing alice binding");
    }
    const { binding: k2Binding } = await k2.signBinding({
      x25519: oldBinding.identityX25519Pub,
      mlkem768: oldBinding.identityMlkem768Pub,
      ed25519: oldBinding.identityEd25519Pub,
    });
    const upload = aliceMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    bobMock.client.fetchPeerPreKeyBundle.mockResolvedValue(
      create(FetchPeerPreKeyBundleResponseSchema, {
        bundle: {
          identityBinding: k2Binding,
          signedPrekeyX25519Pub:
            upload?.signedPrekeyX25519Pub ?? new Uint8Array(0),
          signedPrekeyMlkem768Pub:
            upload?.signedPrekeyMlkem768Pub ?? new Uint8Array(0),
          signedPrekeySig: upload?.signedPrekeySig ?? new Uint8Array(0),
          onetimePrekeyId: 0,
        },
      }),
    );
    bobMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "alice-peer",
            keyId: k2.keyId,
            publicKey: k2.publicKey,
            suiteId: k2.suiteId,
            serverKeys: [
              {
                keyId: aliceKey.keyId,
                publicKey: aliceKey.publicKey,
                suiteId: aliceKey.suiteId,
              },
            ],
          }),
        ],
      }),
    );

    // Reload Bob so peerIdentityCache is empty and pre-rotation msg1 (senderKeyId=K1)
    // must verify Alice's K2-signed bundle while still resolving K2.
    const bobVault = await bobMock.client.getKeyVault();
    const bobReloaded = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: makeSeededRng(42),
      localSigningKeyId: bobKey.keyId,
    });
    await bobReloaded.unlockWithMasterKey(
      (await bobCache.load()) as Uint8Array,
      bobVault.identityBinding,
    );
    const dec = await bobReloaded.decryptMessage(
      create(MessageSchema, {
        id: msg1?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: msg1?.transitPayload,
      }),
    );
    expect(dec).toEqual({
      ok: true,
      text: "before k2 rotation",
      contentType: "text/plain",
    });
  });
});

describe("Chunk 3.7: B14 ack permanently undecryptable Sender Key distributions", () => {
  it("acks corrupt distributions without blocking subsequent valid distributions, and keeps transient failures pending", async () => {
    const { aliceMock, bobMock, aliceKey, alice, bob, groupId, groupConv } =
      await setupGroupPair({
        aliceKeySeed: 3401,
        bobKeySeed: 3402,
      });

    await alice.encryptAndSendMessage(groupConv, "valid sk");
    const validCall =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    const validDist = create(PendingSenderKeyDistributionSchema, {
      distributionId: validCall?.distributionId ?? "valid-1",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: validCall?.payload,
    });

    const missingPayloadDist = create(PendingSenderKeyDistributionSchema, {
      distributionId: "corrupt-empty",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
    });

    const badPayloadDist = create(PendingSenderKeyDistributionSchema, {
      distributionId: "corrupt-junk",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: create(EncryptedPayloadSchema, {
        cipherSuite: CIPHER_SUITE_SK_DIST,
        header: new Uint8Array(64).fill(0x01),
        nonce: new Uint8Array(12).fill(0x02),
        ciphertext: new Uint8Array(48).fill(0x03),
      }),
    });

    // Queue holds 64 corrupt rows on page 1, followed by the valid distribution on page 2.
    const queue = [
      missingPayloadDist,
      badPayloadDist,
      ...Array.from({ length: 62 }, (_, i) =>
        create(PendingSenderKeyDistributionSchema, {
          distributionId: `corrupt-pad-${i}`,
          groupId,
          senderPeerId: "alice-peer",
          senderKeyId: aliceKey.keyId,
        }),
      ),
      validDist,
    ];
    const acked: string[] = [];
    bobMock.client.listPendingSenderKeyDistributions.mockImplementation(
      async () =>
        create(ListPendingSenderKeyDistributionsResponseSchema, {
          distributions: queue.slice(0, 64),
          hasMore: queue.length > 64,
        }),
    );
    bobMock.client.ackSenderKeyDistribution.mockImplementation(async (req) => {
      acked.push(req.distributionId ?? "");
      const idx = queue.findIndex(
        (d) => d.distributionId === req.distributionId,
      );
      if (idx >= 0) {
        queue.splice(idx, 1);
      }
      return create(AckSenderKeyDistributionResponseSchema, {});
    });

    const applied = await bob.processPendingSenderKeyDistributions();
    expect(applied).toBe(1);
    expect(acked).toContain("corrupt-empty");
    expect(acked).toContain("corrupt-junk");
    expect(acked).toContain(validDist.distributionId);
    expect(queue).toHaveLength(0);

    // Transient network error MUST NOT ack the distribution!
    const ackSpy = vi.spyOn(bobMock.client, "ackSenderKeyDistribution");
    ackSpy.mockClear();
    bobMock.client.getRatchetState.mockRejectedValueOnce(
      new ConnectError("network down", Code.Unavailable),
    );
    const transientRes = await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: "transient-1",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: validDist.payload,
      }),
    );
    expect(transientRes).toBe(false);
    expect(ackSpy).not.toHaveBeenCalled();
  });

  it("retries processOneSenderKeyDistribution safely after DM ratchet advances when second putRatchetState fails once", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1201 });
    const bobMock = createMockClients({ serverKeySeed: 1202 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();

    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(1201),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("retry-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(1202),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("retry-b"),
      localSigningKeyId: bobKey.keyId,
    });

    await alice.initializeNewVault();
    await bob.initializeNewVault();
    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    await wirePeerBundle(bobMock, aliceMock, "alice-peer");

    const groupId = "grp-dist-retry";
    const groupConv = create(ConversationSchema, {
      id: groupId,
      kind: "group",
      ownRole: "owner",
    });
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          { peerId: "", keyId: aliceKey.keyId, isSelf: true, role: "owner" },
          {
            peerId: "bob-peer",
            keyId: bobKey.keyId,
            isSelf: false,
            role: "member",
          },
        ],
      }),
    );
    bobMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "alice-peer",
            keyId: aliceKey.keyId,
            isSelf: false,
            role: "owner",
          },
          { peerId: "", keyId: bobKey.keyId, isSelf: true, role: "member" },
        ],
      }),
    );

    let sentGroupPayload:
      | ReturnType<typeof create<typeof EncryptedPayloadSchema>>
      | undefined;
    aliceMock.client.sendMessage.mockImplementation(async (req) => {
      sentGroupPayload = req.transitPayload;
      return create(SendMessageResponseSchema, {
        message: create(MessageSchema, {
          id: req.messageId ?? "gm-1",
          conversationId: groupId,
          direction: MessageDirection.OUTGOING,
          transitPayload: req.transitPayload,
        }),
      });
    });

    await alice.encryptAndSendMessage(groupConv, "hello after retry");
    const distCall =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(distCall?.payload).toBeDefined();

    const dist = create(PendingSenderKeyDistributionSchema, {
      distributionId: distCall?.distributionId ?? "dist-retry-1",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: distCall?.payload,
    });

    // Fail the 2nd putRatchetState call on Bob (1st saves the advanced DM ratchet,
    // 2nd attempts to save group metadata key or peer sender key).
    const origPut = bobMock.client.putRatchetState.getMockImplementation();
    let putCount = 0;
    bobMock.client.putRatchetState.mockImplementation(async (req) => {
      putCount += 1;
      if (putCount === 2) {
        throw new ConnectError("transient sqlite busy", Code.Unavailable);
      }
      if (!origPut) {
        throw new Error("missing putRatchetState mock");
      }
      return origPut(req);
    });

    const firstAttempt = await bob.handleIncomingSenderKeyDistribution(dist);
    expect(firstAttempt).toBe(false);
    expect(bobMock.client.ackSenderKeyDistribution).not.toHaveBeenCalled();

    // Retry must succeed using the sealed cached distribution body without
    // re-decrypting against the already-advanced DM ratchet.
    const secondAttempt = await bob.handleIncomingSenderKeyDistribution(dist);
    expect(secondAttempt).toBe(true);
    expect(bobMock.client.ackSenderKeyDistribution).toHaveBeenCalledWith({
      distributionId: dist.distributionId,
    });

    // Verify Bob can now decrypt Alice's group message with the installed Sender Key.
    const decrypted = await bob.decryptMessage(
      create(MessageSchema, {
        id:
          aliceMock.client.sendMessage.mock.calls[0]?.[0]?.messageId ?? "gm-1",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: sentGroupPayload,
      }),
    );
    expect(decrypted.ok).toBe(true);
    expect(decrypted.text).toBe("hello after retry");
  });

  it("rotates group Sender Key on next send when stored distributedTo has a removed peer, and persists pendingMetaKeyRotation and lastRotatedServerKeyId across reloads", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1301 });
    const bobMock = createMockClients({ serverKeySeed: 1302 });
    const carolMock = createMockClients({ serverKeySeed: 1303 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const carolKey = await carolMock.getServerKey();

    const aliceCache = createMemoryKeyCache();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(1301),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("persist-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(1302),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("persist-b"),
      localSigningKeyId: bobKey.keyId,
    });
    const carol = new E2EEManager({
      client: carolMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(1303),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("persist-c"),
      localSigningKeyId: carolKey.keyId,
    });

    await alice.initializeNewVault();
    await bob.initializeNewVault();
    await carol.initializeNewVault();

    const bobUpload = bobMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    const bobVault = await bobMock.client.getKeyVault();
    const carolUpload = carolMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    const carolVault = await carolMock.client.getKeyVault();

    aliceMock.client.fetchPeerPreKeyBundle.mockImplementation(async (req) => {
      if (req?.peerId === "bob-peer") {
        return create(FetchPeerPreKeyBundleResponseSchema, {
          bundle: {
            identityBinding: bobVault.identityBinding,
            signedPrekeyX25519Pub: bobUpload?.signedPrekeyX25519Pub,
            signedPrekeyMlkem768Pub: bobUpload?.signedPrekeyMlkem768Pub,
            signedPrekeySig: bobUpload?.signedPrekeySig,
          },
        });
      }
      return create(FetchPeerPreKeyBundleResponseSchema, {
        bundle: {
          identityBinding: carolVault.identityBinding,
          signedPrekeyX25519Pub: carolUpload?.signedPrekeyX25519Pub,
          signedPrekeyMlkem768Pub: carolUpload?.signedPrekeyMlkem768Pub,
          signedPrekeySig: carolUpload?.signedPrekeySig,
        },
      });
    });
    aliceMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "bob-peer",
            keyId: bobKey.keyId,
            publicKey: bobKey.publicKey,
            suiteId: bobKey.suiteId,
          }),
          create(ContactSchema, {
            id: "carol-peer",
            keyId: carolKey.keyId,
            publicKey: carolKey.publicKey,
            suiteId: carolKey.suiteId,
          }),
        ],
      }),
    );

    const groupId = "grp-persist-rot";
    const groupConv = create(ConversationSchema, {
      id: groupId,
      kind: "group",
      ownRole: "owner",
    });

    const threeMembers = [
      { peerId: "", keyId: aliceKey.keyId, isSelf: true, role: "owner" },
      {
        peerId: "bob-peer",
        keyId: bobKey.keyId,
        isSelf: false,
        role: "member",
      },
      {
        peerId: "carol-peer",
        keyId: carolKey.keyId,
        isSelf: false,
        role: "member",
      },
    ];
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, { members: threeMembers }),
    );

    // 1. Initial send distributes Sender Key to bob-peer and carol-peer.
    await alice.encryptAndSendMessage(groupConv, "msg-1");
    const masterKey = (await aliceCache.load()) as Uint8Array;
    const readSelfSk = async () => {
      const row = aliceMock.ratchetStates.get(`group-sk-self:${groupId}`);
      expect(row).toBeDefined();
      const pt = await decryptRatchetState(
        masterKey,
        `group-sk-self:${groupId}`,
        row?.version ?? 0n,
        {
          nonce: row?.nonce ?? new Uint8Array(),
          ciphertext: row?.ciphertext ?? new Uint8Array(),
        },
      );
      const parsed = JSON.parse(utf8Decode(pt)) as {
        senderKey: SerializedSenderKeyState;
        distributedTo: Record<string, string>;
        lastRotatedServerKeyId?: string;
      };
      return {
        chainId: base64Encode(
          deserializeSenderKeyState(parsed.senderKey).chainId,
        ),
        distributedTo: parsed.distributedTo,
        lastRotatedServerKeyId: parsed.lastRotatedServerKeyId,
      };
    };
    const readMeta = async () => {
      const row = aliceMock.ratchetStates.get(`group-meta:${groupId}`);
      expect(row).toBeDefined();
      const pt = await decryptRatchetState(
        masterKey,
        `group-meta:${groupId}`,
        row?.version ?? 0n,
        {
          nonce: row?.nonce ?? new Uint8Array(),
          ciphertext: row?.ciphertext ?? new Uint8Array(),
        },
      );
      return JSON.parse(utf8Decode(pt)) as {
        currentVersion: number;
        pendingMetaKeyRotation?: boolean;
      };
    };

    const sk1 = await readSelfSk();
    expect(Object.keys(sk1.distributedTo).sort()).toEqual([
      "bob-peer",
      "carol-peer",
    ]);
    expect(sk1.lastRotatedServerKeyId).toBe(aliceKey.keyId);

    // 2. Carol leaves while no tab is open (no live membership event).
    // Next send detects carol-peer in distributedTo is no longer a member and rotates Sender Key.
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: threeMembers.filter((m) => m.peerId !== "carol-peer"),
      }),
    );
    await alice.encryptAndSendMessage(groupConv, "msg-2-after-carol-left");
    const sk2 = await readSelfSk();
    expect(sk2.chainId).not.toBe(sk1.chainId);
    expect(Object.keys(sk2.distributedTo)).toEqual(["bob-peer"]);

    // 3. removeGroupMemberAndRotate fails mid-rotation (listGroupMembers fails),
    // persisting pendingMetaKeyRotation in group-meta state. After a full reload,
    // the next send must rotate the Metadata Key (v1 -> v2) and clear the flag.
    aliceMock.client.listGroupMembers.mockRejectedValueOnce(
      new ConnectError("offline", Code.Unavailable),
    );
    const removeRes = await alice.removeGroupMemberAndRotate(
      groupId,
      "bob-peer",
    );
    expect(removeRes.rotationError).not.toBeNull();
    expect((await readMeta()).pendingMetaKeyRotation).toBe(true);

    // Simulate full browser reload with a fresh E2EEManager instance.
    const aliceVault = await aliceMock.client.getKeyVault();
    const aliceReloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(1304),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("persist-a2"),
      localSigningKeyId: aliceKey.keyId,
    });
    expect(
      await aliceReloaded.tryUnlockFromCache(aliceVault.identityBinding),
    ).toBe(true);

    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          { peerId: "", keyId: aliceKey.keyId, isSelf: true, role: "owner" },
        ],
      }),
    );
    await aliceReloaded.encryptAndSendMessage(groupConv, "msg-3-after-reload");
    const metaAfterReload = await readMeta();
    expect(metaAfterReload.currentVersion).toBe(2);
    expect(metaAfterReload.pendingMetaKeyRotation).toBeUndefined();
    const sk3 = await readSelfSk();
    expect(sk3.chainId).not.toBe(sk2.chainId);

    // 4. Offline CLI server key rotation: reload with a new signingKeyId on the
    // server vault binding; next send must detect lastRotatedServerKeyId mismatch
    // and rotate the Sender Key.
    const rotatedKeyId = "cli-rotated-server-key-99";
    const aliceAfterCliRotation = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(1305),
      clock: makeCountingClock().now,
      generateId: createIdGenerator("persist-a3"),
    });
    const updatedBinding = aliceVault.identityBinding
      ? { ...aliceVault.identityBinding, signingKeyId: rotatedKeyId }
      : undefined;
    expect(await aliceAfterCliRotation.tryUnlockFromCache(updatedBinding)).toBe(
      true,
    );

    await aliceAfterCliRotation.encryptAndSendMessage(
      groupConv,
      "msg-4-after-cli-rotation",
    );
    const sk4 = await readSelfSk();
    expect(sk4.chainId).not.toBe(sk3.chainId);
    expect(sk4.lastRotatedServerKeyId).toBe(rotatedKeyId);
  });
});

describe("Tier 1 explicit state machines: #34 OPK replenishment, #35/#45 rotation persistence, #36 distribution lock", () => {
  it("#34: persists replenished OPKs with uploaded=false before upload, retries the exact same batch on failure, and marks uploaded=true on success", async () => {
    const mock = createMockClients({ serverKeySeed: 4101 });
    const key = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(4101),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: key.keyId,
    });
    await mgr.initializeNewVault();

    const mk = (await cache.load()) as Uint8Array;
    const readPreKeys = async () => {
      const rec = mock.ratchetStates.get("owner-prekeys");
      if (!rec) {
        throw new Error("missing owner-prekeys");
      }
      return JSON.parse(
        utf8Decode(
          await decryptRatchetState(mk, "owner-prekeys", rec.version, {
            nonce: rec.nonce,
            ciphertext: rec.ciphertext,
          }),
        ),
      ) as {
        oneTimePreKeys: Array<{
          id: number;
          uploaded?: boolean;
          x25519: { pub: string; priv: string };
          mlkem768: { pub: string; sec: string };
        }>;
      };
    };

    expect((await readPreKeys()).oneTimePreKeys.length).toBeGreaterThanOrEqual(
      10,
    );

    // Consume 11 OPKs via internal helper; fail uploadPreKeyBundle on the first replenishment.
    mock.client.uploadPreKeyBundle.mockClear();
    mock.client.uploadPreKeyBundle.mockRejectedValueOnce(
      new ConnectError("upload offline", Code.Unavailable),
    );
    const consume = (
      mgr as unknown as {
        markOneTimePreKeyConsumed: (id: number) => Promise<void>;
      }
    ).markOneTimePreKeyConsumed.bind(mgr);
    for (let id = 1; id <= 11; id++) {
      await consume(id);
    }
    expect(mock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);

    // The newly generated batch was persisted BEFORE upload with uploaded: false.
    const afterFailed = await readPreKeys();
    const uploadedAfterFail = afterFailed.oneTimePreKeys.filter(
      (k) => k.uploaded !== false,
    );
    const unuploadedAfterFail = afterFailed.oneTimePreKeys.filter(
      (k) => k.uploaded === false,
    );
    expect(uploadedAfterFail).toHaveLength(9);
    expect(unuploadedAfterFail).toHaveLength(20);

    const firstAttemptOpks =
      mock.client.uploadPreKeyBundle.mock.calls[0]?.[0]?.onetimePrekeys ?? [];
    expect(firstAttemptOpks).toHaveLength(20);

    // Next consumption triggers replenishment again, uploads the EXACT same
    // key IDs, public keys, and signatures, and marks them uploaded: true.
    await consume(12);
    expect(mock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(2);
    const retryAttemptOpks =
      mock.client.uploadPreKeyBundle.mock.calls[1]?.[0]?.onetimePrekeys ?? [];
    expect(retryAttemptOpks.map((k) => k.prekeyId)).toEqual(
      firstAttemptOpks.map((k) => k.prekeyId),
    );
    expect(
      retryAttemptOpks.map((k) =>
        base64Encode(k.x25519Pub ?? new Uint8Array(0)),
      ),
    ).toEqual(
      firstAttemptOpks.map((k) =>
        base64Encode(k.x25519Pub ?? new Uint8Array(0)),
      ),
    );
    expect(
      retryAttemptOpks.map((k) =>
        base64Encode(k.mlkem768Pub ?? new Uint8Array(0)),
      ),
    ).toEqual(
      firstAttemptOpks.map((k) =>
        base64Encode(k.mlkem768Pub ?? new Uint8Array(0)),
      ),
    );
    expect(
      retryAttemptOpks.map((k) => base64Encode(k.opkSig ?? new Uint8Array(0))),
    ).toEqual(
      firstAttemptOpks.map((k) => base64Encode(k.opkSig ?? new Uint8Array(0))),
    );

    const afterRetry = await readPreKeys();
    expect(afterRetry.oneTimePreKeys).toHaveLength(28);
    expect(
      afterRetry.oneTimePreKeys.filter((k) => k.uploaded === false),
    ).toHaveLength(0);
    for (const opk of retryAttemptOpks) {
      const stored = afterRetry.oneTimePreKeys.find(
        (k) => k.id === opk.prekeyId,
      );
      expect(stored?.uploaded).toBe(true);
    }
  });

  it("#34: preserves persisted private keys in owner-prekeys if signOut or post-upload CAS fails after uploadPreKeyBundle succeeds", async () => {
    const mock = createMockClients({ serverKeySeed: 4103 });
    const key = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(4103),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: key.keyId,
    });
    await mgr.initializeNewVault();
    const mk = ((await cache.load()) as Uint8Array).slice();

    mock.client.uploadPreKeyBundle.mockClear();
    const consume = (
      mgr as unknown as {
        markOneTimePreKeyConsumed: (id: number) => Promise<void>;
      }
    ).markOneTimePreKeyConsumed.bind(mgr);
    for (let id = 1; id <= 10; id++) {
      await consume(id);
    }

    // Hold uploadPreKeyBundle in flight, then sign out before it resolves so
    // the post-upload CAS is skipped.
    let resolveUpload!: () => void;
    mock.client.uploadPreKeyBundle.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveUpload = () => resolve({} as never);
        }),
    );

    const consumePromise = consume(11);
    await vi.waitFor(() => {
      expect(mock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);
    });

    const uploadedOpks =
      mock.client.uploadPreKeyBundle.mock.calls[0]?.[0]?.onetimePrekeys ?? [];
    expect(uploadedOpks).toHaveLength(20);

    await mgr.signOut();
    resolveUpload();
    await consumePromise;

    // Even though signOut aborted the post-upload CAS, every uploaded OPK's
    // private key material is already persisted in owner-prekeys (no orphans).
    const rec = mock.ratchetStates.get("owner-prekeys");
    if (!rec) {
      throw new Error("missing owner-prekeys");
    }
    const stored = JSON.parse(
      utf8Decode(
        await decryptRatchetState(mk, "owner-prekeys", rec.version, {
          nonce: rec.nonce,
          ciphertext: rec.ciphertext,
        }),
      ),
    ) as {
      oneTimePreKeys: Array<{
        id: number;
        uploaded?: boolean;
        x25519: { pub: string; priv: string };
        mlkem768: { pub: string; sec: string };
      }>;
    };
    for (const opk of uploadedOpks) {
      const local = stored.oneTimePreKeys.find((k) => k.id === opk.prekeyId);
      expect(local).toBeDefined();
      expect(local?.uploaded).toBe(false);
      expect(local?.x25519.pub).toBe(
        base64Encode(opk.x25519Pub ?? new Uint8Array(0)),
      );
      expect(local?.x25519.priv.length).toBeGreaterThan(0);
      expect(local?.mlkem768.sec.length).toBeGreaterThan(0);
    }
  });

  it("#34: deduplicates concurrent replenishOneTimePreKeys calls so only one OPK batch is generated and uploaded", async () => {
    const mock = createMockClients({ serverKeySeed: 4102 });
    const key = await mock.getServerKey();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(4102),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: key.keyId,
    });
    await mgr.initializeNewVault();

    // Trim pool below threshold (11 consumed -> 9 remaining) while blocking the first upload.
    mock.client.uploadPreKeyBundle.mockClear();
    let releaseUpload!: () => void;
    mock.client.uploadPreKeyBundle.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          releaseUpload = () => resolve({} as never);
        }),
    );

    const consume = (
      mgr as unknown as {
        markOneTimePreKeyConsumed: (id: number) => Promise<void>;
      }
    ).markOneTimePreKeyConsumed.bind(mgr);
    for (let id = 1; id <= 10; id++) {
      await consume(id);
    }

    const replenish = (
      mgr as unknown as {
        replenishOneTimePreKeys: () => Promise<void>;
      }
    ).replenishOneTimePreKeys.bind(mgr);

    // Trigger two concurrent replenishments after consuming OPK 11 (9 remaining < 10).
    const p1 = consume(11);
    const p2 = replenish();
    await vi.waitFor(() => {
      expect(mock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);
    });

    releaseUpload();
    await Promise.all([p1, p2]);

    // Only a single batch was uploaded and committed.
    expect(mock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);
    const uploadedIds =
      mock.client.uploadPreKeyBundle.mock.calls[0]?.[0]?.onetimePrekeys?.map(
        (k) => k.prekeyId,
      ) ?? [];
    const prekeysRec = mock.ratchetStates.get("owner-prekeys");
    if (!prekeysRec) {
      throw new Error("missing owner-prekeys");
    }
    const mk = (await cache.load()) as Uint8Array;
    const decoded = JSON.parse(
      utf8Decode(
        await decryptRatchetState(mk, "owner-prekeys", prekeysRec.version, {
          nonce: prekeysRec.nonce,
          ciphertext: prekeysRec.ciphertext,
        }),
      ),
    ) as { oneTimePreKeys: Array<{ id: number; x25519: { pub: string } }> };
    const uploadedPubById = new Map(
      (
        mock.client.uploadPreKeyBundle.mock.calls[0]?.[0]?.onetimePrekeys ?? []
      ).map((k) => [
        k.prekeyId,
        base64Encode(k.x25519Pub ?? new Uint8Array(0)),
      ]),
    );
    for (const id of uploadedIds) {
      const localKey = decoded.oneTimePreKeys.find((k) => k.id === id);
      expect(localKey?.x25519.pub).toBe(uploadedPubById.get(id));
    }
  });

  it("#36: serializes concurrent processing of the same distributionId across SSE push and sync", async () => {
    const { aliceMock, bobMock, aliceKey, alice, bob, groupId, groupConv } =
      await setupGroupPair({
        aliceKeySeed: 4201,
        bobKeySeed: 4202,
      });
    await alice.encryptAndSendMessage(groupConv, "hello-lock");
    const distCall =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    const dist = create(PendingSenderKeyDistributionSchema, {
      distributionId: distCall?.distributionId ?? "dist-lock-1",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: distCall?.payload,
    });

    bobMock.client.listPendingSenderKeyDistributions.mockResolvedValueOnce(
      create(ListPendingSenderKeyDistributionsResponseSchema, {
        distributions: [dist],
        hasMore: false,
      }),
    );

    const decryptSpy = vi.spyOn(
      bob as unknown as {
        decryptPairwisePayload: (...args: unknown[]) => Promise<unknown>;
      },
      "decryptPairwisePayload",
    );

    // Concurrently invoke SSE push handler and pending-distribution drain for the same distributionId.
    const [pushApplied, drainCount] = await Promise.all([
      bob.handleIncomingSenderKeyDistribution(dist),
      bob.processPendingSenderKeyDistributions(),
    ]);

    expect(pushApplied).toBe(true);
    expect(drainCount).toBe(1);
    expect(decryptSpy).toHaveBeenCalledTimes(1);
    expect(bobMock.client.ackSenderKeyDistribution).toHaveBeenCalledTimes(1);
  });

  it("#36: skips already-completed distribution when SSE finishes d2 while list drain is processing d1", async () => {
    const { aliceMock, bobMock, aliceKey, alice, bob, groupId, groupConv } =
      await setupGroupPair({
        aliceKeySeed: 4203,
        bobKeySeed: 4204,
      });

    // Generate two distinct sender key distributions (d1, d2) from Alice to Bob.
    await alice.encryptAndSendMessage(groupConv, "msg-d1");
    await alice.rotateGroupKeys(groupId, { rotateMetaKey: false });
    const distCalls = aliceMock.client.sendSenderKeyDistribution.mock.calls;
    expect(distCalls.length).toBeGreaterThanOrEqual(2);
    const d1Call = distCalls[0]?.[0];
    const d2Call = distCalls[1]?.[0];
    const d1 = create(PendingSenderKeyDistributionSchema, {
      distributionId: d1Call?.distributionId ?? "dist-seq-1",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: d1Call?.payload,
    });
    const d2 = create(PendingSenderKeyDistributionSchema, {
      distributionId: d2Call?.distributionId ?? "dist-seq-2",
      groupId,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      payload: d2Call?.payload,
    });

    bobMock.client.listPendingSenderKeyDistributions.mockResolvedValueOnce(
      create(ListPendingSenderKeyDistributionsResponseSchema, {
        distributions: [d1, d2],
        hasMore: false,
      }),
    );

    // Pause d1's ack so SSE can arrive and complete d2 while d1 is still in flight.
    let releaseD1Ack!: () => void;
    let d1AckStarted!: () => void;
    const d1AckStartedPromise = new Promise<void>((resolve) => {
      d1AckStarted = resolve;
    });
    bobMock.client.ackSenderKeyDistribution.mockImplementation(async (req) => {
      if (req?.distributionId === d1.distributionId) {
        d1AckStarted();
        await new Promise<void>((resolve) => {
          releaseD1Ack = resolve;
        });
      }
      return {} as never;
    });

    const decryptSpy = vi.spyOn(
      bob as unknown as {
        decryptPairwisePayload: (...args: unknown[]) => Promise<unknown>;
      },
      "decryptPairwisePayload",
    );

    const drainPromise = bob.processPendingSenderKeyDistributions();
    await d1AckStartedPromise;

    // SSE delivers and finishes d2 while d1 is still in flight.
    const sseApplied = await bob.handleIncomingSenderKeyDistribution(d2);
    expect(sseApplied).toBe(true);

    // Resume d1; the list drain moves on to d2 and must skip it cleanly.
    releaseD1Ack();
    const drainCount = await drainPromise;
    expect(drainCount).toBe(2);
    expect(bob.getDecryptErrorCount()).toBe(0);
    // Each of d1 and d2 was decrypted exactly once.
    expect(decryptSpy).toHaveBeenCalledTimes(2);
  });

  it("#35/#45: retains pending rotation flags and persisted rotationWarning on partial distribution failure, and clears them on retry", async () => {
    const { aliceMock, aliceCache, aliceKey, bobKey, alice, groupId } =
      await setupGroupPair({
        aliceKeySeed: 4301,
        bobKeySeed: 4302,
      });

    // Fail sending distribution to bob-peer during rotation.
    aliceMock.client.sendSenderKeyDistribution.mockRejectedValueOnce(
      new ConnectError("bob offline", Code.Unavailable),
    );
    await expect(
      alice.rotateGroupKeys(groupId, { rotateMetaKey: true }),
    ).rejects.toThrow(/failed to distribute/i);

    expect(alice.getGroupRotationWarning(groupId)).toMatch(
      /could not distribute rotated group keys/i,
    );

    // Reload a fresh E2EEManager to verify both pending flags and warning persisted.
    const aliceVault = await aliceMock.client.getKeyVault();
    const reloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(4303),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: aliceKey.keyId,
    });
    expect(await reloaded.tryUnlockFromCache(aliceVault.identityBinding)).toBe(
      true,
    );
    const persistedWarning = await reloaded.loadGroupRotationWarning(groupId);
    expect(persistedWarning).toMatch(
      /could not distribute rotated group keys/i,
    );

    // Retrying rotation when bob-peer is reachable succeeds and clears warning + pending flags.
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
    await reloaded.rotateGroupKeys(groupId, { rotateMetaKey: true });
    expect(reloaded.getGroupRotationWarning(groupId)).toBeNull();
    expect(await reloaded.loadGroupRotationWarning(groupId)).toBeNull();
  });

  it("#35: expires or invalidates handledSelfRemovals when a peer is re-added or TTL elapses", async () => {
    const clock = makeCountingClock(1_700_000_000_000);
    const { aliceMock, alice, groupId } = await setupGroupPair({
      clock: clock.now,
      aliceKeySeed: 4401,
      bobKeySeed: 4402,
    });

    // Local removal records echo suppression entry, but SSE echo is missed.
    await alice.removeGroupMemberAndRotate(groupId, "charlie-peer");
    const callsAfterFirst =
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length;

    // Peer is re-added -> clears stale echo suppression entry.
    await alice.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "ev-readd-charlie",
        conversationId: groupId,
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_JOINED",
          targetPeerId: "charlie-peer",
          targetIsSelf: false,
        }),
      }),
    );

    // Subsequent removal of the re-added peer is NOT suppressed and triggers rotation!
    const rotated = await alice.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "ev-remove-charlie-2",
        conversationId: groupId,
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          actorIsSelf: true,
          targetPeerId: "charlie-peer",
          targetIsSelf: false,
        }),
      }),
    );
    expect(rotated).toBe(true);
    expect(
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length,
    ).toBeGreaterThan(callsAfterFirst);

    // Also verify TTL expiry without a re-add event.
    await alice.removeGroupMemberAndRotate(groupId, "dave-peer");
    const callsAfterSecond =
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length;
    clock.advance(61_000);
    const rotatedAfterTtl = await alice.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "ev-remove-dave-after-ttl",
        conversationId: groupId,
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          actorIsSelf: true,
          targetPeerId: "dave-peer",
          targetIsSelf: false,
        }),
      }),
    );
    expect(rotatedAfterTtl).toBe(true);
    expect(
      aliceMock.client.sendSenderKeyDistribution.mock.calls.length,
    ).toBeGreaterThan(callsAfterSecond);
  });
});

describe("Group rotation warning ownership", () => {
  it("preserves the in-memory warning when setGroupRotationWarning(groupId, null) fails to persist", async () => {
    const { aliceMock, alice, groupId } = await setupGroupPair({
      aliceKeySeed: 4501,
      bobKeySeed: 4502,
    });

    await alice.setGroupRotationWarning(groupId, "offline");
    const expectedWarning =
      "Group keys could not be rotated (offline). Retry to revoke access.";
    expect(alice.getGroupRotationWarning(groupId)).toBe(expectedWarning);

    const listener = vi.fn();
    alice.subscribe(listener);

    aliceMock.client.putRatchetState.mockRejectedValueOnce(
      new ConnectError("storage unavailable", Code.Unavailable),
    );
    await expect(alice.setGroupRotationWarning(groupId, null)).rejects.toThrow(
      /storage unavailable/i,
    );

    expect(alice.getGroupRotationWarning(groupId)).toBe(expectedWarning);
    expect(listener).not.toHaveBeenCalled();
  });

  it("emits a subscriber notification when loadGroupRotationWarning hydrates a persisted warning", async () => {
    const { aliceMock, aliceCache, aliceKey, alice, groupId } =
      await setupGroupPair({
        aliceKeySeed: 4503,
        bobKeySeed: 4504,
      });

    await alice.setGroupRotationWarning(groupId, "network down");
    const expectedWarning =
      "Group keys could not be rotated (network down). Retry to revoke access.";

    const aliceVault = await aliceMock.client.getKeyVault();
    const reloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(4505),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: aliceKey.keyId,
    });
    expect(await reloaded.tryUnlockFromCache(aliceVault.identityBinding)).toBe(
      true,
    );
    expect(reloaded.getGroupRotationWarning(groupId)).toBeNull();

    const listener = vi.fn();
    reloaded.subscribe(listener);

    const hydrated = await reloaded.loadGroupRotationWarning(groupId);
    expect(hydrated).toBe(expectedWarning);
    expect(reloaded.getGroupRotationWarning(groupId)).toBe(expectedWarning);
    expect(listener).toHaveBeenCalledTimes(1);

    // Hydrating the same value again does not emit a duplicate notification.
    expect(await reloaded.loadGroupRotationWarning(groupId)).toBe(
      expectedWarning,
    );
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("preserves PARTIAL_ROTATION_WARNING on partial distribution failure during removeGroupMemberAndRotate", async () => {
    const { aliceMock, aliceCache, aliceKey, alice, groupId } =
      await setupGroupPair({
        aliceKeySeed: 4506,
        bobKeySeed: 4507,
      });

    const listener = vi.fn();
    alice.subscribe(listener);

    aliceMock.client.sendSenderKeyDistribution.mockRejectedValueOnce(
      new ConnectError("bob offline", Code.Unavailable),
    );

    const result = await alice.removeGroupMemberAndRotate(
      groupId,
      "charlie-peer",
    );
    expect(result.rotationError?.message).toMatch(/failed to distribute/i);

    const expectedPartialWarning =
      "Could not distribute rotated group keys to all members. Retry rotation to finish.";
    expect(alice.getGroupRotationWarning(groupId)).toBe(expectedPartialWarning);
    expect(listener).toHaveBeenCalled();

    const aliceVault = await aliceMock.client.getKeyVault();
    const reloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(4508),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: aliceKey.keyId,
    });
    expect(await reloaded.tryUnlockFromCache(aliceVault.identityBinding)).toBe(
      true,
    );
    expect(await reloaded.loadGroupRotationWarning(groupId)).toBe(
      expectedPartialWarning,
    );
  });

  it("persists a non-empty fallback warning when removeGroupMemberAndRotate fails with an empty error message", async () => {
    const { aliceMock, aliceCache, aliceKey, alice, groupId } =
      await setupGroupPair({
        aliceKeySeed: 4509,
        bobKeySeed: 4510,
      });

    aliceMock.client.listGroupMembers.mockRejectedValueOnce(new Error(""));

    const result = await alice.removeGroupMemberAndRotate(
      groupId,
      "charlie-peer",
    );
    expect(result.rotationError).toBeInstanceOf(Error);

    const expectedFallback =
      "Could not rotate group keys. Retry to revoke access.";
    expect(alice.getGroupRotationWarning(groupId)).toBe(expectedFallback);

    // Passing an empty string never erases the warning; only null clears it.
    await alice.setGroupRotationWarning(groupId, "");
    expect(alice.getGroupRotationWarning(groupId)).toBe(expectedFallback);

    const aliceVault = await aliceMock.client.getKeyVault();
    const reloaded = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: makeSeededRng(4511),
      clock: () => 1_700_000_000_000,
      localSigningKeyId: aliceKey.keyId,
    });
    expect(await reloaded.tryUnlockFromCache(aliceVault.identityBinding)).toBe(
      true,
    );
    expect(await reloaded.loadGroupRotationWarning(groupId)).toBe(
      expectedFallback,
    );
  });

  it("still updates the in-memory warning and notifies subscribers when putRatchetState rejects during removeGroupMemberAndRotate", async () => {
    const { aliceMock, alice, groupId } = await setupGroupPair({
      aliceKeySeed: 4512,
      bobKeySeed: 4513,
    });

    const listener = vi.fn();
    alice.subscribe(listener);

    aliceMock.client.putRatchetState.mockRejectedValue(
      new ConnectError("storage unavailable", Code.Unavailable),
    );

    const result = await alice.removeGroupMemberAndRotate(
      groupId,
      "charlie-peer",
    );
    expect(result.rotationError?.message).toMatch(/storage unavailable/i);
    expect(alice.getGroupRotationWarning(groupId)).toMatch(
      /Group keys could not be rotated \(.*storage unavailable.*\)\. Retry to revoke access\./,
    );
    expect(listener).toHaveBeenCalledTimes(1);
  });
});
