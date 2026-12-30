// @vitest-environment node
import { create } from "@bufbuild/protobuf";
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  FetchPeerPreKeyBundleResponseSchema,
  ListContactsResponseSchema,
  ListGroupMembersResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  PendingSenderKeyDistributionSchema,
  SystemEventSchema,
} from "../../gen/wicket/v1/client_pb";
import {
  type EncryptedPayload,
  EncryptedPayloadSchema,
  type OwnerE2EEBinding,
} from "../../gen/wicket/v1/peer_pb";
import { createMockClients } from "../../test/mockClients";
import type { ClientApiClient } from "../api";
import {
  base64Decode,
  base64Encode,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SK_DIST,
  CONTENT_TYPE_SK_DIST,
  equalBytes,
  hexEncode,
  SENDER_KEY_MAX_AGE_MS,
  utf8Decode,
  utf8Encode,
} from "./bytes";
import {
  deriveOwnerIdentity,
  getOwnerIdentityPublicKeys,
  type OwnerIdentity,
  type OwnerIdentityPublicKeys,
  verifyOwnerE2EEBinding,
} from "./keys";
import { E2EEManager } from "./manager";
import {
  createSenderKeyState,
  encodeSenderKeyDistributionBody,
  type GroupMetaKey,
  type SenderKeyState,
  senderKeyEncrypt,
} from "./sender-keys";
import { createMemoryKeyCache } from "./storage";
import {
  makeCountingClock,
  makeSeededRng,
  makeTestServerKeyPair,
  type TestServerKeyPair,
} from "./test-helpers";
import { decryptRatchetState } from "./vault";
import { loadCryptoCoreWasm } from "./wasmLoader";

const FC_SEED = 0x5749434b;
const START_TIME_MS = 1_700_000_000_000;
const SERVER_KEY_GRACE_MS = SENDER_KEY_MAX_AGE_MS; // 7 days

interface StoredPeerPinRecord {
  version: 1;
  peerId: string;
  ownerIdentityId: string;
  identityX25519Pub: string;
  identityMlkem768Pub: string;
  identityEd25519Pub: string;
  serverKeyId: string;
  serverSuiteId: string;
  serverPublicKey: string;
  serverKeys: Record<string, { suiteId: string; publicKey: string }>;
}

interface PinCandidate {
  ownerIdentityId: string;
  identityPublic: OwnerIdentityPublicKeys;
  serverKeyId: string;
  serverSuiteId: string;
  serverPublicKey: Uint8Array;
}

interface ManagerPinInternals {
  verifyAndPinPeer: (
    peerId: string,
    candidate: PinCandidate,
    options?: { hasExistingSession?: boolean },
  ) => Promise<void>;
  assertPeerPinIntact: (peerId: string) => Promise<void>;
  verifyIncomingDmEnvelope: (
    msg: ReturnType<typeof create<typeof MessageSchema>>,
    transit: EncryptedPayload,
  ) => Promise<void>;
}

interface ManagerGroupInternals {
  saveGroupMetaKey: (
    groupId: string,
    meta: GroupMetaKey,
    options?: {
      distributedPeerIds?: readonly string[];
      replaceRecipients?: boolean;
    },
  ) => Promise<void>;
  encryptPairwisePayload: (
    peerId: string,
    peerKeyId: string,
    suite: typeof CIPHER_SUITE_SK_DIST,
    convId: string,
    msgId: string,
    pt: { contentType: string; body: Uint8Array },
  ) => Promise<EncryptedPayload>;
}

interface StoredPeerSenderKeyRecord {
  version: 3;
  senderIdentityId: string;
  senderEd25519Pub: string;
  receiverStoreB64: string;
}

async function wireSenderToReceiverBundle(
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
          id: receiverPeerId,
          keyId: receiverKey.keyId,
          publicKey: receiverKey.publicKey,
          suiteId: receiverKey.suiteId,
        }),
      ],
    }),
  );
}

async function readStoredPeerSenderStore(
  wasm: Awaited<ReturnType<typeof loadCryptoCoreWasm>>,
  mock: ReturnType<typeof createMockClients>,
  cache: ReturnType<typeof createMemoryKeyCache>,
  groupId: string,
  senderIdentityId: string,
): Promise<InstanceType<typeof wasm.WasmSenderKeyReceiverStore> | null> {
  const sessionId = `group-sk-peer:${groupId}:${senderIdentityId}`;
  const rec = mock.ratchetStates.get(sessionId);
  if (!rec) {
    return null;
  }
  const mk = (await cache.load()) as Uint8Array;
  const pt = await decryptRatchetState(mk, sessionId, rec.version, {
    nonce: rec.nonce,
    ciphertext: rec.ciphertext,
  });
  const parsed = JSON.parse(utf8Decode(pt)) as StoredPeerSenderKeyRecord;
  return wasm.WasmSenderKeyReceiverStore.deserialize(
    base64Decode(parsed.receiverStoreB64),
  );
}

function pinInternals(mgr: E2EEManager): ManagerPinInternals {
  return mgr as unknown as ManagerPinInternals;
}

function groupInternals(mgr: E2EEManager): ManagerGroupInternals {
  return mgr as unknown as ManagerGroupInternals;
}

async function readStoredPeerPin(
  mock: ReturnType<typeof createMockClients>,
  cache: ReturnType<typeof createMemoryKeyCache>,
  peerId: string,
): Promise<{ version: bigint; record: StoredPeerPinRecord } | null> {
  const rec = mock.ratchetStates.get(`peer-pin:${peerId}`);
  if (!rec) {
    return null;
  }
  const mk = (await cache.load()) as Uint8Array;
  const pt = await decryptRatchetState(mk, `peer-pin:${peerId}`, rec.version, {
    nonce: rec.nonce,
    ciphertext: rec.ciphertext,
  });
  return {
    version: rec.version,
    record: JSON.parse(utf8Decode(pt)) as StoredPeerPinRecord,
  };
}

async function readStoredGroupMeta(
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

describe("Stateful model-based property tests (fast-check)", () => {
  it("Suite 1: Browser TOFU Pinning & Server Key Rotation", async () => {
    const fixtureRng = makeSeededRng(101);
    const serverKeys: TestServerKeyPair[] = [];
    for (let i = 0; i < 6; i++) {
      serverKeys.push(await makeTestServerKeyPair(fixtureRng));
    }
    const keyById = new Map<string, TestServerKeyPair>(
      serverKeys.map((k) => [k.keyId, k]),
    );
    const aliceIdentity = await deriveOwnerIdentity(fixtureRng(32));
    const alicePub = getOwnerIdentityPublicKeys(aliceIdentity);
    const imposterIdentity = await deriveOwnerIdentity(fixtureRng(32));
    const imposterPub = getOwnerIdentityPublicKeys(imposterIdentity);

    const aliceBindings: OwnerE2EEBinding[] = [];
    for (const sk of serverKeys) {
      const { binding } = await sk.signBinding(alicePub);
      aliceBindings.push(binding);
    }

    const dummyPayload = create(EncryptedPayloadSchema, {
      cipherSuite: CIPHER_SUITE_PQXDH_DR,
      header: fixtureRng(40),
      nonce: fixtureRng(12),
      ciphertext: fixtureRng(48),
    });

    interface PinModel {
      pinnedIdentityFp: string | null;
      activeServerKey: string | null;
      retiredServerKeys: Map<string, number>;
      everPinned: boolean;
      pinVersion: bigint;
      nowMs: number;
    }

    interface PinReal {
      bob: E2EEManager;
      bobMock: ReturnType<typeof createMockClients>;
      bobCache: ReturnType<typeof createMemoryKeyCache>;
      bobKey: TestServerKeyPair;
      clock: ReturnType<typeof makeCountingClock>;
      msgSeq: number;
      previousPinSnapshot: {
        version: bigint;
        nonce: Uint8Array;
        ciphertext: Uint8Array;
      } | null;
      syncContacts: (m: PinModel) => void;
    }

    const stats = {
      establishedPin: 0,
      verifiedActive: 0,
      verifiedRetiredWithinGrace: 0,
      verifiedRetiredExactBoundary: 0,
      rejectedRetiredPastGrace: 0,
      rejectedRetiredExactBoundaryPlus1: 0,
      rotatedServerKey: 0,
      rejectedRotateBackToRetired: 0,
      rejectedIdentityChange: 0,
      rejectedSwappedServerPubKey: 0,
      detectedPinDeletion: 0,
      detectedPinRollback: 0,
    };

    const PEER_ID = "alice-peer";

    async function assertPinInvariants(m: PinModel, r: PinReal): Promise<void> {
      expect(m.nowMs).toBe(r.clock.now());
      const stored = await readStoredPeerPin(r.bobMock, r.bobCache, PEER_ID);
      const localPin = (await r.bobCache.loadPeerPin?.(PEER_ID)) ?? null;

      if (!m.everPinned) {
        expect(m.pinnedIdentityFp).toBeNull();
        expect(m.activeServerKey).toBeNull();
        expect(m.retiredServerKeys.size).toBe(0);
        expect(m.pinVersion).toBe(0n);
        expect(stored).toBeNull();
        expect(localPin).toBeNull();
        return;
      }

      expect(m.pinnedIdentityFp).toBe(aliceIdentity.ownerIdentityId);
      expect(m.activeServerKey).not.toBeNull();
      const activeKeyId = m.activeServerKey as string;
      expect(m.retiredServerKeys.has(activeKeyId)).toBe(false);
      expect(m.pinVersion).toBeGreaterThanOrEqual(1n);

      expect(stored).not.toBeNull();
      expect(stored?.version).toBe(m.pinVersion);
      expect(stored?.record.ownerIdentityId).toBe(m.pinnedIdentityFp);
      expect(stored?.record.serverKeyId).toBe(activeKeyId);

      const expectedKeyIds = new Set<string>([
        activeKeyId,
        ...m.retiredServerKeys.keys(),
      ]);
      expect(Object.keys(stored?.record.serverKeys ?? {}).length).toBe(
        expectedKeyIds.size,
      );
      for (const kid of expectedKeyIds) {
        const expectedKey = keyById.get(kid);
        expect(expectedKey).toBeDefined();
        const pinnedEntry = stored?.record.serverKeys[kid];
        expect(pinnedEntry).toBeDefined();
        expect(pinnedEntry?.suiteId).toBe(expectedKey?.suiteId);
        expect(
          equalBytes(
            base64Decode(pinnedEntry?.publicKey ?? ""),
            expectedKey?.publicKey ?? new Uint8Array(0),
          ),
        ).toBe(true);
      }

      expect(localPin).not.toBeNull();
      expect(BigInt(localPin?.version ?? "0")).toBe(m.pinVersion);
      expect(localPin?.ownerIdentityId).toBe(m.pinnedIdentityFp);
      expect(Object.keys(localPin?.serverKeys ?? {}).length).toBe(
        expectedKeyIds.size,
      );
    }

    async function verifyEnvelopeWithKey(
      r: PinReal,
      key: TestServerKeyPair,
    ): Promise<void> {
      const msgId = `pin-dm-${++r.msgSeq}`;
      const env = await key.signDeliverMessage({
        messageId: msgId,
        payload: dummyPayload,
        timestampUnix: BigInt(Math.floor(r.clock.now() / 1000)),
      });
      const msg = create(MessageSchema, {
        id: msgId,
        conversationId: "conv-pin",
        direction: MessageDirection.INCOMING,
        senderPeerId: PEER_ID,
        senderKeyId: key.keyId,
        transitPayload: dummyPayload,
        signedEnvelope: env,
        status: MessageStatus.RECEIVED,
      });
      await pinInternals(r.bob).verifyIncomingDmEnvelope(msg, dummyPayload);
    }

    class EstablishPinCmd implements fc.AsyncCommand<PinModel, PinReal> {
      constructor(readonly keyIdx: number) {}
      check(m: Readonly<PinModel>): boolean {
        return !m.everPinned;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        const k = serverKeys[this.keyIdx] as TestServerKeyPair;
        const binding = aliceBindings[this.keyIdx] as OwnerE2EEBinding;
        const verified = await verifyOwnerE2EEBinding(
          k.suiteId,
          k.publicKey,
          binding.signingKeyId,
          binding.serverSignature,
          alicePub,
        );
        expect(verified).toBe(true);

        await pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
          ownerIdentityId: aliceIdentity.ownerIdentityId,
          identityPublic: alicePub,
          serverKeyId: k.keyId,
          serverSuiteId: k.suiteId,
          serverPublicKey: k.publicKey,
        });

        m.everPinned = true;
        m.pinnedIdentityFp = aliceIdentity.ownerIdentityId;
        m.activeServerKey = k.keyId;
        m.pinVersion = 1n;
        r.syncContacts(m);
        stats.establishedPin += 1;
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `EstablishPin(K${this.keyIdx})`;
      }
    }

    class VerifyActiveServerKeyCmd
      implements fc.AsyncCommand<PinModel, PinReal>
    {
      check(m: Readonly<PinModel>): boolean {
        return m.everPinned && m.activeServerKey !== null;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        r.syncContacts(m);
        const activeKey = keyById.get(
          m.activeServerKey as string,
        ) as TestServerKeyPair;
        await verifyEnvelopeWithKey(r, activeKey);
        await pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
          ownerIdentityId: aliceIdentity.ownerIdentityId,
          identityPublic: alicePub,
          serverKeyId: activeKey.keyId,
          serverSuiteId: activeKey.suiteId,
          serverPublicKey: activeKey.publicKey,
        });
        stats.verifiedActive += 1;
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return "VerifyActiveServerKey";
      }
    }

    class VerifyRetiredServerKeyCmd
      implements fc.AsyncCommand<PinModel, PinReal>
    {
      constructor(readonly pick: number) {}
      check(m: Readonly<PinModel>): boolean {
        return m.everPinned && m.retiredServerKeys.size > 0;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        r.syncContacts(m);
        const entries = [...m.retiredServerKeys.entries()];
        const [retiredKeyId, retiredAtMs] = entries[
          this.pick % entries.length
        ] as [string, number];
        const retiredKey = keyById.get(retiredKeyId) as TestServerKeyPair;
        const ageMs = m.nowMs - retiredAtMs;
        if (ageMs <= SERVER_KEY_GRACE_MS) {
          await verifyEnvelopeWithKey(r, retiredKey);
          stats.verifiedRetiredWithinGrace += 1;
          if (ageMs === SERVER_KEY_GRACE_MS) {
            stats.verifiedRetiredExactBoundary += 1;
          }
        } else {
          // Server-side 7d grace filtering omits expired keys from ListContacts;
          // E2EEManager must reject rather than falling back to cached pin keys.
          await expect(verifyEnvelopeWithKey(r, retiredKey)).rejects.toThrow(
            /Missing server public key/i,
          );
          stats.rejectedRetiredPastGrace += 1;
          if (ageMs === SERVER_KEY_GRACE_MS + 1) {
            stats.rejectedRetiredExactBoundaryPlus1 += 1;
          }
        }
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `VerifyRetiredServerKey(${this.pick})`;
      }
    }

    class RotateServerKeyCmd implements fc.AsyncCommand<PinModel, PinReal> {
      constructor(readonly nextKeyIdx: number) {}
      check(m: Readonly<PinModel>): boolean {
        if (!m.everPinned || m.activeServerKey === null) {
          return false;
        }
        const nextKey = serverKeys[this.nextKeyIdx] as TestServerKeyPair;
        return nextKey.keyId !== m.activeServerKey;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        const nextKey = serverKeys[this.nextKeyIdx] as TestServerKeyPair;
        if (m.retiredServerKeys.has(nextKey.keyId)) {
          // Attempting to rotate back to an already-retired key must NOT
          // revert stored serverKeyId or advance pinVersion.
          await pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
            ownerIdentityId: aliceIdentity.ownerIdentityId,
            identityPublic: alicePub,
            serverKeyId: nextKey.keyId,
            serverSuiteId: nextKey.suiteId,
            serverPublicKey: nextKey.publicKey,
          });
          const after = await readStoredPeerPin(r.bobMock, r.bobCache, PEER_ID);
          expect(after?.record.serverKeyId).toBe(m.activeServerKey);
          expect(after?.version).toBe(m.pinVersion);
          stats.rejectedRotateBackToRetired += 1;
          await assertPinInvariants(m, r);
          return;
        }

        const prevRow = r.bobMock.ratchetStates.get(`peer-pin:${PEER_ID}`);
        if (prevRow) {
          r.previousPinSnapshot = {
            version: prevRow.version,
            nonce: prevRow.nonce.slice(),
            ciphertext: prevRow.ciphertext.slice(),
          };
        }

        const binding = aliceBindings[this.nextKeyIdx] as OwnerE2EEBinding;
        const verified = await verifyOwnerE2EEBinding(
          nextKey.suiteId,
          nextKey.publicKey,
          binding.signingKeyId,
          binding.serverSignature,
          alicePub,
        );
        expect(verified).toBe(true);

        await pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
          ownerIdentityId: aliceIdentity.ownerIdentityId,
          identityPublic: alicePub,
          serverKeyId: nextKey.keyId,
          serverSuiteId: nextKey.suiteId,
          serverPublicKey: nextKey.publicKey,
        });

        m.retiredServerKeys.set(m.activeServerKey as string, m.nowMs);
        m.activeServerKey = nextKey.keyId;
        m.pinVersion += 1n;
        r.syncContacts(m);
        stats.rotatedServerKey += 1;
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `RotateServerKey(K${this.nextKeyIdx})`;
      }
    }

    class RejectIdentityChangeCmd
      implements fc.AsyncCommand<PinModel, PinReal>
    {
      constructor(readonly keyIdx: number) {}
      check(m: Readonly<PinModel>): boolean {
        return m.everPinned;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        const k = serverKeys[this.keyIdx] as TestServerKeyPair;
        await expect(
          pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
            ownerIdentityId: imposterIdentity.ownerIdentityId,
            identityPublic: imposterPub,
            serverKeyId: k.keyId,
            serverSuiteId: k.suiteId,
            serverPublicKey: k.publicKey,
          }),
        ).rejects.toThrow(/TOFU|pin mismatch/i);
        stats.rejectedIdentityChange += 1;
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `RejectIdentityChange(K${this.keyIdx})`;
      }
    }

    class RejectSwappedServerPubKeyCmd
      implements fc.AsyncCommand<PinModel, PinReal>
    {
      constructor(readonly pickRetired: boolean) {}
      check(m: Readonly<PinModel>): boolean {
        return m.everPinned && m.activeServerKey !== null;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        const targetKeyId =
          this.pickRetired && m.retiredServerKeys.size > 0
            ? ([...m.retiredServerKeys.keys()][0] as string)
            : (m.activeServerKey as string);
        const targetKey = keyById.get(targetKeyId) as TestServerKeyPair;
        const swappedPub = targetKey.publicKey.slice();
        swappedPub[swappedPub.length - 1] =
          (swappedPub[swappedPub.length - 1] ?? 0) ^ 0xff;

        await expect(
          pinInternals(r.bob).verifyAndPinPeer(PEER_ID, {
            ownerIdentityId: aliceIdentity.ownerIdentityId,
            identityPublic: alicePub,
            serverKeyId: targetKey.keyId,
            serverSuiteId: targetKey.suiteId,
            serverPublicKey: swappedPub,
          }),
        ).rejects.toThrow(/server key mismatch|TOFU/i);
        stats.rejectedSwappedServerPubKey += 1;
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `RejectSwappedServerPubKey(retired=${this.pickRetired})`;
      }
    }

    class SimulatePinRollbackOrDeleteCmd
      implements fc.AsyncCommand<PinModel, PinReal>
    {
      constructor(readonly preferRollback: boolean) {}
      check(m: Readonly<PinModel>): boolean {
        if (!m.everPinned || m.activeServerKey === null) {
          return false;
        }
        if (this.preferRollback) {
          return m.pinVersion >= 2n;
        }
        return true;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        const key = `peer-pin:${PEER_ID}`;
        const saved = r.bobMock.ratchetStates.get(key);
        if (!saved) {
          throw new Error("expected peer-pin row to exist");
        }
        const activeKey = keyById.get(
          m.activeServerKey as string,
        ) as TestServerKeyPair;
        const bobVault = await r.bobMock.client.getKeyVault();
        const mk = (await r.bobCache.load()) as Uint8Array;

        const doRollback =
          this.preferRollback && r.previousPinSnapshot !== null;
        try {
          if (doRollback && r.previousPinSnapshot) {
            r.bobMock.ratchetStates.set(key, {
              version: r.previousPinSnapshot.version,
              nonce: r.previousPinSnapshot.nonce.slice(),
              ciphertext: r.previousPinSnapshot.ciphertext.slice(),
            });
          } else {
            r.bobMock.ratchetStates.delete(key);
          }

          // Reload a fresh E2EEManager backed by the same local KeyCache mirror.
          const reloaded = new E2EEManager({
            client: r.bobMock.client as unknown as ClientApiClient,
            keyCache: r.bobCache,
            rng: makeSeededRng(777),
            clock: r.clock.now,
            localSigningKeyId: r.bobKey.keyId,
          });
          await reloaded.unlockWithMasterKey(mk, bobVault.identityBinding);

          await expect(
            pinInternals(reloaded).assertPeerPinIntact(PEER_ID),
          ).rejects.toThrow(/pin|rollback/i);
          await expect(
            pinInternals(reloaded).verifyAndPinPeer(PEER_ID, {
              ownerIdentityId: aliceIdentity.ownerIdentityId,
              identityPublic: alicePub,
              serverKeyId: activeKey.keyId,
              serverSuiteId: activeKey.suiteId,
              serverPublicKey: activeKey.publicKey,
            }),
          ).rejects.toThrow(/pin|rollback/i);

          if (doRollback) {
            stats.detectedPinRollback += 1;
          } else {
            stats.detectedPinDeletion += 1;
          }
        } finally {
          r.bobMock.ratchetStates.set(key, saved);
        }
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return `SimulatePinRollbackOrDelete(rollback=${this.preferRollback})`;
      }
    }

    class AdvancePinClockCmd implements fc.AsyncCommand<PinModel, PinReal> {
      constructor(
        readonly exactBoundary: boolean,
        readonly deltaMs: number,
      ) {}
      check(): boolean {
        return true;
      }
      async run(m: PinModel, r: PinReal): Promise<void> {
        if (this.exactBoundary && m.retiredServerKeys.size > 0) {
          const candidate = [...m.retiredServerKeys.entries()].find(
            ([, retiredAt]) => retiredAt + SERVER_KEY_GRACE_MS >= m.nowMs,
          );
          if (candidate) {
            const [retiredKeyId, retiredAt] = candidate;
            const retiredKey = keyById.get(retiredKeyId) as TestServerKeyPair;

            // Exact 7d boundary: MUST still be valid (age === 7d).
            const toBoundary = retiredAt + SERVER_KEY_GRACE_MS - m.nowMs;
            if (toBoundary > 0) {
              r.clock.advance(toBoundary);
              m.nowMs = r.clock.now();
            }
            r.syncContacts(m);
            await verifyEnvelopeWithKey(r, retiredKey);
            stats.verifiedRetiredWithinGrace += 1;
            stats.verifiedRetiredExactBoundary += 1;
            await assertPinInvariants(m, r);

            // 7d + 1ms: server omits expired key; E2EEManager MUST reject.
            r.clock.advance(1);
            m.nowMs = r.clock.now();
            r.syncContacts(m);
            await expect(verifyEnvelopeWithKey(r, retiredKey)).rejects.toThrow(
              /Missing server public key/i,
            );
            stats.rejectedRetiredPastGrace += 1;
            stats.rejectedRetiredExactBoundaryPlus1 += 1;
            await assertPinInvariants(m, r);
            return;
          }
        }

        r.clock.advance(this.deltaMs);
        m.nowMs = r.clock.now();
        r.syncContacts(m);
        await assertPinInvariants(m, r);
      }
      toString(): string {
        return this.exactBoundary
          ? "AdvancePinClock(exact-7d-boundary)"
          : `AdvancePinClock(+${this.deltaMs}ms)`;
      }
    }

    const pinCommands = fc.commands(
      [
        fc
          .integer({ min: 0, max: serverKeys.length - 1 })
          .map((i) => new EstablishPinCmd(i)),
        fc.constant(new VerifyActiveServerKeyCmd()),
        fc
          .integer({ min: 0, max: 10 })
          .map((i) => new VerifyRetiredServerKeyCmd(i)),
        fc
          .integer({ min: 0, max: serverKeys.length - 1 })
          .map((i) => new RotateServerKeyCmd(i)),
        fc
          .integer({ min: 0, max: serverKeys.length - 1 })
          .map((i) => new RotateServerKeyCmd(i)),
        fc
          .integer({ min: 0, max: serverKeys.length - 1 })
          .map((i) => new RejectIdentityChangeCmd(i)),
        fc.boolean().map((b) => new RejectSwappedServerPubKeyCmd(b)),
        fc.constant(new SimulatePinRollbackOrDeleteCmd(false)),
        fc.constant(new SimulatePinRollbackOrDeleteCmd(true)),
        fc.constant(new AdvancePinClockCmd(true, 0)),
        fc
          .integer({ min: 1_000, max: 2 * 24 * 60 * 60 * 1000 })
          .map((d) => new AdvancePinClockCmd(false, d)),
      ],
      { size: "medium", maxCommands: 48 },
    );

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 100_000 }),
        pinCommands,
        async (runSeed, cmds) => {
          const clock = makeCountingClock(START_TIME_MS);
          const bobMock = createMockClients({ serverKeySeed: 5000 + runSeed });
          const bobKey = await bobMock.getServerKey();
          const bobCache = createMemoryKeyCache();
          const bob = new E2EEManager({
            client: bobMock.client as unknown as ClientApiClient,
            keyCache: bobCache,
            rng: makeSeededRng(6000 + runSeed),
            clock: clock.now,
            localSigningKeyId: bobKey.keyId,
          });
          await bob.initializeNewVault();

          // Models server-side 7d grace filtering (LoadValidPeerServerKeys
          // omitting expired keys from ListContacts) so Suite 1 verifies that
          // E2EEManager accepts advertised grace-period keys and rejects
          // omitted expired keys rather than falling back to cached pin keys.
          const syncContacts = (m: PinModel): void => {
            bob.handlePeerServerKeyRotated(PEER_ID);
            if (!m.activeServerKey) {
              bobMock.client.listContacts.mockResolvedValue(
                create(ListContactsResponseSchema, { contacts: [] }),
              );
              return;
            }
            const active = keyById.get(m.activeServerKey) as TestServerKeyPair;
            const validRetired: Array<{
              keyId: string;
              publicKey: Uint8Array;
              suiteId: string;
            }> = [];
            for (const [kid, retiredAt] of m.retiredServerKeys) {
              if (m.nowMs - retiredAt <= SERVER_KEY_GRACE_MS) {
                const rk = keyById.get(kid) as TestServerKeyPair;
                validRetired.push({
                  keyId: rk.keyId,
                  publicKey: rk.publicKey,
                  suiteId: rk.suiteId,
                });
              }
            }
            bobMock.client.listContacts.mockResolvedValue(
              create(ListContactsResponseSchema, {
                contacts: [
                  create(ContactSchema, {
                    id: PEER_ID,
                    keyId: active.keyId,
                    publicKey: active.publicKey,
                    suiteId: active.suiteId,
                    serverKeys: validRetired,
                  }),
                ],
              }),
            );
          };

          const model: PinModel = {
            pinnedIdentityFp: null,
            activeServerKey: null,
            retiredServerKeys: new Map(),
            everPinned: false,
            pinVersion: 0n,
            nowMs: clock.now(),
          };
          const real: PinReal = {
            bob,
            bobMock,
            bobCache,
            bobKey,
            clock,
            msgSeq: 0,
            previousPinSnapshot: null,
            syncContacts,
          };
          syncContacts(model);
          await fc.asyncModelRun(() => ({ model, real }), cmds);
        },
      ),
      { seed: FC_SEED, numRuns: 30 },
    );

    // Non-vacuity assertions: prove every critical transition executed.
    expect(stats.establishedPin).toBeGreaterThan(0);
    expect(stats.verifiedActive).toBeGreaterThan(0);
    expect(stats.rotatedServerKey).toBeGreaterThan(0);
    expect(stats.rejectedRotateBackToRetired).toBeGreaterThan(0);
    expect(stats.verifiedRetiredWithinGrace).toBeGreaterThan(0);
    expect(stats.verifiedRetiredExactBoundary).toBeGreaterThan(0);
    expect(stats.rejectedRetiredPastGrace).toBeGreaterThan(0);
    expect(stats.rejectedRetiredExactBoundaryPlus1).toBeGreaterThan(0);
    expect(stats.rejectedIdentityChange).toBeGreaterThan(0);
    expect(stats.rejectedSwappedServerPubKey).toBeGreaterThan(0);
    expect(stats.detectedPinDeletion).toBeGreaterThan(0);
    expect(stats.detectedPinRollback).toBeGreaterThan(0);
  });

  it("Suite 2: Group Keys (Metadata Keys & Per-Sender Receiver Chains via E2EEManager)", async () => {
    const wasm = await loadCryptoCoreWasm();
    const GROUP_ID = "group-sm-1";
    const RECEIVER_PEER_ID = "bob-receiver";

    interface ChainRecord {
      state: SenderKeyState;
      metaKeyVersion: number;
    }

    interface SenderModel {
      highestMetaVersion: number;
      storeMetaKeys: Map<number, Uint8Array>;
      activeChainId: string | null;
      activeChainMetaVer: number;
      prevChains: Map<string, number>; // chainIdHex -> retiredAtMs (max 3, 7d TTL)
      evictedOrExpiredChains: Set<string>;
    }

    interface GroupKeyModel {
      currentMetaVersion: number;
      metaKeys: Map<number, Uint8Array>;
      senders: [SenderModel, SenderModel];
      nowMs: number;
    }

    interface SenderReal {
      peerId: string;
      role: "admin" | "member";
      isAdmin: boolean;
      mgr: E2EEManager;
      mock: ReturnType<typeof createMockClients>;
      key: TestServerKeyPair;
      identity: OwnerIdentity;
      chains: Map<string, ChainRecord>;
    }

    interface GroupKeyReal {
      mgr: E2EEManager;
      mgrMock: ReturnType<typeof createMockClients>;
      mgrCache: ReturnType<typeof createMemoryKeyCache>;
      mgrKey: TestServerKeyPair;
      senders: [SenderReal, SenderReal];
      clock: ReturnType<typeof makeCountingClock>;
      rng: ReturnType<typeof makeSeededRng>;
      generatedMetaKeys: Map<number, Uint8Array>;
      msgSeq: number;
      distSeq: number;
      eventSeq: number;
    }

    const stats = {
      storedNewMetaKey: 0,
      storedIdempotentMetaKey: 0,
      rejectedMetaKeyOverwrite: 0,
      adminMetaRotation: 0,
      rejectedNonAdminMetaRotation: 0,
      installedValidChain: 0,
      acceptedLaggingSenderDistribution: 0,
      nonAdminSkippedGroupMetaBump: 0,
      evictedBy3ChainCap: 0,
      verifiedExactRetainedPrevChainSet: 0,
      rejectedStaleDistribution: 0,
      staleDistSavedMetaKeyBeforeReject: 0,
      decryptedActiveChain: 0,
      decryptedRetainedPrevChain: 0,
      decryptedRetainedChainAfterMetaBump: 0,
      rejectedEvictedOrExpiredChain: 0,
      decryptedAtExact7dBoundary: 0,
      rejectedAtExact7dPlus1ms: 0,
    };

    function pruneSenderPrevChains(sm: SenderModel, nowMs: number): void {
      for (const [cid, retiredAt] of sm.prevChains) {
        if (nowMs - retiredAt > SENDER_KEY_MAX_AGE_MS) {
          sm.prevChains.delete(cid);
          sm.evictedOrExpiredChains.add(cid);
        }
      }
    }

    async function assertGroupInvariants(
      m: GroupKeyModel,
      r: GroupKeyReal,
      prevMetaVersion: number,
    ): Promise<void> {
      expect(m.nowMs).toBe(r.clock.now());
      for (const sm of m.senders) {
        pruneSenderPrevChains(sm, m.nowMs);
      }

      // 1. Group currentMetaVersion is monotonically non-decreasing.
      expect(m.currentMetaVersion).toBeGreaterThanOrEqual(prevMetaVersion);

      // 2. Stored group metaKeys in E2EEManager match model and are never overwritten.
      const storedMgrMeta = await readStoredGroupMeta(
        r.mgrMock,
        r.mgrCache,
        GROUP_ID,
      );
      if (m.metaKeys.size === 0) {
        expect(storedMgrMeta).toBeNull();
      } else {
        expect(storedMgrMeta?.currentVersion).toBe(m.currentMetaVersion);
        for (const [ver, expectedKey] of m.metaKeys) {
          expect(storedMgrMeta?.keys[String(ver)]).toBe(
            base64Encode(expectedKey),
          );
        }
        expect(Object.keys(storedMgrMeta?.keys ?? {}).length).toBe(
          m.metaKeys.size,
        );
      }

      // 3. Each sender's persisted WasmSenderKeyReceiverStore matches its own per-sender model
      //    (independent of group-wide currentMetaVersion).
      for (let i = 0; i < m.senders.length; i++) {
        const sm = m.senders[i] as SenderModel;
        const sr = r.senders[i] as SenderReal;
        const store = await readStoredPeerSenderStore(
          wasm,
          r.mgrMock,
          r.mgrCache,
          GROUP_ID,
          sr.identity.ownerIdentityId,
        );
        if (sm.activeChainId === null) {
          expect(store).toBeNull();
          continue;
        }
        expect(store).not.toBeNull();
        const activeStore = store as InstanceType<
          typeof wasm.WasmSenderKeyReceiverStore
        >;
        try {
          expect(activeStore.highest_meta_key_version).toBe(
            sm.highestMetaVersion,
          );
          expect(sm.prevChains.size).toBeLessThanOrEqual(3);
          expect(activeStore.prev_chain_count(BigInt(m.nowMs))).toBe(
            sm.prevChains.size,
          );
          expect(sm.prevChains.has(sm.activeChainId)).toBe(false);
          const cur = activeStore.current_chain_id;
          expect(cur).toBeDefined();
          expect(hexEncode(cur as Uint8Array)).toBe(sm.activeChainId);

          // Serialization round-trip preserves per-sender store state.
          const roundTripped = wasm.WasmSenderKeyReceiverStore.deserialize(
            activeStore.serialize(),
          );
          try {
            expect(roundTripped.highest_meta_key_version).toBe(
              sm.highestMetaVersion,
            );
            expect(roundTripped.prev_chain_count(BigInt(m.nowMs))).toBe(
              sm.prevChains.size,
            );
          } finally {
            roundTripped.free();
          }
        } finally {
          activeStore.free();
        }
      }
    }

    async function encryptAndDecryptOnChain(
      r: GroupKeyReal,
      senderIdx: 0 | 1,
      chainIdHex: string,
      nowMs: number,
    ): Promise<string> {
      const sr = r.senders[senderIdx];
      const rec = sr.chains.get(chainIdHex);
      if (!rec) {
        throw new Error(`missing sender chain ${chainIdHex}`);
      }
      const store = await readStoredPeerSenderStore(
        wasm,
        r.mgrMock,
        r.mgrCache,
        GROUP_ID,
        sr.identity.ownerIdentityId,
      );
      if (!store) {
        throw new Error(
          `missing receiver store for sender ${sr.peerId} (${sr.identity.ownerIdentityId})`,
        );
      }
      try {
        const msgId = `grp-msg-${++r.msgSeq}`;
        const bodyText = `hello-${msgId}`;
        const ctx = {
          senderIdentityId: sr.identity.ownerIdentityId,
          groupId: GROUP_ID,
          messageId: msgId,
        };
        const enc = await senderKeyEncrypt(
          rec.state,
          ctx,
          sr.identity.ed25519.privateKey,
          { contentType: "text/plain", body: utf8Encode(bodyText) },
          r.rng(12),
        );
        rec.state = enc.state;
        const pt = store.decrypt(
          ctx.senderIdentityId,
          ctx.groupId,
          ctx.messageId,
          sr.identity.ed25519.publicKey,
          enc.envelope.header,
          enc.envelope.nonce,
          enc.envelope.ciphertext,
          BigInt(nowMs),
        );
        try {
          const decoded = utf8Decode(pt.body);
          expect(decoded).toBe(bodyText);
          return decoded;
        } finally {
          pt.free();
        }
      } finally {
        store.free();
      }
    }

    class StoreMetaKeyCmd
      implements fc.AsyncCommand<GroupKeyModel, GroupKeyReal>
    {
      constructor(
        readonly mode: "new" | "idempotent" | "conflict",
        readonly stepDelta: number,
      ) {}
      check(m: Readonly<GroupKeyModel>): boolean {
        if (this.mode === "new") {
          return true;
        }
        return m.metaKeys.size > 0;
      }
      async run(m: GroupKeyModel, r: GroupKeyReal): Promise<void> {
        const prevVer = m.currentMetaVersion;
        if (this.mode === "new") {
          const nextVer = m.currentMetaVersion + this.stepDelta;
          let key = r.generatedMetaKeys.get(nextVer);
          if (!key) {
            key = r.rng(32);
            r.generatedMetaKeys.set(nextVer, key.slice());
          }
          await groupInternals(r.mgr).saveGroupMetaKey(GROUP_ID, {
            version: nextVer,
            key,
          });
          m.metaKeys.set(nextVer, key.slice());
          m.currentMetaVersion = Math.max(m.currentMetaVersion, nextVer);
          stats.storedNewMetaKey += 1;
        } else {
          const entries = [...m.metaKeys.entries()];
          const [ver, existing] = entries[this.stepDelta % entries.length] as [
            number,
            Uint8Array,
          ];
          if (this.mode === "idempotent") {
            await groupInternals(r.mgr).saveGroupMetaKey(GROUP_ID, {
              version: ver,
              key: existing.slice(),
            });
            stats.storedIdempotentMetaKey += 1;
          } else {
            const conflicting = existing.slice();
            conflicting[0] = (conflicting[0] ?? 0) ^ 0xff;
            await expect(
              groupInternals(r.mgr).saveGroupMetaKey(GROUP_ID, {
                version: ver,
                key: conflicting,
              }),
            ).rejects.toThrow(/conflict/i);
            stats.rejectedMetaKeyOverwrite += 1;
          }
        }
        await assertGroupInvariants(m, r, prevVer);
      }
      toString(): string {
        return `StoreMetaKey(${this.mode}, ${this.stepDelta})`;
      }
    }

    class RemoverAdminMetaRotationCmd
      implements fc.AsyncCommand<GroupKeyModel, GroupKeyReal>
    {
      constructor(readonly actorIsAdminRemover: boolean) {}
      check(m: Readonly<GroupKeyModel>): boolean {
        return m.currentMetaVersion >= 1;
      }
      async run(m: GroupKeyModel, r: GroupKeyReal): Promise<void> {
        const prevVer = m.currentMetaVersion;
        const evId = `mem-ev-${++r.eventSeq}`;
        const actorPeer = this.actorIsAdminRemover
          ? "self-owner"
          : "carol-member";

        const handled = await r.mgr.handleMembershipChangeMessage(
          create(MessageSchema, {
            id: evId,
            conversationId: GROUP_ID,
            isSystem: true,
            systemEvent: create(SystemEventSchema, {
              type: "MEMBER_REMOVED",
              actorPeerId: actorPeer,
              actorIsSelf: this.actorIsAdminRemover,
              targetPeerId: "departed-peer",
              targetIsSelf: false,
            }),
          }),
        );
        expect(handled).toBe(true);

        const afterMgrMeta = await readStoredGroupMeta(
          r.mgrMock,
          r.mgrCache,
          GROUP_ID,
        );
        if (this.actorIsAdminRemover) {
          const expectedNext = prevVer + 1;
          expect(afterMgrMeta?.currentVersion).toBe(expectedNext);
          const nextKeyB64 = afterMgrMeta?.keys[String(expectedNext)];
          expect(nextKeyB64).toBeDefined();
          const nextKey = base64Decode(nextKeyB64 as string);
          m.metaKeys.set(expectedNext, nextKey);
          r.generatedMetaKeys.set(expectedNext, nextKey.slice());
          m.currentMetaVersion = expectedNext;
          stats.adminMetaRotation += 1;
        } else {
          // Non-admin / non-remover must NOT advance currentMetaVersion.
          expect(afterMgrMeta?.currentVersion).toBe(prevVer);
          stats.rejectedNonAdminMetaRotation += 1;
        }
        await assertGroupInvariants(m, r, prevVer);
      }
      toString(): string {
        return `RemoverAdminMetaRotation(admin=${this.actorIsAdminRemover})`;
      }
    }

    class ReceiveSenderKeyChainCmd
      implements fc.AsyncCommand<GroupKeyModel, GroupKeyReal>
    {
      constructor(
        readonly senderIdx: 0 | 1,
        readonly mode: "valid" | "lagging" | "stale",
        readonly bumpDelta: number,
      ) {}
      check(m: Readonly<GroupKeyModel>): boolean {
        const sm = m.senders[this.senderIdx];
        if (this.mode === "stale") {
          return sm.highestMetaVersion > 1;
        }
        if (this.mode === "lagging") {
          return m.currentMetaVersion > Math.max(1, sm.highestMetaVersion);
        }
        return true;
      }
      async run(m: GroupKeyModel, r: GroupKeyReal): Promise<void> {
        const prevVer = m.currentMetaVersion;
        const sm = m.senders[this.senderIdx];
        const sr = r.senders[this.senderIdx];

        let metaVer: number;
        if (this.mode === "stale") {
          // Prefer a version strictly below sm.highestMetaVersion that is not yet in
          // group-meta so we also exercise E2EEManager saving the metadata key BEFORE
          // the per-sender store rejects the stale distribution.
          let missingStaleVer: number | null = null;
          for (let v = sm.highestMetaVersion - 1; v >= 1; v--) {
            if (!m.metaKeys.has(v)) {
              missingStaleVer = v;
              break;
            }
          }
          metaVer = missingStaleVer ?? sm.highestMetaVersion - 1;
        } else if (this.mode === "lagging") {
          // Sender's store lags behind the group's currentMetaVersion: send a version
          // >= sm.highestMetaVersion and strictly < m.currentMetaVersion.
          metaVer =
            sm.highestMetaVersion === 0
              ? 1
              : Math.min(sm.highestMetaVersion + 1, m.currentMetaVersion - 1);
        } else {
          const base = Math.max(1, sm.highestMetaVersion, m.currentMetaVersion);
          metaVer =
            sm.highestMetaVersion === 0 && m.currentMetaVersion === 0
              ? 1
              : base + this.bumpDelta;
        }

        const hadMetaKeyBefore = m.metaKeys.has(metaVer);
        let metaKey =
          m.metaKeys.get(metaVer) ?? r.generatedMetaKeys.get(metaVer);
        if (!metaKey) {
          metaKey = r.rng(32);
          r.generatedMetaKeys.set(metaVer, metaKey.slice());
        }
        const sk = createSenderKeyState(r.rng, r.clock.now);
        const cidHex = hexEncode(sk.chainId);
        const distId = `sm-dist-${++r.distSeq}`;

        const distBody = encodeSenderKeyDistributionBody({
          chainId: sk.chainId,
          chainKey: sk.chainKey,
          iteration: sk.iteration,
          metaKeyVersion: metaVer,
          metaKey,
        });
        const payload = await groupInternals(sr.mgr).encryptPairwisePayload(
          RECEIVER_PEER_ID,
          r.mgrKey.keyId,
          CIPHER_SUITE_SK_DIST,
          GROUP_ID,
          distId,
          { contentType: CONTENT_TYPE_SK_DIST, body: distBody },
        );

        const accepted = await r.mgr.handleIncomingSenderKeyDistribution(
          create(PendingSenderKeyDistributionSchema, {
            distributionId: distId,
            groupId: GROUP_ID,
            senderPeerId: sr.peerId,
            senderKeyId: sr.key.keyId,
            payload,
          }),
        );

        // Manager saves group metadata key first when allowed (first key, version <= current,
        // or sender is owner/admin), even if the per-sender store subsequently rejects as stale.
        const allowMetaKeySave =
          m.metaKeys.size === 0 ||
          metaVer <= m.currentMetaVersion ||
          sr.isAdmin;
        if (allowMetaKeySave && !hadMetaKeyBefore) {
          m.metaKeys.set(metaVer, metaKey.slice());
          m.currentMetaVersion = Math.max(m.currentMetaVersion, metaVer);
        } else if (!allowMetaKeySave) {
          stats.nonAdminSkippedGroupMetaBump += 1;
        }

        const existingStoreKey = sm.storeMetaKeys.get(metaVer);
        const storeMetaConflict =
          existingStoreKey !== undefined &&
          !equalBytes(existingStoreKey, metaKey);

        if (metaVer < sm.highestMetaVersion || storeMetaConflict) {
          expect(accepted).toBe(false);
          if (metaVer < sm.highestMetaVersion) {
            stats.rejectedStaleDistribution += 1;
            if (allowMetaKeySave && !hadMetaKeyBefore) {
              stats.staleDistSavedMetaKeyBeforeReject += 1;
            }
          }
          await assertGroupInvariants(m, r, prevVer);
          return;
        }

        expect(accepted).toBe(true);
        pruneSenderPrevChains(sm, m.nowMs);
        const evictedNow: string[] = [];
        if (sm.activeChainId !== null) {
          sm.prevChains.set(sm.activeChainId, m.nowMs);
          while (sm.prevChains.size > 3) {
            const oldestKey = sm.prevChains.keys().next().value as string;
            sm.prevChains.delete(oldestKey);
            sm.evictedOrExpiredChains.add(oldestKey);
            evictedNow.push(oldestKey);
            stats.evictedBy3ChainCap += 1;
          }
        }
        sm.activeChainId = cidHex;
        sm.activeChainMetaVer = metaVer;
        sm.highestMetaVersion = Math.max(sm.highestMetaVersion, metaVer);
        sm.storeMetaKeys.set(metaVer, metaKey.slice());
        sr.chains.set(cidHex, { state: sk, metaKeyVersion: metaVer });
        stats.installedValidChain += 1;
        if (metaVer < m.currentMetaVersion) {
          stats.acceptedLaggingSenderDistribution += 1;
        }
        await assertGroupInvariants(m, r, prevVer);
        if (evictedNow.length > 0) {
          // Verify the exact set of retained previous chains decrypts and each evicted
          // victim is rejected, catching wrong-victim eviction bugs that prev_chain_count misses.
          for (const retainedCid of sm.prevChains.keys()) {
            await encryptAndDecryptOnChain(
              r,
              this.senderIdx,
              retainedCid,
              m.nowMs,
            );
          }
          for (const evictedCid of evictedNow) {
            await expect(
              encryptAndDecryptOnChain(r, this.senderIdx, evictedCid, m.nowMs),
            ).rejects.toThrow(/SenderKeyMismatch/);
          }
          stats.verifiedExactRetainedPrevChainSet += 1;
        }
      }
      toString(): string {
        return `ReceiveSenderKeyChain(s=${this.senderIdx}, ${this.mode}, +${this.bumpDelta})`;
      }
    }

    class DecryptWithChainCmd
      implements fc.AsyncCommand<GroupKeyModel, GroupKeyReal>
    {
      constructor(
        readonly senderIdx: 0 | 1,
        readonly target: "active" | "retained-prev" | "evicted-or-expired",
        readonly pick: number,
      ) {}
      check(m: Readonly<GroupKeyModel>): boolean {
        const sm = m.senders[this.senderIdx];
        if (this.target === "active") {
          return sm.activeChainId !== null;
        }
        if (this.target === "retained-prev") {
          return sm.prevChains.size > 0;
        }
        return sm.evictedOrExpiredChains.size > 0;
      }
      async run(m: GroupKeyModel, r: GroupKeyReal): Promise<void> {
        const prevVer = m.currentMetaVersion;
        const sm = m.senders[this.senderIdx];
        const sr = r.senders[this.senderIdx];
        if (this.target === "active") {
          await encryptAndDecryptOnChain(
            r,
            this.senderIdx,
            sm.activeChainId as string,
            m.nowMs,
          );
          stats.decryptedActiveChain += 1;
        } else if (this.target === "retained-prev") {
          const entries = [...sm.prevChains.entries()];
          // Prefer a retained chain from an older metaKeyVersion when present
          // so we explicitly exercise decrypt without any invented metaVer check.
          const olderEntry = entries.find(([cid]) => {
            const rec = sr.chains.get(cid);
            return (
              rec !== undefined && rec.metaKeyVersion < sm.highestMetaVersion
            );
          });
          const [cid] =
            olderEntry ??
            (entries[this.pick % entries.length] as [string, number]);
          await encryptAndDecryptOnChain(r, this.senderIdx, cid, m.nowMs);
          stats.decryptedRetainedPrevChain += 1;
          const rec = sr.chains.get(cid);
          if (rec && rec.metaKeyVersion < sm.highestMetaVersion) {
            stats.decryptedRetainedChainAfterMetaBump += 1;
          }
        } else {
          const list = [...sm.evictedOrExpiredChains];
          const cid = list[this.pick % list.length] as string;
          await expect(
            encryptAndDecryptOnChain(r, this.senderIdx, cid, m.nowMs),
          ).rejects.toThrow(/SenderKeyMismatch/);
          stats.rejectedEvictedOrExpiredChain += 1;
        }
        await assertGroupInvariants(m, r, prevVer);
      }
      toString(): string {
        return `DecryptWithChain(s=${this.senderIdx}, ${this.target}, ${this.pick})`;
      }
    }

    class AdvanceGroupClockCmd
      implements fc.AsyncCommand<GroupKeyModel, GroupKeyReal>
    {
      constructor(
        readonly exactBoundary: boolean,
        readonly senderIdx: 0 | 1,
        readonly deltaMs: number,
      ) {}
      check(): boolean {
        return true;
      }
      async run(m: GroupKeyModel, r: GroupKeyReal): Promise<void> {
        const prevVer = m.currentMetaVersion;
        const sm = m.senders[this.senderIdx];
        if (this.exactBoundary && sm.prevChains.size > 0) {
          const candidate = [...sm.prevChains.entries()].find(
            ([, retiredAt]) => retiredAt + SENDER_KEY_MAX_AGE_MS >= m.nowMs,
          );
          if (candidate) {
            const [cid, retiredAt] = candidate;
            const toBoundary = retiredAt + SENDER_KEY_MAX_AGE_MS - m.nowMs;
            if (toBoundary > 0) {
              r.clock.advance(toBoundary);
              m.nowMs = r.clock.now();
            }
            // Exact 7d TTL boundary (age === 7d): MUST still decrypt!
            await encryptAndDecryptOnChain(r, this.senderIdx, cid, m.nowMs);
            stats.decryptedAtExact7dBoundary += 1;
            await assertGroupInvariants(m, r, prevVer);

            // 7d + 1ms: MUST reject and prune!
            r.clock.advance(1);
            m.nowMs = r.clock.now();
            await expect(
              encryptAndDecryptOnChain(r, this.senderIdx, cid, m.nowMs),
            ).rejects.toThrow(/SenderKeyMismatch/);
            for (const s of m.senders) {
              pruneSenderPrevChains(s, m.nowMs);
            }
            stats.rejectedAtExact7dPlus1ms += 1;
            await assertGroupInvariants(m, r, prevVer);
            return;
          }
        }

        r.clock.advance(this.deltaMs);
        m.nowMs = r.clock.now();
        for (const s of m.senders) {
          pruneSenderPrevChains(s, m.nowMs);
        }
        await assertGroupInvariants(m, r, prevVer);
      }
      toString(): string {
        return this.exactBoundary
          ? `AdvanceGroupClock(s=${this.senderIdx}, exact-7d-boundary)`
          : `AdvanceGroupClock(+${this.deltaMs}ms)`;
      }
    }

    const senderIdxArb = fc.constantFrom<0 | 1>(0, 1);
    const groupCommands = fc.commands(
      [
        fc
          .integer({ min: 1, max: 2 })
          .map((d) => new StoreMetaKeyCmd("new", d)),
        fc
          .integer({ min: 0, max: 5 })
          .map((d) => new StoreMetaKeyCmd("idempotent", d)),
        fc
          .integer({ min: 0, max: 5 })
          .map((d) => new StoreMetaKeyCmd("conflict", d)),
        fc.constant(new RemoverAdminMetaRotationCmd(true)),
        fc.constant(new RemoverAdminMetaRotationCmd(false)),
        fc
          .tuple(senderIdxArb, fc.integer({ min: 0, max: 2 }))
          .map(([s, d]) => new ReceiveSenderKeyChainCmd(s, "valid", d)),
        fc
          .tuple(senderIdxArb, fc.integer({ min: 0, max: 1 }))
          .map(([s, d]) => new ReceiveSenderKeyChainCmd(s, "valid", d)),
        fc
          .tuple(senderIdxArb, fc.integer({ min: 0, max: 1 }))
          .map(([s, d]) => new ReceiveSenderKeyChainCmd(s, "valid", d)),
        senderIdxArb.map((s) => new ReceiveSenderKeyChainCmd(s, "lagging", 0)),
        senderIdxArb.map((s) => new ReceiveSenderKeyChainCmd(s, "stale", 0)),
        senderIdxArb.map((s) => new DecryptWithChainCmd(s, "active", 0)),
        fc
          .tuple(senderIdxArb, fc.integer({ min: 0, max: 5 }))
          .map(([s, p]) => new DecryptWithChainCmd(s, "retained-prev", p)),
        fc
          .tuple(senderIdxArb, fc.integer({ min: 0, max: 5 }))
          .map(([s, p]) => new DecryptWithChainCmd(s, "evicted-or-expired", p)),
        senderIdxArb.map((s) => new AdvanceGroupClockCmd(true, s, 0)),
        fc
          .integer({ min: 1_000, max: 12 * 60 * 60 * 1000 })
          .map((d) => new AdvanceGroupClockCmd(false, 0, d)),
      ],
      { size: "medium", maxCommands: 60 },
    );

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 100_000 }),
        groupCommands,
        async (runSeed, cmds) => {
          const clock = makeCountingClock(START_TIME_MS);
          const rng = makeSeededRng(8000 + runSeed);
          const mgrMock = createMockClients({ serverKeySeed: 7000 + runSeed });
          const mgrKey = await mgrMock.getServerKey();
          const mgrCache = createMemoryKeyCache();
          const mgr = new E2EEManager({
            client: mgrMock.client as unknown as ClientApiClient,
            keyCache: mgrCache,
            rng: makeSeededRng(9000 + runSeed),
            clock: clock.now,
            localSigningKeyId: mgrKey.keyId,
          });
          await mgr.initializeNewVault();

          const makeSender = async (
            peerId: string,
            role: "admin" | "member",
            seedOffset: number,
          ): Promise<SenderReal> => {
            const mock = createMockClients({
              serverKeySeed: seedOffset + runSeed,
            });
            const key = await mock.getServerKey();
            const cache = createMemoryKeyCache();
            const senderMgr = new E2EEManager({
              client: mock.client as unknown as ClientApiClient,
              keyCache: cache,
              rng: makeSeededRng(seedOffset + 500 + runSeed),
              clock: clock.now,
              localSigningKeyId: key.keyId,
            });
            await senderMgr.initializeNewVault();
            await wireSenderToReceiverBundle(mock, mgrMock, RECEIVER_PEER_ID);
            const mk = (await cache.load()) as Uint8Array;
            const identity = await deriveOwnerIdentity(mk);
            return {
              peerId,
              role,
              isAdmin: role === "admin",
              mgr: senderMgr,
              mock,
              key,
              identity,
              chains: new Map(),
            };
          };

          const senderA = await makeSender("alice-admin", "admin", 11000);
          const senderB = await makeSender("carol-member", "member", 13000);

          const senderBundleByPeerId = new Map<
            string,
            ReturnType<
              typeof create<typeof FetchPeerPreKeyBundleResponseSchema>
            >
          >();
          for (const sender of [senderA, senderB]) {
            const upload =
              sender.mock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
            const vault = await sender.mock.client.getKeyVault();
            const binding = vault.identityBinding;
            if (!binding) {
              throw new Error(`missing identityBinding for ${sender.peerId}`);
            }
            senderBundleByPeerId.set(
              sender.peerId,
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
          }
          mgrMock.client.fetchPeerPreKeyBundle.mockImplementation(
            async (req) => {
              const resp = senderBundleByPeerId.get(req?.peerId ?? "");
              if (!resp) {
                return create(FetchPeerPreKeyBundleResponseSchema, {});
              }
              return resp;
            },
          );

          mgrMock.client.listContacts.mockResolvedValue(
            create(ListContactsResponseSchema, {
              contacts: [
                create(ContactSchema, {
                  id: senderA.peerId,
                  keyId: senderA.key.keyId,
                  publicKey: senderA.key.publicKey,
                  suiteId: senderA.key.suiteId,
                }),
                create(ContactSchema, {
                  id: senderB.peerId,
                  keyId: senderB.key.keyId,
                  publicKey: senderB.key.publicKey,
                  suiteId: senderB.key.suiteId,
                }),
              ],
            }),
          );
          mgrMock.client.listGroupMembers.mockResolvedValue(
            create(ListGroupMembersResponseSchema, {
              members: [
                {
                  peerId: "",
                  keyId: mgrKey.keyId,
                  isSelf: true,
                  role: "owner",
                },
                {
                  peerId: senderA.peerId,
                  keyId: senderA.key.keyId,
                  isSelf: false,
                  role: senderA.role,
                },
                {
                  peerId: senderB.peerId,
                  keyId: senderB.key.keyId,
                  isSelf: false,
                  role: senderB.role,
                },
              ],
            }),
          );

          const emptySenderModel = (): SenderModel => ({
            highestMetaVersion: 0,
            storeMetaKeys: new Map(),
            activeChainId: null,
            activeChainMetaVer: 0,
            prevChains: new Map(),
            evictedOrExpiredChains: new Set(),
          });

          const model: GroupKeyModel = {
            currentMetaVersion: 0,
            metaKeys: new Map(),
            senders: [emptySenderModel(), emptySenderModel()],
            nowMs: clock.now(),
          };
          const real: GroupKeyReal = {
            mgr,
            mgrMock,
            mgrCache,
            mgrKey,
            senders: [senderA, senderB],
            clock,
            rng,
            generatedMetaKeys: new Map(),
            msgSeq: 0,
            distSeq: 0,
            eventSeq: 0,
          };
          await fc.asyncModelRun(() => ({ model, real }), cmds);
        },
      ),
      { seed: FC_SEED, numRuns: 20 },
    );

    // Non-vacuity assertions: prove every critical transition executed.
    expect(stats.storedNewMetaKey).toBeGreaterThan(0);
    expect(stats.storedIdempotentMetaKey).toBeGreaterThan(0);
    expect(stats.rejectedMetaKeyOverwrite).toBeGreaterThan(0);
    expect(stats.adminMetaRotation).toBeGreaterThan(0);
    expect(stats.rejectedNonAdminMetaRotation).toBeGreaterThan(0);
    expect(stats.installedValidChain).toBeGreaterThan(0);
    expect(stats.acceptedLaggingSenderDistribution).toBeGreaterThan(0);
    expect(stats.nonAdminSkippedGroupMetaBump).toBeGreaterThan(0);
    expect(stats.evictedBy3ChainCap).toBeGreaterThan(0);
    expect(stats.verifiedExactRetainedPrevChainSet).toBeGreaterThan(0);
    expect(stats.rejectedStaleDistribution).toBeGreaterThan(0);
    expect(stats.staleDistSavedMetaKeyBeforeReject).toBeGreaterThan(0);
    expect(stats.decryptedActiveChain).toBeGreaterThan(0);
    expect(stats.decryptedRetainedPrevChain).toBeGreaterThan(0);
    expect(stats.decryptedRetainedChainAfterMetaBump).toBeGreaterThan(0);
    expect(stats.rejectedEvictedOrExpiredChain).toBeGreaterThan(0);
    expect(stats.decryptedAtExact7dBoundary).toBeGreaterThan(0);
    expect(stats.rejectedAtExact7dPlus1ms).toBeGreaterThan(0);
  });
});
