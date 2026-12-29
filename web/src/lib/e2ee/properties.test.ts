// @vitest-environment node
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { MAX_SKIP, utf8Decode, utf8Encode } from "./bytes";
import { deriveOwnerIdentity, getOwnerIdentityPublicKeys } from "./keys";
import { padInnerPlaintext, unpadInnerPlaintext } from "./padding";
import { generateX25519KeyPair } from "./primitives";
import {
  initInitiatorSession,
  initResponderSession,
  inspectRatchetState,
  RATCHET_FLAG_STEADY,
  ratchetDecrypt,
  ratchetEncrypt,
  serializeRatchetHeader,
  serializeRatchetState,
} from "./ratchet";
import {
  createReceiverSenderKeyState,
  createSenderKeyState,
  decryptGroupName,
  encryptGroupName,
  generateGroupMetaKey,
  inspectSenderKeySkippedCount,
  rotateGroupMetaKey,
  senderKeyDecrypt,
  senderKeyEncrypt,
} from "./sender-keys";
import {
  makeCountingClock,
  makeSeededRng,
  makeTestServerKeyPair,
} from "./test-helpers";
import {
  decryptContactNickname,
  decryptRatchetState,
  decryptVaultMessage,
  encryptContactNickname,
  encryptRatchetState,
  encryptVaultMessage,
} from "./vault";

const FC_SEED = 0x5749434b;

async function makeInitExt(rng: ReturnType<typeof makeSeededRng>) {
  const sk = await makeTestServerKeyPair(rng);
  const id = await deriveOwnerIdentity(rng(32));
  const idPub = getOwnerIdentityPublicKeys(id);
  const bind = await sk.signBinding(idPub);
  const ek = await generateX25519KeyPair(rng);
  return {
    identity: id,
    initExt: {
      onetimePreKeyId: 0,
      ephemeralX25519Pub: ek.publicKey,
      kemCiphertext: rng(1088),
      aliceIdentityPublic: idPub,
      ownerE2eeBindingProto: bind.bindingProto,
    },
  };
}

describe("fast-check property fuzz tests", () => {
  it("256-byte bucket padding round-trips minimally and rejects invalid padding", () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 60 }),
        fc.uint8Array({ maxLength: 1024 }),
        (contentType, body) => {
          const padded = padInnerPlaintext({ contentType, body });
          expect(padded.byteLength).toBeGreaterThan(0);
          expect(padded.byteLength % 256).toBe(0);

          const decoded = unpadInnerPlaintext(padded);
          expect(decoded.contentType).toBe(contentType);
          expect(decoded.body).toEqual(body);

          const nonMinimal = new Uint8Array(padded.byteLength + 256);
          nonMinimal.set(padded, 0);
          expect(() => unpadInnerPlaintext(nonMinimal)).toThrow();

          const innerLen = new DataView(
            padded.buffer,
            padded.byteOffset,
            4,
          ).getUint32(0, false);
          if (4 + innerLen < padded.byteLength) {
            const badPad = padded.slice();
            badPad[padded.byteLength - 1] = 1;
            expect(() => unpadInnerPlaintext(badPad)).toThrow();
          }

          expect(() =>
            unpadInnerPlaintext(padded.subarray(0, padded.byteLength - 1)),
          ).toThrow();
          expect(() => unpadInnerPlaintext(new Uint8Array(0))).toThrow();
        },
      ),
      { seed: FC_SEED, numRuns: 100 },
    );
  });

  it("post-eviction confidentiality: removed member cannot decrypt post-rotation messages or renamed group", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 1_000_000 }),
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 1, maxLength: 64 }),
        fc.string({ minLength: 1, maxLength: 40 }),
        async (seed, preMsg, postMsg, nextName) => {
          const rng = makeSeededRng(seed);
          const clock = makeCountingClock();
          const aliceId = await deriveOwnerIdentity(rng(32));

          const initialSender = createSenderKeyState(rng, clock.now);
          const evictedState = createReceiverSenderKeyState(
            initialSender.chainId,
            initialSender.chainKey,
            initialSender.iteration,
            clock.now,
          );
          const initialMeta = generateGroupMetaKey(1, rng);

          const pre = await senderKeyEncrypt(
            initialSender,
            {
              senderIdentityId: aliceId.ownerIdentityId,
              groupId: "g1",
              messageId: "pre",
            },
            aliceId.ed25519.privateKey,
            { contentType: "text/plain", body: utf8Encode(preMsg) },
          );
          const preDec = await senderKeyDecrypt(
            evictedState,
            {
              senderIdentityId: aliceId.ownerIdentityId,
              groupId: "g1",
              messageId: "pre",
            },
            aliceId.ed25519.publicKey,
            pre.envelope,
          );
          expect(utf8Decode(preDec.plaintext.body)).toBe(preMsg);

          const rotatedSender = createSenderKeyState(rng, clock.now);
          const rotatedMeta = rotateGroupMetaKey(initialMeta, rng);

          const post = await senderKeyEncrypt(
            rotatedSender,
            {
              senderIdentityId: aliceId.ownerIdentityId,
              groupId: "g1",
              messageId: "post",
            },
            aliceId.ed25519.privateKey,
            { contentType: "text/plain", body: utf8Encode(postMsg) },
          );
          await expect(
            senderKeyDecrypt(
              preDec.state,
              {
                senderIdentityId: aliceId.ownerIdentityId,
                groupId: "g1",
                messageId: "post",
              },
              aliceId.ed25519.publicKey,
              post.envelope,
            ),
          ).rejects.toThrow();

          const renamedBlob = await encryptGroupName(
            rotatedMeta,
            "g1",
            nextName,
          );
          const evictedMetaKeys = new Map<number, Uint8Array>([
            [initialMeta.version, initialMeta.key],
          ]);
          await expect(
            decryptGroupName(evictedMetaKeys, "g1", renamedBlob),
          ).rejects.toThrow();
        },
      ),
      { seed: FC_SEED, numRuns: 20 },
    );
  });

  it("rejects ciphertext, nonce, and AAD tampering across Double Ratchet and Vault", async () => {
    const sharedRng = makeSeededRng(42);
    const { initExt } = await makeInitExt(sharedRng);

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 1_000_000 }),
        fc.uint8Array({ minLength: 1, maxLength: 64 }),
        fc.integer({ min: 0, max: 255 }),
        async (seed, body, flipIndexRaw) => {
          const rng = makeSeededRng(seed);
          const mk = rng(32);
          const spk = await generateX25519KeyPair(rng);
          const sk = rng(32);

          const a0 = await initInitiatorSession(sk, spk.publicKey, { initExt });
          const b0 = await initResponderSession(sk, spk);
          const drCtx = {
            senderIdentityId: "a",
            recipientIdentityId: "b",
            conversationId: "c1",
            messageId: "m1",
          };
          const enc = await ratchetEncrypt(a0, drCtx, {
            contentType: "text/plain",
            body,
          });
          const bSnap = JSON.stringify(serializeRatchetState(b0));

          const badCt = enc.envelope.ciphertext.slice();
          const idx = flipIndexRaw % badCt.byteLength;
          badCt[idx] = (badCt[idx] ?? 0) ^ 0xff;
          await expect(
            ratchetDecrypt(b0, drCtx, { ...enc.envelope, ciphertext: badCt }),
          ).rejects.toThrow();
          expect(JSON.stringify(serializeRatchetState(b0))).toBe(bSnap);

          await expect(
            ratchetDecrypt(b0, { ...drCtx, messageId: "m2" }, enc.envelope),
          ).rejects.toThrow();
          expect(JSON.stringify(serializeRatchetState(b0))).toBe(bSnap);

          const vault = await encryptVaultMessage(
            mk,
            "c1",
            "m1",
            { contentType: "text/plain", body },
            rng,
          );
          const badVaultCt = vault.ciphertext.slice();
          badVaultCt[flipIndexRaw % badVaultCt.byteLength] =
            (badVaultCt[flipIndexRaw % badVaultCt.byteLength] ?? 0) ^ 1;
          await expect(
            decryptVaultMessage(mk, "c1", "m1", {
              nonce: vault.nonce,
              ciphertext: badVaultCt,
            }),
          ).rejects.toThrow();

          const rs = await encryptRatchetState(mk, "s1", 1n, body, rng);
          await expect(decryptRatchetState(mk, "s1", 2n, rs)).rejects.toThrow();
          const nick = await encryptContactNickname(mk, "p1", "Alice", rng);
          await expect(
            decryptContactNickname(mk, "p2", nick),
          ).rejects.toThrow();
        },
      ),
      { seed: FC_SEED, numRuns: 20 },
    );
  });

  it("deletes Sender Key message keys immediately and rejects replays under random permutations", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 1_000_000 }),
        fc.integer({ min: 2, max: 8 }),
        async (seed, count) => {
          const rng = makeSeededRng(seed);
          const aliceId = await deriveOwnerIdentity(rng(32));
          const senderStart = createSenderKeyState(rng);
          let sender = senderStart;
          let receiver = createReceiverSenderKeyState(
            senderStart.chainId,
            senderStart.chainKey,
            senderStart.iteration,
          );
          const messages: Array<{
            ctx: {
              senderIdentityId: string;
              groupId: string;
              messageId: string;
            };
            envelope: Awaited<ReturnType<typeof senderKeyEncrypt>>["envelope"];
            text: string;
          }> = [];
          for (let i = 0; i < count; i++) {
            const ctx = {
              senderIdentityId: aliceId.ownerIdentityId,
              groupId: "g1",
              messageId: `m-${i}`,
            };
            const enc = await senderKeyEncrypt(
              sender,
              ctx,
              aliceId.ed25519.privateKey,
              { contentType: "text/plain", body: utf8Encode(`msg-${i}`) },
            );
            sender = enc.state;
            messages.push({ ctx, envelope: enc.envelope, text: `msg-${i}` });
          }

          for (let i = messages.length - 1; i > 0; i--) {
            const j = (rng(1)[0] ?? 0) % (i + 1);
            const tmp = messages[i];
            messages[i] = messages[j] as (typeof messages)[number];
            messages[j] = tmp as (typeof messages)[number];
          }

          for (const msg of messages) {
            const dec = await senderKeyDecrypt(
              receiver,
              msg.ctx,
              aliceId.ed25519.publicKey,
              msg.envelope,
            );
            receiver = dec.state;
            expect(utf8Decode(dec.plaintext.body)).toBe(msg.text);
            await expect(
              senderKeyDecrypt(
                receiver,
                msg.ctx,
                aliceId.ed25519.publicKey,
                msg.envelope,
              ),
            ).rejects.toThrow();
          }
          expect(await inspectSenderKeySkippedCount(receiver)).toBe(0);
        },
      ),
      { seed: FC_SEED, numRuns: 20 },
    );
  });

  it("enforces Double Ratchet MAX_SKIP bounds on n and pn without mutating state", async () => {
    const sharedRng = makeSeededRng(99);
    const { initExt } = await makeInitExt(sharedRng);

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 1_000_000 }),
        fc.integer({ min: MAX_SKIP + 1, max: MAX_SKIP + 50 }),
        async (seed, jump) => {
          const rng = makeSeededRng(seed);
          const spk = await generateX25519KeyPair(rng);
          const dhs = await generateX25519KeyPair(rng);
          const sk = rng(32);
          const a0 = await initInitiatorSession(sk, spk.publicKey, {
            dhs,
            initExt,
          });
          const b0 = await initResponderSession(sk, spk);
          const drCtx = {
            senderIdentityId: "a",
            recipientIdentityId: "b",
            conversationId: "c1",
            messageId: "m0",
          };
          const first = await ratchetEncrypt(a0, drCtx, {
            contentType: "text/plain",
            body: utf8Encode("first"),
          });
          const b1 = (await ratchetDecrypt(b0, drCtx, first.envelope)).state;
          const bSnap = JSON.stringify(serializeRatchetState(b1));
          const bInfo = await inspectRatchetState(b1);

          const headerN = serializeRatchetHeader({
            flags: RATCHET_FLAG_STEADY,
            dhPub: dhs.publicKey,
            pn: 0,
            n: bInfo.nr + jump,
          });
          await expect(
            ratchetDecrypt(
              b1,
              { ...drCtx, messageId: "jump-n" },
              {
                cipherSuite: "pqxdh-dr-v1",
                header: headerN,
                nonce: new Uint8Array(12),
                ciphertext: new Uint8Array(32),
              },
            ),
          ).rejects.toThrow(/MaxSkipExceeded/);
          expect(JSON.stringify(serializeRatchetState(b1))).toBe(bSnap);

          const nextDh = await generateX25519KeyPair(rng);
          const headerPn = serializeRatchetHeader({
            flags: RATCHET_FLAG_STEADY,
            dhPub: nextDh.publicKey,
            pn: bInfo.nr + jump,
            n: 0,
          });
          await expect(
            ratchetDecrypt(
              b1,
              { ...drCtx, messageId: "jump-pn" },
              {
                cipherSuite: "pqxdh-dr-v1",
                header: headerPn,
                nonce: new Uint8Array(12),
                ciphertext: new Uint8Array(32),
              },
            ),
          ).rejects.toThrow(/MaxSkipExceeded/);
          expect(JSON.stringify(serializeRatchetState(b1))).toBe(bSnap);
        },
      ),
      { seed: FC_SEED, numRuns: 15 },
    );
  });

  it("deletes Double Ratchet message keys immediately and rejects replays under random permutations", async () => {
    const sharedRng = makeSeededRng(123);
    const { initExt } = await makeInitExt(sharedRng);

    await fc.assert(
      fc.asyncProperty(
        fc.integer({ min: 1, max: 1_000_000 }),
        fc.integer({ min: 2, max: 8 }),
        async (seed, count) => {
          const rng = makeSeededRng(seed);
          const spk = await generateX25519KeyPair(rng);
          const sk = rng(32);
          let sender = await initInitiatorSession(sk, spk.publicKey, {
            initExt,
          });
          let receiver = await initResponderSession(sk, spk);

          const messages: Array<{
            ctx: {
              senderIdentityId: string;
              recipientIdentityId: string;
              conversationId: string;
              messageId: string;
            };
            envelope: Awaited<ReturnType<typeof ratchetEncrypt>>["envelope"];
            text: string;
          }> = [];
          for (let i = 0; i < count; i++) {
            const ctx = {
              senderIdentityId: "a",
              recipientIdentityId: "b",
              conversationId: "c1",
              messageId: `dr-${i}`,
            };
            const enc = await ratchetEncrypt(sender, ctx, {
              contentType: "text/plain",
              body: utf8Encode(`dr-${i}`),
            });
            sender = enc.state;
            messages.push({ ctx, envelope: enc.envelope, text: `dr-${i}` });
          }

          for (let i = messages.length - 1; i > 0; i--) {
            const j = (rng(1)[0] ?? 0) % (i + 1);
            const tmp = messages[i] as (typeof messages)[number];
            messages[i] = messages[j] as (typeof messages)[number];
            messages[j] = tmp;
          }

          for (const msg of messages) {
            const dec = await ratchetDecrypt(receiver, msg.ctx, msg.envelope);
            receiver = dec.state;
            expect(utf8Decode(dec.plaintext.body)).toBe(msg.text);
            await expect(
              ratchetDecrypt(receiver, msg.ctx, msg.envelope),
            ).rejects.toThrow();
          }
          expect((await inspectRatchetState(receiver)).skippedCount).toBe(0);
        },
      ),
      { seed: FC_SEED, numRuns: 15 },
    );
  });
});
