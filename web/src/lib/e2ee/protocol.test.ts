// @vitest-environment node
import { describe, expect, it } from "vitest";
import {
  base32DecodeNoPad,
  base32EncodeNoPad,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SK_DIST,
  CONTENT_TYPE_GROUP_META,
  CONTENT_TYPE_SK_DIST,
  MAX_SKIP,
  SENDER_KEY_HEADER_BYTES,
  SENDER_KEY_MAX_AGE_MS,
  SENDER_KEY_MAX_MESSAGES,
  SUITE_MLDSA65_ED25519_V1,
  utf8Decode,
  utf8Encode,
} from "./bytes";
import {
  decodeRecoveryKitBytes,
  decodeRecoveryKitText,
  decodeRecoveryKitUri,
  deriveOwnerIdentity,
  encodeRecoveryKitBytes,
  encodeRecoveryKitText,
  encodeRecoveryKitUri,
  generateMasterKey,
  getOwnerIdentityPublicKeys,
  signOneTimePreKey,
  signSignedPreKey,
  unwrapMasterKeyWithPrf,
  verifyOneTimePreKey,
  verifyOwnerE2EEBinding,
  verifySignedPreKey,
  wrapMasterKeyWithPrf,
} from "./keys";
import {
  decodePairingV2Uri,
  derivePairingSas,
  encodePairingV2Uri,
  generatePairingEphemeralKeyPair,
  PAIRING_TOKEN_TTL_MS,
  PAIRING_V2_URI_PREFIX,
  sealPairingMasterKey,
  unsealPairingMasterKey,
} from "./pairing";
import { pqxdhInitiate, pqxdhRespond } from "./pqxdh";
import { generateX25519KeyPair, mlkem768KeyGen } from "./primitives";
import {
  deserializeRatchetState,
  initInitiatorSession,
  initResponderSession,
  inspectRatchetState,
  type RatchetCipherSuite,
  ratchetDecrypt,
  ratchetEncrypt,
  serializeRatchetState,
  shouldInitiatorWin,
} from "./ratchet";
import {
  createReceiverSenderKeyState,
  createSenderKeyState,
  decodeGroupMetaKeyBody,
  decodeSenderKeyDistributionBody,
  decryptGroupName,
  deserializeSenderKeyState,
  encodeGroupMetaKeyBody,
  encodeSenderKeyDistributionBody,
  encryptGroupName,
  generateGroupMetaKey,
  rotateGroupMetaKey,
  senderKeyDecrypt,
  senderKeyEncrypt,
  serializeSenderKeyState,
  shouldRotateSenderKey,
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

async function makePeerFixture(seed: number) {
  const rng = makeSeededRng(seed);
  const serverKey = await makeTestServerKeyPair(rng);
  const masterKey = generateMasterKey(rng);
  const identity = await deriveOwnerIdentity(masterKey);
  const idPub = getOwnerIdentityPublicKeys(identity);
  const signedBinding = await serverKey.signBinding(idPub);
  const spkX = await generateX25519KeyPair(rng);
  const spkKemSeed = rng(64);
  const spkKem = mlkem768KeyGen(spkKemSeed);
  const spkSig = await signSignedPreKey(
    identity.ed25519.privateKey,
    spkX.publicKey,
    spkKem.publicKey,
  );
  const opkId = 7;
  const opkX = await generateX25519KeyPair(rng);
  const opkKemSeed = rng(64);
  const opkKem = mlkem768KeyGen(opkKemSeed);
  const opkSig = await signOneTimePreKey(
    identity.ed25519.privateKey,
    opkId,
    opkX.publicKey,
    opkKem.publicKey,
  );
  return {
    rng,
    serverKey,
    masterKey,
    identity,
    idPub,
    binding: signedBinding.binding,
    bindingProto: signedBinding.bindingProto,
    bindingSignature: signedBinding.signature,
    signingKeyId: serverKey.keyId,
    spkX,
    spkKem,
    spkKemSeed,
    spkSig,
    opkId,
    opkX,
    opkKem,
    opkKemSeed,
    opkSig,
  };
}

describe("Recovery Kit & PRF wrapping", () => {
  it("encodes and decodes Recovery Kit text, raw bytes, and QR URI", async () => {
    const rng = makeSeededRng(101);
    const mk = generateMasterKey(rng);

    const bytes = await encodeRecoveryKitBytes(mk);
    expect(bytes.byteLength).toBe(35);
    expect(bytes[0]).toBe(0x01);
    expect(await decodeRecoveryKitBytes(bytes)).toEqual(mk);

    const text = await encodeRecoveryKitText(mk);
    expect(text).toMatch(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){13}$/);
    expect(await decodeRecoveryKitText(text)).toEqual(mk);
    expect(await decodeRecoveryKitText(text.replaceAll("-", ""))).toEqual(mk);
    expect(await decodeRecoveryKitText(text.replaceAll("-", " "))).toEqual(mk);

    const uri = await encodeRecoveryKitUri(mk);
    expect(uri).toMatch(/^wicket-recovery:v1:[A-Z2-7]{56}$/);
    expect(await decodeRecoveryKitUri(uri)).toEqual(mk);

    // Rejects tampered checksum
    const badBytes = bytes.slice();
    badBytes[34] = (badBytes[34] ?? 0) ^ 0x01;
    await expect(decodeRecoveryKitBytes(badBytes)).rejects.toThrow(/checksum/i);

    // Rejects unsupported version
    const badVer = bytes.slice();
    badVer[0] = 0x02;
    await expect(decodeRecoveryKitBytes(badVer)).rejects.toThrow(/version/i);

    // Rejects wrong length, lowercase, bad prefix
    await expect(
      decodeRecoveryKitBytes(bytes.subarray(0, 34)),
    ).rejects.toThrow();
    await expect(decodeRecoveryKitText(text.toLowerCase())).rejects.toThrow();
    await expect(decodeRecoveryKitText(text.slice(0, 20))).rejects.toThrow();
    await expect(decodeRecoveryKitUri(`wrong:${text}`)).rejects.toThrow();
  });

  it("wraps and unwraps Master Key with WebAuthn PRF", async () => {
    const rng = makeSeededRng(102);
    const mk = generateMasterKey(rng);
    const prfOut = rng(32);
    const credId = utf8Encode("credential-abc-123");

    const wrapped = await wrapMasterKeyWithPrf(mk, prfOut, credId, rng);
    expect(wrapped.prfSalt.byteLength).toBe(32);
    expect(wrapped.wrappedMasterKey.byteLength).toBe(12 + 32 + 16);

    const unwrapped = await unwrapMasterKeyWithPrf(wrapped, prfOut, credId);
    expect(unwrapped).toEqual(mk);

    await expect(
      unwrapMasterKeyWithPrf(wrapped, rng(32), credId),
    ).rejects.toThrow();
    await expect(
      unwrapMasterKeyWithPrf(wrapped, prfOut, utf8Encode("wrong-cred")),
    ).rejects.toThrow();
  });

  it("B12: encodes v2 pairing URIs without Master Key bytes, derives SAS, and seals/unseals MK", async () => {
    const rng = makeSeededRng(109);
    const mk = generateMasterKey(rng);
    const kp = await generatePairingEphemeralKeyPair();
    const otherKp = await generatePairingEphemeralKeyPair();
    const sessionId = "pairing-session-123";
    const t0 = 1_700_000_000_000;
    const expiresAtMs = t0 + PAIRING_TOKEN_TTL_MS;

    const uri = await encodePairingV2Uri({
      sessionId,
      ephemeralPub: kp.publicKey,
      expiresAtMs,
    });
    expect(uri.startsWith(PAIRING_V2_URI_PREFIX)).toBe(true);

    const decoded = await decodePairingV2Uri(
      uri,
      t0 + PAIRING_TOKEN_TTL_MS - 1,
    );
    expect(decoded.sessionId).toBe(sessionId);
    expect(decoded.ephemeralPub).toEqual(kp.publicKey);
    expect(decoded.expiresAtMs).toBe(expiresAtMs);

    // Reject expired and tampered URIs.
    await expect(
      decodePairingV2Uri(uri, t0 + PAIRING_TOKEN_TTL_MS + 1),
    ).rejects.toThrow(/expired/i);
    const rawPairingBytes = base32DecodeNoPad(
      uri.slice(PAIRING_V2_URI_PREFIX.length),
    );
    rawPairingBytes[rawPairingBytes.byteLength - 1] =
      (rawPairingBytes[rawPairingBytes.byteLength - 1] ?? 0) ^ 0x01;
    const tamperedUri = `${PAIRING_V2_URI_PREFIX}${base32EncodeNoPad(rawPairingBytes)}`;
    await expect(decodePairingV2Uri(tamperedUri, t0)).rejects.toThrow(
      /checksum/i,
    );

    // SAS matches on both devices for the same (session_id, ephemeral_pub).
    const sasNew = await derivePairingSas(sessionId, kp.publicKey);
    const sasOld = await derivePairingSas(
      decoded.sessionId,
      decoded.ephemeralPub,
    );
    expect(sasNew).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/);
    expect(sasNew).toBe(sasOld);
    expect(await derivePairingSas("other-session", kp.publicKey)).not.toBe(
      sasNew,
    );
    expect(await derivePairingSas(sessionId, otherKp.publicKey)).not.toBe(
      sasNew,
    );

    // Seal & unseal Master Key bound to session_id and receiver ephemeral key.
    const sealed = await sealPairingMasterKey(
      decoded.ephemeralPub,
      decoded.sessionId,
      mk,
    );
    expect(sealed.byteLength).toBe(1 + 32 + 12 + 32 + 16);
    const unsealed = await unsealPairingMasterKey(
      kp.privateKey,
      kp.publicKey,
      sessionId,
      sealed,
    );
    expect(unsealed).toEqual(mk);

    // Reject wrong session_id, wrong receiver key, and tampered payload.
    await expect(
      unsealPairingMasterKey(
        kp.privateKey,
        kp.publicKey,
        "wrong-session",
        sealed,
      ),
    ).rejects.toThrow();
    await expect(
      unsealPairingMasterKey(
        otherKp.privateKey,
        otherKp.publicKey,
        sessionId,
        sealed,
      ),
    ).rejects.toThrow();
    const tamperedSealed = sealed.slice();
    tamperedSealed[tamperedSealed.byteLength - 1] =
      (tamperedSealed[tamperedSealed.byteLength - 1] ?? 0) ^ 0x01;
    await expect(
      unsealPairingMasterKey(
        kp.privateKey,
        kp.publicKey,
        sessionId,
        tamperedSealed,
      ),
    ).rejects.toThrow();
  });
});

describe("Owner identity, bindings & signed prekeys", () => {
  it("derives deterministic identity keys and verifies bindings, SPK, and OPK", async () => {
    const peer = await makePeerFixture(201);
    const id2 = await deriveOwnerIdentity(peer.masterKey);
    expect(peer.identity.ownerIdentityId).toBe(id2.ownerIdentityId);
    expect(
      await verifyOwnerE2EEBinding(
        SUITE_MLDSA65_ED25519_V1,
        peer.serverKey.publicKey,
        peer.signingKeyId,
        peer.bindingSignature,
        peer.idPub,
      ),
    ).toBe(true);
    expect(
      await verifySignedPreKey(
        peer.identity.ed25519.publicKey,
        peer.spkX.publicKey,
        peer.spkKem.publicKey,
        peer.spkSig,
      ),
    ).toBe(true);
    expect(
      await verifyOneTimePreKey(
        peer.identity.ed25519.publicKey,
        peer.opkId,
        peer.opkX.publicKey,
        peer.opkKem.publicKey,
        peer.opkSig,
      ),
    ).toBe(true);

    const badOpkSig = peer.opkSig.slice();
    badOpkSig[0] = (badOpkSig[0] ?? 0) ^ 1;
    expect(
      await verifyOneTimePreKey(
        peer.identity.ed25519.publicKey,
        peer.opkId,
        peer.opkX.publicKey,
        peer.opkKem.publicKey,
        badOpkSig,
      ),
    ).toBe(false);
  });
});

describe("PQXDH & Double Ratchet (WASM)", () => {
  it("establishes matching shared secrets with and without OPK", async () => {
    const alice = await makePeerFixture(301);
    const bob = await makePeerFixture(302);

    // With OPK
    const initWithOpk = await pqxdhInitiate(
      alice.signingKeyId,
      alice.identity,
      {
        suiteId: bob.serverKey.suiteId,
        bobSigningKeyId: bob.signingKeyId,
        bobServerPubKey: bob.serverKey.publicKey,
        bobBindingSigningKeyId: bob.signingKeyId,
        bobBindingSignature: bob.bindingSignature,
        bobIdentityPublic: bob.idPub,
        signedPreKeyX25519Pub: bob.spkX.publicKey,
        signedPreKeyMlkem768Pub: bob.spkKem.publicKey,
        signedPreKeySig: bob.spkSig,
        onetimePreKeyId: bob.opkId,
        onetimePreKeyX25519Pub: bob.opkX.publicKey,
        onetimePreKeyMlkem768Pub: bob.opkKem.publicKey,
        onetimePreKeySig: bob.opkSig,
      },
    );
    const respWithOpk = await pqxdhRespond({
      suiteId: alice.serverKey.suiteId,
      aliceSigningKeyId: alice.signingKeyId,
      bobSigningKeyId: bob.signingKeyId,
      aliceServerPubKey: alice.serverKey.publicKey,
      aliceBindingSigningKeyId: alice.signingKeyId,
      aliceBindingSignature: alice.bindingSignature,
      aliceIdentityPublic: alice.idPub,
      bobIdentity: bob.identity,
      signedPreKeyX25519: bob.spkX,
      signedPreKeyMlkem768: bob.spkKem,
      signedPreKeyMlkem768Seed: bob.spkKemSeed,
      onetimePreKeyId: bob.opkId,
      onetimePreKeyX25519: bob.opkX,
      onetimePreKeyMlkem768: bob.opkKem,
      onetimePreKeyMlkem768Seed: bob.opkKemSeed,
      ephemeralX25519Pub: initWithOpk.ephemeralX25519Pub,
      kemCiphertext: initWithOpk.kemCiphertext,
    });
    expect(initWithOpk.sharedSecret).toEqual(respWithOpk);

    // Without OPK
    const initNoOpk = await pqxdhInitiate(alice.signingKeyId, alice.identity, {
      suiteId: bob.serverKey.suiteId,
      bobSigningKeyId: bob.signingKeyId,
      bobServerPubKey: bob.serverKey.publicKey,
      bobBindingSigningKeyId: bob.signingKeyId,
      bobBindingSignature: bob.bindingSignature,
      bobIdentityPublic: bob.idPub,
      signedPreKeyX25519Pub: bob.spkX.publicKey,
      signedPreKeyMlkem768Pub: bob.spkKem.publicKey,
      signedPreKeySig: bob.spkSig,
      onetimePreKeyId: 0,
    });
    const respNoOpk = await pqxdhRespond({
      suiteId: alice.serverKey.suiteId,
      aliceSigningKeyId: alice.signingKeyId,
      bobSigningKeyId: bob.signingKeyId,
      aliceServerPubKey: alice.serverKey.publicKey,
      aliceBindingSigningKeyId: alice.signingKeyId,
      aliceBindingSignature: alice.bindingSignature,
      aliceIdentityPublic: alice.idPub,
      bobIdentity: bob.identity,
      signedPreKeyX25519: bob.spkX,
      signedPreKeyMlkem768: bob.spkKem,
      signedPreKeyMlkem768Seed: bob.spkKemSeed,
      onetimePreKeyId: 0,
      ephemeralX25519Pub: initNoOpk.ephemeralX25519Pub,
      kemCiphertext: initNoOpk.kemCiphertext,
    });
    expect(initNoOpk.sharedSecret).toEqual(respNoOpk);

    // Signing key ID mismatch must be rejected
    await expect(
      pqxdhRespond({
        suiteId: alice.serverKey.suiteId,
        aliceSigningKeyId: "alice-key-wrong",
        bobSigningKeyId: bob.signingKeyId,
        aliceServerPubKey: alice.serverKey.publicKey,
        aliceBindingSigningKeyId: alice.signingKeyId,
        aliceBindingSignature: alice.bindingSignature,
        aliceIdentityPublic: alice.idPub,
        bobIdentity: bob.identity,
        signedPreKeyX25519: bob.spkX,
        signedPreKeyMlkem768: bob.spkKem,
        signedPreKeyMlkem768Seed: bob.spkKemSeed,
        onetimePreKeyId: 0,
        ephemeralX25519Pub: initNoOpk.ephemeralX25519Pub,
        kemCiphertext: initNoOpk.kemCiphertext,
      }),
    ).rejects.toThrow(/KeyIdMismatch/);
  });

  it("handles ping-pong, out-of-order, replay rejection, serialization, and MAX_SKIP FIFO", async () => {
    const alice = await makePeerFixture(401);
    const bob = await makePeerFixture(402);
    expect(shouldInitiatorWin("a-key", "b-key")).toBe(true);
    expect(shouldInitiatorWin("b-key", "a-key")).toBe(false);

    const init = await pqxdhInitiate(alice.signingKeyId, alice.identity, {
      suiteId: bob.serverKey.suiteId,
      bobSigningKeyId: bob.signingKeyId,
      bobServerPubKey: bob.serverKey.publicKey,
      bobBindingSigningKeyId: bob.signingKeyId,
      bobBindingSignature: bob.bindingSignature,
      bobIdentityPublic: bob.idPub,
      signedPreKeyX25519Pub: bob.spkX.publicKey,
      signedPreKeyMlkem768Pub: bob.spkKem.publicKey,
      signedPreKeySig: bob.spkSig,
      onetimePreKeyId: 0,
    });

    let aState = await initInitiatorSession(
      init.sharedSecret,
      bob.spkX.publicKey,
      {
        initExt: {
          onetimePreKeyId: init.onetimePreKeyId,
          ephemeralX25519Pub: init.ephemeralX25519Pub,
          kemCiphertext: init.kemCiphertext,
          aliceIdentityPublic: alice.idPub,
          ownerE2eeBindingProto: alice.bindingProto,
        },
      },
    );
    let bState = await initResponderSession(init.sharedSecret, bob.spkX);

    const aCtx = (messageId: string) => ({
      senderIdentityId: alice.identity.ownerIdentityId,
      recipientIdentityId: bob.identity.ownerIdentityId,
      conversationId: "conv-dm-1",
      messageId,
    });
    const bCtx = (messageId: string) => ({
      senderIdentityId: bob.identity.ownerIdentityId,
      recipientIdentityId: alice.identity.ownerIdentityId,
      conversationId: "conv-dm-1",
      messageId,
    });

    const m0 = await ratchetEncrypt(aState, aCtx("m0"), {
      contentType: "text/plain",
      body: utf8Encode("hello 0"),
    });
    aState = m0.state;
    const m1 = await ratchetEncrypt(aState, aCtx("m1"), {
      contentType: "text/plain",
      body: utf8Encode("hello 1"),
    });
    aState = m1.state;
    expect(m0.envelope.header[0]).toBe(0x01);

    // Out of order: decrypt m1 first, then m0
    const d1 = await ratchetDecrypt(bState, aCtx("m1"), m1.envelope);
    bState = d1.state;
    expect(utf8Decode(d1.plaintext.body)).toBe("hello 1");

    // Serialize/deserialize mid-flight with skipped key
    bState = deserializeRatchetState(
      JSON.parse(JSON.stringify(serializeRatchetState(bState))),
    );

    const d0 = await ratchetDecrypt(bState, aCtx("m0"), m0.envelope);
    bState = d0.state;
    expect(utf8Decode(d0.plaintext.body)).toBe("hello 0");

    // Replaying m0 MUST fail after skipped key deletion
    await expect(
      ratchetDecrypt(bState, aCtx("m0"), m0.envelope),
    ).rejects.toThrow();

    // Bob replies; Alice clears pendingInitExt and switches to flags=0x00
    const r0 = await ratchetEncrypt(
      bState,
      { ...bCtx("r0"), cipherSuite: CIPHER_SUITE_SK_DIST },
      { contentType: CONTENT_TYPE_SK_DIST, body: new Uint8Array(88).fill(5) },
    );
    bState = r0.state;
    const dr0 = await ratchetDecrypt(
      aState,
      { ...bCtx("r0"), cipherSuite: CIPHER_SUITE_SK_DIST },
      r0.envelope,
    );
    aState = dr0.state;
    expect(dr0.plaintext.contentType).toBe(CONTENT_TYPE_SK_DIST);

    const m2 = await ratchetEncrypt(aState, aCtx("m2"), {
      contentType: "text/plain",
      body: utf8Encode("steady"),
    });
    expect(m2.envelope.header[0]).toBe(0x00);

    // MAX_SKIP: n=1001 fails without mutating state; n=1000 succeeds
    const snapshot = JSON.stringify(serializeRatchetState(bState));
    let skipState = aState;
    let atMaxSkip:
      | {
          ctx: ReturnType<typeof aCtx>;
          envelope: Awaited<ReturnType<typeof ratchetEncrypt>>["envelope"];
        }
      | undefined;
    for (let i = 0; i < MAX_SKIP + 2; i++) {
      const ctx = aCtx(`s-${i}`);
      const res = await ratchetEncrypt(skipState, ctx, {
        contentType: "text/plain",
        body: utf8Encode(`s-${i}`),
      });
      skipState = res.state;
      if (i === MAX_SKIP) {
        atMaxSkip = { ctx, envelope: res.envelope };
      }
      if (i === MAX_SKIP + 1) {
        await expect(ratchetDecrypt(bState, ctx, res.envelope)).rejects.toThrow(
          /MaxSkipExceeded/,
        );
      }
    }
    expect(JSON.stringify(serializeRatchetState(bState))).toBe(snapshot);
    expect(atMaxSkip).toBeDefined();
    if (atMaxSkip) {
      const ok = await ratchetDecrypt(
        bState,
        atMaxSkip.ctx,
        atMaxSkip.envelope,
      );
      expect(utf8Decode(ok.plaintext.body)).toBe(`s-${MAX_SKIP}`);
      expect((await inspectRatchetState(ok.state)).skippedCount).toBe(MAX_SKIP);
    }
  });
});

describe("Sender Keys & Group Metadata Key (WASM)", () => {
  it("encodes distribution bodies, signs/verifies messages, encrypts names, and enforces rotation thresholds", async () => {
    const alice = await makePeerFixture(501);
    const rng = alice.rng;
    const clock = makeCountingClock();
    const aliceSk = createSenderKeyState(rng, clock.now);
    const meta1 = generateGroupMetaKey(1, rng);

    const skDistBytes = encodeSenderKeyDistributionBody({
      chainId: aliceSk.chainId,
      chainKey: aliceSk.chainKey,
      iteration: aliceSk.iteration,
      metaKeyVersion: meta1.version,
      metaKey: meta1.key,
    });
    expect(skDistBytes.byteLength).toBe(88);
    expect(decodeSenderKeyDistributionBody(skDistBytes)).toEqual({
      chainId: aliceSk.chainId,
      chainKey: aliceSk.chainKey,
      iteration: aliceSk.iteration,
      metaKeyVersion: meta1.version,
      metaKey: meta1.key,
    });

    const gmBytes = encodeGroupMetaKeyBody({
      metaKeyVersion: meta1.version,
      metaKey: meta1.key,
    });
    expect(gmBytes.byteLength).toBe(36);
    expect(decodeGroupMetaKeyBody(gmBytes)).toEqual({
      metaKeyVersion: meta1.version,
      metaKey: meta1.key,
    });
    expect(CONTENT_TYPE_GROUP_META).toBe("application/x-wicket-group-meta");

    let bobSk = createReceiverSenderKeyState(
      aliceSk.chainId,
      aliceSk.chainKey,
      aliceSk.iteration,
      clock.now,
    );
    let sender = aliceSk;
    const ctx = (messageId: string) => ({
      senderIdentityId: alice.identity.ownerIdentityId,
      groupId: "group-1",
      messageId,
    });
    const m0 = await senderKeyEncrypt(
      sender,
      ctx("gm0"),
      alice.identity.ed25519.privateKey,
      { contentType: "text/plain", body: utf8Encode("hi group") },
    );
    expect(m0.envelope.header.byteLength).toBe(SENDER_KEY_HEADER_BYTES);
    sender = m0.state;
    const m1 = await senderKeyEncrypt(
      sender,
      ctx("gm1"),
      alice.identity.ed25519.privateKey,
      { contentType: "text/plain", body: utf8Encode("hi again") },
    );
    sender = m1.state;

    // Tampered device signature rejected without mutating receiver state
    const badHdr = m1.envelope.header.slice();
    badHdr[badHdr.byteLength - 1] = (badHdr[badHdr.byteLength - 1] ?? 0) ^ 0xff;
    await expect(
      senderKeyDecrypt(bobSk, ctx("gm1"), alice.identity.ed25519.publicKey, {
        ...m1.envelope,
        header: badHdr,
      }),
    ).rejects.toThrow(/InvalidSignature/);

    const d1 = await senderKeyDecrypt(
      bobSk,
      ctx("gm1"),
      alice.identity.ed25519.publicKey,
      m1.envelope,
    );
    bobSk = deserializeSenderKeyState(
      JSON.parse(JSON.stringify(serializeSenderKeyState(d1.state))),
    );
    expect(utf8Decode(d1.plaintext.body)).toBe("hi again");

    const d0 = await senderKeyDecrypt(
      bobSk,
      ctx("gm0"),
      alice.identity.ed25519.publicKey,
      m0.envelope,
    );
    bobSk = d0.state;
    expect(utf8Decode(d0.plaintext.body)).toBe("hi group");
    await expect(
      senderKeyDecrypt(
        bobSk,
        ctx("gm0"),
        alice.identity.ed25519.publicKey,
        m0.envelope,
      ),
    ).rejects.toThrow();

    // Rotation threshold: 100 messages or 7 days
    expect(
      shouldRotateSenderKey(
        { ...sender, iteration: SENDER_KEY_MAX_MESSAGES - 1 },
        clock.now(),
      ),
    ).toBe(false);
    expect(
      shouldRotateSenderKey(
        { ...sender, iteration: SENDER_KEY_MAX_MESSAGES },
        clock.now(),
      ),
    ).toBe(true);
    clock.advance(SENDER_KEY_MAX_AGE_MS);
    expect(shouldRotateSenderKey(sender, clock.now())).toBe(true);

    // Group name encryption + NFC normalization + rotation
    const meta2 = rotateGroupMetaKey(meta1, rng);
    const nfdName = "Cafe\u0301 Squad";
    const blob1 = await encryptGroupName(meta1, "group-1", nfdName);
    const blob2 = await encryptGroupName(meta2, "group-1", "Renamed");
    const keys = new Map<number, Uint8Array>([
      [meta1.version, meta1.key],
      [meta2.version, meta2.key],
    ]);
    expect(await decryptGroupName(keys, "group-1", blob1)).toEqual({
      name: nfdName.normalize("NFC"),
      version: 1,
    });
    expect(await decryptGroupName(keys, "group-1", blob2)).toEqual({
      name: "Renamed",
      version: 2,
    });
  });
});

describe("Master-Key vault, ratchet state, and contact nickname", () => {
  it("encrypts and decrypts all three stores with strict AAD binding", async () => {
    const rng = makeSeededRng(601);
    const mk = generateMasterKey(rng);

    const vaultBlob = await encryptVaultMessage(
      mk,
      "conv-1",
      "msg-1",
      { contentType: "text/plain", body: utf8Encode("secret history") },
      rng,
    );
    const vaultPt = await decryptVaultMessage(mk, "conv-1", "msg-1", vaultBlob);
    expect(utf8Decode(vaultPt.body)).toBe("secret history");
    await expect(
      decryptVaultMessage(mk, "conv-2", "msg-1", vaultBlob),
    ).rejects.toThrow();

    const rsBlob = await encryptRatchetState(
      mk,
      "peer-1",
      42n,
      utf8Encode('{"ok":true}'),
      rng,
    );
    expect(
      utf8Decode(await decryptRatchetState(mk, "peer-1", 42n, rsBlob)),
    ).toBe('{"ok":true}');
    await expect(
      decryptRatchetState(mk, "peer-1", 43n, rsBlob),
    ).rejects.toThrow();

    const nickBlob = await encryptContactNickname(
      mk,
      "peer-pub-1",
      "Ame\u0301lie",
      rng,
    );
    expect(await decryptContactNickname(mk, "peer-pub-1", nickBlob)).toBe(
      "Ame\u0301lie".normalize("NFC"),
    );
    await expect(
      decryptContactNickname(mk, "peer-pub-2", nickBlob),
    ).rejects.toThrow();
  });
});

describe("Protocol guardrails", () => {
  it("validates cipherSuite strictly in ratchetEncrypt and ratchetDecrypt", async () => {
    const alice = await makePeerFixture(701);
    const bob = await makePeerFixture(702);
    const init = await pqxdhInitiate(alice.signingKeyId, alice.identity, {
      suiteId: bob.serverKey.suiteId,
      bobSigningKeyId: bob.signingKeyId,
      bobServerPubKey: bob.serverKey.publicKey,
      bobBindingSigningKeyId: bob.signingKeyId,
      bobBindingSignature: bob.bindingSignature,
      bobIdentityPublic: bob.idPub,
      signedPreKeyX25519Pub: bob.spkX.publicKey,
      signedPreKeyMlkem768Pub: bob.spkKem.publicKey,
      signedPreKeySig: bob.spkSig,
      onetimePreKeyId: 0,
    });
    const aState = await initInitiatorSession(
      init.sharedSecret,
      bob.spkX.publicKey,
      {
        initExt: {
          onetimePreKeyId: 0,
          ephemeralX25519Pub: init.ephemeralX25519Pub,
          kemCiphertext: init.kemCiphertext,
          aliceIdentityPublic: alice.idPub,
          ownerE2eeBindingProto: alice.bindingProto,
        },
      },
    );
    const bState = await initResponderSession(init.sharedSecret, bob.spkX);
    const baseCtx = {
      senderIdentityId: alice.identity.ownerIdentityId,
      recipientIdentityId: bob.identity.ownerIdentityId,
      conversationId: "conv-guard",
      messageId: "m0",
    };

    const invalidSuite = "bogus-suite-v1" as RatchetCipherSuite;
    await expect(
      ratchetEncrypt(
        aState,
        { ...baseCtx, cipherSuite: invalidSuite },
        { contentType: "text/plain", body: utf8Encode("hi") },
      ),
    ).rejects.toThrow(/InvalidCipherSuite/);

    const skDist = await ratchetEncrypt(
      aState,
      { ...baseCtx, cipherSuite: CIPHER_SUITE_SK_DIST },
      { contentType: CONTENT_TYPE_SK_DIST, body: new Uint8Array(88) },
    );

    await expect(
      ratchetDecrypt(bState, baseCtx, skDist.envelope),
    ).rejects.toThrow(/Cipher suite mismatch/);

    await expect(
      ratchetDecrypt(
        bState,
        { ...baseCtx, cipherSuite: CIPHER_SUITE_PQXDH_DR },
        { ...skDist.envelope, cipherSuite: invalidSuite },
      ),
    ).rejects.toThrow(/Cipher suite mismatch/);
  });

  it("rejects out-of-range group metaKeyVersion values", async () => {
    const rng = makeSeededRng(703);
    const chainId = rng(16);
    const chainKey = rng(32);
    const metaKey = rng(32);

    expect(() =>
      encodeSenderKeyDistributionBody({
        chainId,
        chainKey,
        iteration: 0,
        metaKeyVersion: 0,
        metaKey,
      }),
    ).toThrow(/InvalidGroupMetaVersion/);

    expect(() =>
      encodeGroupMetaKeyBody({
        metaKeyVersion: 0,
        metaKey,
      }),
    ).toThrow(/InvalidGroupMetaVersion/);

    await expect(
      encryptGroupName({ version: 0, key: metaKey }, "group-1", "Name"),
    ).rejects.toThrow(/InvalidGroupMetaVersion/);

    const zeroSkDist = new Uint8Array(88);
    expect(() => decodeSenderKeyDistributionBody(zeroSkDist)).toThrow(
      /InvalidGroupMetaVersion/,
    );

    const zeroGmBody = new Uint8Array(36);
    expect(() => decodeGroupMetaKeyBody(zeroGmBody)).toThrow(
      /InvalidGroupMetaVersion/,
    );

    const zeroNameBlob = new Uint8Array(4 + 12 + 16);
    await expect(
      decryptGroupName(new Map([[0, metaKey]]), "group-1", zeroNameBlob),
    ).rejects.toThrow(/InvalidGroupMetaVersion/);
  });
});
