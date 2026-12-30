// @vitest-environment node
import { Code, ConnectError } from "@connectrpc/connect";
import { describe, expect, it } from "vitest";
import {
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SENDER_KEY,
  utf8Encode,
} from "./bytes";
import { isPermanentDecryptError } from "./decryptErrors";
import { generateMasterKey } from "./keys";
import { unpadInnerPlaintext } from "./padding";
import { parseRatchetHeader, ratchetDecrypt } from "./ratchet";
import {
  createSenderKeyReceiverStore,
  createSenderKeyState,
  decodeSenderKeyDistributionBody,
  decryptWithSenderKeyReceiverStore,
  installSenderKeyDistribution,
  senderKeyEncrypt,
} from "./sender-keys";
import { createIndexedDbKeyCache } from "./storage";
import { makeCountingClock, makeSeededRng } from "./test-helpers";
import { decryptVaultMessage, encryptVaultMessage } from "./vault";

describe("isPermanentDecryptError", () => {
  it("classifies transient network and RPC errors as retryable (false)", () => {
    expect(
      isPermanentDecryptError(
        new ConnectError("service unavailable", Code.Unavailable),
      ),
    ).toBe(false);
    expect(
      isPermanentDecryptError(
        new ConnectError("deadline exceeded", Code.DeadlineExceeded),
      ),
    ).toBe(false);
    expect(isPermanentDecryptError(new TypeError("Failed to fetch"))).toBe(
      false,
    );
    expect(isPermanentDecryptError(new Error("transient blip"))).toBe(false);
    expect(isPermanentDecryptError(null)).toBe(false);
  });

  it("classifies any ProtoError:-prefixed WASM error as permanent and ignores unprefixed errors", () => {
    expect(isPermanentDecryptError("ProtoError:InvalidState")).toBe(true);
    expect(isPermanentDecryptError(new Error("ProtoError:InvalidState"))).toBe(
      true,
    );
    expect(isPermanentDecryptError("InvalidState")).toBe(false);
    expect(isPermanentDecryptError(new Error("InvalidState"))).toBe(false);
  });

  it("matches actual errors thrown by the WASM and crypto wrappers", async () => {
    const rng = makeSeededRng(5101);
    const clock = makeCountingClock().now;

    // 1. WASM decodeSkDistBodyBytes invalid length -> InvalidEnvelope / InvalidHeader
    let decodeErr: unknown;
    try {
      decodeSenderKeyDistributionBody(new Uint8Array(10));
    } catch (err) {
      decodeErr = err;
    }
    expect(decodeErr).toBeDefined();
    expect(isPermanentDecryptError(decodeErr)).toBe(true);

    // 2. parseRatchetHeader invalid length
    let headerErr: unknown;
    try {
      parseRatchetHeader(new Uint8Array(4));
    } catch (err) {
      headerErr = err;
    }
    expect(headerErr).toBeDefined();
    expect(isPermanentDecryptError(headerErr)).toBe(true);

    // 3. unpadInnerPlaintext invalid bucket
    let padErr: unknown;
    try {
      unpadInnerPlaintext(new Uint8Array(10));
    } catch (err) {
      padErr = err;
    }
    expect(padErr).toBeDefined();
    expect(isPermanentDecryptError(padErr)).toBe(true);

    // 4. WASM Sender Key AEAD/signature/replay failure
    const senderState = createSenderKeyState(rng, clock);
    const ed25519KeyPair = await crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ]);
    const ed25519Pub = new Uint8Array(
      await crypto.subtle.exportKey("raw", ed25519KeyPair.publicKey),
    );
    const ed25519Pkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", ed25519KeyPair.privateKey),
    );
    const ed25519Priv = ed25519Pkcs8.slice(ed25519Pkcs8.byteLength - 32);

    const encrypted = await senderKeyEncrypt(
      senderState,
      { senderIdentityId: "sender-1", groupId: "grp-1", messageId: "msg-1" },
      ed25519Priv,
      { contentType: "text/plain", body: utf8Encode("hello group") },
      rng(12),
    );

    const store = await createSenderKeyReceiverStore();
    const installed = await installSenderKeyDistribution(
      store,
      {
        chainId: senderState.chainId,
        chainKey: senderState.chainKey,
        iteration: senderState.iteration,
        metaKeyVersion: 1,
        metaKey: rng(32),
      },
      clock(),
    );

    // Tampered ciphertext -> WASM AeadFailed / InvalidSignature
    const tampered = {
      ...encrypted.envelope,
      ciphertext: encrypted.envelope.ciphertext.slice(),
    };
    tampered.ciphertext[0] = (tampered.ciphertext[0] ?? 0) ^ 0xff;
    let skTamperErr: unknown;
    try {
      await decryptWithSenderKeyReceiverStore(
        installed,
        { senderIdentityId: "sender-1", groupId: "grp-1", messageId: "msg-1" },
        ed25519Pub,
        tampered,
        clock(),
      );
    } catch (err) {
      skTamperErr = err;
    }
    expect(skTamperErr).toBeDefined();
    expect(isPermanentDecryptError(skTamperErr)).toBe(true);

    // Replayed sender-key message -> WASM DuplicateOrStaleMessage / ReplayRejected
    const first = await decryptWithSenderKeyReceiverStore(
      installed,
      { senderIdentityId: "sender-1", groupId: "grp-1", messageId: "msg-1" },
      ed25519Pub,
      encrypted.envelope,
      clock(),
    );
    let skReplayErr: unknown;
    try {
      await decryptWithSenderKeyReceiverStore(
        first.state,
        { senderIdentityId: "sender-1", groupId: "grp-1", messageId: "msg-1" },
        ed25519Pub,
        encrypted.envelope,
        clock(),
      );
    } catch (err) {
      skReplayErr = err;
    }
    expect(skReplayErr).toBeDefined();
    expect(isPermanentDecryptError(skReplayErr)).toBe(true);

    // Wrong cipher suite on sender key wrapper
    let skSuiteErr: unknown;
    try {
      await decryptWithSenderKeyReceiverStore(
        installed,
        { senderIdentityId: "sender-1", groupId: "grp-1", messageId: "msg-1" },
        ed25519Pub,
        {
          ...encrypted.envelope,
          cipherSuite: CIPHER_SUITE_PQXDH_DR as unknown as "sender-key-v1",
        },
        clock(),
      );
    } catch (err) {
      skSuiteErr = err;
    }
    expect(skSuiteErr).toBeDefined();
    expect(isPermanentDecryptError(skSuiteErr)).toBe(true);

    // Wrong cipher suite on ratchetDecrypt wrapper
    let drSuiteErr: unknown;
    try {
      await ratchetDecrypt(
        { wasmBytes: new Uint8Array(0) },
        {
          senderIdentityId: "sender-1",
          recipientIdentityId: "recip-1",
          conversationId: "",
          messageId: "m1",
        },
        {
          cipherSuite: CIPHER_SUITE_SENDER_KEY as unknown as "pqxdh-dr-v1",
          header: new Uint8Array(41),
          nonce: new Uint8Array(12),
          ciphertext: new Uint8Array(32),
        },
      );
    } catch (err) {
      drSuiteErr = err;
    }
    expect(drSuiteErr).toBeDefined();
    expect(isPermanentDecryptError(drSuiteErr)).toBe(true);

    // 5. decryptVaultMessage AEAD failure -> WebCrypto OperationError
    const mk = generateMasterKey(rng);
    const sealed = await encryptVaultMessage(
      mk,
      "conv-1",
      "msg-1",
      { contentType: "text/plain", body: utf8Encode("secret") },
      rng,
    );
    const badSealed = {
      nonce: sealed.nonce.slice(),
      ciphertext: sealed.ciphertext.slice(),
    };
    badSealed.ciphertext[0] = (badSealed.ciphertext[0] ?? 0) ^ 0xff;
    let vaultErr: unknown;
    try {
      await decryptVaultMessage(mk, "conv-1", "msg-1", badSealed);
    } catch (err) {
      vaultErr = err;
    }
    expect(vaultErr).toBeDefined();
    expect(isPermanentDecryptError(vaultErr)).toBe(true);
  });
});

describe("createIndexedDbKeyCache.clear", () => {
  it("returns cleanly when IndexedDB is unavailable and throws on real IDB failure", async () => {
    const cache = createIndexedDbKeyCache();
    // In node environment indexedDB is undefined -> returns cleanly.
    await expect(cache.clear()).resolves.toBeUndefined();

    // Stub global indexedDB.open to fail with a real storage error.
    const origIndexedDb = (globalThis as { indexedDB?: unknown }).indexedDB;
    Object.defineProperty(globalThis, "indexedDB", {
      configurable: true,
      value: {
        open() {
          const req: {
            error: Error | null;
            onerror: (() => void) | null;
            onsuccess: (() => void) | null;
          } = {
            error: new Error("IDB delete blocked"),
            onerror: null,
            onsuccess: null,
          };
          queueMicrotask(() => req.onerror?.());
          return req;
        },
      },
    });
    try {
      await expect(cache.clear()).rejects.toThrow("IDB delete blocked");
    } finally {
      Object.defineProperty(globalThis, "indexedDB", {
        configurable: true,
        value: origIndexedDb,
      });
    }
  });
});
