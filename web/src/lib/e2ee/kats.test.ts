// @vitest-environment node
import { describe, expect, it } from "vitest";
import { concat, hexDecode, hexEncode, utf8Encode } from "./bytes";
import {
  aesGcmOpen,
  aesGcmSeal,
  ed25519PublicFromSeed,
  ed25519Sign,
  ed25519Verify,
  hkdfSha256,
  mlkem768Decaps,
  mlkem768Encaps,
  mlkem768KeyGen,
  x25519Agree,
  x25519PublicFromPrivate,
} from "./primitives";
import katVectors from "./testdata/kat-vectors.json";

describe("RFC 5869 HKDF-SHA256 KATs", () => {
  it("matches Test Case 1", async () => {
    const ikm = hexDecode("0b".repeat(22));
    const salt = hexDecode("000102030405060708090a0b0c");
    const info = hexDecode("f0f1f2f3f4f5f6f7f8f9");
    const expected =
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    const okm = await hkdfSha256(ikm, salt, info, 42);
    expect(hexEncode(okm)).toBe(expected);
  });

  it("matches Test Case 2 (longer inputs/outputs)", async () => {
    const ikm = hexDecode(
      "000102030405060708090a0b0c0d0e0f" +
        "101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f" +
        "303132333435363738393a3b3c3d3e3f" +
        "404142434445464748494a4b4c4d4e4f",
    );
    const salt = hexDecode(
      "606162636465666768696a6b6c6d6e6f" +
        "707172737475767778797a7b7c7d7e7f" +
        "808182838485868788898a8b8c8d8e8f" +
        "909192939495969798999a9b9c9d9e9f" +
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
    );
    const info = hexDecode(
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" +
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf" +
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    );
    const expected =
      "b11e398dc80327a1c8e7f78c596a4934" +
      "4f012eda2d4efad8a050cc4c19afa97c" +
      "59045a99cac7827271cb41c65e590e09" +
      "da3275600c2f09b8367793a9aca3db71" +
      "cc30c58179ec3e87c14c01d5c1f3434f" +
      "1d87";
    const okm = await hkdfSha256(ikm, salt, info, 82);
    expect(hexEncode(okm)).toBe(expected);
  });

  it("matches Test Case 3 (zero-length salt and info)", async () => {
    const ikm = hexDecode("0b".repeat(22));
    const expected =
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
    const okm = await hkdfSha256(ikm, null, new Uint8Array(0), 42);
    expect(hexEncode(okm)).toBe(expected);
  });
});

describe("RFC 7748 X25519 KATs", () => {
  it("matches Section 6.1 Diffie-Hellman test vector", async () => {
    const alicePriv = hexDecode(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    );
    const alicePubExpected =
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const bobPriv = hexDecode(
      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    );
    const bobPubExpected =
      "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    const sharedExpected =
      "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    expect(hexEncode(await x25519PublicFromPrivate(alicePriv))).toBe(
      alicePubExpected,
    );
    expect(hexEncode(await x25519PublicFromPrivate(bobPriv))).toBe(
      bobPubExpected,
    );

    const sharedAB = await x25519Agree(alicePriv, hexDecode(bobPubExpected));
    const sharedBA = await x25519Agree(bobPriv, hexDecode(alicePubExpected));
    expect(hexEncode(sharedAB)).toBe(sharedExpected);
    expect(hexEncode(sharedBA)).toBe(sharedExpected);
  });

  it("rejects low-order all-zero public point", async () => {
    const priv = hexDecode(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    );
    const zeroPub = new Uint8Array(32);
    await expect(x25519Agree(priv, zeroPub)).rejects.toThrow();
  });
});

describe("RFC 8032 Ed25519 KATs", () => {
  it("matches Section 7.1 TEST 1", async () => {
    const seed = hexDecode(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    );
    const expectedPub =
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const expectedSig =
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    const pub = await ed25519PublicFromSeed(seed);
    expect(hexEncode(pub)).toBe(expectedPub);

    const sig = await ed25519Sign(seed, new Uint8Array(0));
    expect(hexEncode(sig)).toBe(expectedSig);

    expect(await ed25519Verify(pub, new Uint8Array(0), sig)).toBe(true);
    expect(await ed25519Verify(pub, utf8Encode("x"), sig)).toBe(false);
  });
});

describe("NIST FIPS 203 ACVP ML-KEM-768 KATs", () => {
  for (const tc of katVectors.mlKem768.keyGen) {
    it(`keyGen tcId=${tc.tcId}`, () => {
      const seed = concat(hexDecode(tc.d), hexDecode(tc.z));
      const kp = mlkem768KeyGen(seed);
      expect(hexEncode(kp.publicKey).toUpperCase()).toBe(tc.ek.toUpperCase());
      expect(hexEncode(kp.secretKey).toUpperCase()).toBe(tc.dk.toUpperCase());
    });
  }

  for (const tc of katVectors.mlKem768.encapsulation) {
    it(`encapsulation tcId=${tc.tcId}`, () => {
      const res = mlkem768Encaps(hexDecode(tc.ek), hexDecode(tc.m));
      expect(hexEncode(res.ciphertext).toUpperCase()).toBe(tc.c.toUpperCase());
      expect(hexEncode(res.sharedSecret).toUpperCase()).toBe(
        tc.k.toUpperCase(),
      );
    });
  }

  for (const tc of katVectors.mlKem768.decapsulation) {
    it(`decapsulation tcId=${tc.tcId}`, () => {
      const ss = mlkem768Decaps(hexDecode(tc.c), hexDecode(tc.dk));
      expect(hexEncode(ss).toUpperCase()).toBe(tc.k.toUpperCase());
    });
  }
});

describe("Wycheproof AES-256-GCM KATs (keySize=256, ivSize=96, tagSize=128)", () => {
  for (const tc of katVectors.aes256Gcm) {
    it(`tcId=${tc.tcId} (${tc.result})`, async () => {
      const key = hexDecode(tc.key);
      const iv = hexDecode(tc.iv);
      const aad = hexDecode(tc.aad);
      const msg = hexDecode(tc.msg);
      const ctWithTag = concat(hexDecode(tc.ct), hexDecode(tc.tag));

      if (tc.result === "valid") {
        const sealed = await aesGcmSeal(key, iv, aad, msg);
        expect(hexEncode(sealed)).toBe(hexEncode(ctWithTag));
        const opened = await aesGcmOpen(key, iv, aad, ctWithTag);
        expect(hexEncode(opened)).toBe(hexEncode(msg));
      } else {
        await expect(aesGcmOpen(key, iv, aad, ctWithTag)).rejects.toThrow();
      }
    });
  }
});
