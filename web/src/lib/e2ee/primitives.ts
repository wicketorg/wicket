import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import {
  assertLength,
  base64UrlDecode,
  concat,
  ED25519_PUB_BYTES,
  ED25519_SEED_BYTES,
  ED25519_SIG_BYTES,
  hexDecode,
  isAllZero,
  KEY_BYTES,
  MLKEM768_CT_BYTES,
  MLKEM768_PUB_BYTES,
  MLKEM768_SEED_BYTES,
  MLKEM768_SS_BYTES,
  NONCE_BYTES,
  TAG_BYTES,
  toBufferSource,
  X25519_KEY_BYTES,
  zeroize,
} from "./bytes";

const X25519_PKCS8_PREFIX = hexDecode("302e020100300506032b656e04220420");
const ED25519_PKCS8_PREFIX = hexDecode("302e020100300506032b657004220420");

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto subtle API is unavailable");
  }
  return subtle;
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await getSubtle().digest("SHA-256", toBufferSource(data));
  return new Uint8Array(digest);
}

async function hmacSha256(
  keyBytes: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const key = await subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await subtle.sign("HMAC", key, toBufferSource(data));
  return new Uint8Array(sig);
}

/**
 * RFC 5869 HKDF-SHA256 implemented over WebCrypto HMAC-SHA256.
 * WebCrypto's native HKDF rejects `info` longer than 1024 bytes in some
 * runtimes (e.g. Node.js/OpenSSL), whereas PQXDH transcripts are ~6 KB.
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array | null | undefined,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  if (!Number.isInteger(length) || length <= 0 || length > 255 * 32) {
    throw new RangeError(`Invalid HKDF output length: ${length}`);
  }
  const actualSalt =
    salt && salt.byteLength > 0 ? salt : new Uint8Array(KEY_BYTES);
  const prk = await hmacSha256(actualSalt, ikm);
  const blocks = Math.ceil(length / KEY_BYTES);
  const okm = new Uint8Array(blocks * KEY_BYTES);
  let prev: Uint8Array = new Uint8Array(0);
  try {
    for (let i = 1; i <= blocks; i++) {
      const input = concat(prev, info, Uint8Array.of(i));
      const next = await hmacSha256(prk, input);
      zeroize(input);
      zeroize(prev);
      prev = next;
      okm.set(prev, (i - 1) * KEY_BYTES);
    }
    return okm.slice(0, length);
  } finally {
    zeroize(prev);
    zeroize(prk);
    zeroize(okm);
  }
}

export async function aesGcmSeal(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  assertLength(keyBytes, KEY_BYTES, "AES-256-GCM key");
  assertLength(nonce, NONCE_BYTES, "AES-256-GCM nonce");
  const subtle = getSubtle();
  const key = await subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const ciphertext = await subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(nonce),
      additionalData: toBufferSource(aad),
      tagLength: 128,
    },
    key,
    toBufferSource(plaintext),
  );
  return new Uint8Array(ciphertext);
}

export async function aesGcmOpen(
  keyBytes: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  assertLength(keyBytes, KEY_BYTES, "AES-256-GCM key");
  assertLength(nonce, NONCE_BYTES, "AES-256-GCM nonce");
  if (ciphertext.byteLength < TAG_BYTES) {
    throw new Error("AES-256-GCM ciphertext too short");
  }
  const subtle = getSubtle();
  const key = await subtle.importKey(
    "raw",
    toBufferSource(keyBytes),
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plaintext = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toBufferSource(nonce),
      additionalData: toBufferSource(aad),
      tagLength: 128,
    },
    key,
    toBufferSource(ciphertext),
  );
  return new Uint8Array(plaintext);
}

export function clampX25519Scalar(scalar: Uint8Array): Uint8Array {
  assertLength(scalar, X25519_KEY_BYTES, "X25519 scalar");
  const clamped = scalar.slice();
  clamped[0] = (clamped[0] ?? 0) & 248;
  clamped[31] = ((clamped[31] ?? 0) & 127) | 64;
  return clamped;
}

export interface RawKeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

async function importX25519PrivateKey(
  rawPrivate: Uint8Array,
  extractable: boolean,
): Promise<CryptoKey> {
  assertLength(rawPrivate, X25519_KEY_BYTES, "X25519 private key");
  const pkcs8 = concat(X25519_PKCS8_PREFIX, rawPrivate);
  try {
    return await getSubtle().importKey(
      "pkcs8",
      toBufferSource(pkcs8),
      { name: "X25519" },
      extractable,
      ["deriveBits"],
    );
  } finally {
    zeroize(pkcs8);
  }
}

export async function x25519PublicFromPrivate(
  rawPrivate: Uint8Array,
): Promise<Uint8Array> {
  const key = await importX25519PrivateKey(rawPrivate, true);
  const jwk = await getSubtle().exportKey("jwk", key);
  if (!jwk.x) {
    throw new Error("Failed to derive X25519 public key from private key");
  }
  const pub = base64UrlDecode(jwk.x);
  assertLength(pub, X25519_KEY_BYTES, "X25519 public key");
  return pub;
}

export async function x25519KeyPairFromSeed(
  seed: Uint8Array,
): Promise<RawKeyPair> {
  const privateKey = clampX25519Scalar(seed);
  const publicKey = await x25519PublicFromPrivate(privateKey);
  return { privateKey, publicKey };
}

export async function generateX25519KeyPair(
  rng: (length: number) => Uint8Array,
): Promise<RawKeyPair> {
  return x25519KeyPairFromSeed(rng(X25519_KEY_BYTES));
}

export async function x25519Agree(
  rawPrivate: Uint8Array,
  rawPeerPublic: Uint8Array,
): Promise<Uint8Array> {
  assertLength(rawPrivate, X25519_KEY_BYTES, "X25519 private key");
  assertLength(rawPeerPublic, X25519_KEY_BYTES, "X25519 peer public key");
  const subtle = getSubtle();
  const [privKey, pubKey] = await Promise.all([
    importX25519PrivateKey(rawPrivate, false),
    subtle.importKey(
      "raw",
      toBufferSource(rawPeerPublic),
      { name: "X25519" },
      false,
      [],
    ),
  ]);
  const bits = await subtle.deriveBits(
    { name: "X25519", public: pubKey },
    privKey,
    256,
  );
  const shared = new Uint8Array(bits);
  if (isAllZero(shared)) {
    throw new Error("X25519 shared secret is all zero");
  }
  return shared;
}

async function importEd25519PrivateKey(
  seed: Uint8Array,
  extractable: boolean,
): Promise<CryptoKey> {
  assertLength(seed, ED25519_SEED_BYTES, "Ed25519 seed");
  const pkcs8 = concat(ED25519_PKCS8_PREFIX, seed);
  try {
    return await getSubtle().importKey(
      "pkcs8",
      toBufferSource(pkcs8),
      { name: "Ed25519" },
      extractable,
      ["sign"],
    );
  } finally {
    zeroize(pkcs8);
  }
}

export async function ed25519PublicFromSeed(
  seed: Uint8Array,
): Promise<Uint8Array> {
  const key = await importEd25519PrivateKey(seed, true);
  const jwk = await getSubtle().exportKey("jwk", key);
  if (!jwk.x) {
    throw new Error("Failed to derive Ed25519 public key from seed");
  }
  const pub = base64UrlDecode(jwk.x);
  assertLength(pub, ED25519_PUB_BYTES, "Ed25519 public key");
  return pub;
}

export async function ed25519KeyPairFromSeed(
  seed: Uint8Array,
): Promise<RawKeyPair> {
  assertLength(seed, ED25519_SEED_BYTES, "Ed25519 seed");
  const privateKey = seed.slice();
  const publicKey = await ed25519PublicFromSeed(privateKey);
  return { privateKey, publicKey };
}

export async function ed25519Sign(
  seed: Uint8Array,
  message: Uint8Array,
): Promise<Uint8Array> {
  const key = await importEd25519PrivateKey(seed, false);
  const sig = await getSubtle().sign("Ed25519", key, toBufferSource(message));
  const out = new Uint8Array(sig);
  assertLength(out, ED25519_SIG_BYTES, "Ed25519 signature");
  return out;
}

export async function ed25519Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  assertLength(publicKey, ED25519_PUB_BYTES, "Ed25519 public key");
  if (signature.byteLength !== ED25519_SIG_BYTES) {
    return false;
  }
  try {
    const key = await getSubtle().importKey(
      "raw",
      toBufferSource(publicKey),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await getSubtle().verify(
      "Ed25519",
      key,
      toBufferSource(signature),
      toBufferSource(message),
    );
  } catch {
    return false;
  }
}

export interface MlKem768KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function mlkem768KeyGen(seed64: Uint8Array): MlKem768KeyPair {
  assertLength(seed64, MLKEM768_SEED_BYTES, "ML-KEM-768 seed");
  const kp = ml_kem768.keygen(seed64);
  return {
    publicKey: kp.publicKey.slice(),
    secretKey: kp.secretKey.slice(),
  };
}

export function mlkem768Encaps(
  publicKey: Uint8Array,
  msg32?: Uint8Array,
): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  assertLength(publicKey, MLKEM768_PUB_BYTES, "ML-KEM-768 public key");
  if (msg32 !== undefined) {
    assertLength(msg32, KEY_BYTES, "ML-KEM-768 encaps randomness");
  }
  const result = ml_kem768.encapsulate(publicKey, msg32);
  assertLength(result.cipherText, MLKEM768_CT_BYTES, "ML-KEM-768 ciphertext");
  assertLength(
    result.sharedSecret,
    MLKEM768_SS_BYTES,
    "ML-KEM-768 shared secret",
  );
  return {
    ciphertext: result.cipherText.slice(),
    sharedSecret: result.sharedSecret.slice(),
  };
}

export function mlkem768Decaps(
  ciphertext: Uint8Array,
  secretKey: Uint8Array,
): Uint8Array {
  assertLength(ciphertext, MLKEM768_CT_BYTES, "ML-KEM-768 ciphertext");
  const shared = ml_kem768.decapsulate(ciphertext, secretKey);
  assertLength(shared, MLKEM768_SS_BYTES, "ML-KEM-768 shared secret");
  return shared.slice();
}
