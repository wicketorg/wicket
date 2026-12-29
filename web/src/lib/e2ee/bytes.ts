export const SUITE_MLDSA65_ED25519_V1 = "mldsa65-ed25519-v1";
export const CIPHER_SUITE_PQXDH_DR = "pqxdh-dr-v1";
export const CIPHER_SUITE_SENDER_KEY = "sender-key-v1";
export const CIPHER_SUITE_SK_DIST = "sk-dist-v1";

export const CONTENT_TYPE_SK_DIST = "application/x-wicket-sk-dist";
export const CONTENT_TYPE_GROUP_META = "application/x-wicket-group-meta";

export const MAX_SKIP = 1000;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const KEY_BYTES = 32;
export const X25519_KEY_BYTES = 32;
export const ED25519_PUB_BYTES = 32;
export const ED25519_SEED_BYTES = 32;
export const ED25519_SIG_BYTES = 64;
export const MLKEM768_SEED_BYTES = 64;
export const MLKEM768_PUB_BYTES = 1184;
export const MLKEM768_CT_BYTES = 1088;
export const MLKEM768_SS_BYTES = 32;
export const CHAIN_ID_BYTES = 16;
export const SENDER_KEY_CORE_HEADER_BYTES = CHAIN_ID_BYTES + 4;
export const SENDER_KEY_HEADER_BYTES =
  SENDER_KEY_CORE_HEADER_BYTES + ED25519_SIG_BYTES;
export const MAX_ENCRYPTED_HEADER_BYTES = 16384;
export const PADDING_BUCKET_BYTES = 256;

export const SENDER_KEY_MAX_MESSAGES = 100;
export const SENDER_KEY_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

export const DOMAIN_RECOVERY_KIT = "wicket-recovery-kit-v1";
export const DOMAIN_PRF_WRAP = "wicket-prf-wrap-v1";
export const DOMAIN_OWNER_KEY_VAULT_AAD = "wicket-owner-key-vault-v1";
export const DOMAIN_ID_X25519 = "wicket-id-x25519-v1";
export const DOMAIN_ID_MLKEM768 = "wicket-id-mlkem768-v1";
export const DOMAIN_ID_ED25519 = "wicket-id-ed25519-v1";
export const DOMAIN_OWNER_ID = "wicket-owner-id-v1\x00";
export const DOMAIN_OWNER_E2EE_BINDING = "wicket-owner-e2ee-binding-v1\x00";
export const DOMAIN_SIGNED_PREKEY = "wicket-signed-prekey-v1\x00";
export const DOMAIN_ONETIME_PREKEY = "wicket-onetime-prekey-v1\x00";
export const DOMAIN_PQXDH = "wicket-pqxdh-v1\x00";
export const DOMAIN_DR_ROOT = "wicket-dr-root-v1";
export const DOMAIN_DR_CHAIN = "wicket-dr-chain-v1";
export const DOMAIN_DR_MSG = "wicket-dr-msg-v1";
export const DOMAIN_DR_AAD = "wicket-dr-aad-v1\x00";
export const DOMAIN_GROUP_META = "wicket-group-meta-v1";
export const DOMAIN_GROUP_NAME_AAD = "wicket-group-name-v1\x00";
export const DOMAIN_SK_CHAIN = "wicket-sk-chain-v1";
export const DOMAIN_SK_MSG = "wicket-sk-msg-v1";
export const DOMAIN_SK_AAD = "wicket-sk-aad-v1\x00";
export const DOMAIN_SK_SIG = "wicket-sk-sig-v1\x00";
export const DOMAIN_VAULT = "wicket-vault-v1";
export const DOMAIN_VAULT_AAD = "wicket-vault-aad-v1\x00";
export const DOMAIN_RATCHET_STATE = "wicket-ratchet-state-v1";
export const DOMAIN_RATCHET_STATE_AAD = "wicket-ratchet-state-aad-v1\x00";
export const DOMAIN_CONTACT_NICKNAME = "wicket-contact-nickname-v1";
export const DOMAIN_CONTACT_NICKNAME_AAD = "wicket-contact-nickname-aad-v1\x00";

export type Rng = (length: number) => Uint8Array;
export type Clock = () => number;

export function defaultRng(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function defaultClock(): number {
  return Date.now();
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function utf8Encode(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function toBytes(value: Uint8Array | string): Uint8Array {
  return typeof value === "string" ? utf8Encode(value) : value;
}

export function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

export function concat(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

export function be32(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`Expected uint32 integer, got ${value}`);
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

export function readBe32(bytes: Uint8Array, offset: number): number {
  if (offset < 0 || offset + 4 > bytes.byteLength) {
    throw new RangeError("Truncated uint32");
  }
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(
    0,
    false,
  );
}

export function be64(value: bigint | number): Uint8Array {
  let v: bigint;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new RangeError(`Expected safe integer for int64, got ${value}`);
    }
    v = BigInt(value);
  } else {
    v = value;
  }
  const min = -(1n << 63n);
  const max = (1n << 63n) - 1n;
  if (v < min || v > max) {
    throw new RangeError(`int64 out of range: ${v}`);
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigInt64(0, v, false);
  return out;
}

export function lp(value: Uint8Array | string): Uint8Array {
  const bytes = toBytes(value);
  return concat(be32(bytes.byteLength), bytes);
}

export function readLp(
  bytes: Uint8Array,
  offset: number,
): { value: Uint8Array; nextOffset: number } {
  const length = readBe32(bytes, offset);
  const start = offset + 4;
  const end = start + length;
  if (end > bytes.byteLength) {
    throw new RangeError("Truncated length-prefixed field");
  }
  return {
    value: bytes.slice(start, end),
    nextOffset: end,
  };
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.byteLength; i++) {
    acc |= bytes[i] ?? 0;
  }
  return acc === 0;
}

export function zeroize(bytes: Uint8Array | undefined): void {
  bytes?.fill(0);
}

export function assertLength(
  bytes: Uint8Array,
  expected: number,
  label: string,
): void {
  if (bytes.byteLength !== expected) {
    throw new Error(
      `Invalid ${label} length: expected ${expected}, got ${bytes.byteLength}`,
    );
  }
}

export function hexEncode(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexDecode(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function base64Decode(encoded: string): Uint8Array {
  const binary = atob(encoded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function base64UrlDecode(encoded: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(encoded) || encoded.length % 4 === 1) {
    throw new Error("Invalid base64url string");
  }
  const padded = encoded
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(encoded.length / 4) * 4, "=");
  return base64Decode(padded);
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOOKUP = new Map<string, number>();
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_LOOKUP.set(BASE32_ALPHABET[i] as string, i);
}

export function base32EncodeNoPad(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] as string;
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31] as string;
  }
  return out;
}

export function base32DecodeNoPad(encoded: string): Uint8Array {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  const rem = encoded.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw new Error("Invalid base32 length");
  }
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const ch of encoded) {
    const idx = BASE32_LOOKUP.get(ch);
    if (idx === undefined) {
      throw new Error(`Invalid base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) {
    throw new Error("Non-zero trailing bits in base32 string");
  }
  return Uint8Array.from(out);
}
