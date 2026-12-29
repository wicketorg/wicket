import {
  assertLength,
  be64,
  concat,
  DOMAIN_CONTACT_NICKNAME,
  DOMAIN_CONTACT_NICKNAME_AAD,
  DOMAIN_RATCHET_STATE,
  DOMAIN_RATCHET_STATE_AAD,
  DOMAIN_VAULT,
  DOMAIN_VAULT_AAD,
  defaultRng,
  KEY_BYTES,
  lp,
  NONCE_BYTES,
  type Rng,
  utf8Decode,
  utf8Encode,
  zeroize,
} from "./bytes";
import {
  type InnerPlaintext,
  padInnerPlaintext,
  unpadInnerPlaintext,
} from "./padding";
import { aesGcmOpen, aesGcmSeal, hkdfSha256 } from "./primitives";

export interface SealedBlob {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

async function deriveMasterSubkey(
  masterKey: Uint8Array,
  info: string,
): Promise<Uint8Array> {
  assertLength(masterKey, KEY_BYTES, "master key");
  return hkdfSha256(masterKey, null, utf8Encode(info), KEY_BYTES);
}

export function buildVaultAad(
  conversationId: string,
  messageId: string,
): Uint8Array {
  return concat(
    utf8Encode(DOMAIN_VAULT_AAD),
    lp(conversationId),
    lp(messageId),
  );
}

export async function encryptVaultMessage(
  masterKey: Uint8Array,
  conversationId: string,
  messageId: string,
  plaintext: InnerPlaintext,
  rng: Rng = defaultRng,
): Promise<SealedBlob> {
  const key = await deriveMasterSubkey(masterKey, DOMAIN_VAULT);
  const nonce = rng(NONCE_BYTES);
  const aad = buildVaultAad(conversationId, messageId);
  const padded = padInnerPlaintext(plaintext);
  try {
    const ciphertext = await aesGcmSeal(key, nonce, aad, padded);
    return { nonce, ciphertext };
  } finally {
    zeroize(key);
    zeroize(padded);
  }
}

export async function decryptVaultMessage(
  masterKey: Uint8Array,
  conversationId: string,
  messageId: string,
  sealed: SealedBlob,
): Promise<InnerPlaintext> {
  const key = await deriveMasterSubkey(masterKey, DOMAIN_VAULT);
  const aad = buildVaultAad(conversationId, messageId);
  let padded: Uint8Array | undefined;
  try {
    padded = await aesGcmOpen(key, sealed.nonce, aad, sealed.ciphertext);
    return unpadInnerPlaintext(padded);
  } finally {
    zeroize(key);
    zeroize(padded);
  }
}

export function buildRatchetStateAad(
  sessionId: string,
  version: bigint | number,
): Uint8Array {
  return concat(
    utf8Encode(DOMAIN_RATCHET_STATE_AAD),
    lp(sessionId),
    be64(version),
  );
}

export async function encryptRatchetState(
  masterKey: Uint8Array,
  sessionId: string,
  version: bigint | number,
  plaintext: Uint8Array,
  rng: Rng = defaultRng,
): Promise<SealedBlob> {
  const key = await deriveMasterSubkey(masterKey, DOMAIN_RATCHET_STATE);
  const nonce = rng(NONCE_BYTES);
  const aad = buildRatchetStateAad(sessionId, version);
  try {
    const ciphertext = await aesGcmSeal(key, nonce, aad, plaintext);
    return { nonce, ciphertext };
  } finally {
    zeroize(key);
  }
}

export async function decryptRatchetState(
  masterKey: Uint8Array,
  sessionId: string,
  version: bigint | number,
  sealed: SealedBlob,
): Promise<Uint8Array> {
  const key = await deriveMasterSubkey(masterKey, DOMAIN_RATCHET_STATE);
  const aad = buildRatchetStateAad(sessionId, version);
  try {
    return await aesGcmOpen(key, sealed.nonce, aad, sealed.ciphertext);
  } finally {
    zeroize(key);
  }
}

export function buildContactNicknameAad(peerPublicId: string): Uint8Array {
  return concat(utf8Encode(DOMAIN_CONTACT_NICKNAME_AAD), lp(peerPublicId));
}

export async function encryptContactNickname(
  masterKey: Uint8Array,
  peerPublicId: string,
  nickname: string,
  rng: Rng = defaultRng,
): Promise<Uint8Array> {
  const key = await deriveMasterSubkey(masterKey, DOMAIN_CONTACT_NICKNAME);
  const nonce = rng(NONCE_BYTES);
  const aad = buildContactNicknameAad(peerPublicId);
  const pt = utf8Encode(nickname.normalize("NFC"));
  try {
    const ciphertext = await aesGcmSeal(key, nonce, aad, pt);
    return concat(nonce, ciphertext);
  } finally {
    zeroize(key);
    zeroize(pt);
  }
}

export async function decryptContactNickname(
  masterKey: Uint8Array,
  peerPublicId: string,
  blob: Uint8Array,
): Promise<string> {
  if (blob.byteLength < NONCE_BYTES + 16) {
    throw new Error("Encrypted contact nickname blob too short");
  }
  const key = await deriveMasterSubkey(masterKey, DOMAIN_CONTACT_NICKNAME);
  const nonce = blob.subarray(0, NONCE_BYTES);
  const ciphertext = blob.subarray(NONCE_BYTES);
  const aad = buildContactNicknameAad(peerPublicId);
  let pt: Uint8Array | undefined;
  try {
    pt = await aesGcmOpen(key, nonce, aad, ciphertext);
    return utf8Decode(pt).normalize("NFC");
  } finally {
    zeroize(key);
    zeroize(pt);
  }
}
