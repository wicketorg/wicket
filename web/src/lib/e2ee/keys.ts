import {
  assertLength,
  base32DecodeNoPad,
  base32EncodeNoPad,
  concat,
  DOMAIN_ID_ED25519,
  DOMAIN_ID_MLKEM768,
  DOMAIN_ID_X25519,
  DOMAIN_OWNER_E2EE_BINDING,
  DOMAIN_OWNER_KEY_VAULT_AAD,
  DOMAIN_PRF_WRAP,
  DOMAIN_RECOVERY_KIT,
  DOMAIN_SIGNED_PREKEY,
  defaultRng,
  ED25519_PUB_BYTES,
  ED25519_SEED_BYTES,
  equalBytes,
  KEY_BYTES,
  lp,
  MLKEM768_PUB_BYTES,
  MLKEM768_SEED_BYTES,
  NONCE_BYTES,
  type Rng,
  TAG_BYTES,
  utf8Encode,
  X25519_KEY_BYTES,
  zeroize,
} from "./bytes";
import {
  aesGcmOpen,
  aesGcmSeal,
  ed25519KeyPairFromSeed,
  ed25519Sign,
  hkdfSha256,
  type MlKem768KeyPair,
  mlkem768KeyGen,
  type RawKeyPair,
  sha256,
  x25519KeyPairFromSeed,
} from "./primitives";
import { loadCryptoCoreWasm } from "./wasmLoader";

export const RECOVERY_KIT_VERSION = 0x01;
export const RECOVERY_KIT_BYTES = 35;
export const RECOVERY_KIT_BASE32_LEN = 56;
export const RECOVERY_KIT_URI_PREFIX = "wicket-recovery:v1:";

const RECOVERY_KIT_RAW_RE = /^[A-Z2-7]{56}$/;

export function generateMasterKey(rng: Rng = defaultRng): Uint8Array {
  return rng(KEY_BYTES);
}

async function computeRecoveryKitChecksum(
  body: Uint8Array,
): Promise<Uint8Array> {
  const digest = await sha256(concat(utf8Encode(DOMAIN_RECOVERY_KIT), body));
  return digest.subarray(0, 2);
}

export async function encodeRecoveryKitBytes(
  masterKey: Uint8Array,
): Promise<Uint8Array> {
  assertLength(masterKey, KEY_BYTES, "master key");
  const body = new Uint8Array(1 + KEY_BYTES);
  body[0] = RECOVERY_KIT_VERSION;
  body.set(masterKey, 1);
  const checksum = await computeRecoveryKitChecksum(body);
  return concat(body, checksum);
}

export async function decodeRecoveryKitBytes(
  kit: Uint8Array,
): Promise<Uint8Array> {
  if (kit.byteLength !== RECOVERY_KIT_BYTES) {
    throw new Error(
      `Invalid recovery kit length: expected ${RECOVERY_KIT_BYTES}, got ${kit.byteLength}`,
    );
  }
  if (kit[0] !== RECOVERY_KIT_VERSION) {
    throw new Error(`Unsupported recovery kit version: ${kit[0]}`);
  }
  const body = kit.subarray(0, 1 + KEY_BYTES);
  const gotChecksum = kit.subarray(1 + KEY_BYTES);
  const expectedChecksum = await computeRecoveryKitChecksum(body);
  if (!equalBytes(gotChecksum, expectedChecksum)) {
    throw new Error("Recovery kit checksum mismatch");
  }
  return body.slice(1);
}

export async function encodeRecoveryKitText(
  masterKey: Uint8Array,
): Promise<string> {
  const kit = await encodeRecoveryKitBytes(masterKey);
  const b32 = base32EncodeNoPad(kit);
  const groups: string[] = [];
  for (let i = 0; i < b32.length; i += 4) {
    groups.push(b32.slice(i, i + 4));
  }
  return groups.join("-");
}

export async function decodeRecoveryKitText(text: string): Promise<Uint8Array> {
  const trimmed = text.trim();
  let stripped = "";
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i] as string;
    if (ch === "-" || ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      continue;
    }
    stripped += ch;
  }
  if (!RECOVERY_KIT_RAW_RE.test(stripped)) {
    throw new Error("Invalid recovery kit format");
  }
  const kit = base32DecodeNoPad(stripped);
  return decodeRecoveryKitBytes(kit);
}

export async function encodeRecoveryKitUri(
  masterKey: Uint8Array,
): Promise<string> {
  const kit = await encodeRecoveryKitBytes(masterKey);
  return `${RECOVERY_KIT_URI_PREFIX}${base32EncodeNoPad(kit)}`;
}

export async function decodeRecoveryKitUri(uri: string): Promise<Uint8Array> {
  const trimmed = uri.trim();
  if (!trimmed.startsWith(RECOVERY_KIT_URI_PREFIX)) {
    throw new Error("Invalid recovery kit URI prefix");
  }
  const b32 = trimmed.slice(RECOVERY_KIT_URI_PREFIX.length);
  if (!RECOVERY_KIT_RAW_RE.test(b32)) {
    throw new Error("Invalid recovery kit URI payload");
  }
  const kit = base32DecodeNoPad(b32);
  return decodeRecoveryKitBytes(kit);
}

export interface WrappedMasterKey {
  prfSalt: Uint8Array;
  wrappedMasterKey: Uint8Array;
}

export function buildPrfVaultAad(prfCredentialId: Uint8Array): Uint8Array {
  return concat(utf8Encode(DOMAIN_OWNER_KEY_VAULT_AAD), lp(prfCredentialId));
}

export async function wrapMasterKeyWithPrf(
  masterKey: Uint8Array,
  prfOutput: Uint8Array,
  prfCredentialId: Uint8Array,
  rng: Rng = defaultRng,
  prfSalt?: Uint8Array,
): Promise<WrappedMasterKey> {
  assertLength(masterKey, KEY_BYTES, "master key");
  const salt = prfSalt ? prfSalt.slice() : rng(KEY_BYTES);
  assertLength(salt, KEY_BYTES, "PRF salt");
  const wrapKey = await hkdfSha256(
    prfOutput,
    salt,
    utf8Encode(DOMAIN_PRF_WRAP),
    KEY_BYTES,
  );
  const nonce = rng(NONCE_BYTES);
  const aad = buildPrfVaultAad(prfCredentialId);
  try {
    const ct = await aesGcmSeal(wrapKey, nonce, aad, masterKey);
    return {
      prfSalt: salt,
      wrappedMasterKey: concat(nonce, ct),
    };
  } finally {
    zeroize(wrapKey);
  }
}

export async function unwrapMasterKeyWithPrf(
  wrapped: WrappedMasterKey,
  prfOutput: Uint8Array,
  prfCredentialId: Uint8Array,
): Promise<Uint8Array> {
  assertLength(wrapped.prfSalt, KEY_BYTES, "PRF salt");
  if (wrapped.wrappedMasterKey.byteLength < NONCE_BYTES + TAG_BYTES) {
    throw new Error("Wrapped master key blob too short");
  }
  const wrapKey = await hkdfSha256(
    prfOutput,
    wrapped.prfSalt,
    utf8Encode(DOMAIN_PRF_WRAP),
    KEY_BYTES,
  );
  const nonce = wrapped.wrappedMasterKey.subarray(0, NONCE_BYTES);
  const ct = wrapped.wrappedMasterKey.subarray(NONCE_BYTES);
  const aad = buildPrfVaultAad(prfCredentialId);
  try {
    const masterKey = await aesGcmOpen(wrapKey, nonce, aad, ct);
    assertLength(masterKey, KEY_BYTES, "unwrapped master key");
    return masterKey;
  } finally {
    zeroize(wrapKey);
  }
}

export interface OwnerIdentityPublicKeys {
  x25519: Uint8Array;
  mlkem768: Uint8Array;
  ed25519: Uint8Array;
}

export interface OwnerIdentity {
  x25519: RawKeyPair;
  mlkem768: MlKem768KeyPair;
  ed25519: RawKeyPair;
  ownerIdentityId: string;
}

export function getOwnerIdentityPublicKeys(
  identity: OwnerIdentity,
): OwnerIdentityPublicKeys {
  return {
    x25519: identity.x25519.publicKey,
    mlkem768: identity.mlkem768.publicKey,
    ed25519: identity.ed25519.publicKey,
  };
}

export async function computeOwnerIdentityId(
  pubKeys: OwnerIdentityPublicKeys,
): Promise<string> {
  assertLength(pubKeys.x25519, X25519_KEY_BYTES, "identity X25519 public key");
  assertLength(
    pubKeys.mlkem768,
    MLKEM768_PUB_BYTES,
    "identity ML-KEM-768 public key",
  );
  assertLength(
    pubKeys.ed25519,
    ED25519_PUB_BYTES,
    "identity Ed25519 public key",
  );
  const wasm = await loadCryptoCoreWasm();
  return wasm.computeOwnerIdentityId(
    pubKeys.x25519,
    pubKeys.mlkem768,
    pubKeys.ed25519,
  );
}

export async function deriveOwnerIdentity(
  masterKey: Uint8Array,
): Promise<OwnerIdentity> {
  assertLength(masterKey, KEY_BYTES, "master key");
  const [x25519Seed, mlkem768Seed, ed25519Seed] = await Promise.all([
    hkdfSha256(masterKey, null, utf8Encode(DOMAIN_ID_X25519), X25519_KEY_BYTES),
    hkdfSha256(
      masterKey,
      null,
      utf8Encode(DOMAIN_ID_MLKEM768),
      MLKEM768_SEED_BYTES,
    ),
    hkdfSha256(
      masterKey,
      null,
      utf8Encode(DOMAIN_ID_ED25519),
      ED25519_SEED_BYTES,
    ),
  ]);
  try {
    const [x25519, ed25519] = await Promise.all([
      x25519KeyPairFromSeed(x25519Seed),
      ed25519KeyPairFromSeed(ed25519Seed),
    ]);
    const mlkem768 = mlkem768KeyGen(mlkem768Seed);
    const ownerIdentityId = await computeOwnerIdentityId({
      x25519: x25519.publicKey,
      mlkem768: mlkem768.publicKey,
      ed25519: ed25519.publicKey,
    });
    return { x25519, mlkem768, ed25519, ownerIdentityId };
  } finally {
    zeroize(x25519Seed);
    zeroize(mlkem768Seed);
    zeroize(ed25519Seed);
  }
}

export function buildOwnerE2EEBindingTranscript(
  signingKeyId: string,
  pubKeys: OwnerIdentityPublicKeys,
): Uint8Array {
  return concat(
    utf8Encode(DOMAIN_OWNER_E2EE_BINDING),
    lp(signingKeyId),
    lp(pubKeys.x25519),
    lp(pubKeys.mlkem768),
    lp(pubKeys.ed25519),
  );
}

export function buildSignedPreKeyTranscript(
  spkX25519Pub: Uint8Array,
  spkMlkem768Pub: Uint8Array,
): Uint8Array {
  assertLength(
    spkX25519Pub,
    X25519_KEY_BYTES,
    "signed prekey X25519 public key",
  );
  assertLength(
    spkMlkem768Pub,
    MLKEM768_PUB_BYTES,
    "signed prekey ML-KEM-768 public key",
  );
  return concat(
    utf8Encode(DOMAIN_SIGNED_PREKEY),
    lp(spkX25519Pub),
    lp(spkMlkem768Pub),
  );
}

export async function signSignedPreKey(
  identityEd25519Seed: Uint8Array,
  spkX25519Pub: Uint8Array,
  spkMlkem768Pub: Uint8Array,
): Promise<Uint8Array> {
  const transcript = buildSignedPreKeyTranscript(spkX25519Pub, spkMlkem768Pub);
  return ed25519Sign(identityEd25519Seed, transcript);
}

export async function verifySignedPreKey(
  identityEd25519Pub: Uint8Array,
  spkX25519Pub: Uint8Array,
  spkMlkem768Pub: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const wasm = await loadCryptoCoreWasm();
  try {
    wasm.verifySignedPreKey(
      identityEd25519Pub,
      spkX25519Pub,
      spkMlkem768Pub,
      signature,
    );
    return true;
  } catch {
    return false;
  }
}

export async function signOneTimePreKey(
  identityEd25519Seed: Uint8Array,
  prekeyId: number,
  opkX25519Pub: Uint8Array,
  opkMlkem768Pub: Uint8Array,
): Promise<Uint8Array> {
  const wasm = await loadCryptoCoreWasm();
  return wasm.signOneTimePreKey(
    identityEd25519Seed,
    prekeyId,
    opkX25519Pub,
    opkMlkem768Pub,
  );
}

export async function verifyOneTimePreKey(
  identityEd25519Pub: Uint8Array,
  prekeyId: number,
  opkX25519Pub: Uint8Array,
  opkMlkem768Pub: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const wasm = await loadCryptoCoreWasm();
  try {
    wasm.verifyOneTimePreKey(
      identityEd25519Pub,
      prekeyId,
      opkX25519Pub,
      opkMlkem768Pub,
      signature,
    );
    return true;
  } catch {
    return false;
  }
}

export async function verifyOwnerE2EEBinding(
  suiteId: string,
  serverPubKey: Uint8Array,
  signingKeyId: string,
  serverSignature: Uint8Array,
  pubKeys: OwnerIdentityPublicKeys,
): Promise<boolean> {
  const wasm = await loadCryptoCoreWasm();
  try {
    wasm.verifyOwnerE2EEBinding(
      suiteId,
      serverPubKey,
      signingKeyId,
      serverSignature,
      pubKeys.x25519,
      pubKeys.mlkem768,
      pubKeys.ed25519,
    );
    return true;
  } catch {
    return false;
  }
}

export async function computeServerKeyId(
  suiteId: string,
  canonicalPubKey: Uint8Array,
): Promise<string> {
  const wasm = await loadCryptoCoreWasm();
  return wasm.computeServerKeyId(suiteId, canonicalPubKey);
}
