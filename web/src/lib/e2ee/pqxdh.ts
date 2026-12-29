import { SUITE_MLDSA65_ED25519_V1 } from "./bytes";
import type { OwnerIdentity, OwnerIdentityPublicKeys } from "./keys";
import type { MlKem768KeyPair, RawKeyPair } from "./primitives";
import { loadCryptoCoreWasm } from "./wasmLoader";

export interface PreKeyBundleInput {
  suiteId?: string;
  bobSigningKeyId: string;
  bobServerPubKey: Uint8Array;
  bobBindingSigningKeyId: string;
  bobBindingSignature: Uint8Array;
  bobIdentityPublic: OwnerIdentityPublicKeys;
  signedPreKeyX25519Pub: Uint8Array;
  signedPreKeyMlkem768Pub: Uint8Array;
  signedPreKeySig: Uint8Array;
  onetimePreKeyId: number;
  onetimePreKeyX25519Pub?: Uint8Array;
  onetimePreKeyMlkem768Pub?: Uint8Array;
  onetimePreKeySig?: Uint8Array;
}

export interface PqxdhInitResult {
  sharedSecret: Uint8Array;
  onetimePreKeyId: number;
  ephemeralX25519Pub: Uint8Array;
  kemCiphertext: Uint8Array;
}

export interface PqxdhInitOptions {
  ephemeralKeyPair?: RawKeyPair;
}

export async function pqxdhInitiate(
  aliceSigningKeyId: string,
  aliceIdentity: OwnerIdentity,
  bundle: PreKeyBundleInput,
  options: PqxdhInitOptions = {},
): Promise<PqxdhInitResult> {
  const wasm = await loadCryptoCoreWasm();
  const hasOpk = bundle.onetimePreKeyId !== 0;
  const empty = new Uint8Array(0);
  const res = wasm.pqxdhInitiate(
    bundle.suiteId || SUITE_MLDSA65_ED25519_V1,
    aliceSigningKeyId,
    bundle.bobSigningKeyId,
    bundle.bobServerPubKey,
    bundle.bobBindingSigningKeyId,
    bundle.bobBindingSignature,
    aliceIdentity.x25519.privateKey,
    aliceIdentity.x25519.publicKey,
    aliceIdentity.mlkem768.publicKey,
    aliceIdentity.ed25519.publicKey,
    bundle.bobIdentityPublic.x25519,
    bundle.bobIdentityPublic.mlkem768,
    bundle.bobIdentityPublic.ed25519,
    bundle.signedPreKeyX25519Pub,
    bundle.signedPreKeyMlkem768Pub,
    bundle.signedPreKeySig,
    bundle.onetimePreKeyId,
    hasOpk ? (bundle.onetimePreKeyX25519Pub ?? empty) : empty,
    hasOpk ? (bundle.onetimePreKeyMlkem768Pub ?? empty) : empty,
    hasOpk ? (bundle.onetimePreKeySig ?? empty) : empty,
    options.ephemeralKeyPair?.privateKey ?? empty,
  );
  try {
    return {
      sharedSecret: res.shared_secret,
      onetimePreKeyId: res.onetime_prekey_id,
      ephemeralX25519Pub: res.ephemeral_x25519_pub,
      kemCiphertext: res.kem_ciphertext,
    };
  } finally {
    res.free();
  }
}

export interface PqxdhRespondParams {
  suiteId?: string;
  aliceSigningKeyId: string;
  bobSigningKeyId: string;
  aliceServerPubKey: Uint8Array;
  aliceBindingSigningKeyId: string;
  aliceBindingSignature: Uint8Array;
  aliceIdentityPublic: OwnerIdentityPublicKeys;
  bobIdentity: OwnerIdentity;
  signedPreKeyX25519: RawKeyPair;
  signedPreKeyMlkem768: MlKem768KeyPair;
  signedPreKeyMlkem768Seed: Uint8Array;
  onetimePreKeyId: number;
  onetimePreKeyX25519?: RawKeyPair;
  onetimePreKeyMlkem768?: MlKem768KeyPair;
  onetimePreKeyMlkem768Seed?: Uint8Array;
  ephemeralX25519Pub: Uint8Array;
  kemCiphertext: Uint8Array;
}

export async function pqxdhRespond(
  params: PqxdhRespondParams,
): Promise<Uint8Array> {
  const wasm = await loadCryptoCoreWasm();
  const hasOpk = params.onetimePreKeyId !== 0;
  const empty = new Uint8Array(0);
  if (
    hasOpk &&
    (!params.onetimePreKeyX25519 ||
      !params.onetimePreKeyMlkem768 ||
      !params.onetimePreKeyMlkem768Seed)
  ) {
    throw new Error(
      `Missing one-time prekey material for ID ${params.onetimePreKeyId}`,
    );
  }
  return wasm.pqxdhRespond(
    params.suiteId || SUITE_MLDSA65_ED25519_V1,
    params.aliceSigningKeyId,
    params.bobSigningKeyId,
    params.aliceServerPubKey,
    params.aliceBindingSigningKeyId,
    params.aliceBindingSignature,
    params.aliceIdentityPublic.x25519,
    params.aliceIdentityPublic.mlkem768,
    params.aliceIdentityPublic.ed25519,
    params.bobIdentity.x25519.privateKey,
    params.bobIdentity.x25519.publicKey,
    params.bobIdentity.mlkem768.publicKey,
    params.bobIdentity.ed25519.publicKey,
    params.signedPreKeyX25519.privateKey,
    params.signedPreKeyX25519.publicKey,
    params.signedPreKeyMlkem768Seed,
    params.signedPreKeyMlkem768.publicKey,
    params.onetimePreKeyId,
    hasOpk ? (params.onetimePreKeyX25519 as RawKeyPair).privateKey : empty,
    hasOpk ? (params.onetimePreKeyX25519 as RawKeyPair).publicKey : empty,
    hasOpk ? (params.onetimePreKeyMlkem768Seed as Uint8Array) : empty,
    hasOpk
      ? (params.onetimePreKeyMlkem768 as MlKem768KeyPair).publicKey
      : empty,
    params.ephemeralX25519Pub,
    params.kemCiphertext,
  );
}
