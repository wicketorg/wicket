import { create, toBinary } from "@bufbuild/protobuf";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  DeliverMessageRequestSchema,
  type EncryptedPayload,
  type OwnerE2EEBinding,
  OwnerE2EEBindingSchema,
  type SignedEnvelope,
  SignedEnvelopeSchema,
} from "../../gen/wicket/v1/peer_pb";
import {
  be32,
  be64,
  concat,
  ED25519_SEED_BYTES,
  lp,
  type Rng,
  SUITE_MLDSA65_ED25519_V1,
  utf8Encode,
} from "./bytes";
import {
  buildOwnerE2EEBindingTranscript,
  computeServerKeyId,
  type OwnerIdentityPublicKeys,
} from "./keys";
import { ed25519KeyPairFromSeed, ed25519Sign } from "./primitives";

/**
 * Deterministic synchronous PRNG (Mulberry32) for reproducible tests.
 */
export function makeSeededRng(seed: number): Rng {
  let state = seed >>> 0;
  return (length: number): Uint8Array => {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      state = (state + 0x6d2b79f5) >>> 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      out[i] = ((t ^ (t >>> 14)) >>> 0) & 0xff;
    }
    return out;
  };
}

export function makeCountingClock(startMs = 1_700_000_000_000): {
  now: () => number;
  advance: (ms: number) => void;
} {
  let current = startMs;
  return {
    now: () => current,
    advance: (ms: number) => {
      current += ms;
    },
  };
}

export const DELIVER_MESSAGE_PROCEDURE =
  "/wicket.v1.PeerService/DeliverMessage";
const DOMAIN_PEER_ENVELOPE = "wicket-peer-envelope-v2\x00";

export interface TestServerKeyPair {
  suiteId: string;
  keyId: string;
  publicKey: Uint8Array;
  mldsaSecretKey: Uint8Array;
  ed25519Seed: Uint8Array;
  signBinding: (pubKeys: OwnerIdentityPublicKeys) => Promise<{
    binding: OwnerE2EEBinding;
    bindingProto: Uint8Array;
    signature: Uint8Array;
  }>;
  signDeliverMessage: (params: {
    messageId: string;
    payload: EncryptedPayload;
    audience?: string;
    timestampUnix?: bigint;
    sentAtUnixMs?: bigint;
  }) => Promise<SignedEnvelope>;
}

export async function makeTestServerKeyPair(
  rng: Rng,
): Promise<TestServerKeyPair> {
  const mldsaSeed = rng(32);
  const edSeed = rng(ED25519_SEED_BYTES);
  const mldsa = ml_dsa65.keygen(mldsaSeed);
  const ed = await ed25519KeyPairFromSeed(edSeed);
  const publicKey = concat(
    be32(mldsa.publicKey.byteLength),
    mldsa.publicKey,
    ed.publicKey,
  );
  const keyId = await computeServerKeyId(SUITE_MLDSA65_ED25519_V1, publicKey);
  return {
    suiteId: SUITE_MLDSA65_ED25519_V1,
    keyId,
    publicKey,
    mldsaSecretKey: mldsa.secretKey,
    ed25519Seed: edSeed,
    signBinding: async (pubKeys: OwnerIdentityPublicKeys) => {
      const transcript = buildOwnerE2EEBindingTranscript(keyId, pubKeys);
      const mldsaSig = ml_dsa65.sign(transcript, mldsa.secretKey);
      const edSig = await ed25519Sign(edSeed, transcript);
      const signature = concat(be32(mldsaSig.byteLength), mldsaSig, edSig);
      const binding = create(OwnerE2EEBindingSchema, {
        identityX25519Pub: pubKeys.x25519,
        identityMlkem768Pub: pubKeys.mlkem768,
        identityEd25519Pub: pubKeys.ed25519,
        signingKeyId: keyId,
        serverSignature: signature,
      });
      const bindingProto = toBinary(OwnerE2EEBindingSchema, binding);
      return { binding, bindingProto, signature };
    },
    signDeliverMessage: async (params) => {
      const timestampUnix = params.timestampUnix ?? 1_700_000_000n;
      const audience = params.audience ?? "https://bob.example.com";
      const innerBytes = toBinary(
        DeliverMessageRequestSchema,
        create(DeliverMessageRequestSchema, {
          messageId: params.messageId,
          sentAtUnixMs: params.sentAtUnixMs ?? timestampUnix * 1000n,
          payload: params.payload,
        }),
      );
      const transcript = concat(
        utf8Encode(DOMAIN_PEER_ENVELOPE),
        lp(DELIVER_MESSAGE_PROCEDURE),
        lp("request"),
        lp(SUITE_MLDSA65_ED25519_V1),
        lp(keyId),
        be64(timestampUnix),
        lp(audience),
        lp(new Uint8Array(0)),
        lp(innerBytes),
      );
      const mldsaSig = ml_dsa65.sign(transcript, mldsa.secretKey);
      const edSig = await ed25519Sign(edSeed, transcript);
      const signature = concat(be32(mldsaSig.byteLength), mldsaSig, edSig);
      return create(SignedEnvelopeSchema, {
        suiteId: SUITE_MLDSA65_ED25519_V1,
        keyId,
        timestampUnix,
        payload: innerBytes,
        signature,
        audience,
      });
    },
  };
}
