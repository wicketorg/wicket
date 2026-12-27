import {
  base64Decode,
  base64Encode,
  be32,
  CIPHER_SUITE_PQXDH_DR,
  type CIPHER_SUITE_SK_DIST,
  concat,
  MAX_ENCRYPTED_HEADER_BYTES,
  readBe32,
  X25519_KEY_BYTES,
} from "./bytes";
import type { OwnerIdentityPublicKeys } from "./keys";
import type { InnerPlaintext } from "./padding";
import type { RawKeyPair } from "./primitives";
import { getCryptoCoreWasm, loadCryptoCoreWasm } from "./wasmLoader";

export const RATCHET_FLAG_STEADY = 0x00;
export const RATCHET_FLAG_INIT = 0x01;

export type RatchetCipherSuite =
  typeof CIPHER_SUITE_PQXDH_DR | typeof CIPHER_SUITE_SK_DIST;

export interface RatchetInitExt {
  onetimePreKeyId: number;
  ephemeralX25519Pub: Uint8Array;
  kemCiphertext: Uint8Array;
  aliceIdentityPublic: OwnerIdentityPublicKeys;
  ownerE2eeBindingProto: Uint8Array;
}

export interface RatchetHeader {
  flags: number;
  dhPub: Uint8Array;
  pn: number;
  n: number;
  initExt?: RatchetInitExt;
}

export interface RatchetEnvelope {
  cipherSuite: RatchetCipherSuite;
  header: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export interface RatchetMessageContext {
  cipherSuite?: RatchetCipherSuite;
  senderIdentityId: string;
  recipientIdentityId: string;
  conversationId: string;
  messageId: string;
}

export interface RatchetState {
  wasmBytes: Uint8Array;
}

export interface SerializedRatchetState {
  version: 2;
  wasmStateB64: string;
}

export function shouldInitiatorWin(
  localSigningKeyId: string,
  remoteSigningKeyId: string,
): boolean {
  return getCryptoCoreWasm().shouldKeepInitiatorSession(
    localSigningKeyId,
    remoteSigningKeyId,
  );
}

export function serializeRatchetHeader(header: RatchetHeader): Uint8Array {
  if (header.flags === RATCHET_FLAG_STEADY) {
    if (header.initExt) {
      throw new Error("initExt must be omitted when flags is 0x00");
    }
    if (header.dhPub.byteLength !== X25519_KEY_BYTES) {
      throw new Error("Invalid header dh_pub length");
    }
    return concat(
      Uint8Array.of(header.flags),
      header.dhPub,
      be32(header.pn),
      be32(header.n),
    );
  }
  if (header.flags === RATCHET_FLAG_INIT) {
    const ext = header.initExt;
    if (!ext) {
      throw new Error("initExt is required when flags is 0x01");
    }
    return getCryptoCoreWasm().encodeDrInitHeader(
      header.dhPub,
      header.pn,
      header.n,
      ext.onetimePreKeyId,
      ext.ephemeralX25519Pub,
      ext.kemCiphertext,
      ext.aliceIdentityPublic.x25519,
      ext.aliceIdentityPublic.mlkem768,
      ext.aliceIdentityPublic.ed25519,
      ext.ownerE2eeBindingProto,
    );
  }
  throw new Error(`Unsupported ratchet header flags: ${header.flags}`);
}

export function parseRatchetHeader(bytes: Uint8Array): RatchetHeader {
  const fixedLen = 1 + X25519_KEY_BYTES + 4 + 4;
  if (
    bytes.byteLength < fixedLen ||
    bytes.byteLength > MAX_ENCRYPTED_HEADER_BYTES
  ) {
    throw new Error("Invalid ratchet header length");
  }
  const flags = bytes[0] as number;
  if (flags === RATCHET_FLAG_STEADY) {
    if (bytes.byteLength !== fixedLen) {
      throw new Error("Unexpected trailing bytes in steady-state header");
    }
    return {
      flags,
      dhPub: bytes.slice(1, 1 + X25519_KEY_BYTES),
      pn: readBe32(bytes, 1 + X25519_KEY_BYTES),
      n: readBe32(bytes, 1 + X25519_KEY_BYTES + 4),
    };
  }
  const decoded = getCryptoCoreWasm().decodeDrInitHeader(bytes);
  try {
    return {
      flags: decoded.flags,
      dhPub: decoded.dh_pub,
      pn: decoded.pn,
      n: decoded.n,
      ...(decoded.has_init_ext
        ? {
            initExt: {
              onetimePreKeyId: decoded.onetime_prekey_id,
              ephemeralX25519Pub: decoded.ephemeral_x25519_pub,
              kemCiphertext: decoded.kem_ciphertext,
              aliceIdentityPublic: {
                x25519: decoded.ik_x25519_pub,
                mlkem768: decoded.ik_mlkem768_pub,
                ed25519: decoded.ik_ed25519_pub,
              },
              ownerE2eeBindingProto: decoded.owner_e2ee_binding_proto,
            },
          }
        : {}),
    };
  } finally {
    decoded.free();
  }
}

export function buildRatchetAad(
  ctx: RatchetMessageContext,
  header: Uint8Array,
): Uint8Array {
  const cipherSuite = ctx.cipherSuite ?? CIPHER_SUITE_PQXDH_DR;
  return getCryptoCoreWasm().buildDrAad(
    cipherSuite,
    ctx.senderIdentityId,
    ctx.recipientIdentityId,
    ctx.conversationId,
    ctx.messageId,
    header,
  );
}

export async function initInitiatorSession(
  sharedSecret: Uint8Array,
  responderSpkX25519Pub: Uint8Array,
  options: {
    dhs?: RawKeyPair;
    initExt: RatchetInitExt;
  },
): Promise<RatchetState> {
  const wasm = await loadCryptoCoreWasm();
  const ext = options.initExt;
  const dr = wasm.WasmDoubleRatchet.new_initiator(
    sharedSecret,
    responderSpkX25519Pub,
    ext.onetimePreKeyId,
    ext.ephemeralX25519Pub,
    ext.kemCiphertext,
    ext.aliceIdentityPublic.x25519,
    ext.aliceIdentityPublic.mlkem768,
    ext.aliceIdentityPublic.ed25519,
    ext.ownerE2eeBindingProto,
    options.dhs?.privateKey ?? new Uint8Array(0),
  );
  try {
    return { wasmBytes: dr.serialize() };
  } finally {
    dr.free();
  }
}

export async function initResponderSession(
  sharedSecret: Uint8Array,
  responderSpkX25519: RawKeyPair,
  acceptedInit?: {
    ephemeralX25519Pub?: Uint8Array;
    kemCiphertext?: Uint8Array;
    onetimePreKeyId?: number;
  },
): Promise<RatchetState> {
  const wasm = await loadCryptoCoreWasm();
  const empty = new Uint8Array(0);
  const dr = wasm.WasmDoubleRatchet.new_responder(
    sharedSecret,
    responderSpkX25519.privateKey,
    acceptedInit?.ephemeralX25519Pub ?? empty,
    acceptedInit?.kemCiphertext ?? empty,
    acceptedInit?.onetimePreKeyId ?? 0,
  );
  try {
    return { wasmBytes: dr.serialize() };
  } finally {
    dr.free();
  }
}

export async function ratchetEncrypt(
  state: RatchetState,
  ctx: RatchetMessageContext,
  plaintext: InnerPlaintext,
  nonceOpt?: Uint8Array,
): Promise<{ envelope: RatchetEnvelope; state: RatchetState }> {
  const wasm = await loadCryptoCoreWasm();
  const cipherSuite = ctx.cipherSuite ?? CIPHER_SUITE_PQXDH_DR;
  const dr = wasm.WasmDoubleRatchet.deserialize(state.wasmBytes);
  try {
    const out = dr.encrypt(
      cipherSuite,
      ctx.senderIdentityId,
      ctx.recipientIdentityId,
      ctx.conversationId,
      ctx.messageId,
      plaintext.contentType,
      plaintext.body,
      nonceOpt ?? new Uint8Array(0),
    );
    try {
      return {
        envelope: {
          cipherSuite: out.cipher_suite as RatchetCipherSuite,
          header: out.header,
          nonce: out.nonce,
          ciphertext: out.ciphertext,
        },
        state: { wasmBytes: dr.serialize() },
      };
    } finally {
      out.free();
    }
  } finally {
    dr.free();
  }
}

export async function ratchetDecrypt(
  state: RatchetState,
  ctx: RatchetMessageContext,
  envelope: RatchetEnvelope,
  nextDhsPrivOpt?: Uint8Array,
): Promise<{ plaintext: InnerPlaintext; state: RatchetState }> {
  const wasm = await loadCryptoCoreWasm();
  const expectedSuite = ctx.cipherSuite ?? CIPHER_SUITE_PQXDH_DR;
  if (envelope.cipherSuite !== expectedSuite) {
    throw new Error(`Cipher suite mismatch: ${envelope.cipherSuite}`);
  }
  const dr = wasm.WasmDoubleRatchet.deserialize(state.wasmBytes);
  try {
    const pt = dr.decrypt(
      envelope.cipherSuite,
      ctx.senderIdentityId,
      ctx.recipientIdentityId,
      ctx.conversationId,
      ctx.messageId,
      envelope.header,
      envelope.nonce,
      envelope.ciphertext,
      nextDhsPrivOpt ?? new Uint8Array(0),
    );
    try {
      return {
        plaintext: {
          contentType: pt.content_type,
          body: pt.body,
        },
        state: { wasmBytes: dr.serialize() },
      };
    } finally {
      pt.free();
    }
  } finally {
    dr.free();
  }
}

export async function isRatchetInitReplay(
  state: RatchetState,
  header: Uint8Array,
): Promise<boolean> {
  const wasm = await loadCryptoCoreWasm();
  const dr = wasm.WasmDoubleRatchet.deserialize(state.wasmBytes);
  try {
    return dr.is_init_replay(header);
  } finally {
    dr.free();
  }
}

export async function matchesAcceptedRatchetInit(
  state: RatchetState,
  header: Uint8Array,
): Promise<boolean> {
  const wasm = await loadCryptoCoreWasm();
  const dr = wasm.WasmDoubleRatchet.deserialize(state.wasmBytes);
  try {
    return dr.matches_accepted_init(header);
  } finally {
    dr.free();
  }
}

export async function inspectRatchetState(state: RatchetState): Promise<{
  ns: number;
  nr: number;
  pn: number;
  hasPendingInit: boolean;
  skippedCount: number;
  acceptedInitOpkId: number;
}> {
  const wasm = await loadCryptoCoreWasm();
  const dr = wasm.WasmDoubleRatchet.deserialize(state.wasmBytes);
  try {
    return {
      ns: dr.ns,
      nr: dr.nr,
      pn: dr.pn,
      hasPendingInit: dr.has_pending_init,
      skippedCount: dr.skipped_count,
      acceptedInitOpkId: dr.accepted_init_opk_id,
    };
  } finally {
    dr.free();
  }
}

export function serializeRatchetState(
  state: RatchetState,
): SerializedRatchetState {
  return {
    version: 2,
    wasmStateB64: base64Encode(state.wasmBytes),
  };
}

export function deserializeRatchetState(
  raw: SerializedRatchetState,
): RatchetState {
  if (raw.version !== 2) {
    throw new Error(`Unsupported ratchet state version: ${raw.version}`);
  }
  const bytes = base64Decode(raw.wasmStateB64);
  const dr = getCryptoCoreWasm().WasmDoubleRatchet.deserialize(bytes);
  try {
    return { wasmBytes: dr.serialize() };
  } finally {
    dr.free();
  }
}
