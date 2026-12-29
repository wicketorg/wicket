import {
  assertLength,
  base64Decode,
  base64Encode,
  CHAIN_ID_BYTES,
  CIPHER_SUITE_SENDER_KEY,
  type Clock,
  defaultClock,
  defaultRng,
  ED25519_SIG_BYTES,
  KEY_BYTES,
  type Rng,
  readBe32,
  SENDER_KEY_CORE_HEADER_BYTES,
  SENDER_KEY_HEADER_BYTES,
} from "./bytes";
import type { InnerPlaintext } from "./padding";
import { getCryptoCoreWasm, loadCryptoCoreWasm } from "./wasmLoader";

export const SK_DIST_BODY_BYTES = 88;
export const GROUP_META_BODY_BYTES = 36;
const MAX_UINT32 = 0xffffffff;

function validateGroupMetaVersion(version: number): void {
  if (!Number.isInteger(version) || version < 1 || version > MAX_UINT32) {
    throw new RangeError(`Invalid group metadata key version: ${version}`);
  }
}

export interface SenderKeyDistributionBody {
  chainId: Uint8Array;
  chainKey: Uint8Array;
  iteration: number;
  metaKeyVersion: number;
  metaKey: Uint8Array;
}

export interface GroupMetaKeyBody {
  metaKeyVersion: number;
  metaKey: Uint8Array;
}

export function encodeSenderKeyDistributionBody(
  body: SenderKeyDistributionBody,
): Uint8Array {
  return getCryptoCoreWasm().encodeSkDistBodyBytes(
    body.chainId,
    body.chainKey,
    body.iteration,
    body.metaKeyVersion,
    body.metaKey,
  );
}

export function decodeSenderKeyDistributionBody(
  bytes: Uint8Array,
): SenderKeyDistributionBody {
  const decoded = getCryptoCoreWasm().decodeSkDistBodyBytes(bytes);
  try {
    return {
      chainId: decoded.chain_id,
      chainKey: decoded.chain_key,
      iteration: decoded.iteration,
      metaKeyVersion: decoded.meta_key_version,
      metaKey: decoded.meta_key,
    };
  } finally {
    decoded.free();
  }
}

export function encodeGroupMetaKeyBody(body: GroupMetaKeyBody): Uint8Array {
  return getCryptoCoreWasm().encodeGroupMetaBodyBytes(
    body.metaKeyVersion,
    body.metaKey,
  );
}

export function decodeGroupMetaKeyBody(bytes: Uint8Array): GroupMetaKeyBody {
  const decoded = getCryptoCoreWasm().decodeGroupMetaBodyBytes(bytes);
  try {
    return {
      metaKeyVersion: decoded.meta_key_version,
      metaKey: decoded.meta_key,
    };
  } finally {
    decoded.free();
  }
}

export interface GroupMetaKey {
  version: number;
  key: Uint8Array;
}

export function generateGroupMetaKey(
  version = 1,
  rng: Rng = defaultRng,
): GroupMetaKey {
  validateGroupMetaVersion(version);
  return { version, key: rng(KEY_BYTES) };
}

export function rotateGroupMetaKey(
  current: GroupMetaKey,
  rng: Rng = defaultRng,
): GroupMetaKey {
  return generateGroupMetaKey(current.version + 1, rng);
}

export function buildGroupNameAad(
  groupId: string,
  metaKeyVersion: number,
): Uint8Array {
  return getCryptoCoreWasm().buildGroupNameAad(groupId, metaKeyVersion);
}

export async function encryptGroupName(
  meta: GroupMetaKey,
  groupId: string,
  name: string,
  nonceOpt?: Uint8Array,
): Promise<Uint8Array> {
  const wasm = await loadCryptoCoreWasm();
  return wasm.encryptGroupName(
    meta.version,
    meta.key,
    groupId,
    name.normalize("NFC"),
    nonceOpt ?? new Uint8Array(0),
  );
}

export function peekGroupNameVersion(blob: Uint8Array): number | null {
  try {
    return getCryptoCoreWasm().peekGroupNameVersion(blob);
  } catch {
    return null;
  }
}

export async function decryptGroupName(
  keysByVersion: ReadonlyMap<number, Uint8Array>,
  groupId: string,
  blob: Uint8Array,
): Promise<{ name: string; version: number }> {
  const wasm = await loadCryptoCoreWasm();
  const version = wasm.peekGroupNameVersion(blob);
  const metaKey = keysByVersion.get(version);
  if (!metaKey) {
    throw new Error(`Missing group metadata key for version ${version}`);
  }
  const name = wasm.decryptGroupName(version, metaKey, groupId, blob);
  return { name: name.normalize("NFC"), version };
}

export interface SenderKeyState {
  chainId: Uint8Array;
  chainKey: Uint8Array;
  iteration: number;
  createdAtMs: number;
  wasmBytes: Uint8Array;
}

export interface SerializedSenderKeyState {
  version: 2;
  wasmStateB64: string;
}

export interface SenderKeyEnvelope {
  cipherSuite: typeof CIPHER_SUITE_SENDER_KEY;
  header: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export interface SenderKeyMessageContext {
  senderIdentityId: string;
  groupId: string;
  messageId: string;
}

function readSenderKeyStateMeta(wasmBytes: Uint8Array): SenderKeyState {
  const sk = getCryptoCoreWasm().WasmSenderKey.deserialize(wasmBytes);
  try {
    return {
      chainId: sk.chain_id,
      chainKey: sk.chain_key,
      iteration: sk.iteration,
      createdAtMs: Number(sk.created_at_unix_ms),
      wasmBytes: sk.serialize(),
    };
  } finally {
    sk.free();
  }
}

export function createSenderKeyState(
  _rng?: Rng,
  clock: Clock = defaultClock,
): SenderKeyState {
  const sk = getCryptoCoreWasm().WasmSenderKey.new_random(BigInt(clock()));
  try {
    return {
      chainId: sk.chain_id,
      chainKey: sk.chain_key,
      iteration: sk.iteration,
      createdAtMs: Number(sk.created_at_unix_ms),
      wasmBytes: sk.serialize(),
    };
  } finally {
    sk.free();
  }
}

export function createReceiverSenderKeyState(
  chainId: Uint8Array,
  chainKey: Uint8Array,
  iteration = 0,
  clock: Clock = defaultClock,
): SenderKeyState {
  assertLength(chainId, CHAIN_ID_BYTES, "chain_id");
  assertLength(chainKey, KEY_BYTES, "chain_key");
  const sk = getCryptoCoreWasm().WasmSenderKey.from_dist(
    chainId,
    chainKey,
    iteration,
    BigInt(clock()),
  );
  try {
    return {
      chainId: sk.chain_id,
      chainKey: sk.chain_key,
      iteration: sk.iteration,
      createdAtMs: Number(sk.created_at_unix_ms),
      wasmBytes: sk.serialize(),
    };
  } finally {
    sk.free();
  }
}

export function shouldRotateSenderKey(
  state: SenderKeyState,
  nowMs: number = defaultClock(),
): boolean {
  return getCryptoCoreWasm().shouldRotateSenderKey(
    state.iteration,
    BigInt(state.createdAtMs),
    BigInt(nowMs),
  );
}

export function parseSenderKeyHeader(header: Uint8Array): {
  chainId: Uint8Array;
  iteration: number;
  signature: Uint8Array;
} {
  if (header.byteLength !== SENDER_KEY_HEADER_BYTES) {
    throw new Error(
      `Invalid sender key header length: expected ${SENDER_KEY_HEADER_BYTES}, got ${header.byteLength}`,
    );
  }
  return {
    chainId: header.slice(0, CHAIN_ID_BYTES),
    iteration: readBe32(header, CHAIN_ID_BYTES),
    signature: header.slice(
      SENDER_KEY_CORE_HEADER_BYTES,
      SENDER_KEY_CORE_HEADER_BYTES + ED25519_SIG_BYTES,
    ),
  };
}

export function buildSenderKeyAad(
  ctx: SenderKeyMessageContext,
  coreHeader: Uint8Array,
): Uint8Array {
  return getCryptoCoreWasm().buildSkAad(
    ctx.senderIdentityId,
    ctx.groupId,
    ctx.messageId,
    coreHeader,
  );
}

export async function senderKeyEncrypt(
  state: SenderKeyState,
  ctx: SenderKeyMessageContext,
  senderEd25519Seed: Uint8Array,
  plaintext: InnerPlaintext,
  nonceOpt?: Uint8Array,
): Promise<{ envelope: SenderKeyEnvelope; state: SenderKeyState }> {
  const wasm = await loadCryptoCoreWasm();
  const sk = wasm.WasmSenderKey.deserialize(state.wasmBytes);
  try {
    const out = sk.encrypt_signed(
      ctx.senderIdentityId,
      ctx.groupId,
      ctx.messageId,
      senderEd25519Seed,
      plaintext.contentType,
      plaintext.body,
      nonceOpt ?? new Uint8Array(0),
    );
    try {
      const nextBytes = sk.serialize();
      return {
        envelope: {
          cipherSuite: CIPHER_SUITE_SENDER_KEY,
          header: out.header,
          nonce: out.nonce,
          ciphertext: out.ciphertext,
        },
        state: {
          chainId: sk.chain_id,
          chainKey: sk.chain_key,
          iteration: sk.iteration,
          createdAtMs: Number(sk.created_at_unix_ms),
          wasmBytes: nextBytes,
        },
      };
    } finally {
      out.free();
    }
  } finally {
    sk.free();
  }
}

export async function senderKeyDecrypt(
  state: SenderKeyState,
  ctx: SenderKeyMessageContext,
  senderEd25519Pub: Uint8Array,
  envelope: SenderKeyEnvelope,
): Promise<{ plaintext: InnerPlaintext; state: SenderKeyState }> {
  const wasm = await loadCryptoCoreWasm();
  if (envelope.cipherSuite !== CIPHER_SUITE_SENDER_KEY) {
    throw new Error(`Invalid sender key cipher suite: ${envelope.cipherSuite}`);
  }
  const sk = wasm.WasmSenderKey.deserialize(state.wasmBytes);
  try {
    const pt = sk.decrypt_signed(
      ctx.senderIdentityId,
      ctx.groupId,
      ctx.messageId,
      senderEd25519Pub,
      envelope.header,
      envelope.nonce,
      envelope.ciphertext,
    );
    try {
      const nextBytes = sk.serialize();
      return {
        plaintext: {
          contentType: pt.content_type,
          body: pt.body,
        },
        state: {
          chainId: sk.chain_id,
          chainKey: sk.chain_key,
          iteration: sk.iteration,
          createdAtMs: Number(sk.created_at_unix_ms),
          wasmBytes: nextBytes,
        },
      };
    } finally {
      pt.free();
    }
  } finally {
    sk.free();
  }
}

export function serializeSenderKeyState(
  state: SenderKeyState,
): SerializedSenderKeyState {
  return {
    version: 2,
    wasmStateB64: base64Encode(state.wasmBytes),
  };
}

export function deserializeSenderKeyState(
  raw: SerializedSenderKeyState,
): SenderKeyState {
  if (raw.version !== 2) {
    throw new Error(`Unsupported sender key state version: ${raw.version}`);
  }
  return readSenderKeyStateMeta(base64Decode(raw.wasmStateB64));
}

export async function inspectSenderKeySkippedCount(
  state: SenderKeyState,
): Promise<number> {
  const wasm = await loadCryptoCoreWasm();
  const sk = wasm.WasmSenderKey.deserialize(state.wasmBytes);
  try {
    return sk.skipped_count;
  } finally {
    sk.free();
  }
}

export interface SenderKeyReceiverStoreState {
  wasmBytes: Uint8Array;
  highestMetaKeyVersion: number;
}

export async function checkMetaKeyVersionMonotonic(
  currentVersion: number,
  incomingVersion: number,
): Promise<void> {
  const wasm = await loadCryptoCoreWasm();
  wasm.checkMetaKeyVersionMonotonic(currentVersion, incomingVersion);
}

export async function createSenderKeyReceiverStore(): Promise<SenderKeyReceiverStoreState> {
  const wasm = await loadCryptoCoreWasm();
  const store = new wasm.WasmSenderKeyReceiverStore();
  try {
    return {
      wasmBytes: store.serialize(),
      highestMetaKeyVersion: store.highest_meta_key_version,
    };
  } finally {
    store.free();
  }
}

export async function deserializeSenderKeyReceiverStore(
  bytes: Uint8Array,
): Promise<SenderKeyReceiverStoreState> {
  const wasm = await loadCryptoCoreWasm();
  const store = wasm.WasmSenderKeyReceiverStore.deserialize(bytes);
  try {
    return {
      wasmBytes: store.serialize(),
      highestMetaKeyVersion: store.highest_meta_key_version,
    };
  } finally {
    store.free();
  }
}

export async function installSenderKeyDistribution(
  state: SenderKeyReceiverStoreState,
  dist: SenderKeyDistributionBody,
  nowMs: number,
): Promise<SenderKeyReceiverStoreState> {
  const wasm = await loadCryptoCoreWasm();
  const store = wasm.WasmSenderKeyReceiverStore.deserialize(state.wasmBytes);
  try {
    store.install_distribution(
      dist.chainId,
      dist.chainKey,
      dist.iteration,
      dist.metaKeyVersion,
      dist.metaKey,
      BigInt(nowMs),
    );
    return {
      wasmBytes: store.serialize(),
      highestMetaKeyVersion: store.highest_meta_key_version,
    };
  } finally {
    store.free();
  }
}

export async function decryptWithSenderKeyReceiverStore(
  state: SenderKeyReceiverStoreState,
  ctx: SenderKeyMessageContext,
  senderEd25519Pub: Uint8Array,
  envelope: SenderKeyEnvelope,
  nowMs: number,
): Promise<{
  plaintext: InnerPlaintext;
  state: SenderKeyReceiverStoreState;
}> {
  const wasm = await loadCryptoCoreWasm();
  if (envelope.cipherSuite !== CIPHER_SUITE_SENDER_KEY) {
    throw new Error(`Invalid sender key cipher suite: ${envelope.cipherSuite}`);
  }
  const store = wasm.WasmSenderKeyReceiverStore.deserialize(state.wasmBytes);
  try {
    const pt = store.decrypt(
      ctx.senderIdentityId,
      ctx.groupId,
      ctx.messageId,
      senderEd25519Pub,
      envelope.header,
      envelope.nonce,
      envelope.ciphertext,
      BigInt(nowMs),
    );
    try {
      return {
        plaintext: {
          contentType: pt.content_type,
          body: pt.body,
        },
        state: {
          wasmBytes: store.serialize(),
          highestMetaKeyVersion: store.highest_meta_key_version,
        },
      };
    } finally {
      pt.free();
    }
  } finally {
    store.free();
  }
}
