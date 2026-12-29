import {
  assertLength,
  base32DecodeNoPad,
  base32EncodeNoPad,
  be64,
  concat,
  defaultClock,
  equalBytes,
  KEY_BYTES,
  utf8Decode,
  utf8Encode,
  X25519_KEY_BYTES,
} from "./bytes";
import {
  decodeRecoveryKitText,
  decodeRecoveryKitUri,
  RECOVERY_KIT_URI_PREFIX,
} from "./keys";
import { sha256 } from "./primitives";
import { loadCryptoCoreWasm } from "./wasmLoader";

export const PAIRING_V2_URI_PREFIX = "wicket-pair-v2:";
export const PAIRING_V2_VERSION = 0x02;
export const PAIRING_TOKEN_TTL_MS = 2 * 60 * 1000;
const DOMAIN_PAIRING_V2_CHECKSUM = "wicket-pair-v2";
const PAIRING_V2_HEADER_BYTES = 1 + 8 + X25519_KEY_BYTES + 1;
const PAIRING_V2_MAX_SESSION_ID_BYTES = 128;

export interface PairingRequestV2 {
  sessionId: string;
  ephemeralPub: Uint8Array;
  expiresAtMs: number;
}

export interface PairingCodeV2 extends PairingRequestV2 {
  uri: string;
}

export interface PairingSessionInfo {
  sessionId: string;
  uri: string;
  sas: string;
  expiresAtMs: number;
}

export interface PairingApprovalPreview extends PairingRequestV2 {
  sas: string;
}

export interface PairingEphemeralKeyPair {
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

function readBe64(bytes: Uint8Array, offset: number): bigint {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigInt64(
    0,
    false,
  );
}

async function pairingV2Checksum(body: Uint8Array): Promise<Uint8Array> {
  const digest = await sha256(
    concat(utf8Encode(DOMAIN_PAIRING_V2_CHECKSUM), body),
  );
  return digest.subarray(0, 2);
}

/**
 * Encodes an out-of-band v2 pairing request (`wicket-pair-v2:...`) carrying
 * only `(session_id, ephemeral_pub, expires_at)`. Zero Master Key bytes are
 * ever included in the URI or QR code.
 */
export async function encodePairingV2Uri(
  request: PairingRequestV2,
): Promise<string> {
  assertLength(request.ephemeralPub, X25519_KEY_BYTES, "ephemeral public key");
  const sessionIdBytes = utf8Encode(request.sessionId);
  if (
    sessionIdBytes.byteLength === 0 ||
    sessionIdBytes.byteLength > PAIRING_V2_MAX_SESSION_ID_BYTES
  ) {
    throw new Error("Invalid pairing session ID length.");
  }
  const expiresAtMs = Math.floor(request.expiresAtMs);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
    throw new Error("Invalid pairing expiry timestamp.");
  }
  const body = concat(
    Uint8Array.of(PAIRING_V2_VERSION),
    be64(expiresAtMs),
    request.ephemeralPub,
    Uint8Array.of(sessionIdBytes.byteLength),
    sessionIdBytes,
  );
  const checksum = await pairingV2Checksum(body);
  return `${PAIRING_V2_URI_PREFIX}${base32EncodeNoPad(concat(body, checksum))}`;
}

export async function decodePairingV2Uri(
  uri: string,
  nowMs: number = defaultClock(),
): Promise<PairingRequestV2> {
  const trimmed = uri.trim();
  if (!trimmed.toLowerCase().startsWith(PAIRING_V2_URI_PREFIX)) {
    throw new Error("Invalid pairing code format.");
  }
  const encoded = trimmed.slice(PAIRING_V2_URI_PREFIX.length).toUpperCase();
  let bytes: Uint8Array;
  try {
    bytes = base32DecodeNoPad(encoded);
  } catch {
    throw new Error("Invalid pairing code format.");
  }
  if (bytes.byteLength < PAIRING_V2_HEADER_BYTES + 1 + 2) {
    throw new Error("Invalid pairing code length.");
  }
  if (bytes[0] !== PAIRING_V2_VERSION) {
    throw new Error("Unsupported pairing code version.");
  }
  const sessionIdLen = bytes[PAIRING_V2_HEADER_BYTES - 1] ?? 0;
  if (
    sessionIdLen === 0 ||
    sessionIdLen > PAIRING_V2_MAX_SESSION_ID_BYTES ||
    bytes.byteLength !== PAIRING_V2_HEADER_BYTES + sessionIdLen + 2
  ) {
    throw new Error("Invalid pairing code length.");
  }
  const body = bytes.subarray(0, PAIRING_V2_HEADER_BYTES + sessionIdLen);
  const gotChecksum = bytes.subarray(PAIRING_V2_HEADER_BYTES + sessionIdLen);
  const expectedChecksum = await pairingV2Checksum(body);
  if (!equalBytes(gotChecksum, expectedChecksum)) {
    throw new Error("Pairing code checksum mismatch.");
  }
  const expiresAtMs = Number(readBe64(body, 1));
  if (!Number.isFinite(expiresAtMs) || nowMs >= expiresAtMs) {
    throw new Error(
      "This pairing code has expired. Generate a new code on the device you want to unlock.",
    );
  }
  const ephemeralPub = body.slice(9, 9 + X25519_KEY_BYTES);
  const sessionId = utf8Decode(body.subarray(PAIRING_V2_HEADER_BYTES));
  return { sessionId, ephemeralPub, expiresAtMs };
}

export async function generatePairingEphemeralKeyPair(): Promise<PairingEphemeralKeyPair> {
  const wasm = await loadCryptoCoreWasm();
  const kp = wasm.generatePairingEphemeralKeypair();
  try {
    return {
      privateKey: kp.private_key,
      publicKey: kp.public_key,
    };
  } finally {
    kp.free();
  }
}

export async function derivePairingSas(
  sessionId: string,
  ephemeralPub: Uint8Array,
): Promise<string> {
  const wasm = await loadCryptoCoreWasm();
  return wasm.derivePairingSas(sessionId, ephemeralPub);
}

export async function sealPairingMasterKey(
  receiverEphemeralPub: Uint8Array,
  sessionId: string,
  masterKey: Uint8Array,
): Promise<Uint8Array> {
  assertLength(receiverEphemeralPub, X25519_KEY_BYTES, "ephemeral public key");
  assertLength(masterKey, KEY_BYTES, "master key");
  const wasm = await loadCryptoCoreWasm();
  return wasm.sealPairingMasterKey(
    receiverEphemeralPub,
    sessionId,
    masterKey,
    new Uint8Array(0),
    new Uint8Array(0),
  );
}

export async function unsealPairingMasterKey(
  receiverEphemeralPriv: Uint8Array,
  receiverEphemeralPub: Uint8Array,
  sessionId: string,
  sealedPayload: Uint8Array,
): Promise<Uint8Array> {
  assertLength(
    receiverEphemeralPriv,
    X25519_KEY_BYTES,
    "ephemeral private key",
  );
  assertLength(receiverEphemeralPub, X25519_KEY_BYTES, "ephemeral public key");
  const wasm = await loadCryptoCoreWasm();
  try {
    return wasm.unsealPairingMasterKey(
      receiverEphemeralPriv,
      receiverEphemeralPub,
      sessionId,
      sealedPayload,
    );
  } catch {
    throw new Error(
      "Could not decrypt pairing payload. It may have been tampered with or created for a different session.",
    );
  }
}

/**
 * Parses either a grouped/raw 14x4 Recovery Kit key or a
 * `wicket-recovery:v1:...` QR URI.
 */
export async function parseRecoveryInput(input: string): Promise<Uint8Array> {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Enter your Recovery Kit key.");
  }
  if (trimmed.toLowerCase().startsWith(RECOVERY_KIT_URI_PREFIX)) {
    const payload = trimmed.slice(RECOVERY_KIT_URI_PREFIX.length).toUpperCase();
    return decodeRecoveryKitUri(`${RECOVERY_KIT_URI_PREFIX}${payload}`);
  }
  return decodeRecoveryKitText(trimmed.toUpperCase());
}
