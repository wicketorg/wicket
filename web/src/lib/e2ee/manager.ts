import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import {
  type Contact,
  type Conversation,
  type GetKeyVaultResponse,
  type GroupInvite,
  type Message,
  MessageDirection,
  type PendingSenderKeyDistribution,
} from "../../gen/wicket/v1/client_pb";
import {
  DeliverMessageRequestSchema,
  type EncryptedPayload,
  EncryptedPayloadSchema,
  type OwnerE2EEBinding,
  OwnerE2EEBindingSchema,
} from "../../gen/wicket/v1/peer_pb";
import type { ClientApiClient } from "../api";
import {
  base64Decode,
  base64Encode,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SENDER_KEY,
  CIPHER_SUITE_SK_DIST,
  type Clock,
  CONTENT_TYPE_GROUP_META,
  CONTENT_TYPE_SK_DIST,
  defaultClock,
  defaultRng,
  equalBytes,
  KEY_BYTES,
  type Rng,
  SUITE_MLDSA65_ED25519_V1,
  utf8Decode,
  utf8Encode,
  zeroize,
} from "./bytes";
import { isPermanentDecryptError } from "./decryptErrors";
import {
  computeOwnerIdentityId,
  deriveOwnerIdentity,
  encodeRecoveryKitText,
  encodeRecoveryKitUri,
  generateMasterKey,
  type OwnerIdentity,
  type OwnerIdentityPublicKeys,
  signOneTimePreKey,
  signSignedPreKey,
  unwrapMasterKeyWithPrf,
  verifyOwnerE2EEBinding,
  verifySignedPreKey,
  wrapMasterKeyWithPrf,
} from "./keys";
import {
  decodePairingV2Uri,
  derivePairingSas,
  encodePairingV2Uri,
  generatePairingEphemeralKeyPair,
  type PairingApprovalPreview,
  type PairingRequestV2,
  type PairingSessionInfo,
  parseRecoveryInput,
  sealPairingMasterKey,
  unsealPairingMasterKey,
} from "./pairing";
import { pqxdhInitiate, pqxdhRespond } from "./pqxdh";
import {
  generateX25519KeyPair,
  type MlKem768KeyPair,
  mlkem768KeyGen,
  type RawKeyPair,
} from "./primitives";
import {
  deserializeRatchetState,
  initInitiatorSession,
  initResponderSession,
  inspectRatchetState,
  isRatchetInitReplay,
  matchesAcceptedRatchetInit,
  parseRatchetHeader,
  RATCHET_FLAG_INIT,
  type RatchetInitExt,
  ratchetDecrypt,
  ratchetEncrypt,
  type SerializedRatchetState,
  serializeRatchetState,
  shouldInitiatorWin,
} from "./ratchet";
import {
  createSenderKeyReceiverStore,
  createSenderKeyState,
  decodeGroupMetaKeyBody,
  decodeSenderKeyDistributionBody,
  decryptGroupName,
  decryptWithSenderKeyReceiverStore,
  deserializeSenderKeyReceiverStore,
  deserializeSenderKeyState,
  encodeGroupMetaKeyBody,
  encodeSenderKeyDistributionBody,
  encryptGroupName,
  type GroupMetaKey,
  generateGroupMetaKey,
  installSenderKeyDistribution,
  peekGroupNameVersion,
  rotateGroupMetaKey,
  type SenderKeyState,
  type SerializedSenderKeyState,
  senderKeyEncrypt,
  serializeSenderKeyState,
  shouldRotateSenderKey,
} from "./sender-keys";
import {
  createIndexedDbKeyCache,
  type KeyCache,
  type SealedPendingDistribution,
} from "./storage";
import {
  decryptContactNickname,
  decryptRatchetState,
  decryptVaultMessage,
  encryptContactNickname,
  encryptRatchetState,
  encryptVaultMessage,
} from "./vault";
import { loadCryptoCoreWasm } from "./wasmLoader";

export const OWNER_PREKEYS_SESSION_ID = "owner-prekeys";
export const PREKEY_BATCH_SIZE = 20;
export const PREKEY_REPLENISH_THRESHOLD = 10;
export const HISTORY_DECRYPT_CHUNK_SIZE = 20;
export const UNDECRYPTABLE_TEXT = "Unable to decrypt message";
export const ENCRYPTED_PREVIEW_LOCKED = "Encrypted message";
export const DECRYPTING_PREVIEW = "Decrypting...";

const DM_SESSION_PREFIX = "dm:";
const PEER_PIN_PREFIX = "peer-pin:";
const GROUP_META_SESSION_PREFIX = "group-meta:";
const GROUP_SENDER_SELF_PREFIX = "group-sk-self:";
const GROUP_SENDER_PEER_PREFIX = "group-sk-peer:";
const PENDING_DIST_CACHE_PREFIX = "sk-dist-cache:";
const DELIVER_MESSAGE_PROCEDURE = "/wicket.v1.PeerService/DeliverMessage";
const MAX_CAS_RETRIES = 8;
const MAX_COMPLETED_DISTRIBUTIONS = 1024;
const SELF_REMOVAL_ECHO_TTL_MS = 60_000;
const PARTIAL_ROTATION_WARNING =
  "Could not distribute rotated group keys to all members. Retry rotation to finish.";
const DEFAULT_ROTATION_WARNING =
  "Could not rotate group keys. Retry to revoke access.";

class PartialGroupRotationError extends Error {
  constructor(failedCount: number) {
    super(
      `Failed to distribute rotated group keys to ${failedCount} member(s).`,
    );
    this.name = "PartialGroupRotationError";
  }
}

function formatGroupRotationWarning(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return DEFAULT_ROTATION_WARNING;
  }
  if (
    trimmed === PARTIAL_ROTATION_WARNING ||
    trimmed === DEFAULT_ROTATION_WARNING ||
    /could not be rotated/i.test(trimmed) ||
    /could not distribute rotated group keys/i.test(trimmed)
  ) {
    return trimmed;
  }
  return `Group keys could not be rotated (${trimmed}). Retry to revoke access.`;
}

function dmSessionId(peerId: string): string {
  return `${DM_SESSION_PREFIX}${peerId}`;
}

function peerPinSessionId(peerId: string): string {
  return `${PEER_PIN_PREFIX}${peerId}`;
}

function groupMetaSessionId(groupId: string): string {
  return `${GROUP_META_SESSION_PREFIX}${groupId}`;
}

function groupSenderSelfSessionId(groupId: string): string {
  return `${GROUP_SENDER_SELF_PREFIX}${groupId}`;
}

function groupSenderPeerSessionId(
  groupId: string,
  senderIdentityId: string,
): string {
  return `${GROUP_SENDER_PEER_PREFIX}${groupId}:${senderIdentityId}`;
}

function pendingDistributionCacheSessionId(distributionId: string): string {
  return `${PENDING_DIST_CACHE_PREFIX}${distributionId}`;
}

interface SerializedCachedDistribution {
  contentType: string;
  bodyB64: string;
  senderIdentityId: string;
  senderEd25519PubB64: string;
}

interface SerializedRawKeyPair {
  priv: string;
  pub: string;
}

interface SerializedKemKeyPair {
  sec: string;
  pub: string;
  seed: string;
}

interface SerializedOneTimePreKey {
  id: number;
  x25519: SerializedRawKeyPair;
  mlkem768: SerializedKemKeyPair;
  consumed?: boolean;
  uploaded?: boolean;
}

interface SerializedOwnerPreKeys {
  version: 1;
  nextOneTimePreKeyId?: number;
  signedPreKey: {
    x25519: SerializedRawKeyPair;
    mlkem768: SerializedKemKeyPair;
    sig: string;
  };
  oneTimePreKeys: SerializedOneTimePreKey[];
}

interface SerializedGroupMetaState {
  version: 1;
  currentVersion: number;
  keys: Record<string, string>;
  /** Maps peerId -> metadata key version distributed to that peer. */
  distributedTo?: Record<string, number>;
  pendingMetaKeyRotation?: boolean;
  pendingSenderKeyRotation?: boolean;
  rotationWarning?: string;
}

interface SerializedSelfSenderKeyRecord {
  version: 1;
  senderKey: SerializedSenderKeyState;
  distributedTo: Record<string, string>;
  lastRotatedServerKeyId?: string;
}

interface SerializedPeerSenderKeyRecord {
  version: 3;
  senderIdentityId: string;
  senderEd25519Pub: string;
  receiverStoreB64: string;
}

interface SerializedPeerPinServerKey {
  suiteId: string;
  publicKey: string;
}

interface SerializedPeerPin {
  version: 1;
  peerId: string;
  ownerIdentityId: string;
  identityX25519Pub: string;
  identityMlkem768Pub: string;
  identityEd25519Pub: string;
  serverKeyId: string;
  serverSuiteId: string;
  serverPublicKey: string;
  serverKeys: Record<string, SerializedPeerPinServerKey>;
}

interface PeerPinEntry {
  version: bigint;
  record: SerializedPeerPin;
}

export interface RecoveryKitBundle {
  recoveryText: string;
  recoveryUri: string;
}

export type PairingClientState =
  | { phase: "idle" }
  | { phase: "starting"; seq: number }
  | { phase: "active"; seq: number; session: PairingSessionInfo }
  | { phase: "unlocking"; seq: number; session: PairingSessionInfo }
  | { phase: "expired"; seq: number }
  | { phase: "error"; seq: number; message: string };

export type VaultState =
  | { phase: "checking" }
  | { phase: "needs_setup"; substate: "generating" }
  | {
      phase: "needs_setup";
      substate: "awaiting_kit_confirm";
      kit: RecoveryKitBundle;
    }
  | { phase: "needs_setup"; substate: "error"; error: Error }
  | { phase: "locked"; pairing: PairingClientState }
  | { phase: "unlocked" };

export type E2EEInvalidationScope =
  "messages" | "group_names" | "contact_nicknames";

export interface E2EEScopeVersions {
  readonly messages: number;
  readonly groupNames: number;
  readonly contactNicknames: number;
}

const ALL_INVALIDATION_SCOPES: readonly E2EEInvalidationScope[] = [
  "messages",
  "group_names",
  "contact_nicknames",
];

export interface PendingVaultSave {
  conversationId: string;
  messageId: string;
  vaultNonce: Uint8Array;
  vaultCiphertext: Uint8Array;
}

export type MessageDecryptState =
  | {
      phase: "decrypting";
      promise: Promise<DecryptedMessageResult>;
    }
  | {
      phase: "decrypted_persisted";
      text: string;
    }
  | {
      phase: "decrypted_pending_vault_save";
      text: string;
      pendingSave: PendingVaultSave;
    }
  | {
      phase: "locked_pending_vault_save";
      pendingSave: PendingVaultSave;
    }
  | {
      phase: "permanently_undecryptable";
    };

export type PeerTofuPinState =
  | { phase: "unpinned" }
  | {
      phase: "pinned";
      version: bigint;
      record: SerializedPeerPin;
    };

export type PeerTofuPinRejectReason =
  | "missing_or_rolled_back"
  | "version_rollback"
  | "identity_mismatch"
  | "server_key_mismatch";

export type PeerTofuPinTransition =
  | {
      action: "create_initial";
      nextVersion: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "verified_unchanged";
      version: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "rotate_server_key";
      expectedVersion: bigint;
      nextVersion: bigint;
      record: SerializedPeerPin;
    }
  | {
      action: "reject";
      reason: PeerTofuPinRejectReason;
      message: string;
    };

export type RatchetVersionFloorState =
  { phase: "untracked" } | { phase: "tracked"; floor: bigint };

export type RatchetVersionCheckResult =
  | { ok: true; nextState: RatchetVersionFloorState }
  | {
      ok: false;
      reason: "missing_state" | "version_rollback";
      message: string;
    };

export function evaluateRatchetVersionFloor(
  sessionId: string,
  localState: RatchetVersionFloorState,
  remoteExists: boolean,
  remoteVersion: bigint,
): RatchetVersionCheckResult {
  if (!remoteExists) {
    if (localState.phase === "tracked" && localState.floor > 0n) {
      return {
        ok: false,
        reason: "missing_state",
        message: `Encrypted session state rollback detected or state missing for ${sessionId} (expected version >= ${localState.floor}). If you restored the server from a backup, reset local sync state in Settings.`,
      };
    }
    return { ok: true, nextState: localState };
  }
  if (localState.phase === "tracked" && remoteVersion < localState.floor) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `Encrypted session state rollback detected for ${sessionId} (server version ${remoteVersion}, local floor ${localState.floor}). If you restored the server from a backup, reset local sync state in Settings.`,
    };
  }
  return { ok: true, nextState: { phase: "tracked", floor: remoteVersion } };
}

function samePeerPinIdentity(
  a: SerializedPeerPin,
  b: SerializedPeerPin,
): boolean {
  return (
    a.ownerIdentityId === b.ownerIdentityId &&
    a.identityX25519Pub === b.identityX25519Pub &&
    a.identityMlkem768Pub === b.identityMlkem768Pub &&
    a.identityEd25519Pub === b.identityEd25519Pub
  );
}

export function evaluatePeerTofuPinTransition(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
  candidate: {
    ownerIdentityId: string;
    identityPublic: OwnerIdentityPublicKeys;
    serverKeyId: string;
    serverSuiteId: string;
    serverPublicKey: Uint8Array;
  },
  hasExistingSession: boolean,
): PeerTofuPinTransition {
  if (remoteState.phase === "unpinned") {
    if (localState.phase === "pinned" || hasExistingSession) {
      return {
        action: "reject",
        reason: "missing_or_rolled_back",
        message: `TOFU pin missing or rolled back for peer ${peerId}.`,
      };
    }
    const record: SerializedPeerPin = {
      version: 1,
      peerId,
      ownerIdentityId: candidate.ownerIdentityId,
      identityX25519Pub: base64Encode(candidate.identityPublic.x25519),
      identityMlkem768Pub: base64Encode(candidate.identityPublic.mlkem768),
      identityEd25519Pub: base64Encode(candidate.identityPublic.ed25519),
      serverKeyId: candidate.serverKeyId,
      serverSuiteId: candidate.serverSuiteId,
      serverPublicKey: base64Encode(candidate.serverPublicKey),
      serverKeys: {
        [candidate.serverKeyId]: {
          suiteId: candidate.serverSuiteId,
          publicKey: base64Encode(candidate.serverPublicKey),
        },
      },
    };
    return { action: "create_initial", nextVersion: 1n, record };
  }

  const stored = remoteState.record;
  if (localState.phase === "pinned") {
    if (remoteState.version < localState.version) {
      return {
        action: "reject",
        reason: "version_rollback",
        message: `TOFU pin rollback detected for peer ${peerId}.`,
      };
    }
    if (!samePeerPinIdentity(stored, localState.record)) {
      return {
        action: "reject",
        reason: "identity_mismatch",
        message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
      };
    }
  }
  if (
    stored.ownerIdentityId !== candidate.ownerIdentityId ||
    !equalBytes(
      base64Decode(stored.identityX25519Pub),
      candidate.identityPublic.x25519,
    ) ||
    !equalBytes(
      base64Decode(stored.identityMlkem768Pub),
      candidate.identityPublic.mlkem768,
    ) ||
    !equalBytes(
      base64Decode(stored.identityEd25519Pub),
      candidate.identityPublic.ed25519,
    )
  ) {
    return {
      action: "reject",
      reason: "identity_mismatch",
      message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
    };
  }

  const existingServerKey =
    stored.serverKeys?.[candidate.serverKeyId] ??
    (localState.phase === "pinned"
      ? localState.record.serverKeys?.[candidate.serverKeyId]
      : undefined);
  if (existingServerKey) {
    if (
      existingServerKey.suiteId !== candidate.serverSuiteId ||
      !equalBytes(
        base64Decode(existingServerKey.publicKey),
        candidate.serverPublicKey,
      )
    ) {
      return {
        action: "reject",
        reason: "server_key_mismatch",
        message: `Peer server key mismatch for ${peerId} (TOFU pin mismatch).`,
      };
    }
    return {
      action: "verified_unchanged",
      version: remoteState.version,
      record: stored,
    };
  }

  const updated: SerializedPeerPin = {
    ...stored,
    serverKeyId: candidate.serverKeyId,
    serverSuiteId: candidate.serverSuiteId,
    serverPublicKey: base64Encode(candidate.serverPublicKey),
    serverKeys: {
      ...stored.serverKeys,
      [candidate.serverKeyId]: {
        suiteId: candidate.serverSuiteId,
        publicKey: base64Encode(candidate.serverPublicKey),
      },
    },
  };
  return {
    action: "rotate_server_key",
    expectedVersion: remoteState.version,
    nextVersion: remoteState.version + 1n,
    record: updated,
  };
}

export function validatePeerTofuPinIntact(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
):
  | { ok: true }
  | { ok: false; reason: PeerTofuPinRejectReason; message: string } {
  if (localState.phase === "unpinned") {
    return { ok: true };
  }
  if (remoteState.phase === "unpinned") {
    return {
      ok: false,
      reason: "missing_or_rolled_back",
      message: `TOFU pin missing or rolled back for peer ${peerId}.`,
    };
  }
  if (remoteState.version < localState.version) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `TOFU pin rollback detected for peer ${peerId}.`,
    };
  }
  if (!samePeerPinIdentity(remoteState.record, localState.record)) {
    return {
      ok: false,
      reason: "identity_mismatch",
      message: `Peer identity key changed for ${peerId} (TOFU pin mismatch).`,
    };
  }
  return { ok: true };
}

export function validatePeerPinServerKey(
  peerId: string,
  localState: PeerTofuPinState,
  remoteState: PeerTofuPinState,
  keyId: string,
  suiteId: string,
  publicKey: Uint8Array,
  hasExistingSession: boolean,
):
  | { ok: true }
  | { ok: false; reason: PeerTofuPinRejectReason; message: string } {
  if (remoteState.phase === "unpinned") {
    if (localState.phase === "pinned" || hasExistingSession) {
      return {
        ok: false,
        reason: "missing_or_rolled_back",
        message: `TOFU pin missing or rolled back for peer ${peerId}.`,
      };
    }
    return { ok: true };
  }
  if (
    localState.phase === "pinned" &&
    remoteState.version < localState.version
  ) {
    return {
      ok: false,
      reason: "version_rollback",
      message: `TOFU pin rollback detected for peer ${peerId}.`,
    };
  }
  const pinnedKey =
    remoteState.record.serverKeys?.[keyId] ??
    (localState.phase === "pinned"
      ? localState.record.serverKeys?.[keyId]
      : undefined);
  if (
    pinnedKey &&
    (pinnedKey.suiteId !== suiteId ||
      !equalBytes(base64Decode(pinnedKey.publicKey), publicKey))
  ) {
    return {
      ok: false,
      reason: "server_key_mismatch",
      message: `Peer server key mismatch for ${peerId} (TOFU pin mismatch).`,
    };
  }
  return { ok: true };
}

export interface E2EESnapshot {
  vaultState: VaultState;
  vault: GetKeyVaultResponse | null;
  decryptErrorCount: number;
  version: number;
  scopeVersions: E2EEScopeVersions;
}

export interface DecryptedMessageResult {
  ok: boolean;
  text: string;
  contentType?: string;
}

export interface E2EEManagerOptions {
  client: ClientApiClient;
  keyCache?: KeyCache;
  rng?: Rng;
  clock?: Clock;
  generateId?: () => string;
  yieldFn?: () => Promise<void>;
  localSigningKeyId?: string;
}

export function defaultGenerateId(): string {
  return globalThis.crypto.randomUUID();
}

export function defaultYield(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

function toRawKeyPair(s: SerializedRawKeyPair): RawKeyPair {
  return {
    privateKey: base64Decode(s.priv),
    publicKey: base64Decode(s.pub),
  };
}

function toKemKeyPair(s: SerializedKemKeyPair): MlKem768KeyPair {
  return {
    secretKey: base64Decode(s.sec),
    publicKey: base64Decode(s.pub),
  };
}

function bindingMatchesIdentity(
  binding: OwnerE2EEBinding | undefined,
  identity: OwnerIdentity,
): boolean {
  if (
    !binding ||
    binding.identityX25519Pub.byteLength === 0 ||
    binding.identityMlkem768Pub.byteLength === 0 ||
    binding.identityEd25519Pub.byteLength === 0
  ) {
    return false;
  }
  return (
    equalBytes(binding.identityX25519Pub, identity.x25519.publicKey) &&
    equalBytes(binding.identityMlkem768Pub, identity.mlkem768.publicKey) &&
    equalBytes(binding.identityEd25519Pub, identity.ed25519.publicKey)
  );
}

function toProtoPayload(envelope: {
  cipherSuite: string;
  header: Uint8Array;
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}): EncryptedPayload {
  return create(EncryptedPayloadSchema, {
    cipherSuite: envelope.cipherSuite,
    header: envelope.header,
    nonce: envelope.nonce,
    ciphertext: envelope.ciphertext,
  });
}

function messageCacheKey(conversationId: string, messageId: string): string {
  return `${conversationId}:${messageId}`;
}

const IDLE_PAIRING_STATE: PairingClientState = { phase: "idle" };

function zeroizeIdentity(identity: OwnerIdentity): void {
  zeroize(identity.x25519.privateKey);
  zeroize(identity.mlkem768.secretKey);
  zeroize(identity.ed25519.privateKey);
}

export class E2EEManager {
  private readonly client: ClientApiClient;
  readonly keyCache: KeyCache;
  private readonly rng: Rng;
  private readonly clock: Clock;
  private readonly generateId: () => string;
  private readonly yieldFn: () => Promise<void>;

  private masterKey: Uint8Array | null = null;
  private identity: OwnerIdentity | null = null;
  private localSigningKeyId = "";
  private localBindingProto: Uint8Array | null = null;
  private setupKitConfirmed = true;
  private authEpoch = 0;
  private vaultState: VaultState = { phase: "checking" };
  private vault: GetKeyVaultResponse | null = null;
  private snapshotVersion = 0;
  private scopeVersions: E2EEScopeVersions = {
    messages: 0,
    groupNames: 0,
    contactNicknames: 0,
  };
  private snapshot: E2EESnapshot = {
    vaultState: { phase: "checking" },
    vault: null,
    decryptErrorCount: 0,
    version: 0,
    scopeVersions: {
      messages: 0,
      groupNames: 0,
      contactNicknames: 0,
    },
  };
  private inflightBoot: { epoch: number; promise: Promise<void> } | null = null;
  private inflightInit: {
    epoch: number;
    promise: Promise<RecoveryKitBundle>;
  } | null = null;
  private inflightOpkReplenish: Promise<void> | null = null;
  private activePairingSession: {
    sessionId: string;
    ephemeralPriv: Uint8Array;
    ephemeralPub: Uint8Array;
    expiresAtMs: number;
    uri: string;
    sas: string;
  } | null = null;
  private pairingStartSeq = 0;
  private inflightPairingUnlock: Promise<boolean> | null = null;
  private decryptErrorCount = 0;

  private readonly peerIdentityCache = new Map<
    string,
    {
      ownerIdentityId: string;
      ed25519Pub: Uint8Array;
      serverPublicKey: Uint8Array;
      suiteId: string;
      signingKeyId: string;
    }
  >();
  private readonly peerServerKeyCache = new Map<
    string,
    { publicKey: Uint8Array; suiteId: string; keyId: string }
  >();
  private readonly pinnedPeers = new Map<string, PeerPinEntry>();

  private readonly messageStates = new Map<string, MessageDecryptState>();
  private readonly inflightVaultSaves = new Map<string, Promise<boolean>>();
  private readonly inflightVaultRechecks = new Map<
    string,
    { targetIds: Set<string>; promise: Promise<Map<string, Message>> }
  >();
  private readonly sealedPendingDistributions = new Map<
    string,
    SealedPendingDistribution
  >();
  private readonly groupNames = new Map<string, string>();
  private readonly groupMetaKeys = new Map<string, Map<number, Uint8Array>>();
  private readonly contactNicknames = new Map<string, string>();
  private readonly pendingSenderKeyRotation = new Set<string>();
  private readonly pendingMetaKeyRotation = new Set<string>();
  private readonly groupRotationWarnings = new Map<string, string>();
  private readonly pendingOpkConsumes = new Set<number>();
  private readonly processedMembershipEventIds = new Set<string>();
  private readonly handledSelfRemovals = new Map<string, number[]>();
  private readonly inflightDistributions = new Map<
    string,
    Promise<"applied" | "discarded" | "retry">
  >();
  private readonly completedDistributions = new Map<
    string,
    "applied" | "discarded"
  >();
  private readonly localRatchetVersions = new Map<string, bigint>();
  private readonly listeners = new Set<() => void>();

  constructor(options: E2EEManagerOptions) {
    this.client = options.client;
    this.keyCache = options.keyCache ?? createIndexedDbKeyCache();
    this.rng = options.rng ?? defaultRng;
    this.clock = options.clock ?? defaultClock;
    this.generateId = options.generateId ?? defaultGenerateId;
    this.yieldFn = options.yieldFn ?? defaultYield;
    this.localSigningKeyId = options.localSigningKeyId ?? "";
    this.snapshot = {
      vaultState: this.vaultState,
      vault: this.vault,
      decryptErrorCount: this.decryptErrorCount,
      version: this.snapshotVersion,
      scopeVersions: this.scopeVersions,
    };
  }

  subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  getSnapshot(): E2EESnapshot {
    return this.snapshot;
  }

  getVaultState(): VaultState {
    return this.vaultState;
  }

  getPairingState(): PairingClientState {
    return this.vaultState.phase === "locked"
      ? this.vaultState.pairing
      : IDLE_PAIRING_STATE;
  }

  getVault(): GetKeyVaultResponse | null {
    return this.vault;
  }

  setVault(vault: GetKeyVaultResponse): void {
    if (this.vault === vault) {
      return;
    }
    this.vault = vault;
    this.emit();
  }

  setInitialStatus(status: VaultState["phase"]): void {
    if (status === "checking") {
      this.vaultState = { phase: "checking" };
    } else if (status === "locked") {
      this.vaultState = { phase: "locked", pairing: this.getPairingState() };
    } else if (status === "unlocked") {
      this.vaultState = { phase: "unlocked" };
    } else {
      this.vaultState = { phase: "needs_setup", substate: "generating" };
    }
    this.rebuildSnapshot();
  }

  private rebuildSnapshot(
    bumpVersion = true,
    scopes?: readonly E2EEInvalidationScope[],
  ): void {
    if (bumpVersion) {
      this.snapshotVersion += 1;
    }
    if (scopes && scopes.length > 0) {
      let messages = this.scopeVersions.messages;
      let groupNames = this.scopeVersions.groupNames;
      let contactNicknames = this.scopeVersions.contactNicknames;
      for (const scope of scopes) {
        switch (scope) {
          case "messages":
            messages += 1;
            break;
          case "group_names":
            groupNames += 1;
            break;
          case "contact_nicknames":
            contactNicknames += 1;
            break;
        }
      }
      this.scopeVersions = { messages, groupNames, contactNicknames };
    }
    this.snapshot = {
      vaultState: this.vaultState,
      vault: this.vault,
      decryptErrorCount: this.decryptErrorCount,
      version: this.snapshotVersion,
      scopeVersions: this.scopeVersions,
    };
  }

  private setVaultState(next: VaultState): void {
    const prevPhase = this.vaultState.phase;
    this.vaultState = next;
    const scopes =
      prevPhase !== next.phase &&
      (next.phase === "unlocked" || next.phase === "locked")
        ? ALL_INVALIDATION_SCOPES
        : undefined;
    this.emit({ scopes });
  }

  private setPairingState(next: PairingClientState): void {
    if (this.vaultState.phase !== "locked") {
      return;
    }
    this.vaultState = { phase: "locked", pairing: next };
    this.emit();
  }

  private emit(options?: {
    bumpVersion?: boolean;
    scopes?: readonly E2EEInvalidationScope[];
  }): void {
    this.rebuildSnapshot(options?.bumpVersion ?? true, options?.scopes);
    for (const listener of this.listeners) {
      listener();
    }
  }

  setLocalSigningKeyId(keyId: string): void {
    this.localSigningKeyId = keyId;
  }

  nowMs(): number {
    return this.clock();
  }

  getLocalSigningKeyId(): string {
    return this.localSigningKeyId;
  }

  handlePeerServerKeyRotated(peerId: string): void {
    this.peerServerKeyCache.delete(peerId);
    this.peerIdentityCache.delete(peerId);
  }

  async handleLocalServerKeyRotated(newKeyId: string): Promise<void> {
    if (newKeyId) {
      this.localSigningKeyId = newKeyId;
    }
    this.localBindingProto = null;
    if (!this.isUnlocked()) {
      return;
    }
    const vault = await this.client.getKeyVault({});
    if (vault.identityBinding) {
      this.localBindingProto = toBinary(
        OwnerE2EEBindingSchema,
        vault.identityBinding,
      );
      if (!newKeyId && vault.identityBinding.signingKeyId) {
        this.localSigningKeyId = vault.identityBinding.signingKeyId;
      }
    }
    const convsResp = await this.client.listConversations({});
    for (const conv of convsResp.conversations) {
      if (conv.kind !== "group" || conv.leftAtUnixMs !== 0n) {
        continue;
      }
      this.pendingSenderKeyRotation.add(conv.id);
      await this.markGroupRotationPending(conv.id, {
        senderKey: true,
      }).catch(() => {});
      try {
        await this.rotateGroupKeys(conv.id, { rotateMetaKey: false });
      } catch {
        // Keep marked in pendingSenderKeyRotation for retry.
      }
    }
    this.emit({ scopes: ["messages", "group_names"] });
  }

  isUnlocked(): boolean {
    return this.masterKey !== null && this.identity !== null;
  }

  isSetupKitConfirmed(): boolean {
    return this.setupKitConfirmed;
  }

  confirmSetupKit(): void {
    this.setupKitConfirmed = true;
    if (this.isUnlocked()) {
      this.setVaultState({ phase: "unlocked" });
      this.syncAfterUnlock();
    } else {
      this.emit();
    }
  }

  syncAfterUnlock(): void {
    void this.processPendingSenderKeyDistributions().catch(() => {});
    void this.retryPendingRotations().catch(() => {});
    void this.flushPendingVaultSaves().catch(() => {});
  }

  async boot(): Promise<void> {
    const epoch = this.authEpoch;
    if (this.inflightBoot && this.inflightBoot.epoch === epoch) {
      return this.inflightBoot.promise;
    }

    const isCurrentEpoch = () => this.authEpoch === epoch;

    const run = (async () => {
      try {
        const vaultResp = await this.client.getKeyVault({});
        if (!isCurrentEpoch()) {
          return;
        }
        if (vaultResp.identityBinding?.signingKeyId) {
          this.setLocalSigningKeyId(vaultResp.identityBinding.signingKeyId);
        }
        this.vault = vaultResp;
        this.emit();

        if (!vaultResp.exists) {
          this.setVaultState({ phase: "needs_setup", substate: "generating" });
          let kit: RecoveryKitBundle;
          try {
            kit = await this.initializeNewVault();
          } catch (initErr) {
            if (!isCurrentEpoch()) {
              return;
            }
            if (
              initErr instanceof ConnectError &&
              initErr.code === Code.FailedPrecondition
            ) {
              const refreshed = await this.client.getKeyVault({});
              if (!isCurrentEpoch()) {
                return;
              }
              if (refreshed.identityBinding?.signingKeyId) {
                this.setLocalSigningKeyId(
                  refreshed.identityBinding.signingKeyId,
                );
              }
              this.vault = refreshed;
              this.setVaultState({
                phase: "locked",
                pairing: { phase: "idle" },
              });
              return;
            }
            throw initErr;
          }
          if (!isCurrentEpoch()) {
            return;
          }
          const refreshed = await this.client.getKeyVault({});
          if (!isCurrentEpoch()) {
            return;
          }
          this.vault = refreshed;
          this.setVaultState({
            phase: "needs_setup",
            substate: "awaiting_kit_confirm",
            kit,
          });
          return;
        }

        if (this.isUnlocked()) {
          if (!this.isSetupKitConfirmed()) {
            this.setVaultState({
              phase: "needs_setup",
              substate: "generating",
            });
            const kit = await this.completePendingSetup();
            if (!isCurrentEpoch()) {
              return;
            }
            this.setVaultState({
              phase: "needs_setup",
              substate: "awaiting_kit_confirm",
              kit,
            });
            return;
          }
          this.setVaultState({ phase: "unlocked" });
          this.syncAfterUnlock();
          return;
        }

        const unlockedFromCache = await this.tryUnlockFromCache(
          vaultResp.identityBinding,
        );
        if (!isCurrentEpoch()) {
          return;
        }
        if (unlockedFromCache) {
          this.setVaultState({ phase: "unlocked" });
          this.syncAfterUnlock();
        } else {
          this.setVaultState({ phase: "locked", pairing: { phase: "idle" } });
        }
      } catch (err) {
        if (!isCurrentEpoch()) {
          return;
        }
        const error =
          err instanceof Error
            ? err
            : new Error("Could not initialize encryption keys.");
        if (this.vaultState.phase === "needs_setup") {
          this.setVaultState({
            phase: "needs_setup",
            substate: "error",
            error,
          });
        } else if (this.vaultState.phase === "checking") {
          this.setVaultState({ phase: "locked", pairing: { phase: "idle" } });
        }
      }
    })().finally(() => {
      if (this.inflightBoot?.promise === run) {
        this.inflightBoot = null;
      }
    });

    this.inflightBoot = { epoch, promise: run };
    return run;
  }

  retrySetup(): Promise<void> {
    return this.boot();
  }

  getDecryptErrorCount(): number {
    return this.decryptErrorCount;
  }

  getCachedMessageText(
    conversationId: string,
    messageId: string,
  ): string | undefined {
    const state = this.messageStates.get(
      messageCacheKey(conversationId, messageId),
    );
    if (!state) {
      return undefined;
    }
    switch (state.phase) {
      case "decrypted_persisted":
      case "decrypted_pending_vault_save":
        return state.text;
      case "permanently_undecryptable":
        return UNDECRYPTABLE_TEXT;
      case "decrypting":
      case "locked_pending_vault_save":
        return undefined;
    }
  }

  isMessageUndecryptable(conversationId: string, messageId: string): boolean {
    return (
      this.messageStates.get(messageCacheKey(conversationId, messageId))
        ?.phase === "permanently_undecryptable"
    );
  }

  getMessageDecryptState(
    conversationId: string,
    messageId: string,
  ): MessageDecryptState["phase"] | "unprocessed" {
    return (
      this.messageStates.get(messageCacheKey(conversationId, messageId))
        ?.phase ?? "unprocessed"
    );
  }

  getPendingVaultSaveCount(): number {
    let count = 0;
    for (const state of this.messageStates.values()) {
      if (
        state.phase === "decrypted_pending_vault_save" ||
        state.phase === "locked_pending_vault_save"
      ) {
        count += 1;
      }
    }
    return count;
  }

  getCachedGroupName(groupId: string): string | undefined {
    return this.groupNames.get(groupId);
  }

  getCachedContactNickname(contactId: string): string | undefined {
    return this.contactNicknames.get(contactId);
  }

  private requireKeys(): {
    masterKey: Uint8Array;
    identity: OwnerIdentity;
  } {
    if (!this.masterKey || !this.identity) {
      throw new Error("Encryption keys are locked.");
    }
    return { masterKey: this.masterKey, identity: this.identity };
  }

  private recordDecryptError(
    conversationId?: string,
    messageId?: string,
  ): void {
    this.decryptErrorCount += 1;
    if (conversationId && messageId) {
      this.messageStates.set(messageCacheKey(conversationId, messageId), {
        phase: "permanently_undecryptable",
      });
    }
    this.emit({ bumpVersion: false });
  }

  private async ensureLocalSigningKeyId(): Promise<string> {
    if (this.localSigningKeyId) {
      return this.localSigningKeyId;
    }
    const profile = await this.client.getProfile({});
    this.localSigningKeyId = profile.keyId;
    return this.localSigningKeyId;
  }

  private async loadLocalRatchetVersionFloor(
    sessionId: string,
  ): Promise<RatchetVersionFloorState> {
    const mem = this.localRatchetVersions.get(sessionId);
    if (mem !== undefined) {
      return { phase: "tracked", floor: mem };
    }
    const stored = await this.keyCache.loadRatchetVersion?.(sessionId);
    if (stored === null || stored === undefined) {
      return { phase: "untracked" };
    }
    this.localRatchetVersions.set(sessionId, stored);
    return { phase: "tracked", floor: stored };
  }

  private async saveLocalRatchetVersionFloor(
    sessionId: string,
    version: bigint,
  ): Promise<void> {
    const prev = this.localRatchetVersions.get(sessionId);
    if (prev !== undefined && version < prev) {
      console.warn(
        "[e2ee] ignored non-monotonic ratchet version floor update",
        {
          sessionId,
          previousFloor: prev.toString(),
          attemptedFloor: version.toString(),
        },
      );
      return;
    }
    // Persist to IndexedDB before updating in-memory state so a storage
    // error never creates a split-brain floor across tabs/reloads.
    await this.keyCache.saveRatchetVersion?.(sessionId, version);
    this.localRatchetVersions.set(sessionId, version);
  }

  private async loadRatchetStateJson<T>(
    sessionId: string,
  ): Promise<{ version: bigint; value: T | null }> {
    const { masterKey } = this.requireKeys();
    const isPeerPin = sessionId.startsWith("peer-pin:");
    const localFloorState: RatchetVersionFloorState = isPeerPin
      ? { phase: "untracked" }
      : await this.loadLocalRatchetVersionFloor(sessionId);
    const resp = await this.client.getRatchetState({ sessionId });
    if (!isPeerPin) {
      const check = evaluateRatchetVersionFloor(
        sessionId,
        localFloorState,
        resp.exists,
        resp.version,
      );
      if (!check.ok) {
        console.warn("[e2ee] ratchet version floor rejected server state", {
          sessionId,
          reason: check.reason,
          remoteExists: resp.exists,
          remoteVersion: resp.version.toString(),
          localFloor:
            localFloorState.phase === "tracked"
              ? localFloorState.floor.toString()
              : null,
        });
        throw new Error(check.message);
      }
    }
    if (!resp.exists) {
      return { version: 0n, value: null };
    }
    const pt = await decryptRatchetState(masterKey, sessionId, resp.version, {
      nonce: resp.nonce,
      ciphertext: resp.ciphertext,
    });
    const parsed = JSON.parse(utf8Decode(pt)) as T;
    if (!isPeerPin) {
      await this.saveLocalRatchetVersionFloor(sessionId, resp.version);
    }
    return { version: resp.version, value: parsed };
  }

  private async updateRatchetState<T, R>(
    sessionId: string,
    mutator: (current: T | null) => Promise<{
      next: T | null;
      result: R;
    }>,
  ): Promise<R> {
    const { masterKey } = this.requireKeys();
    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt++) {
      const { version, value } = await this.loadRatchetStateJson<T>(sessionId);
      const { next, result } = await mutator(value);
      if (next === null) {
        return result;
      }
      const nextVersion = version + 1n;
      const encoded = utf8Encode(JSON.stringify(next));
      const sealed = await encryptRatchetState(
        masterKey,
        sessionId,
        nextVersion,
        encoded,
        this.rng,
      );
      try {
        await this.client.putRatchetState({
          sessionId,
          expectedVersion: version,
          nonce: sealed.nonce,
          ciphertext: sealed.ciphertext,
        });
        if (!sessionId.startsWith("peer-pin:")) {
          await this.saveLocalRatchetVersionFloor(sessionId, nextVersion);
        }
        return result;
      } catch (err) {
        if (
          err instanceof ConnectError &&
          (err.code === Code.FailedPrecondition ||
            err.code === Code.NotFound) &&
          attempt + 1 < MAX_CAS_RETRIES
        ) {
          continue;
        }
        throw err;
      }
    }
    throw new Error("Failed to update ratchet state due to version conflict.");
  }

  private async ensureLocalBindingProto(): Promise<Uint8Array> {
    if (this.localBindingProto && this.localBindingProto.byteLength > 0) {
      return this.localBindingProto;
    }
    const vault = await this.client.getKeyVault({});
    if (!vault.identityBinding) {
      throw new Error("Owner E2EE binding is unavailable.");
    }
    const bytes = toBinary(OwnerE2EEBindingSchema, vault.identityBinding);
    this.localBindingProto = bytes;
    return bytes;
  }

  private async resolvePeerServerKey(
    peerId: string,
    keyIdHint: string,
    groupId?: string,
  ): Promise<{ publicKey: Uint8Array; suiteId: string; keyId: string }> {
    const cached = this.peerServerKeyCache.get(peerId);
    if (
      cached &&
      cached.publicKey.byteLength > 0 &&
      (!keyIdHint || cached.keyId === keyIdHint)
    ) {
      return cached;
    }
    const contactsResp = await this.client.listContacts({});
    for (const c of contactsResp.contacts) {
      if (c.publicKey.byteLength > 0) {
        this.peerServerKeyCache.set(c.id, {
          publicKey: c.publicKey,
          suiteId: c.suiteId || SUITE_MLDSA65_ED25519_V1,
          keyId: c.keyId,
        });
      }
      if (c.id === peerId && c.publicKey.byteLength > 0) {
        if (!keyIdHint || c.keyId === keyIdHint) {
          return {
            publicKey: c.publicKey,
            suiteId: c.suiteId || SUITE_MLDSA65_ED25519_V1,
            keyId: c.keyId,
          };
        }
        const matched = c.serverKeys.find((k) => k.keyId === keyIdHint);
        if (matched && matched.publicKey.byteLength > 0) {
          return {
            publicKey: matched.publicKey,
            suiteId: matched.suiteId || SUITE_MLDSA65_ED25519_V1,
            keyId: matched.keyId,
          };
        }
      }
    }
    if (groupId) {
      const membersResp = await this.client.listGroupMembers({
        conversationId: groupId,
      });
      for (const m of membersResp.members) {
        if (m.publicKey.byteLength > 0) {
          this.peerServerKeyCache.set(m.peerId, {
            publicKey: m.publicKey,
            suiteId: m.suiteId || SUITE_MLDSA65_ED25519_V1,
            keyId: m.keyId,
          });
        }
        if (m.peerId === peerId && m.publicKey.byteLength > 0) {
          if (!keyIdHint || m.keyId === keyIdHint) {
            return {
              publicKey: m.publicKey,
              suiteId: m.suiteId || SUITE_MLDSA65_ED25519_V1,
              keyId: m.keyId,
            };
          }
          const matched = m.serverKeys.find((k) => k.keyId === keyIdHint);
          if (matched && matched.publicKey.byteLength > 0) {
            return {
              publicKey: matched.publicKey,
              suiteId: matched.suiteId || SUITE_MLDSA65_ED25519_V1,
              keyId: matched.keyId,
            };
          }
        }
      }
    }
    throw new Error(`Missing server public key for peer ${peerId}`);
  }

  private async generateOneTimePreKeys(
    startId: number,
    count: number,
  ): Promise<{
    records: SerializedOneTimePreKey[];
    protos: Array<{
      prekeyId: number;
      x25519Pub: Uint8Array;
      mlkem768Pub: Uint8Array;
      opkSig: Uint8Array;
    }>;
  }> {
    const { identity } = this.requireKeys();
    const records: SerializedOneTimePreKey[] = [];
    const protos: Array<{
      prekeyId: number;
      x25519Pub: Uint8Array;
      mlkem768Pub: Uint8Array;
      opkSig: Uint8Array;
    }> = [];
    for (let i = 0; i < count; i++) {
      const id = startId + i;
      const x = await generateX25519KeyPair(this.rng);
      const kemSeed = this.rng(64);
      const kem = mlkem768KeyGen(kemSeed);
      const opkSig = await signOneTimePreKey(
        identity.ed25519.privateKey,
        id,
        x.publicKey,
        kem.publicKey,
      );
      records.push({
        id,
        x25519: {
          priv: base64Encode(x.privateKey),
          pub: base64Encode(x.publicKey),
        },
        mlkem768: {
          sec: base64Encode(kem.secretKey),
          pub: base64Encode(kem.publicKey),
          seed: base64Encode(kemSeed),
        },
      });
      protos.push({
        prekeyId: id,
        x25519Pub: x.publicKey,
        mlkem768Pub: kem.publicKey,
        opkSig,
      });
    }
    return { records, protos };
  }

  private async signOneTimePreKeyProtos(
    records: SerializedOneTimePreKey[],
    identity: OwnerIdentity,
  ): Promise<
    Array<{
      prekeyId: number;
      x25519Pub: Uint8Array;
      mlkem768Pub: Uint8Array;
      opkSig: Uint8Array;
    }>
  > {
    const protos: Array<{
      prekeyId: number;
      x25519Pub: Uint8Array;
      mlkem768Pub: Uint8Array;
      opkSig: Uint8Array;
    }> = [];
    for (const opk of records) {
      const xPub = base64Decode(opk.x25519.pub);
      const kemPub = base64Decode(opk.mlkem768.pub);
      const opkSig = await signOneTimePreKey(
        identity.ed25519.privateKey,
        opk.id,
        xPub,
        kemPub,
      );
      protos.push({
        prekeyId: opk.id,
        x25519Pub: xPub,
        mlkem768Pub: kemPub,
        opkSig,
      });
    }
    return protos;
  }

  private async ensureSetupPreKeysUploaded(): Promise<void> {
    const { identity } = this.requireKeys();
    const preKeyState = await this.updateRatchetState<
      SerializedOwnerPreKeys,
      SerializedOwnerPreKeys
    >(OWNER_PREKEYS_SESSION_ID, async (current) => {
      if (current !== null) {
        return { next: null, result: current };
      }
      const spkX25519 = await generateX25519KeyPair(this.rng);
      const spkMlkemSeed = this.rng(64);
      const spkMlkem = mlkem768KeyGen(spkMlkemSeed);
      const spkSig = await signSignedPreKey(
        identity.ed25519.privateKey,
        spkX25519.publicKey,
        spkMlkem.publicKey,
      );
      const { records: opkRecords } = await this.generateOneTimePreKeys(
        1,
        PREKEY_BATCH_SIZE,
      );
      const created: SerializedOwnerPreKeys = {
        version: 1,
        nextOneTimePreKeyId: 1 + PREKEY_BATCH_SIZE,
        signedPreKey: {
          x25519: {
            priv: base64Encode(spkX25519.privateKey),
            pub: base64Encode(spkX25519.publicKey),
          },
          mlkem768: {
            sec: base64Encode(spkMlkem.secretKey),
            pub: base64Encode(spkMlkem.publicKey),
            seed: base64Encode(spkMlkemSeed),
          },
          sig: base64Encode(spkSig),
        },
        oneTimePreKeys: opkRecords,
      };
      return { next: created, result: created };
    });

    const opkProtos = await this.signOneTimePreKeyProtos(
      preKeyState.oneTimePreKeys.filter((opk) => !opk.consumed),
      identity,
    );

    await this.client.uploadPreKeyBundle({
      signedPrekeyX25519Pub: base64Decode(preKeyState.signedPreKey.x25519.pub),
      signedPrekeyMlkem768Pub: base64Decode(
        preKeyState.signedPreKey.mlkem768.pub,
      ),
      signedPrekeySig: base64Decode(preKeyState.signedPreKey.sig),
      onetimePrekeys: opkProtos,
    });
  }

  async completePendingSetup(): Promise<RecoveryKitBundle> {
    const { masterKey } = this.requireKeys();
    await this.keyCache.save(masterKey);
    await this.ensureSetupPreKeysUploaded();
    this.setupKitConfirmed = false;
    this.emit();
    return this.getRecoveryKit();
  }

  async initializeNewVault(options?: {
    prfOutput?: Uint8Array;
    prfCredentialId?: Uint8Array;
    prfSalt?: Uint8Array;
  }): Promise<RecoveryKitBundle> {
    const epoch = this.authEpoch;
    if (this.inflightInit && this.inflightInit.epoch === epoch) {
      return this.inflightInit.promise;
    }
    const run = this.runInitializeNewVault(options).finally(() => {
      if (this.inflightInit?.promise === run) {
        this.inflightInit = null;
      }
    });
    this.inflightInit = { epoch, promise: run };
    return run;
  }

  private async runInitializeNewVault(options?: {
    prfOutput?: Uint8Array;
    prfCredentialId?: Uint8Array;
    prfSalt?: Uint8Array;
  }): Promise<RecoveryKitBundle> {
    const epoch = this.authEpoch;
    const masterKey = generateMasterKey(this.rng);
    const identity = await deriveOwnerIdentity(masterKey);

    let prfWrappedMasterKey: Uint8Array = new Uint8Array(0);
    let prfSalt: Uint8Array = new Uint8Array(0);
    let prfCredentialId: Uint8Array = new Uint8Array(0);
    if (options?.prfOutput && options.prfCredentialId) {
      const wrapped = await wrapMasterKeyWithPrf(
        masterKey,
        options.prfOutput,
        options.prfCredentialId,
        this.rng,
        options.prfSalt,
      );
      prfWrappedMasterKey = wrapped.wrappedMasterKey;
      prfSalt = wrapped.prfSalt;
      prfCredentialId = options.prfCredentialId.slice();
    }

    if (this.authEpoch !== epoch) {
      zeroize(masterKey);
      zeroizeIdentity(identity);
      throw new Error("Vault initialization was cancelled.");
    }

    const existingCachedKey = await this.keyCache.load();
    let savedEarly = false;
    if (!existingCachedKey) {
      // Persist the Master Key locally before creating the server vault so a
      // transient failure during prekey setup cannot lose the owner identity.
      await this.keyCache.save(masterKey);
      savedEarly = true;
    } else {
      zeroize(existingCachedKey);
    }

    const cleanupEarlyKey = async () => {
      if (savedEarly) {
        const cached = await this.keyCache.load();
        if (cached) {
          try {
            if (equalBytes(cached, masterKey)) {
              await this.keyCache.clear();
            }
          } finally {
            zeroize(cached);
          }
        }
      }
      zeroize(masterKey);
      zeroizeIdentity(identity);
    };

    let vaultResp: Awaited<ReturnType<ClientApiClient["putKeyVault"]>>;
    try {
      vaultResp = await this.client.putKeyVault({
        identityX25519Pub: identity.x25519.publicKey,
        identityMlkem768Pub: identity.mlkem768.publicKey,
        identityEd25519Pub: identity.ed25519.publicKey,
        prfWrappedMasterKey,
        prfSalt,
        prfCredentialId,
      });
    } catch (err) {
      await cleanupEarlyKey();
      throw err;
    }

    if (this.authEpoch !== epoch) {
      await cleanupEarlyKey();
      throw new Error("Vault initialization was cancelled.");
    }

    if (vaultResp.identityBinding) {
      this.localBindingProto = toBinary(
        OwnerE2EEBindingSchema,
        vaultResp.identityBinding,
      );
      if (vaultResp.identityBinding.signingKeyId) {
        this.localSigningKeyId = vaultResp.identityBinding.signingKeyId;
      }
    }

    this.masterKey = masterKey.slice();
    this.identity = identity;
    this.setupKitConfirmed = false;
    await this.keyCache.save(this.masterKey);

    await this.ensureSetupPreKeysUploaded();
    this.emit({ scopes: ALL_INVALIDATION_SCOPES });
    return this.getRecoveryKit();
  }

  async unlockWithMasterKey(
    masterKey: Uint8Array,
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<void> {
    const epoch = this.authEpoch;
    if (masterKey.byteLength !== KEY_BYTES) {
      throw new Error("Invalid master key length.");
    }
    const identity = await deriveOwnerIdentity(masterKey);
    if (this.authEpoch !== epoch) {
      zeroizeIdentity(identity);
      throw new Error("Unlock was cancelled.");
    }
    if (!bindingMatchesIdentity(expectedBinding, identity)) {
      zeroizeIdentity(identity);
      throw new Error(
        "This Recovery Kit or pairing code does not match this server.",
      );
    }
    if (expectedBinding?.signingKeyId) {
      this.localSigningKeyId = expectedBinding.signingKeyId;
    }
    const mkCopy = masterKey.slice();
    await this.keyCache.save(mkCopy);
    if (this.authEpoch !== epoch) {
      zeroize(mkCopy);
      zeroizeIdentity(identity);
      if (!this.isUnlocked()) {
        await this.keyCache.clear().catch(() => {});
      }
      throw new Error("Unlock was cancelled.");
    }
    this.masterKey = mkCopy;
    this.identity = identity;
    this.clearActivePairingSessionLocal();
    this.vaultState = { phase: "unlocked" };
    await this.flushPendingOpkConsumes();
    this.emit({ scopes: ALL_INVALIDATION_SCOPES });
  }

  async tryUnlockFromCache(
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<boolean> {
    const epoch = this.authEpoch;
    const cached = await this.keyCache.load();
    if (!cached) {
      return false;
    }
    if (this.authEpoch !== epoch) {
      zeroize(cached);
      return false;
    }
    try {
      const identity = await deriveOwnerIdentity(cached);
      if (this.authEpoch !== epoch) {
        zeroize(cached);
        zeroizeIdentity(identity);
        return false;
      }
      if (!bindingMatchesIdentity(expectedBinding, identity)) {
        await this.keyCache.clear();
        zeroize(cached);
        zeroizeIdentity(identity);
        return false;
      }
      if (expectedBinding?.signingKeyId) {
        this.localSigningKeyId = expectedBinding.signingKeyId;
      }
      this.masterKey = cached;
      this.identity = identity;
      this.clearActivePairingSessionLocal();
      this.vaultState = { phase: "unlocked" };
      await this.flushPendingOpkConsumes();
      this.emit({ scopes: ALL_INVALIDATION_SCOPES });
      return true;
    } catch {
      zeroize(cached);
      return false;
    }
  }

  async enablePrfUnlock(
    prfOutput: Uint8Array,
    prfCredentialId: Uint8Array,
    prfSalt?: Uint8Array,
  ): Promise<void> {
    const { masterKey, identity } = this.requireKeys();
    const wrapped = await wrapMasterKeyWithPrf(
      masterKey,
      prfOutput,
      prfCredentialId,
      this.rng,
      prfSalt,
    );
    await this.client.putKeyVault({
      identityX25519Pub: identity.x25519.publicKey,
      identityMlkem768Pub: identity.mlkem768.publicKey,
      identityEd25519Pub: identity.ed25519.publicKey,
      prfWrappedMasterKey: wrapped.wrappedMasterKey,
      prfSalt: wrapped.prfSalt,
      prfCredentialId: prfCredentialId.slice(),
    });
  }

  async unlockWithPrf(
    vault: {
      identityBinding?: OwnerE2EEBinding;
      prfWrappedMasterKey: Uint8Array;
      prfSalt: Uint8Array;
      prfCredentialId: Uint8Array;
    },
    prfOutput: Uint8Array,
  ): Promise<void> {
    const masterKey = await unwrapMasterKeyWithPrf(
      {
        prfSalt: vault.prfSalt,
        wrappedMasterKey: vault.prfWrappedMasterKey,
      },
      prfOutput,
      vault.prfCredentialId,
    );
    try {
      await this.unlockWithMasterKey(masterKey, vault.identityBinding);
    } finally {
      zeroize(masterKey);
    }
  }

  private clearActivePairingSessionLocal(): void {
    this.pairingStartSeq += 1;
    if (this.activePairingSession) {
      const sessionId = this.activePairingSession.sessionId;
      zeroize(this.activePairingSession.ephemeralPriv);
      this.activePairingSession = null;
      void this.client.cancelPairingSession({ sessionId }).catch(() => {});
    }
  }

  async startPairingSession(): Promise<PairingSessionInfo> {
    this.cancelPairingSession();
    const seq = ++this.pairingStartSeq;
    const epoch = this.authEpoch;
    this.setPairingState({ phase: "starting", seq });
    try {
      const resp = await this.client.createPairingSession({});
      if (seq !== this.pairingStartSeq || epoch !== this.authEpoch) {
        if (resp.sessionId) {
          void this.client
            .cancelPairingSession({ sessionId: resp.sessionId })
            .catch(() => {});
        }
        throw new Error("Pairing session start was superseded or cancelled.");
      }
      if (!resp.sessionId) {
        throw new Error("Server returned an empty pairing session ID.");
      }
      const expiresAtMs = Number(resp.expiresAtUnixMs);
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
        throw new Error("Server returned an invalid pairing expiry.");
      }
      const kp = await generatePairingEphemeralKeyPair();
      try {
        const uri = await encodePairingV2Uri({
          sessionId: resp.sessionId,
          ephemeralPub: kp.publicKey,
          expiresAtMs,
        });
        const sas = await derivePairingSas(resp.sessionId, kp.publicKey);
        if (seq !== this.pairingStartSeq || epoch !== this.authEpoch) {
          void this.client
            .cancelPairingSession({ sessionId: resp.sessionId })
            .catch(() => {});
          throw new Error("Pairing session start was superseded or cancelled.");
        }
        const session: PairingSessionInfo = {
          sessionId: resp.sessionId,
          uri,
          sas,
          expiresAtMs,
        };
        this.activePairingSession = {
          ...session,
          ephemeralPriv: kp.privateKey,
          ephemeralPub: kp.publicKey,
        };
        this.setPairingState({ phase: "active", seq, session });
        return session;
      } catch (err) {
        zeroize(kp.privateKey);
        throw err;
      }
    } catch (err) {
      if (seq === this.pairingStartSeq && epoch === this.authEpoch) {
        this.setPairingState({
          phase: "error",
          seq,
          message:
            err instanceof Error
              ? err.message
              : "Could not start pairing session.",
        });
      }
      throw err;
    }
  }

  cancelPairingSession(reason: "cancelled" | "expired" = "cancelled"): void {
    const seq = ++this.pairingStartSeq;
    if (this.activePairingSession) {
      const sessionId = this.activePairingSession.sessionId;
      zeroize(this.activePairingSession.ephemeralPriv);
      this.activePairingSession = null;
      void this.client.cancelPairingSession({ sessionId }).catch(() => {});
    }
    if (reason === "expired") {
      this.setPairingState({ phase: "expired", seq });
    } else if (this.getPairingState().phase !== "idle") {
      this.setPairingState({ phase: "idle" });
    }
  }

  expirePairingSessionIfNeeded(): boolean {
    const active = this.activePairingSession;
    if (!active) {
      return false;
    }
    if (this.clock() >= active.expiresAtMs) {
      this.cancelPairingSession("expired");
      return true;
    }
    return false;
  }

  clearPairingError(): void {
    if (this.getPairingState().phase !== "error") {
      return;
    }
    const active = this.getActivePairingSession();
    if (active) {
      this.setPairingState({
        phase: "active",
        seq: this.pairingStartSeq,
        session: active,
      });
    } else {
      this.setPairingState({ phase: "idle" });
    }
  }

  getActivePairingSession(): PairingSessionInfo | null {
    if (this.expirePairingSessionIfNeeded()) {
      return null;
    }
    const active = this.activePairingSession;
    if (!active) {
      return null;
    }
    return {
      sessionId: active.sessionId,
      uri: active.uri,
      sas: active.sas,
      expiresAtMs: active.expiresAtMs,
    };
  }

  private async unsealAndUnlockActivePairing(
    active: NonNullable<E2EEManager["activePairingSession"]>,
    seq: number,
    epoch: number,
    sealedMkPayload: Uint8Array,
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<boolean> {
    if (this.clock() >= active.expiresAtMs) {
      this.cancelPairingSession("expired");
      throw new Error(
        "This pairing code has expired. Generate a new code to try again.",
      );
    }
    const masterKey = await unsealPairingMasterKey(
      active.ephemeralPriv,
      active.ephemeralPub,
      active.sessionId,
      sealedMkPayload,
    );
    try {
      if (seq !== this.pairingStartSeq || epoch !== this.authEpoch) {
        return false;
      }
      await this.unlockWithMasterKey(masterKey, expectedBinding);
    } finally {
      zeroize(masterKey);
    }
    return true;
  }

  async completePairingWithPayload(
    sessionId: string,
    sealedMkPayload: Uint8Array,
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<boolean> {
    let active = this.activePairingSession;
    if (!active || active.sessionId !== sessionId) {
      return false;
    }
    while (this.inflightPairingUnlock) {
      try {
        const unlocked = await this.inflightPairingUnlock;
        if (unlocked) {
          return true;
        }
      } catch {
        // Re-check session state below and proceed with sealedMkPayload if still active.
      }
      if (this.isUnlocked()) {
        return true;
      }
      active = this.activePairingSession;
      if (!active || active.sessionId !== sessionId) {
        return false;
      }
    }
    if (this.clock() >= active.expiresAtMs) {
      this.cancelPairingSession("expired");
      throw new Error(
        "This pairing code has expired. Generate a new code to try again.",
      );
    }
    const seq = this.pairingStartSeq;
    const epoch = this.authEpoch;
    const session: PairingSessionInfo = {
      sessionId: active.sessionId,
      uri: active.uri,
      sas: active.sas,
      expiresAtMs: active.expiresAtMs,
    };
    this.setPairingState({ phase: "unlocking", seq, session });
    const run = (async () => {
      try {
        return await this.unsealAndUnlockActivePairing(
          active,
          seq,
          epoch,
          sealedMkPayload,
          expectedBinding,
        );
      } catch (err) {
        if (seq === this.pairingStartSeq && epoch === this.authEpoch) {
          this.setPairingState({
            phase: "error",
            seq,
            message:
              err instanceof Error
                ? err.message
                : "Could not complete device pairing.",
          });
        }
        throw err;
      }
    })().finally(() => {
      if (this.inflightPairingUnlock === run) {
        this.inflightPairingUnlock = null;
      }
    });
    this.inflightPairingUnlock = run;
    return run;
  }

  async claimActivePairingSession(
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<boolean> {
    if (this.inflightPairingUnlock) {
      return this.inflightPairingUnlock;
    }
    const active = this.activePairingSession;
    if (!active) {
      throw new Error("No active pairing session.");
    }
    if (this.clock() >= active.expiresAtMs) {
      this.cancelPairingSession("expired");
      throw new Error(
        "This pairing code has expired. Generate a new code to try again.",
      );
    }
    const seq = this.pairingStartSeq;
    const epoch = this.authEpoch;
    const session: PairingSessionInfo = {
      sessionId: active.sessionId,
      uri: active.uri,
      sas: active.sas,
      expiresAtMs: active.expiresAtMs,
    };
    this.setPairingState({ phase: "unlocking", seq, session });

    const run = (async () => {
      let resp: Awaited<ReturnType<ClientApiClient["claimPairingSession"]>>;
      try {
        resp = await this.client.claimPairingSession({
          sessionId: active.sessionId,
        });
      } catch (err) {
        if (
          seq === this.pairingStartSeq &&
          epoch === this.authEpoch &&
          this.activePairingSession?.sessionId === active.sessionId
        ) {
          this.setPairingState({ phase: "active", seq, session });
        }
        if (
          err instanceof ConnectError &&
          err.code === Code.FailedPrecondition
        ) {
          return false;
        }
        throw err;
      }
      if (seq !== this.pairingStartSeq || epoch !== this.authEpoch) {
        return false;
      }
      try {
        return await this.unsealAndUnlockActivePairing(
          active,
          seq,
          epoch,
          resp.sealedMkPayload,
          expectedBinding,
        );
      } catch (err) {
        if (
          seq === this.pairingStartSeq &&
          epoch === this.authEpoch &&
          this.activePairingSession?.sessionId === active.sessionId
        ) {
          this.setPairingState({ phase: "active", seq, session });
        }
        throw err;
      }
    })().finally(() => {
      if (this.inflightPairingUnlock === run) {
        this.inflightPairingUnlock = null;
      }
    });
    this.inflightPairingUnlock = run;
    return run;
  }

  async preparePairingApproval(uri: string): Promise<PairingApprovalPreview> {
    const req = await decodePairingV2Uri(uri, this.clock());
    const sas = await derivePairingSas(req.sessionId, req.ephemeralPub);
    return { ...req, sas };
  }

  async approvePairingRequest(request: PairingRequestV2): Promise<void> {
    const { masterKey } = this.requireKeys();
    if (this.clock() >= request.expiresAtMs) {
      throw new Error(
        "This pairing code has expired. Generate a new code on the device you want to unlock.",
      );
    }
    const sealedMkPayload = await sealPairingMasterKey(
      request.ephemeralPub,
      request.sessionId,
      masterKey,
    );
    await this.client.submitPairingPayload({
      sessionId: request.sessionId,
      sealedMkPayload,
    });
  }

  async unlockFromRecoveryInput(
    input: string,
    expectedBinding?: OwnerE2EEBinding,
  ): Promise<void> {
    const masterKey = await parseRecoveryInput(input);
    try {
      await this.unlockWithMasterKey(masterKey, expectedBinding);
    } finally {
      zeroize(masterKey);
    }
  }

  async getRecoveryKit(): Promise<RecoveryKitBundle> {
    const { masterKey } = this.requireKeys();
    const [recoveryText, recoveryUri] = await Promise.all([
      encodeRecoveryKitText(masterKey),
      encodeRecoveryKitUri(masterKey),
    ]);
    return { recoveryText, recoveryUri };
  }

  lock(): void {
    this.authEpoch += 1;
    this.inflightBoot = null;
    this.inflightInit = null;
    this.inflightPairingUnlock = null;
    this.inflightOpkReplenish = null;
    this.clearActivePairingSessionLocal();
    zeroize(this.masterKey ?? undefined);
    if (this.identity) {
      zeroizeIdentity(this.identity);
    }
    this.masterKey = null;
    this.identity = null;
    this.localBindingProto = null;
    this.setupKitConfirmed = true;
    this.peerIdentityCache.clear();
    this.peerServerKeyCache.clear();
    for (const [key, state] of this.messageStates) {
      if (state.phase === "decrypted_pending_vault_save") {
        // Drop plaintext while locked, but keep encrypted vault payload so
        // unlocking flushes pending History Vault backfills.
        this.messageStates.set(key, {
          phase: "locked_pending_vault_save",
          pendingSave: state.pendingSave,
        });
      } else if (state.phase !== "locked_pending_vault_save") {
        this.messageStates.delete(key);
      }
    }
    this.inflightVaultSaves.clear();
    this.inflightVaultRechecks.clear();
    this.inflightDistributions.clear();
    this.completedDistributions.clear();
    this.sealedPendingDistributions.clear();
    this.groupNames.clear();
    this.groupMetaKeys.clear();
    this.groupRotationWarnings.clear();
    this.contactNicknames.clear();
    this.vaultState = { phase: "locked", pairing: IDLE_PAIRING_STATE };
    this.emit({ scopes: ALL_INVALIDATION_SCOPES });
  }

  async resetLocalFreshnessMarks(): Promise<void> {
    // Clear persistent IndexedDB stores before clearing in-memory caches so
    // a persistence failure never causes split-brain between memory and storage.
    await this.keyCache.clearPeerPins?.();
    this.pinnedPeers.clear();
    await this.keyCache.clearRatchetVersions?.();
    this.localRatchetVersions.clear();
  }

  async signOut(): Promise<void> {
    this.pendingSenderKeyRotation.clear();
    this.pendingMetaKeyRotation.clear();
    this.groupRotationWarnings.clear();
    this.pendingOpkConsumes.clear();
    this.processedMembershipEventIds.clear();
    this.handledSelfRemovals.clear();
    this.pinnedPeers.clear();
    this.localRatchetVersions.clear();
    this.messageStates.clear();
    this.lock();
    await this.keyCache.clear();
  }

  private async loadLocalPeerPinState(
    peerId: string,
  ): Promise<PeerTofuPinState> {
    const memPin = this.pinnedPeers.get(peerId);
    if (memPin) {
      return {
        phase: "pinned",
        version: memPin.version,
        record: memPin.record,
      };
    }
    const stored = await this.keyCache.loadPeerPin?.(peerId);
    if (!stored) {
      return { phase: "unpinned" };
    }
    const entry: PeerPinEntry = {
      version: BigInt(stored.version),
      record: {
        version: 1,
        peerId,
        ownerIdentityId: stored.ownerIdentityId,
        identityX25519Pub: stored.identityX25519Pub,
        identityMlkem768Pub: stored.identityMlkem768Pub,
        identityEd25519Pub: stored.identityEd25519Pub,
        serverKeyId: "",
        serverSuiteId: "",
        serverPublicKey: "",
        serverKeys: stored.serverKeys,
      },
    };
    this.pinnedPeers.set(peerId, entry);
    return { phase: "pinned", version: entry.version, record: entry.record };
  }

  private async saveLocalPeerPinState(
    peerId: string,
    version: bigint,
    record: SerializedPeerPin,
  ): Promise<void> {
    // Persist to IndexedDB before updating in-memory state so a storage
    // error never creates a split-brain TOFU pin across tabs/reloads.
    await this.keyCache.savePeerPin?.(peerId, {
      version: version.toString(),
      ownerIdentityId: record.ownerIdentityId,
      identityX25519Pub: record.identityX25519Pub,
      identityMlkem768Pub: record.identityMlkem768Pub,
      identityEd25519Pub: record.identityEd25519Pub,
      serverKeys: record.serverKeys,
    });
    this.pinnedPeers.set(peerId, { version, record });
  }

  private async verifyAndPinPeer(
    peerId: string,
    candidate: {
      ownerIdentityId: string;
      identityPublic: OwnerIdentityPublicKeys;
      serverKeyId: string;
      serverSuiteId: string;
      serverPublicKey: Uint8Array;
    },
    options?: { hasExistingSession?: boolean },
  ): Promise<void> {
    const { masterKey } = this.requireKeys();
    const sessionId = peerPinSessionId(peerId);
    let localState = await this.loadLocalPeerPinState(peerId);

    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt++) {
      const loaded =
        await this.loadRatchetStateJson<SerializedPeerPin>(sessionId);
      const remoteState: PeerTofuPinState = loaded.value
        ? { phase: "pinned", version: loaded.version, record: loaded.value }
        : { phase: "unpinned" };

      let hasSession = Boolean(options?.hasExistingSession);
      if (
        remoteState.phase === "unpinned" &&
        !hasSession &&
        options?.hasExistingSession === undefined
      ) {
        const dmResp = await this.client.getRatchetState({
          sessionId: dmSessionId(peerId),
        });
        hasSession = dmResp.exists;
      }

      const transition = evaluatePeerTofuPinTransition(
        peerId,
        localState,
        remoteState,
        candidate,
        hasSession,
      );

      switch (transition.action) {
        case "reject":
          console.warn("[e2ee] peer TOFU pin transition rejected", {
            peerId,
            reason: transition.reason,
            localPhase: localState.phase,
            remotePhase: remoteState.phase,
          });
          throw new Error(transition.message);
        case "verified_unchanged":
          await this.saveLocalPeerPinState(
            peerId,
            transition.version,
            transition.record,
          );
          return;
        case "create_initial": {
          const sealed = await encryptRatchetState(
            masterKey,
            sessionId,
            transition.nextVersion,
            utf8Encode(JSON.stringify(transition.record)),
            this.rng,
          );
          try {
            await this.client.putRatchetState({
              sessionId,
              expectedVersion: 0n,
              nonce: sealed.nonce,
              ciphertext: sealed.ciphertext,
            });
            await this.saveLocalPeerPinState(
              peerId,
              transition.nextVersion,
              transition.record,
            );
            return;
          } catch (err) {
            if (
              err instanceof ConnectError &&
              err.code === Code.FailedPrecondition &&
              attempt + 1 < MAX_CAS_RETRIES
            ) {
              continue;
            }
            throw err;
          }
        }
        case "rotate_server_key": {
          // E2EE identity matched identically and the new server key's binding
          // signature was verified; record the rotated server key without
          // overwriting any previously pinned key_id.
          const sealed = await encryptRatchetState(
            masterKey,
            sessionId,
            transition.nextVersion,
            utf8Encode(JSON.stringify(transition.record)),
            this.rng,
          );
          try {
            await this.client.putRatchetState({
              sessionId,
              expectedVersion: transition.expectedVersion,
              nonce: sealed.nonce,
              ciphertext: sealed.ciphertext,
            });
            await this.saveLocalPeerPinState(
              peerId,
              transition.nextVersion,
              transition.record,
            );
            return;
          } catch (err) {
            if (
              err instanceof ConnectError &&
              (err.code === Code.FailedPrecondition ||
                err.code === Code.NotFound) &&
              attempt + 1 < MAX_CAS_RETRIES
            ) {
              if (localState.phase === "unpinned") {
                localState = remoteState;
              }
              continue;
            }
            throw err;
          }
        }
      }
    }
    throw new Error("Failed to update peer pin due to version conflict.");
  }

  private async assertPeerPinIntact(peerId: string): Promise<void> {
    const localState = await this.loadLocalPeerPinState(peerId);
    if (localState.phase === "unpinned") {
      return;
    }
    const loaded = await this.loadRatchetStateJson<SerializedPeerPin>(
      peerPinSessionId(peerId),
    );
    const remoteState: PeerTofuPinState = loaded.value
      ? { phase: "pinned", version: loaded.version, record: loaded.value }
      : { phase: "unpinned" };
    const check = validatePeerTofuPinIntact(peerId, localState, remoteState);
    if (!check.ok) {
      console.warn("[e2ee] peer TOFU pin integrity check failed", {
        peerId,
        reason: check.reason,
      });
      throw new Error(check.message);
    }
  }

  private async verifyIncomingDmEnvelope(
    msg: Message,
    transit: EncryptedPayload,
  ): Promise<void> {
    const env = msg.signedEnvelope;
    if (!env || env.signature.byteLength === 0) {
      throw new Error("Missing SignedEnvelope on incoming DM.");
    }
    if (env.keyId !== msg.senderKeyId) {
      throw new Error("Incoming DM SignedEnvelope key_id mismatch.");
    }
    const peerServerKey = await this.resolvePeerServerKey(
      msg.senderPeerId,
      msg.senderKeyId,
    );
    const loadedPin = await this.loadRatchetStateJson<SerializedPeerPin>(
      peerPinSessionId(msg.senderPeerId),
    );
    const localState = await this.loadLocalPeerPinState(msg.senderPeerId);
    const remoteState: PeerTofuPinState = loadedPin.value
      ? { phase: "pinned", version: loadedPin.version, record: loadedPin.value }
      : { phase: "unpinned" };
    let hasExistingSession = false;
    if (remoteState.phase === "unpinned") {
      const dmResp = await this.client.getRatchetState({
        sessionId: dmSessionId(msg.senderPeerId),
      });
      hasExistingSession = dmResp.exists;
    }
    const check = validatePeerPinServerKey(
      msg.senderPeerId,
      localState,
      remoteState,
      env.keyId,
      peerServerKey.suiteId,
      peerServerKey.publicKey,
      hasExistingSession,
    );
    if (!check.ok) {
      console.warn("[e2ee] incoming DM peer pin verification failed", {
        peerId: msg.senderPeerId,
        reason: check.reason,
      });
      throw new Error(check.message);
    }

    const wasm = await loadCryptoCoreWasm();
    wasm.verifySignedEnvelope(
      DELIVER_MESSAGE_PROCEDURE,
      "request",
      env.suiteId,
      env.keyId,
      env.timestampUnix,
      env.audience,
      env.requestHash,
      env.payload,
      env.signature,
      peerServerKey.publicKey,
    );

    const inner = fromBinary(DeliverMessageRequestSchema, env.payload);
    if (inner.messageId !== msg.id) {
      throw new Error("Incoming DM SignedEnvelope message_id mismatch.");
    }
    if (
      !inner.payload ||
      inner.payload.cipherSuite !== transit.cipherSuite ||
      !equalBytes(inner.payload.header, transit.header) ||
      !equalBytes(inner.payload.nonce, transit.nonce) ||
      !equalBytes(inner.payload.ciphertext, transit.ciphertext)
    ) {
      throw new Error("Incoming DM SignedEnvelope payload mismatch.");
    }
  }

  private async encryptPairwisePayload(
    peerId: string,
    peerKeyId: string,
    cipherSuite: typeof CIPHER_SUITE_PQXDH_DR | typeof CIPHER_SUITE_SK_DIST,
    aadConversationId: string,
    messageId: string,
    plaintext: { contentType: string; body: Uint8Array },
  ): Promise<EncryptedPayload> {
    const { identity } = this.requireKeys();
    const senderKeyId = await this.ensureLocalSigningKeyId();
    const sessionId = dmSessionId(peerId);

    const envelope = await this.updateRatchetState<
      SerializedRatchetState,
      EncryptedPayload
    >(sessionId, async (existing) => {
      let state = existing ? deserializeRatchetState(existing) : null;
      let resolvedPeerKeyId = peerKeyId;
      let cachedPeer = this.peerIdentityCache.get(peerId);

      if (state && cachedPeer) {
        await this.assertPeerPinIntact(peerId);
      }
      if (!state || !cachedPeer) {
        const bundleResp = await this.client.fetchPeerPreKeyBundle({ peerId });
        const bundle = bundleResp.bundle;
        if (!bundle?.identityBinding) {
          throw new Error("Peer prekey bundle is unavailable.");
        }
        const bind = bundle.identityBinding;
        if (peerKeyId && bind.signingKeyId !== peerKeyId) {
          throw new Error(
            "Peer prekey bundle signing key does not match contact.",
          );
        }
        if (!resolvedPeerKeyId && bind.signingKeyId) {
          resolvedPeerKeyId = bind.signingKeyId;
        }
        const bobIdentityPublic: OwnerIdentityPublicKeys = {
          x25519: bind.identityX25519Pub,
          mlkem768: bind.identityMlkem768Pub,
          ed25519: bind.identityEd25519Pub,
        };
        const bobOwnerIdentityId =
          await computeOwnerIdentityId(bobIdentityPublic);
        const peerServerKey = await this.resolvePeerServerKey(
          peerId,
          resolvedPeerKeyId,
          aadConversationId || undefined,
        );
        const bindingValid = await verifyOwnerE2EEBinding(
          peerServerKey.suiteId,
          peerServerKey.publicKey,
          bind.signingKeyId,
          bind.serverSignature,
          bobIdentityPublic,
        );
        if (!bindingValid) {
          throw new Error("Peer E2EE identity binding verification failed.");
        }
        await this.verifyAndPinPeer(
          peerId,
          {
            ownerIdentityId: bobOwnerIdentityId,
            identityPublic: bobIdentityPublic,
            serverKeyId: peerServerKey.keyId,
            serverSuiteId: peerServerKey.suiteId,
            serverPublicKey: peerServerKey.publicKey,
          },
          { hasExistingSession: state !== null },
        );
        cachedPeer = {
          ownerIdentityId: bobOwnerIdentityId,
          ed25519Pub: bind.identityEd25519Pub,
          serverPublicKey: peerServerKey.publicKey,
          suiteId: peerServerKey.suiteId,
          signingKeyId: resolvedPeerKeyId,
        };
        this.peerIdentityCache.set(peerId, cachedPeer);

        if (!state) {
          const sigValid = await verifySignedPreKey(
            bobIdentityPublic.ed25519,
            bundle.signedPrekeyX25519Pub,
            bundle.signedPrekeyMlkem768Pub,
            bundle.signedPrekeySig,
          );
          if (!sigValid) {
            throw new Error(
              "Peer signed prekey signature verification failed.",
            );
          }
          const initRes = await pqxdhInitiate(senderKeyId, identity, {
            suiteId: peerServerKey.suiteId,
            bobSigningKeyId: resolvedPeerKeyId,
            bobServerPubKey: peerServerKey.publicKey,
            bobBindingSigningKeyId: bind.signingKeyId,
            bobBindingSignature: bind.serverSignature,
            bobIdentityPublic,
            signedPreKeyX25519Pub: bundle.signedPrekeyX25519Pub,
            signedPreKeyMlkem768Pub: bundle.signedPrekeyMlkem768Pub,
            signedPreKeySig: bundle.signedPrekeySig,
            onetimePreKeyId: bundle.onetimePrekeyId,
            onetimePreKeyX25519Pub: bundle.onetimePrekeyX25519Pub,
            onetimePreKeyMlkem768Pub: bundle.onetimePrekeyMlkem768Pub,
            onetimePreKeySig: bundle.onetimePrekeySig,
          });
          const ownerE2eeBindingProto = await this.ensureLocalBindingProto();
          state = await initInitiatorSession(
            initRes.sharedSecret,
            bundle.signedPrekeyX25519Pub,
            {
              initExt: {
                onetimePreKeyId: initRes.onetimePreKeyId,
                ephemeralX25519Pub: initRes.ephemeralX25519Pub,
                kemCiphertext: initRes.kemCiphertext,
                aliceIdentityPublic: {
                  x25519: identity.x25519.publicKey,
                  mlkem768: identity.mlkem768.publicKey,
                  ed25519: identity.ed25519.publicKey,
                },
                ownerE2eeBindingProto,
              },
            },
          );
        }
      }

      const encrypted = await ratchetEncrypt(
        state,
        {
          cipherSuite,
          senderIdentityId: identity.ownerIdentityId,
          recipientIdentityId: cachedPeer.ownerIdentityId,
          conversationId: aadConversationId,
          messageId,
        },
        plaintext,
        this.rng(12),
      );
      return {
        next: serializeRatchetState(encrypted.state),
        result: toProtoPayload(encrypted.envelope),
      };
    });

    return envelope;
  }

  private async buildResponderStateFromInit(
    peerId: string,
    senderKeyId: string,
    recipientKeyId: string,
    identity: OwnerIdentity,
    ext: RatchetInitExt,
    groupId?: string,
    hasExistingSession = false,
  ): Promise<{
    state: Awaited<ReturnType<typeof initResponderSession>>;
    opkId: number;
    senderIdentityId: string;
    senderEd25519Pub: Uint8Array;
  }> {
    const preKeysResp = await this.loadRatchetStateJson<SerializedOwnerPreKeys>(
      OWNER_PREKEYS_SESSION_ID,
    );
    const preKeys = preKeysResp.value;
    if (!preKeys) {
      throw new Error("Owner prekeys are unavailable.");
    }
    const aliceBinding: OwnerE2EEBinding = fromBinary(
      OwnerE2EEBindingSchema,
      ext.ownerE2eeBindingProto,
    );
    if (
      aliceBinding.signingKeyId &&
      senderKeyId &&
      aliceBinding.signingKeyId !== senderKeyId
    ) {
      throw new Error("Peer INIT binding signing key does not match sender.");
    }
    const peerServerKey = await this.resolvePeerServerKey(
      peerId,
      senderKeyId,
      groupId,
    );
    const senderIdentityId = await computeOwnerIdentityId(
      ext.aliceIdentityPublic,
    );
    const spkX = toRawKeyPair(preKeys.signedPreKey.x25519);
    const spkKem = toKemKeyPair(preKeys.signedPreKey.mlkem768);
    const spkKemSeed = base64Decode(preKeys.signedPreKey.mlkem768.seed);
    let opkX: RawKeyPair | undefined;
    let opkKem: MlKem768KeyPair | undefined;
    let opkKemSeed: Uint8Array | undefined;
    let opkId = 0;
    if (ext.onetimePreKeyId !== 0) {
      const found = preKeys.oneTimePreKeys.find(
        (k) => k.id === ext.onetimePreKeyId,
      );
      if (!found || found.consumed) {
        throw new Error(`Missing one-time prekey ${ext.onetimePreKeyId}.`);
      }
      opkX = toRawKeyPair(found.x25519);
      opkKem = toKemKeyPair(found.mlkem768);
      opkKemSeed = base64Decode(found.mlkem768.seed);
      opkId = ext.onetimePreKeyId;
    }
    const sharedSecret = await pqxdhRespond({
      suiteId: peerServerKey.suiteId,
      aliceSigningKeyId: senderKeyId,
      bobSigningKeyId: recipientKeyId,
      aliceServerPubKey: peerServerKey.publicKey,
      aliceBindingSigningKeyId: aliceBinding.signingKeyId,
      aliceBindingSignature: aliceBinding.serverSignature,
      aliceIdentityPublic: ext.aliceIdentityPublic,
      bobIdentity: identity,
      signedPreKeyX25519: spkX,
      signedPreKeyMlkem768: spkKem,
      signedPreKeyMlkem768Seed: spkKemSeed,
      onetimePreKeyId: ext.onetimePreKeyId,
      onetimePreKeyX25519: opkX,
      onetimePreKeyMlkem768: opkKem,
      onetimePreKeyMlkem768Seed: opkKemSeed,
      ephemeralX25519Pub: ext.ephemeralX25519Pub,
      kemCiphertext: ext.kemCiphertext,
    });
    await this.verifyAndPinPeer(
      peerId,
      {
        ownerIdentityId: senderIdentityId,
        identityPublic: ext.aliceIdentityPublic,
        serverKeyId: peerServerKey.keyId,
        serverSuiteId: peerServerKey.suiteId,
        serverPublicKey: peerServerKey.publicKey,
      },
      { hasExistingSession },
    );
    this.peerIdentityCache.set(peerId, {
      ownerIdentityId: senderIdentityId,
      ed25519Pub: ext.aliceIdentityPublic.ed25519,
      serverPublicKey: peerServerKey.publicKey,
      suiteId: peerServerKey.suiteId,
      signingKeyId: senderKeyId,
    });
    return {
      state: await initResponderSession(sharedSecret, spkX, {
        ephemeralX25519Pub: ext.ephemeralX25519Pub,
        kemCiphertext: ext.kemCiphertext,
        onetimePreKeyId: opkId,
      }),
      opkId,
      senderIdentityId,
      senderEd25519Pub: ext.aliceIdentityPublic.ed25519,
    };
  }

  private async resolvePeerOwnerIdentity(
    peerId: string,
    senderKeyId: string,
    header: ReturnType<typeof parseRatchetHeader>,
    groupId?: string,
    hasExistingSession?: boolean,
  ): Promise<{ ownerIdentityId: string; ed25519Pub: Uint8Array }> {
    const cached = this.peerIdentityCache.get(peerId);
    if (cached) {
      await this.assertPeerPinIntact(peerId);
      return {
        ownerIdentityId: cached.ownerIdentityId,
        ed25519Pub: cached.ed25519Pub,
      };
    }
    if (header.initExt) {
      const aliceBinding = fromBinary(
        OwnerE2EEBindingSchema,
        header.initExt.ownerE2eeBindingProto,
      );
      const serverKey = await this.resolvePeerServerKey(
        peerId,
        aliceBinding.signingKeyId || senderKeyId,
        groupId,
      );
      const bindingValid = await verifyOwnerE2EEBinding(
        serverKey.suiteId,
        serverKey.publicKey,
        aliceBinding.signingKeyId,
        aliceBinding.serverSignature,
        header.initExt.aliceIdentityPublic,
      );
      if (!bindingValid) {
        throw new Error("Peer INIT identity binding verification failed.");
      }
      const ownerIdentityId = await computeOwnerIdentityId(
        header.initExt.aliceIdentityPublic,
      );
      await this.verifyAndPinPeer(
        peerId,
        {
          ownerIdentityId,
          identityPublic: header.initExt.aliceIdentityPublic,
          serverKeyId: serverKey.keyId,
          serverSuiteId: serverKey.suiteId,
          serverPublicKey: serverKey.publicKey,
        },
        { hasExistingSession },
      );
      this.peerIdentityCache.set(peerId, {
        ownerIdentityId,
        ed25519Pub: header.initExt.aliceIdentityPublic.ed25519,
        serverPublicKey: serverKey.publicKey,
        suiteId: serverKey.suiteId,
        signingKeyId: senderKeyId,
      });
      return {
        ownerIdentityId,
        ed25519Pub: header.initExt.aliceIdentityPublic.ed25519,
      };
    }
    const bundleResp = await this.client.fetchPeerPreKeyBundle({ peerId });
    const bind = bundleResp.bundle?.identityBinding;
    if (!bind) {
      throw new Error(`Missing identity binding for peer ${peerId}`);
    }
    const pubKeys: OwnerIdentityPublicKeys = {
      x25519: bind.identityX25519Pub,
      mlkem768: bind.identityMlkem768Pub,
      ed25519: bind.identityEd25519Pub,
    };
    const serverKey = await this.resolvePeerServerKey(
      peerId,
      bind.signingKeyId || senderKeyId,
      groupId,
    );
    const bindingValid = await verifyOwnerE2EEBinding(
      serverKey.suiteId,
      serverKey.publicKey,
      bind.signingKeyId,
      bind.serverSignature,
      pubKeys,
    );
    if (!bindingValid) {
      throw new Error(`Invalid identity binding for peer ${peerId}`);
    }
    const ownerIdentityId = await computeOwnerIdentityId(pubKeys);
    await this.verifyAndPinPeer(
      peerId,
      {
        ownerIdentityId,
        identityPublic: pubKeys,
        serverKeyId: serverKey.keyId,
        serverSuiteId: serverKey.suiteId,
        serverPublicKey: serverKey.publicKey,
      },
      { hasExistingSession },
    );
    this.peerIdentityCache.set(peerId, {
      ownerIdentityId,
      ed25519Pub: bind.identityEd25519Pub,
      serverPublicKey: serverKey.publicKey,
      suiteId: serverKey.suiteId,
      signingKeyId: senderKeyId,
    });
    return { ownerIdentityId, ed25519Pub: bind.identityEd25519Pub };
  }

  private async decryptPairwisePayload(
    peerId: string,
    senderKeyId: string,
    cipherSuite: typeof CIPHER_SUITE_PQXDH_DR | typeof CIPHER_SUITE_SK_DIST,
    aadConversationId: string,
    messageId: string,
    payload: EncryptedPayload,
  ): Promise<{
    contentType: string;
    body: Uint8Array;
    senderIdentityId: string;
    senderEd25519Pub: Uint8Array;
  }> {
    const { identity } = this.requireKeys();
    const recipientKeyId = await this.ensureLocalSigningKeyId();
    const sessionId = dmSessionId(peerId);

    const header = parseRatchetHeader(payload.header);
    let opkToConsume = 0;

    const envelope = {
      cipherSuite,
      header: payload.header,
      nonce: payload.nonce,
      ciphertext: payload.ciphertext,
    };

    const outcome = await this.updateRatchetState<
      SerializedRatchetState,
      {
        plaintext: { contentType: string; body: Uint8Array };
        senderIdentityId: string;
        senderEd25519Pub: Uint8Array;
      }
    >(sessionId, async (existing) => {
      opkToConsume = 0;
      const state = existing ? deserializeRatchetState(existing) : null;
      if (!state) {
        if (header.flags !== RATCHET_FLAG_INIT || !header.initExt) {
          throw new Error("Missing PQXDH initialization header.");
        }
        const built = await this.buildResponderStateFromInit(
          peerId,
          senderKeyId,
          recipientKeyId,
          identity,
          header.initExt,
          aadConversationId || undefined,
          false,
        );
        opkToConsume = built.opkId;
        const msgContext = {
          cipherSuite,
          senderIdentityId: built.senderIdentityId,
          recipientIdentityId: identity.ownerIdentityId,
          conversationId: aadConversationId,
          messageId,
        };
        const decrypted = await ratchetDecrypt(
          built.state,
          msgContext,
          envelope,
          this.rng(32),
        );
        return {
          next: serializeRatchetState(decrypted.state),
          result: {
            plaintext: decrypted.plaintext,
            senderIdentityId: built.senderIdentityId,
            senderEd25519Pub: built.senderEd25519Pub,
          },
        };
      }

      const peerIdent = await this.resolvePeerOwnerIdentity(
        peerId,
        senderKeyId,
        header,
        aadConversationId || undefined,
        true,
      );
      const msgContext = {
        cipherSuite,
        senderIdentityId: peerIdent.ownerIdentityId,
        recipientIdentityId: identity.ownerIdentityId,
        conversationId: aadConversationId,
        messageId,
      };

      try {
        const decrypted = await ratchetDecrypt(
          state,
          msgContext,
          envelope,
          this.rng(32),
        );
        return {
          next: serializeRatchetState(decrypted.state),
          result: {
            plaintext: decrypted.plaintext,
            senderIdentityId: peerIdent.ownerIdentityId,
            senderEd25519Pub: peerIdent.ed25519Pub,
          },
        };
      } catch (err) {
        if (header.flags !== RATCHET_FLAG_INIT || !header.initExt) {
          throw err;
        }
        // B2: Never replay-decrypt an already-accepted INIT fingerprint.
        if (await matchesAcceptedRatchetInit(state, payload.header)) {
          throw err;
        }
        const inspected = await inspectRatchetState(state);
        if (
          header.initExt.onetimePreKeyId === 0 &&
          !inspected.hasPendingInit &&
          (await isRatchetInitReplay(state, payload.header))
        ) {
          throw err;
        }
        // Simultaneous PQXDH initiation: decrypt with a fresh responder state
        // and use the lexicographical signing_key_id tie-break to pick the active session.
        const built = await this.buildResponderStateFromInit(
          peerId,
          senderKeyId,
          recipientKeyId,
          identity,
          header.initExt,
          aadConversationId || undefined,
          true,
        );
        const decrypted = await ratchetDecrypt(
          built.state,
          {
            cipherSuite,
            senderIdentityId: built.senderIdentityId,
            recipientIdentityId: identity.ownerIdentityId,
            conversationId: aadConversationId,
            messageId,
          },
          envelope,
          this.rng(32),
        );
        const remoteWins = shouldInitiatorWin(senderKeyId, recipientKeyId);
        if (remoteWins) {
          opkToConsume = built.opkId;
        }
        return {
          next: remoteWins ? serializeRatchetState(decrypted.state) : null,
          result: {
            plaintext: decrypted.plaintext,
            senderIdentityId: built.senderIdentityId,
            senderEd25519Pub: built.senderEd25519Pub,
          },
        };
      }
    });

    if (opkToConsume !== 0) {
      this.pendingOpkConsumes.add(opkToConsume);
    }
    await this.flushPendingOpkConsumes();

    return {
      contentType: outcome.plaintext.contentType,
      body: outcome.plaintext.body,
      senderIdentityId: outcome.senderIdentityId,
      senderEd25519Pub: outcome.senderEd25519Pub,
    };
  }

  private async flushPendingOpkConsumes(): Promise<void> {
    if (!this.isUnlocked() || this.pendingOpkConsumes.size === 0) {
      return;
    }
    for (const preKeyId of [...this.pendingOpkConsumes]) {
      try {
        await this.markOneTimePreKeyConsumed(preKeyId);
        this.pendingOpkConsumes.delete(preKeyId);
      } catch {
        this.recordDecryptError();
      }
    }
  }

  private async markOneTimePreKeyConsumed(preKeyId: number): Promise<void> {
    const remaining = await this.updateRatchetState<
      SerializedOwnerPreKeys,
      { uploadedRemaining: number; hasUnuploaded: boolean } | null
    >(OWNER_PREKEYS_SESSION_ID, async (current) => {
      if (!current) {
        return { next: null, result: null };
      }
      const idx = current.oneTimePreKeys.findIndex((k) => k.id === preKeyId);
      if (idx === -1) {
        return { next: null, result: null };
      }
      let nextId = current.nextOneTimePreKeyId ?? 1;
      for (const k of current.oneTimePreKeys) {
        if (k.id + 1 > nextId) {
          nextId = k.id + 1;
        }
      }
      const nextPreKeys = current.oneTimePreKeys.filter(
        (k) => k.id !== preKeyId && !k.consumed,
      );
      const uploadedRemaining = nextPreKeys.filter(
        (k) => k.uploaded !== false,
      ).length;
      const hasUnuploaded = nextPreKeys.some((k) => k.uploaded === false);
      return {
        next: {
          ...current,
          nextOneTimePreKeyId: nextId,
          oneTimePreKeys: nextPreKeys,
        },
        result: { uploadedRemaining, hasUnuploaded },
      };
    });

    if (
      remaining !== null &&
      (remaining.uploadedRemaining < PREKEY_REPLENISH_THRESHOLD ||
        remaining.hasUnuploaded)
    ) {
      try {
        await this.replenishOneTimePreKeys();
      } catch {
        this.recordDecryptError();
      }
    }
  }

  private async replenishOneTimePreKeys(): Promise<void> {
    if (this.inflightOpkReplenish) {
      return this.inflightOpkReplenish;
    }
    const run = this.runReplenishOneTimePreKeys().finally(() => {
      if (this.inflightOpkReplenish === run) {
        this.inflightOpkReplenish = null;
      }
    });
    this.inflightOpkReplenish = run;
    return run;
  }

  private async runReplenishOneTimePreKeys(): Promise<void> {
    const epoch = this.authEpoch;
    const { identity } = this.requireKeys();

    // Persist new OPKs with `uploaded: false` BEFORE calling uploadPreKeyBundle
    // so the server never receives an OPK whose private key was not persisted,
    // and retries upload the exact same key IDs and public keys.
    const prepared = await this.updateRatchetState<
      SerializedOwnerPreKeys,
      {
        signedPreKey: SerializedOwnerPreKeys["signedPreKey"];
        toUpload: SerializedOneTimePreKey[];
      } | null
    >(OWNER_PREKEYS_SESSION_ID, async (latest) => {
      if (!latest) {
        return { next: null, result: null };
      }
      const active = latest.oneTimePreKeys.filter((k) => !k.consumed);
      const unuploaded = active.filter((k) => k.uploaded === false);
      const uploadedActiveCount = active.length - unuploaded.length;

      if (
        uploadedActiveCount >= PREKEY_REPLENISH_THRESHOLD &&
        unuploaded.length === 0
      ) {
        return { next: null, result: null };
      }

      if (
        uploadedActiveCount + unuploaded.length >= PREKEY_REPLENISH_THRESHOLD &&
        unuploaded.length > 0
      ) {
        return {
          next: null,
          result: {
            signedPreKey: latest.signedPreKey,
            toUpload: unuploaded,
          },
        };
      }

      let startId = latest.nextOneTimePreKeyId ?? 1;
      for (const k of active) {
        if (k.id + 1 > startId) {
          startId = k.id + 1;
        }
      }
      const { records } = await this.generateOneTimePreKeys(
        startId,
        PREKEY_BATCH_SIZE,
      );
      const markedRecords: SerializedOneTimePreKey[] = records.map((r) => ({
        ...r,
        uploaded: false,
      }));
      const nextId = Math.max(
        latest.nextOneTimePreKeyId ?? 1,
        startId + PREKEY_BATCH_SIZE,
      );
      return {
        next: {
          ...latest,
          nextOneTimePreKeyId: nextId,
          oneTimePreKeys: [...active, ...markedRecords],
        },
        result: {
          signedPreKey: latest.signedPreKey,
          toUpload: [...unuploaded, ...markedRecords],
        },
      };
    });

    if (
      this.authEpoch !== epoch ||
      !prepared ||
      prepared.toUpload.length === 0
    ) {
      return;
    }

    const protos = await this.signOneTimePreKeyProtos(
      prepared.toUpload,
      identity,
    );
    if (this.authEpoch !== epoch) {
      return;
    }

    await this.client.uploadPreKeyBundle({
      signedPrekeyX25519Pub: base64Decode(prepared.signedPreKey.x25519.pub),
      signedPrekeyMlkem768Pub: base64Decode(prepared.signedPreKey.mlkem768.pub),
      signedPrekeySig: base64Decode(prepared.signedPreKey.sig),
      onetimePrekeys: protos,
    });
    if (this.authEpoch !== epoch) {
      return;
    }

    const uploadedIds = new Set(prepared.toUpload.map((k) => k.id));
    await this.updateRatchetState<SerializedOwnerPreKeys, void>(
      OWNER_PREKEYS_SESSION_ID,
      async (latest) => {
        if (!latest) {
          return { next: null, result: undefined };
        }
        let changed = false;
        const nextPreKeys = latest.oneTimePreKeys
          .filter((k) => !k.consumed)
          .map((k) => {
            if (uploadedIds.has(k.id) && k.uploaded === false) {
              changed = true;
              return { ...k, uploaded: true };
            }
            return k;
          });
        if (!changed) {
          return { next: null, result: undefined };
        }
        return {
          next: {
            ...latest,
            oneTimePreKeys: nextPreKeys,
          },
          result: undefined,
        };
      },
    );
  }

  private applyGroupRotationWarningCache(
    groupId: string,
    warning: string | null,
  ): boolean {
    const prev = this.groupRotationWarnings.get(groupId) ?? null;
    if (prev === warning) {
      return false;
    }
    if (warning !== null) {
      this.groupRotationWarnings.set(groupId, warning);
    } else {
      this.groupRotationWarnings.delete(groupId);
    }
    this.emit();
    return true;
  }

  getGroupRotationWarning(groupId: string): string | null {
    return this.groupRotationWarnings.get(groupId) ?? null;
  }

  async loadGroupRotationWarning(groupId: string): Promise<string | null> {
    if (!this.isUnlocked()) {
      return null;
    }
    const loaded = await this.loadGroupMetaKeys(groupId);
    return loaded.rotationWarning;
  }

  async setGroupRotationWarning(
    groupId: string,
    warning: string | null,
  ): Promise<void> {
    const normalized =
      warning === null ? null : formatGroupRotationWarning(warning);
    await this.markGroupRotationPending(groupId, { warning: normalized });
  }

  private cacheGroupMetaKey(groupId: string, meta: GroupMetaKey): void {
    let byVersion = this.groupMetaKeys.get(groupId);
    if (!byVersion) {
      byVersion = new Map();
      this.groupMetaKeys.set(groupId, byVersion);
    }
    byVersion.set(meta.version, meta.key.slice());
  }

  private async saveGroupMetaKey(
    groupId: string,
    meta: GroupMetaKey,
    options?: {
      distributedPeerIds?: readonly string[];
      replaceRecipients?: boolean;
    },
  ): Promise<void> {
    // B9 never-overwrite guard: reject conflicting bytes for an existing
    // version inside the CAS mutator before updating the in-memory cache.
    await this.updateRatchetState<SerializedGroupMetaState, void>(
      groupMetaSessionId(groupId),
      async (current) => {
        const keys: Record<string, string> = { ...(current?.keys ?? {}) };
        const existingB64 = keys[String(meta.version)];
        let changed = false;
        if (existingB64 !== undefined) {
          const existingBytes = base64Decode(existingB64);
          if (!equalBytes(existingBytes, meta.key)) {
            throw new Error(
              `Conflicting group metadata key for group ${groupId} version ${meta.version}.`,
            );
          }
        } else {
          keys[String(meta.version)] = base64Encode(meta.key);
          changed = true;
        }
        const distributedTo: Record<string, number> = options?.replaceRecipients
          ? {}
          : { ...(current?.distributedTo ?? {}) };
        if (options?.replaceRecipients) {
          changed = true;
        }
        for (const peerId of options?.distributedPeerIds ?? []) {
          if (peerId && distributedTo[peerId] !== meta.version) {
            distributedTo[peerId] = meta.version;
            changed = true;
          }
        }
        if (!changed) {
          return { next: null, result: undefined };
        }
        const currentVersion = Math.max(
          current?.currentVersion ?? 0,
          meta.version,
        );
        return {
          next: {
            version: 1,
            currentVersion,
            keys,
            distributedTo,
            ...(current?.pendingMetaKeyRotation
              ? { pendingMetaKeyRotation: true }
              : {}),
            ...(current?.pendingSenderKeyRotation
              ? { pendingSenderKeyRotation: true }
              : {}),
            ...(current?.rotationWarning
              ? { rotationWarning: current.rotationWarning }
              : {}),
          },
          result: undefined,
        };
      },
    );
    this.cacheGroupMetaKey(groupId, meta);
  }

  private async markGroupRotationPending(
    groupId: string,
    flags: {
      metaKey?: boolean;
      senderKey?: boolean;
      warning?: string | null;
    },
  ): Promise<void> {
    if (!this.isUnlocked()) {
      return;
    }
    const epoch = this.authEpoch;
    const normalizedWarning =
      flags.warning === undefined
        ? undefined
        : flags.warning === null
          ? null
          : formatGroupRotationWarning(flags.warning);
    await this.updateRatchetState<SerializedGroupMetaState, void>(
      groupMetaSessionId(groupId),
      async (current) => {
        const nextMeta =
          flags.metaKey !== undefined
            ? flags.metaKey
            : current?.pendingMetaKeyRotation === true;
        const nextSender =
          flags.senderKey !== undefined
            ? flags.senderKey
            : current?.pendingSenderKeyRotation === true;
        const nextWarning =
          normalizedWarning !== undefined
            ? (normalizedWarning ?? undefined)
            : current?.rotationWarning;
        if (
          nextMeta === (current?.pendingMetaKeyRotation === true) &&
          nextSender === (current?.pendingSenderKeyRotation === true) &&
          nextWarning === current?.rotationWarning
        ) {
          return { next: null, result: undefined };
        }
        return {
          next: {
            version: 1,
            currentVersion: current?.currentVersion ?? 0,
            keys: { ...(current?.keys ?? {}) },
            distributedTo: { ...(current?.distributedTo ?? {}) },
            ...(nextMeta ? { pendingMetaKeyRotation: true } : {}),
            ...(nextSender ? { pendingSenderKeyRotation: true } : {}),
            ...(nextWarning ? { rotationWarning: nextWarning } : {}),
          },
          result: undefined,
        };
      },
    );
    if (
      normalizedWarning !== undefined &&
      this.authEpoch === epoch &&
      this.isUnlocked()
    ) {
      this.applyGroupRotationWarningCache(groupId, normalizedWarning);
    }
  }

  private async loadGroupMetaKeys(groupId: string): Promise<{
    current: GroupMetaKey | null;
    byVersion: Map<number, Uint8Array>;
    distributedTo: Record<string, number>;
    pendingMetaKeyRotation: boolean;
    pendingSenderKeyRotation: boolean;
    rotationWarning: string | null;
  }> {
    const epoch = this.authEpoch;
    const loaded = await this.loadRatchetStateJson<SerializedGroupMetaState>(
      groupMetaSessionId(groupId),
    );
    const byVersion = new Map<number, Uint8Array>();
    const cached = this.groupMetaKeys.get(groupId);
    if (cached) {
      for (const [v, k] of cached) {
        byVersion.set(v, k.slice());
      }
    }
    let currentVersion = 0;
    const distributedTo: Record<string, number> = {
      ...(loaded.value?.distributedTo ?? {}),
    };
    const sameSession = this.authEpoch === epoch && this.isUnlocked();
    const persistedWarning = loaded.value?.rotationWarning
      ? formatGroupRotationWarning(loaded.value.rotationWarning)
      : null;
    if (loaded.value) {
      currentVersion = loaded.value.currentVersion;
      for (const [verStr, keyB64] of Object.entries(loaded.value.keys)) {
        const ver = Number.parseInt(verStr, 10);
        if (Number.isInteger(ver) && ver >= 1) {
          const key = base64Decode(keyB64);
          byVersion.set(ver, key);
          if (sameSession) {
            this.cacheGroupMetaKey(groupId, { version: ver, key });
          }
        }
      }
      if (sameSession) {
        if (loaded.value.pendingMetaKeyRotation) {
          this.pendingMetaKeyRotation.add(groupId);
        }
        if (loaded.value.pendingSenderKeyRotation) {
          this.pendingSenderKeyRotation.add(groupId);
        }
      }
    }
    if (sameSession) {
      this.applyGroupRotationWarningCache(groupId, persistedWarning);
    }
    const currentKey =
      currentVersion > 0 ? byVersion.get(currentVersion) : undefined;
    return {
      current: currentKey ? { version: currentVersion, key: currentKey } : null,
      byVersion,
      distributedTo,
      pendingMetaKeyRotation: loaded.value?.pendingMetaKeyRotation === true,
      pendingSenderKeyRotation: loaded.value?.pendingSenderKeyRotation === true,
      rotationWarning: persistedWarning,
    };
  }

  private async ensureLocalSenderKey(
    groupId: string,
    forceRotate = false,
    currentMemberPeerIds?: ReadonlySet<string>,
  ): Promise<{
    state: SenderKeyState;
    distributedTo: Record<string, string>;
    rotated: boolean;
  }> {
    const nowMs = this.clock();
    const localKeyId = this.localSigningKeyId || undefined;
    return this.updateRatchetState<
      SerializedSelfSenderKeyRecord,
      {
        state: SenderKeyState;
        distributedTo: Record<string, string>;
        rotated: boolean;
      }
    >(groupSenderSelfSessionId(groupId), async (current) => {
      const existing = current
        ? deserializeSenderKeyState(current.senderKey)
        : null;
      const hasRemovedRecipient =
        currentMemberPeerIds !== undefined &&
        Object.keys(current?.distributedTo ?? {}).some(
          (peerId) => !currentMemberPeerIds.has(peerId),
        );
      const serverKeyChanged =
        Boolean(localKeyId) &&
        Boolean(current?.lastRotatedServerKeyId) &&
        current?.lastRotatedServerKeyId !== localKeyId;
      if (
        !forceRotate &&
        !hasRemovedRecipient &&
        !serverKeyChanged &&
        existing &&
        !shouldRotateSenderKey(existing, nowMs)
      ) {
        return {
          next: null,
          result: {
            state: existing,
            distributedTo: { ...(current?.distributedTo ?? {}) },
            rotated: false,
          },
        };
      }
      const fresh = createSenderKeyState(this.rng, this.clock);
      return {
        next: {
          version: 1,
          senderKey: serializeSenderKeyState(fresh),
          distributedTo: {},
          ...(localKeyId ? { lastRotatedServerKeyId: localKeyId } : {}),
        },
        result: { state: fresh, distributedTo: {}, rotated: true },
      };
    });
  }

  private async distributeSenderKeyToMembers(
    groupId: string,
    senderKey: SenderKeyState,
    metaKey: GroupMetaKey,
    alreadyDistributed: Record<string, string>,
    prefetchedMembers?: Awaited<
      ReturnType<ClientApiClient["listGroupMembers"]>
    >["members"],
  ): Promise<{ sentPeerIds: string[]; failedPeerIds: string[] }> {
    const members =
      prefetchedMembers ??
      (await this.client.listGroupMembers({ conversationId: groupId })).members;
    const chainIdB64 = base64Encode(senderKey.chainId);
    const body = encodeSenderKeyDistributionBody({
      chainId: senderKey.chainId,
      chainKey: senderKey.chainKey,
      iteration: senderKey.iteration,
      metaKeyVersion: metaKey.version,
      metaKey: metaKey.key,
    });

    const newlySent: string[] = [];
    const failedPeerIds: string[] = [];
    for (const member of members) {
      if (member.isSelf || !member.peerId) {
        continue;
      }
      if (alreadyDistributed[member.peerId] === chainIdB64) {
        continue;
      }
      try {
        const distributionId = this.generateId();
        const payload = await this.encryptPairwisePayload(
          member.peerId,
          member.keyId,
          CIPHER_SUITE_SK_DIST,
          groupId,
          distributionId,
          { contentType: CONTENT_TYPE_SK_DIST, body },
        );
        await this.client.sendSenderKeyDistribution({
          groupId,
          peerId: member.peerId,
          distributionId,
          payload,
        });
        newlySent.push(member.peerId);
      } catch {
        // Continue distributing to remaining members even if one peer fails,
        // and report failed peers so callers retain pending rotation flags.
        failedPeerIds.push(member.peerId);
      }
    }

    if (newlySent.length > 0) {
      await this.updateRatchetState<SerializedSelfSenderKeyRecord, void>(
        groupSenderSelfSessionId(groupId),
        async (current) => {
          if (
            !current ||
            base64Encode(
              deserializeSenderKeyState(current.senderKey).chainId,
            ) !== chainIdB64
          ) {
            return { next: null, result: undefined };
          }
          const distributedTo = { ...current.distributedTo };
          for (const peerId of newlySent) {
            distributedTo[peerId] = chainIdB64;
          }
          return {
            next: { ...current, distributedTo },
            result: undefined,
          };
        },
      );
    }

    return { sentPeerIds: newlySent, failedPeerIds };
  }

  async encryptAndSendMessage(
    conversation: Conversation,
    body: string,
  ): Promise<Message | undefined> {
    const { masterKey } = this.requireKeys();
    const messageId = this.generateId();
    const plaintext = {
      contentType: "text/plain",
      body: utf8Encode(body),
    };

    let transitPayload: EncryptedPayload;
    if (conversation.kind === "group") {
      const groupId = conversation.id;
      const membersResp = await this.client.listGroupMembers({
        conversationId: groupId,
      });
      const currentMemberPeerIds = new Set(
        membersResp.members
          .filter((m) => !m.isSelf && m.peerId)
          .map((m) => m.peerId),
      );
      const {
        current: existingMeta,
        pendingMetaKeyRotation: persistedPendingMeta,
        pendingSenderKeyRotation: persistedPendingSender,
      } = await this.loadGroupMetaKeys(groupId);
      const rotateMeta =
        this.pendingMetaKeyRotation.has(groupId) || persistedPendingMeta;
      const rotateSender =
        rotateMeta ||
        this.pendingSenderKeyRotation.has(groupId) ||
        persistedPendingSender;
      const metaKey = rotateMeta
        ? existingMeta
          ? rotateGroupMetaKey(existingMeta, this.rng)
          : generateGroupMetaKey(1, this.rng)
        : (existingMeta ?? generateGroupMetaKey(1, this.rng));
      if (rotateMeta || !existingMeta) {
        await this.saveGroupMetaKey(groupId, metaKey, {
          distributedPeerIds: rotateMeta
            ? [...currentMemberPeerIds]
            : undefined,
          replaceRecipients: rotateMeta,
        });
      }

      const skInfo = await this.ensureLocalSenderKey(
        groupId,
        rotateSender,
        currentMemberPeerIds,
      );
      const distResult = await this.distributeSenderKeyToMembers(
        groupId,
        skInfo.state,
        metaKey,
        skInfo.distributedTo,
        membersResp.members,
      );
      if (distResult.failedPeerIds.length === 0) {
        if (rotateMeta) {
          this.pendingMetaKeyRotation.delete(groupId);
        }
        if (skInfo.rotated || rotateSender) {
          this.pendingSenderKeyRotation.delete(groupId);
        }
        if (rotateMeta || rotateSender) {
          await this.markGroupRotationPending(groupId, {
            ...(rotateMeta ? { metaKey: false } : {}),
            senderKey: false,
            warning: null,
          });
        }
      } else if (rotateMeta || rotateSender) {
        this.pendingSenderKeyRotation.add(groupId);
        if (rotateMeta) {
          this.pendingMetaKeyRotation.add(groupId);
        }
        await this.markGroupRotationPending(groupId, {
          ...(rotateMeta ? { metaKey: true } : {}),
          senderKey: true,
          warning: PARTIAL_ROTATION_WARNING,
        });
      }

      const { identity } = this.requireKeys();
      const localKeyId = this.localSigningKeyId || undefined;
      transitPayload = await this.updateRatchetState<
        SerializedSelfSenderKeyRecord,
        EncryptedPayload
      >(groupSenderSelfSessionId(groupId), async (current) => {
        const sk = current
          ? deserializeSenderKeyState(current.senderKey)
          : skInfo.state;
        const encrypted = await senderKeyEncrypt(
          sk,
          {
            senderIdentityId: identity.ownerIdentityId,
            groupId,
            messageId,
          },
          identity.ed25519.privateKey,
          plaintext,
          this.rng(12),
        );
        const lastRotatedServerKeyId =
          current?.lastRotatedServerKeyId ?? localKeyId;
        return {
          next: {
            version: 1,
            senderKey: serializeSenderKeyState(encrypted.state),
            distributedTo: { ...(current?.distributedTo ?? {}) },
            ...(lastRotatedServerKeyId ? { lastRotatedServerKeyId } : {}),
          },
          result: toProtoPayload(encrypted.envelope),
        };
      });
    } else {
      const peerId = conversation.peer?.id ?? "";
      if (!peerId) {
        throw new Error("Conversation has no linked peer.");
      }
      transitPayload = await this.encryptPairwisePayload(
        peerId,
        conversation.peer?.keyId ?? "",
        CIPHER_SUITE_PQXDH_DR,
        "",
        messageId,
        plaintext,
      );
    }

    const vault = await encryptVaultMessage(
      masterKey,
      conversation.id,
      messageId,
      plaintext,
      this.rng,
    );

    const resp = await this.client.sendMessage({
      conversationId: conversation.id,
      messageId,
      transitPayload,
      vaultNonce: vault.nonce,
      vaultCiphertext: vault.ciphertext,
    });

    this.messageStates.set(messageCacheKey(conversation.id, messageId), {
      phase: "decrypted_persisted",
      text: body,
    });
    this.emit({ scopes: ["messages"] });
    return resp.message;
  }

  private async flushSinglePendingVaultSave(
    cacheKey: string,
  ): Promise<boolean> {
    if (!this.isUnlocked()) {
      return false;
    }
    const existingInflight = this.inflightVaultSaves.get(cacheKey);
    if (existingInflight) {
      return existingInflight;
    }
    const current = this.messageStates.get(cacheKey);
    if (
      !current ||
      (current.phase !== "decrypted_pending_vault_save" &&
        current.phase !== "locked_pending_vault_save")
    ) {
      return false;
    }
    const pendingSave = current.pendingSave;
    const epoch = this.authEpoch;
    const run = (async (): Promise<boolean> => {
      try {
        await this.client.saveMessageVaultCiphertext(pendingSave);
        if (this.authEpoch !== epoch) {
          return true;
        }
        const latest = this.messageStates.get(cacheKey);
        if (latest?.phase === "decrypted_pending_vault_save") {
          this.messageStates.set(cacheKey, {
            phase: "decrypted_persisted",
            text: latest.text,
          });
        } else if (latest?.phase === "locked_pending_vault_save") {
          if (this.masterKey) {
            try {
              const pt = await decryptVaultMessage(
                this.masterKey,
                pendingSave.conversationId,
                pendingSave.messageId,
                {
                  nonce: pendingSave.vaultNonce,
                  ciphertext: pendingSave.vaultCiphertext,
                },
              );
              if (this.authEpoch === epoch) {
                this.messageStates.set(cacheKey, {
                  phase: "decrypted_persisted",
                  text: utf8Decode(pt.body),
                });
              }
            } catch {
              if (this.authEpoch === epoch) {
                this.messageStates.delete(cacheKey);
              }
            }
          } else {
            this.messageStates.delete(cacheKey);
          }
        }
        return true;
      } catch {
        this.recordDecryptError();
        return false;
      }
    })().finally(() => {
      if (this.inflightVaultSaves.get(cacheKey) === run) {
        this.inflightVaultSaves.delete(cacheKey);
      }
    });
    this.inflightVaultSaves.set(cacheKey, run);
    return run;
  }

  async flushPendingVaultSaves(): Promise<number> {
    if (!this.isUnlocked()) {
      return 0;
    }
    const keysToFlush: string[] = [];
    for (const [key, state] of this.messageStates) {
      if (
        state.phase === "decrypted_pending_vault_save" ||
        state.phase === "locked_pending_vault_save"
      ) {
        keysToFlush.push(key);
      }
    }
    let flushed = 0;
    for (const key of keysToFlush) {
      if (!this.isUnlocked()) {
        break;
      }
      if (await this.flushSinglePendingVaultSave(key)) {
        flushed += 1;
      }
    }
    return flushed;
  }

  async decryptMessage(msg: Message): Promise<DecryptedMessageResult> {
    if (msg.isSystem) {
      return { ok: true, text: "" };
    }
    const cacheKey = messageCacheKey(msg.conversationId, msg.id);
    const existing = this.messageStates.get(cacheKey);
    if (existing) {
      switch (existing.phase) {
        case "decrypted_persisted":
          await this.flushPendingOpkConsumes();
          return { ok: true, text: existing.text };
        case "decrypted_pending_vault_save":
          await this.flushPendingOpkConsumes();
          await this.flushSinglePendingVaultSave(cacheKey);
          return { ok: true, text: existing.text };
        case "permanently_undecryptable":
          return { ok: false, text: UNDECRYPTABLE_TEXT };
        case "decrypting":
          return existing.promise;
        case "locked_pending_vault_save": {
          if (!this.isUnlocked() || !this.masterKey) {
            return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
          }
          const epoch = this.authEpoch;
          await this.flushPendingOpkConsumes();
          if (
            !this.isUnlocked() ||
            !this.masterKey ||
            this.authEpoch !== epoch
          ) {
            return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
          }
          const pt = await decryptVaultMessage(
            this.masterKey,
            msg.conversationId,
            msg.id,
            {
              nonce: existing.pendingSave.vaultNonce,
              ciphertext: existing.pendingSave.vaultCiphertext,
            },
          );
          const text = utf8Decode(pt.body);
          if (this.authEpoch !== epoch) {
            return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
          }
          const current = this.messageStates.get(cacheKey);
          if (current?.phase === "decrypted_persisted") {
            return { ok: true, text, contentType: pt.contentType };
          }
          if (current?.phase === "locked_pending_vault_save") {
            this.messageStates.set(cacheKey, {
              phase: "decrypted_pending_vault_save",
              text,
              pendingSave: current.pendingSave,
            });
            await this.flushSinglePendingVaultSave(cacheKey);
          }
          return { ok: true, text, contentType: pt.contentType };
        }
      }
    }
    if (!this.isUnlocked()) {
      return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
    }
    await this.flushPendingOpkConsumes();

    const afterFlush = this.messageStates.get(cacheKey);
    if (afterFlush) {
      switch (afterFlush.phase) {
        case "decrypted_persisted":
          return { ok: true, text: afterFlush.text };
        case "decrypted_pending_vault_save":
          await this.flushSinglePendingVaultSave(cacheKey);
          return { ok: true, text: afterFlush.text };
        case "permanently_undecryptable":
          return { ok: false, text: UNDECRYPTABLE_TEXT };
        case "decrypting":
          return afterFlush.promise;
        case "locked_pending_vault_save":
          return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
      }
    }

    const promise = this.decryptMessageInner(msg, cacheKey).finally(() => {
      const current = this.messageStates.get(cacheKey);
      if (current?.phase === "decrypting" && current.promise === promise) {
        this.messageStates.delete(cacheKey);
      }
    });
    if (!this.messageStates.has(cacheKey)) {
      this.messageStates.set(cacheKey, { phase: "decrypting", promise });
    }
    return promise;
  }

  private async decryptMessageInner(
    msg: Message,
    cacheKey: string,
  ): Promise<DecryptedMessageResult> {
    if (!this.isUnlocked() || !this.masterKey) {
      return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
    }
    const masterKey = this.masterKey;
    const epoch = this.authEpoch;

    try {
      // 1. Prefer the local History Vault when populated.
      if (msg.vaultNonce.byteLength > 0 && msg.vaultCiphertext.byteLength > 0) {
        const pt = await decryptVaultMessage(
          masterKey,
          msg.conversationId,
          msg.id,
          { nonce: msg.vaultNonce, ciphertext: msg.vaultCiphertext },
        );
        const text = utf8Decode(pt.body);
        if (this.authEpoch !== epoch) {
          return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
        }
        this.messageStates.set(cacheKey, {
          phase: "decrypted_persisted",
          text,
        });
        return { ok: true, text, contentType: pt.contentType };
      }

      // 2. Otherwise decrypt the transit E2EE payload and persist into History Vault.
      const transit = msg.transitPayload;
      if (!transit || transit.ciphertext.byteLength === 0) {
        if (this.authEpoch === epoch) {
          this.recordDecryptError(msg.conversationId, msg.id);
        }
        return { ok: false, text: UNDECRYPTABLE_TEXT };
      }

      let pt: { contentType: string; body: Uint8Array };
      if (transit.cipherSuite === CIPHER_SUITE_PQXDH_DR) {
        if (!msg.senderPeerId || !msg.senderKeyId) {
          throw new Error("Missing DM sender identity metadata.");
        }
        if (msg.direction === MessageDirection.INCOMING) {
          await this.verifyIncomingDmEnvelope(msg, transit);
        }
        pt = await this.decryptPairwisePayload(
          msg.senderPeerId,
          msg.senderKeyId,
          CIPHER_SUITE_PQXDH_DR,
          "",
          msg.id,
          transit,
        );
      } else if (transit.cipherSuite === CIPHER_SUITE_SENDER_KEY) {
        if (!msg.senderKeyId) {
          throw new Error("Missing group sender_key_id.");
        }
        pt = await this.decryptGroupTransitMessage(msg, transit);
      } else {
        throw new Error(`Unsupported cipher suite: ${transit.cipherSuite}`);
      }

      const text = utf8Decode(pt.body);
      const vault = await encryptVaultMessage(
        masterKey,
        msg.conversationId,
        msg.id,
        pt,
        this.rng,
      );
      const saveReq: PendingVaultSave = {
        conversationId: msg.conversationId,
        messageId: msg.id,
        vaultNonce: vault.nonce,
        vaultCiphertext: vault.ciphertext,
      };
      if (this.authEpoch !== epoch) {
        return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
      }
      this.messageStates.set(cacheKey, {
        phase: "decrypted_pending_vault_save",
        text,
        pendingSave: saveReq,
      });
      await this.flushSinglePendingVaultSave(cacheKey);

      return { ok: true, text, contentType: pt.contentType };
    } catch (err) {
      const raced = this.messageStates.get(cacheKey);
      if (
        raced?.phase === "decrypted_persisted" ||
        raced?.phase === "decrypted_pending_vault_save"
      ) {
        return { ok: true, text: raced.text };
      }
      // B7: Re-check the History Vault before recording a permanent error,
      // coalescing concurrent scans per conversation.
      if (
        msg.vaultNonce.byteLength === 0 ||
        msg.vaultCiphertext.byteLength === 0
      ) {
        try {
          const refreshed = await this.recheckHistoryVaultForMessage(
            msg.conversationId,
            msg.id,
          );
          if (
            refreshed &&
            refreshed.vaultNonce.byteLength > 0 &&
            refreshed.vaultCiphertext.byteLength > 0
          ) {
            const pt = await decryptVaultMessage(
              masterKey,
              msg.conversationId,
              msg.id,
              {
                nonce: refreshed.vaultNonce,
                ciphertext: refreshed.vaultCiphertext,
              },
            );
            const text = utf8Decode(pt.body);
            if (this.authEpoch !== epoch) {
              return { ok: false, text: ENCRYPTED_PREVIEW_LOCKED };
            }
            this.messageStates.set(cacheKey, {
              phase: "decrypted_persisted",
              text,
            });
            return { ok: true, text, contentType: pt.contentType };
          }
        } catch {
          // Fall through to classify the original decrypt error.
        }
      }
      if (this.authEpoch === epoch && isPermanentDecryptError(err)) {
        this.recordDecryptError(msg.conversationId, msg.id);
      }
      return { ok: false, text: UNDECRYPTABLE_TEXT };
    }
  }

  private async recheckHistoryVaultForMessage(
    conversationId: string,
    messageId: string,
  ): Promise<Message | undefined> {
    let entry = this.inflightVaultRechecks.get(conversationId);
    if (!entry) {
      const targetIds = new Set<string>([messageId]);
      const promise = (async (): Promise<Map<string, Message>> => {
        const found = new Map<string, Message>();
        const maxPages = 20;
        let beforeId = "";
        for (let page = 0; page < maxPages; page++) {
          const list = await this.client.listMessages({
            conversationId,
            beforeId,
            limit: 50,
          });
          for (const m of list.messages) {
            found.set(m.id, m);
          }
          let allTargetsFound = true;
          for (const id of targetIds) {
            if (!found.has(id)) {
              allTargetsFound = false;
              break;
            }
          }
          if (allTargetsFound) {
            break;
          }
          const oldestId = list.messages.at(-1)?.id ?? "";
          if (!list.hasMore || !oldestId || oldestId === beforeId) {
            break;
          }
          beforeId = oldestId;
        }
        return found;
      })().finally(() => {
        if (this.inflightVaultRechecks.get(conversationId) === entry) {
          this.inflightVaultRechecks.delete(conversationId);
        }
      });
      entry = { targetIds, promise };
      this.inflightVaultRechecks.set(conversationId, entry);
    } else {
      entry.targetIds.add(messageId);
    }
    const found = await entry.promise;
    return found.get(messageId);
  }

  private async decryptGroupTransitMessage(
    msg: Message,
    transit: EncryptedPayload,
  ): Promise<{ contentType: string; body: Uint8Array }> {
    const resolveSessionId = async () => {
      const peerIdent = await this.resolvePeerOwnerIdentity(
        msg.senderPeerId,
        msg.senderKeyId,
        { flags: 0, dhPub: new Uint8Array(32), pn: 0, n: 0 },
        msg.conversationId,
      );
      return groupSenderPeerSessionId(
        msg.conversationId,
        peerIdent.ownerIdentityId,
      );
    };
    const attemptDecrypt = async () => {
      const sessionId = await resolveSessionId();
      const nowMs = this.clock();
      return this.updateRatchetState<
        SerializedPeerSenderKeyRecord,
        { contentType: string; body: Uint8Array }
      >(sessionId, async (existing) => {
        if (!existing) {
          throw new Error("Missing peer sender key state.");
        }
        const store = await deserializeSenderKeyReceiverStore(
          base64Decode(existing.receiverStoreB64),
        );
        const decrypted = await decryptWithSenderKeyReceiverStore(
          store,
          {
            senderIdentityId: existing.senderIdentityId,
            groupId: msg.conversationId,
            messageId: msg.id,
          },
          base64Decode(existing.senderEd25519Pub),
          {
            cipherSuite: CIPHER_SUITE_SENDER_KEY,
            header: transit.header,
            nonce: transit.nonce,
            ciphertext: transit.ciphertext,
          },
          nowMs,
        );
        return {
          next: {
            ...existing,
            receiverStoreB64: base64Encode(decrypted.state.wasmBytes),
          },
          result: decrypted.plaintext,
        };
      });
    };

    try {
      return await attemptDecrypt();
    } catch {
      // Catch up pending sk-dist-v1 messages and retry once.
      await this.processPendingSenderKeyDistributions();
      return attemptDecrypt();
    }
  }

  async decryptMessagesChunked(
    messages: readonly Message[],
    chunkSize: number = HISTORY_DECRYPT_CHUNK_SIZE,
    onChunk?: (results: ReadonlyMap<string, string>) => void,
  ): Promise<Map<string, string>> {
    const results = new Map<string, string>();
    const size = Math.max(1, chunkSize);
    for (let i = 0; i < messages.length; i += size) {
      const slice = messages.slice(i, i + size);
      for (const msg of slice) {
        if (msg.isSystem) {
          continue;
        }
        const res = await this.decryptMessage(msg);
        results.set(msg.id, res.text);
      }
      onChunk?.(new Map(results));
      if (i + size < messages.length) {
        await this.yieldFn();
      }
    }
    return results;
  }

  async handleIncomingSenderKeyDistribution(
    dist: PendingSenderKeyDistribution,
  ): Promise<boolean> {
    const outcome = await this.processOneSenderKeyDistribution(dist);
    return outcome === "applied";
  }

  private async loadCachedDistribution(distributionId: string): Promise<{
    contentType: string;
    body: Uint8Array;
    senderIdentityId: string;
    senderEd25519Pub: Uint8Array;
  } | null> {
    const { masterKey } = this.requireKeys();
    const sealed =
      this.sealedPendingDistributions.get(distributionId) ??
      (await this.keyCache.loadPendingDistribution?.(distributionId)) ??
      null;
    if (!sealed) {
      return null;
    }
    try {
      const pt = await decryptRatchetState(
        masterKey,
        pendingDistributionCacheSessionId(distributionId),
        1n,
        sealed,
      );
      const parsed = JSON.parse(utf8Decode(pt)) as SerializedCachedDistribution;
      return {
        contentType: parsed.contentType,
        body: base64Decode(parsed.bodyB64),
        senderIdentityId: parsed.senderIdentityId,
        senderEd25519Pub: base64Decode(parsed.senderEd25519PubB64),
      };
    } catch {
      await this.deleteCachedDistribution(distributionId);
      return null;
    }
  }

  private async saveCachedDistribution(
    distributionId: string,
    pt: {
      contentType: string;
      body: Uint8Array;
      senderIdentityId: string;
      senderEd25519Pub: Uint8Array;
    },
  ): Promise<void> {
    const { masterKey } = this.requireKeys();
    const record: SerializedCachedDistribution = {
      contentType: pt.contentType,
      bodyB64: base64Encode(pt.body),
      senderIdentityId: pt.senderIdentityId,
      senderEd25519PubB64: base64Encode(pt.senderEd25519Pub),
    };
    const sealed = await encryptRatchetState(
      masterKey,
      pendingDistributionCacheSessionId(distributionId),
      1n,
      utf8Encode(JSON.stringify(record)),
      this.rng,
    );
    this.sealedPendingDistributions.set(distributionId, sealed);
    await this.keyCache.savePendingDistribution?.(distributionId, sealed);
  }

  private async deleteCachedDistribution(
    distributionId: string,
  ): Promise<void> {
    this.sealedPendingDistributions.delete(distributionId);
    await this.keyCache.deletePendingDistribution?.(distributionId);
  }

  private markDistributionCompleted(
    distributionId: string,
    outcome: "applied" | "discarded",
  ): void {
    if (this.completedDistributions.has(distributionId)) {
      return;
    }
    this.completedDistributions.set(distributionId, outcome);
    if (this.completedDistributions.size > MAX_COMPLETED_DISTRIBUTIONS) {
      const oldest = this.completedDistributions.keys().next().value;
      if (oldest !== undefined) {
        this.completedDistributions.delete(oldest);
      }
    }
  }

  private async processOneSenderKeyDistribution(
    dist: PendingSenderKeyDistribution,
  ): Promise<"applied" | "discarded" | "retry"> {
    if (!this.isUnlocked()) {
      return "retry";
    }
    const cachedOutcome = this.completedDistributions.get(dist.distributionId);
    if (cachedOutcome !== undefined) {
      return cachedOutcome;
    }
    const existing = this.inflightDistributions.get(dist.distributionId);
    if (existing) {
      return existing;
    }
    const epoch = this.authEpoch;
    const run = this.runProcessOneSenderKeyDistribution(dist)
      .then((outcome) => {
        if (
          this.authEpoch === epoch &&
          (outcome === "applied" || outcome === "discarded")
        ) {
          this.markDistributionCompleted(dist.distributionId, outcome);
        }
        return outcome;
      })
      .finally(() => {
        if (this.inflightDistributions.get(dist.distributionId) === run) {
          this.inflightDistributions.delete(dist.distributionId);
        }
      });
    this.inflightDistributions.set(dist.distributionId, run);
    return run;
  }

  private async runProcessOneSenderKeyDistribution(
    dist: PendingSenderKeyDistribution,
  ): Promise<"applied" | "discarded" | "retry"> {
    if (!this.isUnlocked()) {
      return "retry";
    }
    if (!dist.payload || dist.payload.ciphertext.byteLength === 0) {
      this.recordDecryptError();
      await this.client
        .ackSenderKeyDistribution({ distributionId: dist.distributionId })
        .catch(() => {});
      await this.deleteCachedDistribution(dist.distributionId);
      return "discarded";
    }
    try {
      let pt = await this.loadCachedDistribution(dist.distributionId);
      if (!pt) {
        pt = await this.decryptPairwisePayload(
          dist.senderPeerId,
          dist.senderKeyId,
          CIPHER_SUITE_SK_DIST,
          dist.groupId,
          dist.distributionId,
          dist.payload,
        );
        // Seal and persist immediately after DM ratchet decrypt so retries
        // after a subsequent failure do not re-decrypt against the advanced DM ratchet.
        await this.saveCachedDistribution(dist.distributionId, pt);
      }
      if (pt.contentType !== CONTENT_TYPE_SK_DIST) {
        throw new Error("Unexpected sender key distribution content type.");
      }
      const decoded = decodeSenderKeyDistributionBody(pt.body);
      const nowMs = this.clock();
      const { current: existingMeta } = await this.loadGroupMetaKeys(
        dist.groupId,
      );
      let allowMetaKeySave =
        !existingMeta || decoded.metaKeyVersion <= existingMeta.version;
      if (!allowMetaKeySave) {
        const membersResp = await this.client.listGroupMembers({
          conversationId: dist.groupId,
        });
        const senderMember = membersResp.members.find(
          (m) => m.peerId === dist.senderPeerId,
        );
        allowMetaKeySave =
          senderMember?.role === "owner" || senderMember?.role === "admin";
      }
      if (allowMetaKeySave) {
        await this.saveGroupMetaKey(dist.groupId, {
          version: decoded.metaKeyVersion,
          key: decoded.metaKey,
        });
      }
      await this.updateRatchetState<SerializedPeerSenderKeyRecord, void>(
        groupSenderPeerSessionId(dist.groupId, pt.senderIdentityId),
        async (existing) => {
          const baseStore = existing
            ? await deserializeSenderKeyReceiverStore(
                base64Decode(existing.receiverStoreB64),
              )
            : await createSenderKeyReceiverStore();
          const nextStore = await installSenderKeyDistribution(
            baseStore,
            decoded,
            nowMs,
          );
          return {
            next: {
              version: 3,
              senderIdentityId: pt.senderIdentityId,
              senderEd25519Pub: base64Encode(pt.senderEd25519Pub),
              receiverStoreB64: base64Encode(nextStore.wasmBytes),
            },
            result: undefined,
          };
        },
      );
      await this.client.ackSenderKeyDistribution({
        distributionId: dist.distributionId,
      });
      await this.deleteCachedDistribution(dist.distributionId);
      this.emit({ scopes: ["messages", "group_names"] });
      return "applied";
    } catch (err) {
      if (isPermanentDecryptError(err)) {
        this.recordDecryptError();
        await this.client
          .ackSenderKeyDistribution({ distributionId: dist.distributionId })
          .catch(() => {});
        await this.deleteCachedDistribution(dist.distributionId);
        return "discarded";
      }
      return "retry";
    }
  }

  async processPendingSenderKeyDistributions(): Promise<number> {
    if (!this.isUnlocked()) {
      return 0;
    }
    let totalApplied = 0;
    let afterCreatedAtUnixMs = 0n;
    let afterDistributionId = "";
    const seenIds = new Set<string>();
    while (this.isUnlocked()) {
      const resp = await this.client.listPendingSenderKeyDistributions({
        afterCreatedAtUnixMs,
        afterDistributionId,
      });
      if (resp.distributions.length === 0) {
        break;
      }
      let sawNew = false;
      for (const dist of resp.distributions) {
        if (seenIds.has(dist.distributionId)) {
          continue;
        }
        seenIds.add(dist.distributionId);
        sawNew = true;
        const outcome = await this.processOneSenderKeyDistribution(dist);
        if (outcome === "applied") {
          totalApplied += 1;
        }
      }
      if (!resp.hasMore || !sawNew) {
        break;
      }
      const last = resp.distributions.at(-1);
      if (!last) {
        break;
      }
      afterCreatedAtUnixMs = last.createdAtUnixMs;
      afterDistributionId = last.distributionId;
    }
    return totalApplied;
  }

  async createGroupEncrypted(
    name: string,
    contactIds: readonly string[],
    contacts: readonly Contact[],
  ): Promise<Conversation | undefined> {
    this.requireKeys();
    const groupId = this.generateId();
    const metaKey = generateGroupMetaKey(1, this.rng);
    const senderKey = createSenderKeyState(this.rng, this.clock);
    const encryptedName = await encryptGroupName(
      metaKey,
      groupId,
      name,
      this.rng(12),
    );
    const metaBody = encodeGroupMetaKeyBody({
      metaKeyVersion: metaKey.version,
      metaKey: metaKey.key,
    });

    const contactById = new Map<string, Contact>();
    for (const c of contacts) {
      contactById.set(c.id, c);
    }

    const encryptedMetadataKeys = [];
    for (const contactId of contactIds) {
      const contact = contactById.get(contactId);
      const inviteId = this.generateId();
      const encryptedMetadataKey = await this.encryptPairwisePayload(
        contactId,
        contact?.keyId ?? "",
        CIPHER_SUITE_SK_DIST,
        groupId,
        inviteId,
        { contentType: CONTENT_TYPE_GROUP_META, body: metaBody },
      );
      encryptedMetadataKeys.push({
        contactId,
        inviteId,
        encryptedMetadataKey,
      });
    }

    const resp = await this.client.createGroup({
      groupId,
      contactIds: [...contactIds],
      encryptedName,
      encryptedMetadataKeys,
    });
    const actualGroupId = resp.conversation?.id || groupId;
    await this.saveGroupMetaKey(actualGroupId, metaKey, {
      distributedPeerIds: contactIds,
      replaceRecipients: true,
    });
    const localKeyId = this.localSigningKeyId || undefined;
    await this.updateRatchetState<SerializedSelfSenderKeyRecord, void>(
      groupSenderSelfSessionId(actualGroupId),
      async () => ({
        next: {
          version: 1,
          senderKey: serializeSenderKeyState(senderKey),
          distributedTo: {},
          ...(localKeyId ? { lastRotatedServerKeyId: localKeyId } : {}),
        },
        result: undefined,
      }),
    );
    this.groupNames.set(actualGroupId, name.normalize("NFC"));
    this.emit({ scopes: ["group_names"] });
    return resp.conversation;
  }

  async inviteToGroupEncrypted(
    groupId: string,
    contact: Contact,
  ): Promise<void> {
    this.requireKeys();
    const { current } = await this.loadGroupMetaKeys(groupId);
    const metaKey = current ?? generateGroupMetaKey(1, this.rng);
    if (!current) {
      await this.saveGroupMetaKey(groupId, metaKey);
    }
    const metaBody = encodeGroupMetaKeyBody({
      metaKeyVersion: metaKey.version,
      metaKey: metaKey.key,
    });
    const inviteId = this.generateId();
    const encryptedMetadataKey = await this.encryptPairwisePayload(
      contact.id,
      contact.keyId,
      CIPHER_SUITE_SK_DIST,
      groupId,
      inviteId,
      { contentType: CONTENT_TYPE_GROUP_META, body: metaBody },
    );
    await this.client.inviteToGroup({
      conversationId: groupId,
      contactId: contact.id,
      inviteId,
      encryptedMetadataKey,
    });
    await this.saveGroupMetaKey(groupId, metaKey, {
      distributedPeerIds: [contact.id],
    });
  }

  async renameGroupEncrypted(groupId: string, newName: string): Promise<void> {
    this.requireKeys();
    let { current, distributedTo } = await this.loadGroupMetaKeys(groupId);
    if (current) {
      const recipientsForCurrent = Object.entries(distributedTo)
        .filter(([, ver]) => ver === current?.version)
        .map(([peerId]) => peerId);
      if (recipientsForCurrent.length > 0) {
        const membersResp = await this.client.listGroupMembers({
          conversationId: groupId,
        });
        const activePeerIds = new Set(
          membersResp.members
            .filter((m) => !m.isSelf && m.peerId)
            .map((m) => m.peerId),
        );
        const hasDepartedRecipient = recipientsForCurrent.some(
          (peerId) => !activePeerIds.has(peerId),
        );
        if (hasDepartedRecipient) {
          await this.rotateGroupKeys(groupId, { rotateMetaKey: true });
          ({ current } = await this.loadGroupMetaKeys(groupId));
        }
      }
    }
    const metaKey = current ?? generateGroupMetaKey(1, this.rng);
    if (!current) {
      await this.saveGroupMetaKey(groupId, metaKey);
    }
    const encryptedName = await encryptGroupName(
      metaKey,
      groupId,
      newName,
      this.rng(12),
    );
    await this.client.renameGroup({
      conversationId: groupId,
      encryptedName,
    });
    this.groupNames.set(groupId, newName.normalize("NFC"));
    this.emit({ scopes: ["group_names"] });
  }

  private pruneExpiredSelfRemovals(
    removalKey: string,
    nowMs: number,
  ): number[] {
    const entries = this.handledSelfRemovals.get(removalKey);
    if (!entries || entries.length === 0) {
      return [];
    }
    const fresh = entries.filter(
      (ts) => nowMs - ts >= 0 && nowMs - ts <= SELF_REMOVAL_ECHO_TTL_MS,
    );
    if (fresh.length === 0) {
      this.handledSelfRemovals.delete(removalKey);
    } else if (fresh.length !== entries.length) {
      this.handledSelfRemovals.set(removalKey, fresh);
    }
    return fresh;
  }

  async removeGroupMemberAndRotate(
    groupId: string,
    peerId: string,
  ): Promise<{ rotationError: Error | null }> {
    const epoch = this.authEpoch;
    const removalKey = `${groupId}:${peerId}`;
    const nowMs = this.clock();
    const existing = this.pruneExpiredSelfRemovals(removalKey, nowMs);
    existing.push(nowMs);
    this.handledSelfRemovals.set(removalKey, existing);
    try {
      await this.client.removeGroupMember({
        conversationId: groupId,
        peerId,
      });
    } catch (err) {
      const current = this.handledSelfRemovals.get(removalKey);
      if (current && current.length > 0) {
        current.pop();
        if (current.length === 0) {
          this.handledSelfRemovals.delete(removalKey);
        }
      }
      throw err;
    }

    this.pendingSenderKeyRotation.add(groupId);
    this.pendingMetaKeyRotation.add(groupId);
    await this.markGroupRotationPending(groupId, {
      senderKey: true,
      metaKey: true,
    }).catch(() => {});
    try {
      await this.rotateGroupKeys(groupId, { rotateMetaKey: true });
      return { rotationError: null };
    } catch (err) {
      const error =
        err instanceof Error ? err : new Error("Could not rotate group keys.");
      const warning =
        err instanceof PartialGroupRotationError
          ? PARTIAL_ROTATION_WARNING
          : formatGroupRotationWarning(error.message);
      await this.markGroupRotationPending(groupId, {
        senderKey: true,
        metaKey: true,
        warning,
      }).catch(() => {
        if (this.authEpoch === epoch && this.isUnlocked()) {
          this.applyGroupRotationWarningCache(groupId, warning);
        }
      });
      return { rotationError: error };
    }
  }

  async handleMembershipChangeMessage(msg: Message): Promise<boolean> {
    const ev = msg.systemEvent;
    if (!msg.isSystem || !ev || !msg.conversationId) {
      return false;
    }
    // Re-adding a previously removed peer invalidates any stale echo-suppression
    // entry so a future removal of the re-added peer is never suppressed.
    if (ev.type === "MEMBER_JOINED" && ev.targetPeerId) {
      this.handledSelfRemovals.delete(
        `${msg.conversationId}:${ev.targetPeerId}`,
      );
      return false;
    }
    const isRemoval = ev.type === "MEMBER_REMOVED" && !ev.targetIsSelf;
    const isLeave = ev.type === "MEMBER_LEFT" && !ev.actorIsSelf;
    if (!isRemoval && !isLeave) {
      return false;
    }
    if (msg.id && this.processedMembershipEventIds.has(msg.id)) {
      return false;
    }
    if (isRemoval && ev.actorIsSelf && ev.targetPeerId) {
      const removalKey = `${msg.conversationId}:${ev.targetPeerId}`;
      const fresh = this.pruneExpiredSelfRemovals(removalKey, this.clock());
      if (fresh.length > 0) {
        fresh.shift();
        if (fresh.length === 0) {
          this.handledSelfRemovals.delete(removalKey);
        } else {
          this.handledSelfRemovals.set(removalKey, fresh);
        }
        if (msg.id) {
          this.processedMembershipEventIds.add(msg.id);
        }
        return false;
      }
    }
    if (msg.id) {
      this.processedMembershipEventIds.add(msg.id);
    }
    // B9: Only the removing actor rotates the group Metadata Key to version+1.
    // All remaining members rotate their own Sender Key for PCS/eviction.
    const shouldRotateMetaKey = isRemoval && ev.actorIsSelf;
    this.pendingSenderKeyRotation.add(msg.conversationId);
    if (shouldRotateMetaKey) {
      this.pendingMetaKeyRotation.add(msg.conversationId);
    }
    if (!this.isUnlocked()) {
      return true;
    }
    await this.markGroupRotationPending(msg.conversationId, {
      senderKey: true,
      ...(shouldRotateMetaKey ? { metaKey: true } : {}),
    }).catch(() => {});
    try {
      await this.rotateGroupKeys(msg.conversationId, {
        rotateMetaKey: shouldRotateMetaKey,
      });
      return true;
    } catch {
      // Keep marked so retryPendingRotations() or the next send recovers.
      return false;
    }
  }

  async retryPendingRotations(): Promise<void> {
    if (!this.isUnlocked()) {
      return;
    }
    const groups = new Set<string>([
      ...this.pendingMetaKeyRotation,
      ...this.pendingSenderKeyRotation,
    ]);
    for (const groupId of groups) {
      const rotateMetaKey = this.pendingMetaKeyRotation.has(groupId);
      try {
        await this.rotateGroupKeys(groupId, { rotateMetaKey });
      } catch {
        // Keep marked for next reconnect/retry.
      }
    }
  }

  async rotateGroupKeys(
    groupId: string,
    options?: { rotateMetaKey?: boolean },
  ): Promise<void> {
    this.requireKeys();
    const epoch = this.authEpoch;
    // Fetch members first so an offline failure does not burn a MetaKey version
    // or clear pending rotation flags before distribution can run.
    const membersResp = await this.client.listGroupMembers({
      conversationId: groupId,
    });
    const shouldRotateMetaKey = options?.rotateMetaKey ?? true;
    const { current } = await this.loadGroupMetaKeys(groupId);
    const nextMeta = shouldRotateMetaKey
      ? current
        ? rotateGroupMetaKey(current, this.rng)
        : generateGroupMetaKey(1, this.rng)
      : (current ?? generateGroupMetaKey(1, this.rng));
    if (shouldRotateMetaKey || !current) {
      const activePeerIds = membersResp.members
        .filter((m) => !m.isSelf && m.peerId)
        .map((m) => m.peerId);
      await this.saveGroupMetaKey(groupId, nextMeta, {
        distributedPeerIds: activePeerIds,
        replaceRecipients: shouldRotateMetaKey,
      });
    }

    const skInfo = await this.ensureLocalSenderKey(groupId, true);
    const distResult = await this.distributeSenderKeyToMembers(
      groupId,
      skInfo.state,
      nextMeta,
      {},
      membersResp.members,
    );
    if (distResult.failedPeerIds.length > 0) {
      this.pendingSenderKeyRotation.add(groupId);
      if (shouldRotateMetaKey) {
        this.pendingMetaKeyRotation.add(groupId);
      }
      await this.markGroupRotationPending(groupId, {
        senderKey: true,
        ...(shouldRotateMetaKey ? { metaKey: true } : {}),
        warning: PARTIAL_ROTATION_WARNING,
      }).catch(() => {
        if (this.authEpoch === epoch && this.isUnlocked()) {
          this.applyGroupRotationWarningCache(
            groupId,
            PARTIAL_ROTATION_WARNING,
          );
        }
      });
      throw new PartialGroupRotationError(distResult.failedPeerIds.length);
    }

    if (shouldRotateMetaKey) {
      this.pendingMetaKeyRotation.delete(groupId);
    }
    this.pendingSenderKeyRotation.delete(groupId);
    await this.markGroupRotationPending(groupId, {
      ...(shouldRotateMetaKey ? { metaKey: false } : {}),
      senderKey: false,
      warning: null,
    });
    this.emit({
      scopes: shouldRotateMetaKey ? ["group_names"] : undefined,
    });
  }

  async decryptGroupNameBlob(
    groupId: string,
    blob: Uint8Array,
  ): Promise<string | null> {
    if (!this.isUnlocked() || blob.byteLength === 0) {
      return null;
    }
    try {
      const { byVersion } = await this.loadGroupMetaKeys(groupId);
      const { name } = await decryptGroupName(byVersion, groupId, blob);
      this.groupNames.set(groupId, name);
      return name;
    } catch {
      this.recordDecryptError();
      return null;
    }
  }

  async decryptGroupInviteMetadata(
    invite: GroupInvite,
    contacts: readonly Contact[],
  ): Promise<string | null> {
    if (!this.isUnlocked()) {
      return null;
    }
    try {
      const { byVersion } = await this.loadGroupMetaKeys(invite.groupId);
      const requiredVersion =
        invite.encryptedName.byteLength > 0
          ? peekGroupNameVersion(invite.encryptedName)
          : null;
      const alreadyHaveKey =
        requiredVersion !== null
          ? byVersion.has(requiredVersion)
          : byVersion.size > 0;

      if (!alreadyHaveKey && invite.encryptedMetadataKey) {
        const matchedContact = contacts.find(
          (c) => c.baseUrl === invite.inviterBaseUrl,
        );
        const matchedRoster = invite.roster.find(
          (m) => m.baseUrl === invite.inviterBaseUrl,
        );
        const peerId = matchedContact?.id || matchedRoster?.peerId || "";
        const senderKeyId = matchedContact?.keyId || matchedRoster?.keyId || "";
        if (peerId && senderKeyId) {
          const pt = await this.decryptPairwisePayload(
            peerId,
            senderKeyId,
            CIPHER_SUITE_SK_DIST,
            invite.groupId,
            invite.inviteId,
            invite.encryptedMetadataKey,
          );
          if (pt.contentType !== CONTENT_TYPE_GROUP_META) {
            throw new Error("Unexpected group metadata content type.");
          }
          const meta = decodeGroupMetaKeyBody(pt.body);
          await this.saveGroupMetaKey(invite.groupId, {
            version: meta.metaKeyVersion,
            key: meta.metaKey,
          });
        }
      }
      if (invite.encryptedName.byteLength > 0) {
        return await this.decryptGroupNameBlob(
          invite.groupId,
          invite.encryptedName,
        );
      }
      return null;
    } catch {
      this.recordDecryptError();
      return null;
    }
  }

  async decryptNickname(contact: {
    id: string;
    displayName: string;
    encryptedNickname: Uint8Array;
  }): Promise<string> {
    if (contact.encryptedNickname.byteLength === 0 || !this.isUnlocked()) {
      return contact.displayName;
    }
    const cached = this.contactNicknames.get(contact.id);
    if (cached !== undefined) {
      return cached;
    }
    try {
      const { masterKey } = this.requireKeys();
      const nickname = await decryptContactNickname(
        masterKey,
        contact.id,
        contact.encryptedNickname,
      );
      this.contactNicknames.set(contact.id, nickname);
      return nickname;
    } catch {
      this.recordDecryptError();
      return contact.displayName;
    }
  }

  async updateContactNickname(
    contactId: string,
    nickname: string,
  ): Promise<void> {
    const { masterKey } = this.requireKeys();
    const trimmed = nickname.trim().normalize("NFC");
    const encryptedNickname = trimmed
      ? await encryptContactNickname(masterKey, contactId, trimmed, this.rng)
      : new Uint8Array(0);
    await this.client.updateEncryptedContactName({
      contactId,
      encryptedNickname,
    });
    if (trimmed) {
      this.contactNicknames.set(contactId, trimmed);
    } else {
      this.contactNicknames.delete(contactId);
    }
    this.emit({ scopes: ["contact_nicknames"] });
  }
}
