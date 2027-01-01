import { defaultRng, KEY_BYTES, NONCE_BYTES, toBufferSource } from "./bytes";

export type KeyCacheStoreName =
  "keys" | "peer-pins" | "ratchet-versions" | "pending-distributions";

export type KeyCacheOperation = "read" | "write" | "delete" | "clear";

export class KeyCachePersistenceError extends Error {
  readonly store: KeyCacheStoreName;
  readonly operation: KeyCacheOperation;

  constructor(
    store: KeyCacheStoreName,
    operation: KeyCacheOperation,
    message: string,
    cause?: unknown,
  ) {
    super(message, { cause });
    this.name = "KeyCachePersistenceError";
    this.store = store;
    this.operation = operation;
  }
}

export interface LocalPeerPinRecord {
  version: string;
  ownerIdentityId: string;
  identityX25519Pub: string;
  identityMlkem768Pub: string;
  identityEd25519Pub: string;
  serverKeys: Record<string, { suiteId: string; publicKey: string }>;
}

export interface SealedPendingDistribution {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

export interface KeyCache {
  load: () => Promise<Uint8Array | null>;
  save: (masterKey: Uint8Array) => Promise<void>;
  clear: () => Promise<void>;
  loadPeerPin?: (peerId: string) => Promise<LocalPeerPinRecord | null>;
  savePeerPin?: (peerId: string, record: LocalPeerPinRecord) => Promise<void>;
  clearPeerPins?: () => Promise<void>;
  loadRatchetVersion?: (sessionId: string) => Promise<bigint | null>;
  saveRatchetVersion?: (sessionId: string, version: bigint) => Promise<void>;
  clearRatchetVersions?: () => Promise<void>;
  loadPendingDistribution?: (
    distributionId: string,
  ) => Promise<SealedPendingDistribution | null>;
  savePendingDistribution?: (
    distributionId: string,
    record: SealedPendingDistribution,
  ) => Promise<void>;
  deletePendingDistribution?: (distributionId: string) => Promise<void>;
  clearPendingDistributions?: () => Promise<void>;
}

const DB_NAME = "wicket-e2ee";
const STORE_NAME = "keys";
const PEER_PINS_STORE_NAME = "peer-pins";
const RATCHET_VERSIONS_STORE_NAME = "ratchet-versions";
const PENDING_DISTRIBUTIONS_STORE_NAME = "pending-distributions";
const MASTER_KEY_RECORD_ID = "owner-master-key";
const DB_VERSION = 4;

interface StoredWrappedKeyRecord {
  wrappingKey: CryptoKey;
  nonce: Uint8Array;
  wrappedMasterKey: Uint8Array;
}

function openKeyDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME);
      }
      if (!db.objectStoreNames.contains(PEER_PINS_STORE_NAME)) {
        db.createObjectStore(PEER_PINS_STORE_NAME);
      }
      if (!db.objectStoreNames.contains(RATCHET_VERSIONS_STORE_NAME)) {
        db.createObjectStore(RATCHET_VERSIONS_STORE_NAME);
      }
      if (!db.objectStoreNames.contains(PENDING_DISTRIBUTIONS_STORE_NAME)) {
        db.createObjectStore(PENDING_DISTRIBUTIONS_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to open IndexedDB"));
  });
}

const UNSIGNED_DECIMAL_RE = /^\d+$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePeerPinRecord(raw: unknown, peerId: string): LocalPeerPinRecord {
  if (!isPlainRecord(raw)) {
    throw new Error(`Corrupted peer pin record for peer ${peerId}`);
  }
  const {
    version,
    ownerIdentityId,
    identityX25519Pub,
    identityMlkem768Pub,
    identityEd25519Pub,
    serverKeys: rawServerKeys,
  } = raw;
  if (
    typeof ownerIdentityId !== "string" ||
    ownerIdentityId.length === 0 ||
    typeof version !== "string" ||
    !UNSIGNED_DECIMAL_RE.test(version) ||
    typeof identityX25519Pub !== "string" ||
    typeof identityMlkem768Pub !== "string" ||
    typeof identityEd25519Pub !== "string" ||
    !isPlainRecord(rawServerKeys)
  ) {
    throw new Error(`Corrupted peer pin record for peer ${peerId}`);
  }
  const serverKeys: Record<string, { suiteId: string; publicKey: string }> = {};
  for (const [keyId, entry] of Object.entries(rawServerKeys)) {
    if (
      !isPlainRecord(entry) ||
      typeof entry.suiteId !== "string" ||
      typeof entry.publicKey !== "string"
    ) {
      throw new Error(
        `Corrupted peer pin serverKeys entry "${keyId}" for peer ${peerId}`,
      );
    }
    serverKeys[keyId] = {
      suiteId: entry.suiteId,
      publicKey: entry.publicKey,
    };
  }
  return {
    version,
    ownerIdentityId,
    identityX25519Pub,
    identityMlkem768Pub,
    identityEd25519Pub,
    serverKeys,
  };
}

function parseRatchetVersionRecord(raw: unknown, sessionId: string): bigint {
  if (typeof raw !== "string" || !UNSIGNED_DECIMAL_RE.test(raw)) {
    throw new Error(`Corrupted ratchet version floor for session ${sessionId}`);
  }
  return BigInt(raw);
}

function clonePeerPinRecord(record: LocalPeerPinRecord): LocalPeerPinRecord {
  const serverKeys: Record<string, { suiteId: string; publicKey: string }> = {};
  for (const [keyId, entry] of Object.entries(record.serverKeys)) {
    serverKeys[keyId] = { suiteId: entry.suiteId, publicKey: entry.publicKey };
  }
  return {
    version: record.version,
    ownerIdentityId: record.ownerIdentityId,
    identityX25519Pub: record.identityX25519Pub,
    identityMlkem768Pub: record.identityMlkem768Pub,
    identityEd25519Pub: record.identityEd25519Pub,
    serverKeys,
  };
}

function readPeerPinRecord(
  db: IDBDatabase,
  peerId: string,
): Promise<LocalPeerPinRecord | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PEER_PINS_STORE_NAME, "readonly");
    const store = tx.objectStore(PEER_PINS_STORE_NAME);
    const req = store.get(peerId);
    req.onsuccess = () => {
      try {
        if (req.result === undefined) {
          resolve(null);
          return;
        }
        resolve(parsePeerPinRecord(req.result, peerId));
      } catch (err) {
        reject(err);
      }
    };
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to read peer pin mirror"));
  });
}

function writePeerPinRecord(
  db: IDBDatabase,
  peerId: string,
  record: LocalPeerPinRecord,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PEER_PINS_STORE_NAME, "readwrite");
    const store = tx.objectStore(PEER_PINS_STORE_NAME);
    const req = store.put(clonePeerPinRecord(record), peerId);
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to write peer pin mirror"));
  });
}

function clearPeerPinRecords(db: IDBDatabase): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PEER_PINS_STORE_NAME, "readwrite");
    const store = tx.objectStore(PEER_PINS_STORE_NAME);
    const req = store.clear();
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to clear peer pin mirror"));
  });
}

function readRatchetVersionRecord(
  db: IDBDatabase,
  sessionId: string,
): Promise<bigint | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RATCHET_VERSIONS_STORE_NAME, "readonly");
    const store = tx.objectStore(RATCHET_VERSIONS_STORE_NAME);
    const req = store.get(sessionId);
    req.onsuccess = () => {
      try {
        if (req.result === undefined) {
          resolve(null);
          return;
        }
        resolve(parseRatchetVersionRecord(req.result, sessionId));
      } catch (err) {
        reject(err);
      }
    };
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to read ratchet version floor"));
  });
}

function writeRatchetVersionRecord(
  db: IDBDatabase,
  sessionId: string,
  version: bigint,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RATCHET_VERSIONS_STORE_NAME, "readwrite");
    const store = tx.objectStore(RATCHET_VERSIONS_STORE_NAME);
    const getReq = store.get(sessionId);
    getReq.onsuccess = () => {
      try {
        if (getReq.result !== undefined) {
          const existing = parseRatchetVersionRecord(getReq.result, sessionId);
          if (version < existing) {
            resolve();
            return;
          }
        }
        const putReq = store.put(version.toString(), sessionId);
        putReq.onsuccess = () => resolve();
        putReq.onerror = () =>
          reject(
            putReq.error ?? new Error("Failed to write ratchet version floor"),
          );
      } catch (err) {
        reject(err);
      }
    };
    getReq.onerror = () =>
      reject(getReq.error ?? new Error("Failed to read ratchet version floor"));
  });
}

function clearRatchetVersionRecords(db: IDBDatabase): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(RATCHET_VERSIONS_STORE_NAME, "readwrite");
    const store = tx.objectStore(RATCHET_VERSIONS_STORE_NAME);
    const req = store.clear();
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to clear ratchet version floors"));
  });
}

function readPendingDistributionRecord(
  db: IDBDatabase,
  distributionId: string,
): Promise<SealedPendingDistribution | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PENDING_DISTRIBUTIONS_STORE_NAME, "readonly");
    const store = tx.objectStore(PENDING_DISTRIBUTIONS_STORE_NAME);
    const req = store.get(distributionId);
    req.onsuccess = () => {
      const value = req.result as SealedPendingDistribution | undefined;
      if (
        !(value?.nonce instanceof Uint8Array) ||
        !(value.ciphertext instanceof Uint8Array)
      ) {
        resolve(null);
        return;
      }
      resolve({
        nonce: value.nonce.slice(),
        ciphertext: value.ciphertext.slice(),
      });
    };
    req.onerror = () =>
      reject(
        req.error ?? new Error("Failed to read pending distribution cache"),
      );
  });
}

function writePendingDistributionRecord(
  db: IDBDatabase,
  distributionId: string,
  record: SealedPendingDistribution,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PENDING_DISTRIBUTIONS_STORE_NAME, "readwrite");
    const store = tx.objectStore(PENDING_DISTRIBUTIONS_STORE_NAME);
    const req = store.put(
      {
        nonce: record.nonce.slice(),
        ciphertext: record.ciphertext.slice(),
      },
      distributionId,
    );
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(
        req.error ?? new Error("Failed to write pending distribution cache"),
      );
  });
}

function deletePendingDistributionRecord(
  db: IDBDatabase,
  distributionId: string,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PENDING_DISTRIBUTIONS_STORE_NAME, "readwrite");
    const store = tx.objectStore(PENDING_DISTRIBUTIONS_STORE_NAME);
    const req = store.delete(distributionId);
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(
        req.error ?? new Error("Failed to delete pending distribution cache"),
      );
  });
}

function clearPendingDistributionRecords(db: IDBDatabase): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(PENDING_DISTRIBUTIONS_STORE_NAME, "readwrite");
    const store = tx.objectStore(PENDING_DISTRIBUTIONS_STORE_NAME);
    const req = store.clear();
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(
        req.error ?? new Error("Failed to clear pending distribution cache"),
      );
  });
}

function readRecord(db: IDBDatabase): Promise<StoredWrappedKeyRecord | null> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const store = tx.objectStore(STORE_NAME);
    const req = store.get(MASTER_KEY_RECORD_ID);
    req.onsuccess = () => {
      const value = req.result as StoredWrappedKeyRecord | undefined;
      if (
        !value?.wrappingKey ||
        !(value.nonce instanceof Uint8Array) ||
        !(value.wrappedMasterKey instanceof Uint8Array)
      ) {
        resolve(null);
        return;
      }
      resolve(value);
    };
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to read key cache"));
  });
}

function writeRecord(
  db: IDBDatabase,
  record: StoredWrappedKeyRecord,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.put(record, MASTER_KEY_RECORD_ID);
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to write key cache"));
  });
}

function deleteRecord(db: IDBDatabase): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.delete(MASTER_KEY_RECORD_ID);
    req.onsuccess = () => resolve();
    req.onerror = () =>
      reject(req.error ?? new Error("Failed to clear key cache"));
  });
}

function isIndexedDbAvailable(): boolean {
  return (
    typeof indexedDB !== "undefined" &&
    typeof crypto !== "undefined" &&
    typeof crypto.subtle !== "undefined"
  );
}

/**
 * Stores the owner Master Key wrapped under a non-extractable AES-256-GCM
 * CryptoKey inside IndexedDB. Raw Master Key bytes are never stored in
 * localStorage, sessionStorage, or unencrypted IndexedDB fields.
 */
export function createIndexedDbKeyCache(): KeyCache {
  const memoryPins = new Map<string, LocalPeerPinRecord>();
  const memoryVersions = new Map<string, bigint>();
  const memoryPendingDistributions = new Map<
    string,
    SealedPendingDistribution
  >();
  return {
    async load(): Promise<Uint8Array | null> {
      if (!isIndexedDbAvailable()) {
        return null;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        const record = await readRecord(db);
        if (!record) {
          return null;
        }
        const plain = await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: toBufferSource(record.nonce),
            tagLength: 128,
          },
          record.wrappingKey,
          toBufferSource(record.wrappedMasterKey),
        );
        const bytes = new Uint8Array(plain);
        if (bytes.byteLength !== KEY_BYTES) {
          return null;
        }
        return bytes;
      } catch {
        return null;
      } finally {
        db?.close();
      }
    },

    async save(masterKey: Uint8Array): Promise<void> {
      if (masterKey.byteLength !== KEY_BYTES) {
        throw new Error(`Invalid master key length: ${masterKey.byteLength}`);
      }
      if (!isIndexedDbAvailable()) {
        return;
      }
      const wrappingKey = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
      const nonce = defaultRng(NONCE_BYTES);
      const wrapped = await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toBufferSource(nonce),
          tagLength: 128,
        },
        wrappingKey,
        toBufferSource(masterKey),
      );
      const db = await openKeyDb();
      try {
        await writeRecord(db, {
          wrappingKey,
          nonce,
          wrappedMasterKey: new Uint8Array(wrapped),
        });
      } finally {
        db.close();
      }
    },

    async clear(): Promise<void> {
      memoryPins.clear();
      memoryVersions.clear();
      memoryPendingDistributions.clear();
      if (!isIndexedDbAvailable()) {
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await deleteRecord(db);
        await clearPeerPinRecords(db);
        await clearRatchetVersionRecords(db);
        await clearPendingDistributionRecords(db);
      } finally {
        db?.close();
      }
    },

    async loadPeerPin(peerId: string): Promise<LocalPeerPinRecord | null> {
      if (!isIndexedDbAvailable()) {
        const hit = memoryPins.get(peerId);
        return hit ? clonePeerPinRecord(hit) : null;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        return await readPeerPinRecord(db, peerId);
      } catch (err) {
        throw new KeyCachePersistenceError(
          "peer-pins",
          "read",
          `Failed to load TOFU pin for peer ${peerId} from IndexedDB.`,
          err,
        );
      } finally {
        db?.close();
      }
    },

    async savePeerPin(
      peerId: string,
      record: LocalPeerPinRecord,
    ): Promise<void> {
      if (!isIndexedDbAvailable()) {
        memoryPins.set(peerId, clonePeerPinRecord(record));
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await writePeerPinRecord(db, peerId, record);
      } catch (err) {
        throw new KeyCachePersistenceError(
          "peer-pins",
          "write",
          `Failed to persist TOFU pin for peer ${peerId} to IndexedDB.`,
          err,
        );
      } finally {
        db?.close();
      }
    },

    async clearPeerPins(): Promise<void> {
      if (!isIndexedDbAvailable()) {
        memoryPins.clear();
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await clearPeerPinRecords(db);
        memoryPins.clear();
      } catch (err) {
        throw new KeyCachePersistenceError(
          "peer-pins",
          "clear",
          "Failed to clear TOFU pins in IndexedDB.",
          err,
        );
      } finally {
        db?.close();
      }
    },

    async loadRatchetVersion(sessionId: string): Promise<bigint | null> {
      if (!isIndexedDbAvailable()) {
        return memoryVersions.get(sessionId) ?? null;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        return await readRatchetVersionRecord(db, sessionId);
      } catch (err) {
        throw new KeyCachePersistenceError(
          "ratchet-versions",
          "read",
          `Failed to load ratchet version floor for ${sessionId} from IndexedDB.`,
          err,
        );
      } finally {
        db?.close();
      }
    },

    async saveRatchetVersion(
      sessionId: string,
      version: bigint,
    ): Promise<void> {
      if (!isIndexedDbAvailable()) {
        const prev = memoryVersions.get(sessionId);
        if (prev !== undefined && version < prev) {
          return;
        }
        memoryVersions.set(sessionId, version);
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await writeRatchetVersionRecord(db, sessionId, version);
      } catch (err) {
        throw new KeyCachePersistenceError(
          "ratchet-versions",
          "write",
          `Failed to persist ratchet version floor for ${sessionId} to IndexedDB.`,
          err,
        );
      } finally {
        db?.close();
      }
    },

    async clearRatchetVersions(): Promise<void> {
      if (!isIndexedDbAvailable()) {
        memoryVersions.clear();
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await clearRatchetVersionRecords(db);
        memoryVersions.clear();
      } catch (err) {
        throw new KeyCachePersistenceError(
          "ratchet-versions",
          "clear",
          "Failed to clear ratchet version floors in IndexedDB.",
          err,
        );
      } finally {
        db?.close();
      }
    },

    async loadPendingDistribution(
      distributionId: string,
    ): Promise<SealedPendingDistribution | null> {
      if (!isIndexedDbAvailable()) {
        const hit = memoryPendingDistributions.get(distributionId);
        return hit
          ? { nonce: hit.nonce.slice(), ciphertext: hit.ciphertext.slice() }
          : null;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        return await readPendingDistributionRecord(db, distributionId);
      } catch {
        const hit = memoryPendingDistributions.get(distributionId);
        return hit
          ? { nonce: hit.nonce.slice(), ciphertext: hit.ciphertext.slice() }
          : null;
      } finally {
        db?.close();
      }
    },

    async savePendingDistribution(
      distributionId: string,
      record: SealedPendingDistribution,
    ): Promise<void> {
      memoryPendingDistributions.set(distributionId, {
        nonce: record.nonce.slice(),
        ciphertext: record.ciphertext.slice(),
      });
      if (!isIndexedDbAvailable()) {
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await writePendingDistributionRecord(db, distributionId, record);
      } catch {
        // Fall back to the in-memory mirror if IndexedDB write fails.
      } finally {
        db?.close();
      }
    },

    async deletePendingDistribution(distributionId: string): Promise<void> {
      memoryPendingDistributions.delete(distributionId);
      if (!isIndexedDbAvailable()) {
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await deletePendingDistributionRecord(db, distributionId);
      } catch {
        // Ignore delete failures when storage is unavailable.
      } finally {
        db?.close();
      }
    },

    async clearPendingDistributions(): Promise<void> {
      memoryPendingDistributions.clear();
      if (!isIndexedDbAvailable()) {
        return;
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openKeyDb();
        await clearPendingDistributionRecords(db);
      } catch {
        // Ignore clear failures when storage is unavailable.
      } finally {
        db?.close();
      }
    },
  };
}

/**
 * In-memory KeyCache for deterministic tests.
 */
export function createMemoryKeyCache(initialKey?: Uint8Array): KeyCache {
  let cached: Uint8Array | null = initialKey ? initialKey.slice() : null;
  const pins = new Map<string, LocalPeerPinRecord>();
  const versions = new Map<string, bigint>();
  const pendingDistributions = new Map<string, SealedPendingDistribution>();
  return {
    async load() {
      return cached ? cached.slice() : null;
    },
    async save(masterKey: Uint8Array) {
      if (masterKey.byteLength !== KEY_BYTES) {
        throw new Error(`Invalid master key length: ${masterKey.byteLength}`);
      }
      cached = masterKey.slice();
    },
    async clear() {
      cached?.fill(0);
      cached = null;
      pins.clear();
      versions.clear();
      pendingDistributions.clear();
    },
    async loadPeerPin(peerId: string) {
      const hit = pins.get(peerId);
      return hit ? clonePeerPinRecord(hit) : null;
    },
    async savePeerPin(peerId: string, record: LocalPeerPinRecord) {
      pins.set(peerId, clonePeerPinRecord(record));
    },
    async clearPeerPins() {
      pins.clear();
    },
    async loadRatchetVersion(sessionId: string) {
      return versions.get(sessionId) ?? null;
    },
    async saveRatchetVersion(sessionId: string, version: bigint) {
      const prev = versions.get(sessionId);
      if (prev !== undefined && version < prev) {
        return;
      }
      versions.set(sessionId, version);
    },
    async clearRatchetVersions() {
      versions.clear();
    },
    async loadPendingDistribution(distributionId: string) {
      const hit = pendingDistributions.get(distributionId);
      return hit
        ? { nonce: hit.nonce.slice(), ciphertext: hit.ciphertext.slice() }
        : null;
    },
    async savePendingDistribution(
      distributionId: string,
      record: SealedPendingDistribution,
    ) {
      pendingDistributions.set(distributionId, {
        nonce: record.nonce.slice(),
        ciphertext: record.ciphertext.slice(),
      });
    },
    async deletePendingDistribution(distributionId: string) {
      pendingDistributions.delete(distributionId);
    },
    async clearPendingDistributions() {
      pendingDistributions.clear();
    },
  };
}
