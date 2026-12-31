import type { Message } from "../../gen/wicket/v1/client_pb";
import { zeroize } from "./bytes";
import type { OwnerIdentity } from "./keys";
import type { SealedPendingDistribution } from "./storage";

export interface PeerIdentityCacheEntry {
  ownerIdentityId: string;
  ed25519Pub: Uint8Array;
  serverPublicKey: Uint8Array;
  suiteId: string;
  signingKeyId: string;
}

export interface PeerServerKeyCacheEntry {
  publicKey: Uint8Array;
  suiteId: string;
  keyId: string;
}

export interface InflightVaultRecheckEntry {
  targetIds: Set<string>;
  promise: Promise<Map<string, Message>>;
}

export function zeroizeIdentity(identity: OwnerIdentity): void {
  zeroize(identity.x25519.privateKey);
  zeroize(identity.mlkem768.secretKey);
  zeroize(identity.ed25519.privateKey);
}

/**
 * Encapsulates all E2EE manager state that exists strictly while the vault is
 * unlocked. Calling {@link dispose} zeroizes key material, aborts the session
 * signal, and clears all unlocked caches in a single idempotent step.
 */
export class UnlockedSession {
  readonly masterKey: Uint8Array;
  readonly identity: OwnerIdentity;
  localBindingProto: Uint8Array | null = null;
  inflightOpkReplenish: Promise<void> | null = null;

  readonly peerIdentityCache = new Map<string, PeerIdentityCacheEntry>();
  readonly peerServerKeyCache = new Map<string, PeerServerKeyCacheEntry>();
  readonly inflightVaultRechecks = new Map<string, InflightVaultRecheckEntry>();
  readonly inflightDistributions = new Map<
    string,
    Promise<"applied" | "discarded" | "retry">
  >();
  readonly completedDistributions = new Map<string, "applied" | "discarded">();
  readonly sealedPendingDistributions = new Map<
    string,
    SealedPendingDistribution
  >();
  readonly groupNames = new Map<string, string>();
  readonly groupMetaKeys = new Map<string, Map<number, Uint8Array>>();
  readonly groupRotationWarnings = new Map<string, string>();
  readonly contactNicknames = new Map<string, string>();

  private readonly abortController = new AbortController();
  private disposed = false;

  constructor(masterKey: Uint8Array, identity: OwnerIdentity) {
    this.masterKey = masterKey;
    this.identity = identity;
  }

  get signal(): AbortSignal {
    return this.abortController.signal;
  }

  get isDisposed(): boolean {
    return this.disposed;
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.abortController.abort();
    zeroize(this.masterKey);
    zeroizeIdentity(this.identity);
    this.localBindingProto = null;
    this.inflightOpkReplenish = null;

    for (const byVersion of this.groupMetaKeys.values()) {
      for (const key of byVersion.values()) {
        zeroize(key);
      }
      byVersion.clear();
    }

    this.peerIdentityCache.clear();
    this.peerServerKeyCache.clear();
    this.inflightVaultRechecks.clear();
    this.inflightDistributions.clear();
    this.completedDistributions.clear();
    this.sealedPendingDistributions.clear();
    this.groupNames.clear();
    this.groupMetaKeys.clear();
    this.groupRotationWarnings.clear();
    this.contactNicknames.clear();
  }
}
