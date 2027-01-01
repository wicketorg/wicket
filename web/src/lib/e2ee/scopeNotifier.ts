import type { GetKeyVaultResponse } from "../../gen/wicket/v1/client_pb";
import type { VaultState } from "./manager";

export type E2EEInvalidationScope =
  "messages" | "group_names" | "contact_nicknames";

export interface E2EEScopeVersions {
  readonly messages: number;
  readonly groupNames: number;
  readonly contactNicknames: number;
}

export const ALL_INVALIDATION_SCOPES: readonly E2EEInvalidationScope[] = [
  "messages",
  "group_names",
  "contact_nicknames",
];

export interface E2EESnapshot {
  vaultState: VaultState;
  vault: GetKeyVaultResponse | null;
  decryptErrorCount: number;
  version: number;
  scopeVersions: E2EEScopeVersions;
}

export interface ScopeEmitOptions {
  bumpVersion?: boolean;
  scopes?: readonly E2EEInvalidationScope[];
}

/**
 * Owns E2EE subscriber notifications, invalidation scope counters, decrypt error
 * counts, and the cached {@link E2EESnapshot} returned to React's
 * `useSyncExternalStore`.
 */
export class ScopeNotifier {
  private readonly listeners = new Set<() => void>();
  private version = 0;
  private decryptErrorCount = 0;
  private scopeVersions: E2EEScopeVersions = {
    messages: 0,
    groupNames: 0,
    contactNicknames: 0,
  };
  private snapshot: E2EESnapshot;

  constructor(
    initialVaultState: VaultState,
    initialVault: GetKeyVaultResponse | null = null,
  ) {
    this.snapshot = {
      vaultState: initialVaultState,
      vault: initialVault,
      decryptErrorCount: this.decryptErrorCount,
      version: this.version,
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

  getDecryptErrorCount(): number {
    return this.decryptErrorCount;
  }

  updateSnapshot(
    vaultState: VaultState,
    vault: GetKeyVaultResponse | null,
    options?: ScopeEmitOptions,
  ): void {
    const bumpVersion = options?.bumpVersion ?? true;
    const scopes = options?.scopes;
    if (bumpVersion) {
      this.version += 1;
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
      vaultState,
      vault,
      decryptErrorCount: this.decryptErrorCount,
      version: this.version,
      scopeVersions: this.scopeVersions,
    };
  }

  emit(
    vaultState: VaultState,
    vault: GetKeyVaultResponse | null,
    options?: ScopeEmitOptions,
  ): void {
    this.updateSnapshot(vaultState, vault, options);
    for (const listener of this.listeners) {
      listener();
    }
  }

  recordDecryptError(
    vaultState: VaultState,
    vault: GetKeyVaultResponse | null,
  ): void {
    this.decryptErrorCount += 1;
    this.emit(vaultState, vault, { bumpVersion: false });
  }
}
