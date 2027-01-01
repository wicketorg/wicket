export const UNDECRYPTABLE_TEXT = "Unable to decrypt message";

export interface DecryptedMessageResult {
  ok: boolean;
  text: string;
  contentType?: string;
}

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

export interface VaultSaveFlushDeps {
  getEpoch: () => number;
  isUnlocked: () => boolean;
  saveCiphertext: (pendingSave: PendingVaultSave) => Promise<void>;
  decryptPendingSave: (pendingSave: PendingVaultSave) => Promise<string>;
  onSaveError: () => void;
}

export function messageCacheKey(
  conversationId: string,
  messageId: string,
): string {
  return `${conversationId}:${messageId}`;
}

/**
 * Owns per-message decryption state and serialized History Vault backfill
 * saves, including epoch fencing and lock/unlock transitions.
 */
export class MessageDecryptStore {
  private readonly messageStates = new Map<string, MessageDecryptState>();
  private readonly inflightVaultSaves = new Map<string, Promise<boolean>>();

  get(
    conversationId: string,
    messageId: string,
  ): MessageDecryptState | undefined {
    return this.messageStates.get(messageCacheKey(conversationId, messageId));
  }

  getPhase(
    conversationId: string,
    messageId: string,
  ): MessageDecryptState["phase"] | "unprocessed" {
    return (
      this.messageStates.get(messageCacheKey(conversationId, messageId))
        ?.phase ?? "unprocessed"
    );
  }

  getCachedText(conversationId: string, messageId: string): string | undefined {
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

  isUndecryptable(conversationId: string, messageId: string): boolean {
    return (
      this.messageStates.get(messageCacheKey(conversationId, messageId))
        ?.phase === "permanently_undecryptable"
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

  setDecrypting(
    conversationId: string,
    messageId: string,
    promise: Promise<DecryptedMessageResult>,
  ): boolean {
    const key = messageCacheKey(conversationId, messageId);
    if (this.messageStates.has(key)) {
      return false;
    }
    this.messageStates.set(key, { phase: "decrypting", promise });
    return true;
  }

  setDecryptedPersisted(
    conversationId: string,
    messageId: string,
    text: string,
  ): void {
    this.messageStates.set(messageCacheKey(conversationId, messageId), {
      phase: "decrypted_persisted",
      text,
    });
  }

  setDecryptedPendingVaultSave(
    conversationId: string,
    messageId: string,
    text: string,
    pendingSave: PendingVaultSave,
  ): void {
    this.messageStates.set(messageCacheKey(conversationId, messageId), {
      phase: "decrypted_pending_vault_save",
      text,
      pendingSave,
    });
  }

  /**
   * Transitions a `locked_pending_vault_save` entry to
   * `decrypted_pending_vault_save` without downgrading an entry that a
   * concurrent flush has already promoted to `decrypted_persisted`.
   */
  promoteLockedPendingToDecrypted(
    conversationId: string,
    messageId: string,
    text: string,
  ): "already_persisted" | "promoted" | "unchanged" {
    const key = messageCacheKey(conversationId, messageId);
    const current = this.messageStates.get(key);
    if (current?.phase === "decrypted_persisted") {
      return "already_persisted";
    }
    if (current?.phase === "locked_pending_vault_save") {
      this.messageStates.set(key, {
        phase: "decrypted_pending_vault_save",
        text,
        pendingSave: current.pendingSave,
      });
      return "promoted";
    }
    return "unchanged";
  }

  setPermanentlyUndecryptable(conversationId: string, messageId: string): void {
    this.messageStates.set(messageCacheKey(conversationId, messageId), {
      phase: "permanently_undecryptable",
    });
  }

  deleteIfDecrypting(
    conversationId: string,
    messageId: string,
    promise: Promise<DecryptedMessageResult>,
  ): void {
    const key = messageCacheKey(conversationId, messageId);
    const current = this.messageStates.get(key);
    if (current?.phase === "decrypting" && current.promise === promise) {
      this.messageStates.delete(key);
    }
  }

  transitionAllToLocked(): void {
    this.inflightVaultSaves.clear();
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
  }

  clear(): void {
    this.inflightVaultSaves.clear();
    this.messageStates.clear();
  }

  flushSinglePendingSave(
    conversationId: string,
    messageId: string,
    deps: VaultSaveFlushDeps,
  ): Promise<boolean> {
    return this.flushSinglePendingSaveByKey(
      messageCacheKey(conversationId, messageId),
      deps,
    );
  }

  async flushAllPendingSaves(deps: VaultSaveFlushDeps): Promise<number> {
    if (!deps.isUnlocked()) {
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
      if (!deps.isUnlocked()) {
        break;
      }
      if (await this.flushSinglePendingSaveByKey(key, deps)) {
        flushed += 1;
      }
    }
    return flushed;
  }

  private flushSinglePendingSaveByKey(
    cacheKey: string,
    deps: VaultSaveFlushDeps,
  ): Promise<boolean> {
    if (!deps.isUnlocked()) {
      return Promise.resolve(false);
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
      return Promise.resolve(false);
    }
    const pendingSave = current.pendingSave;
    const epoch = deps.getEpoch();
    const run = (async (): Promise<boolean> => {
      try {
        await deps.saveCiphertext(pendingSave);
        if (deps.getEpoch() !== epoch) {
          return true;
        }
        const latest = this.messageStates.get(cacheKey);
        if (latest?.phase === "decrypted_pending_vault_save") {
          this.messageStates.set(cacheKey, {
            phase: "decrypted_persisted",
            text: latest.text,
          });
        } else if (latest?.phase === "locked_pending_vault_save") {
          if (deps.isUnlocked()) {
            try {
              const text = await deps.decryptPendingSave(pendingSave);
              if (deps.getEpoch() === epoch) {
                this.messageStates.set(cacheKey, {
                  phase: "decrypted_persisted",
                  text,
                });
              }
            } catch {
              if (deps.getEpoch() === epoch) {
                this.messageStates.delete(cacheKey);
              }
            }
          } else {
            this.messageStates.delete(cacheKey);
          }
        }
        return true;
      } catch {
        deps.onSaveError();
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
}
