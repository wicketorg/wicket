import {
  createContext,
  type ReactNode,
  use,
  useCallback,
  useEffect,
  useMemo,
  useState,
  useSyncExternalStore,
} from "react";
import type {
  GetKeyVaultResponse,
  PairingPayloadSubmitted,
  PendingSenderKeyDistribution,
} from "../../gen/wicket/v1/client_pb";
import { useWicketClients } from "../api";
import { evaluateWebAuthnPrf } from "../webauthn";
import type { Clock, Rng } from "./bytes";
import { defaultRng } from "./bytes";
import {
  E2EEManager,
  type E2EEScopeVersions,
  type PairingClientState,
  type VaultState,
} from "./manager";
import type { PairingSessionInfo } from "./pairing";
import type { KeyCache } from "./storage";

export type { E2EEScopeVersions, PairingClientState, VaultState };

export type E2EEStatus = VaultState["phase"];

export interface E2EEContextValue {
  vaultState: VaultState;
  pairingState: PairingClientState;
  status: E2EEStatus;
  manager: E2EEManager;
  vault: GetKeyVaultResponse | null;
  version: number;
  scopeVersions: E2EEScopeVersions;
  decryptErrorCount: number;
  prfAvailableOnVault: boolean;
  confirmRecoveryKit: () => void;
  retrySetup: () => void;
  unlockWithPrf: () => Promise<void>;
  enablePrfUnlock: () => Promise<boolean>;
  startPairingSession: () => Promise<PairingSessionInfo>;
  cancelPairingSession: () => void;
  claimPairingSession: () => Promise<boolean>;
  clearPairingError: () => void;
  handlePairingPayloadSubmitted: (
    payload: PairingPayloadSubmitted,
  ) => Promise<boolean>;
  unlockFromRecoveryInput: (input: string) => Promise<void>;
  handleSenderKeyDistribution: (
    dist: PendingSenderKeyDistribution,
  ) => Promise<boolean>;
  resetLocalFreshnessMarks: () => Promise<void>;
  signOut: () => Promise<void>;
}

export interface E2EEProviderOptions {
  keyCache?: KeyCache;
  manager?: E2EEManager;
  rng?: Rng;
  clock?: Clock;
  generateId?: () => string;
  yieldFn?: () => Promise<void>;
  initialStatus?: E2EEStatus;
  skipAutoInit?: boolean;
}

const IDLE_PAIRING_STATE: PairingClientState = { phase: "idle" };
const E2EEContext = createContext<E2EEContextValue | null>(null);

export function E2EEProvider({
  options,
  children,
}: {
  options?: E2EEProviderOptions;
  children: ReactNode;
}) {
  const { auth, client, webauthn } = useWicketClients();

  const [manager] = useState<E2EEManager>(() => {
    const mgr =
      options?.manager ??
      new E2EEManager({
        client,
        keyCache: options?.keyCache,
        rng: options?.rng,
        clock: options?.clock,
        generateId: options?.generateId,
        yieldFn: options?.yieldFn,
      });
    if (options?.initialStatus) {
      mgr.setInitialStatus(options.initialStatus);
    } else if (mgr.isUnlocked() && mgr.getVaultState().phase === "checking") {
      mgr.setInitialStatus("unlocked");
    }
    return mgr;
  });

  const subscribe = useCallback(
    (onStoreChange: () => void) => manager.subscribe(onStoreChange),
    [manager],
  );
  const getSnapshot = useCallback(() => manager.getSnapshot(), [manager]);
  const snapshot = useSyncExternalStore(subscribe, getSnapshot);

  useEffect(() => {
    if (options?.skipAutoInit) {
      return;
    }
    void manager.boot();
  }, [manager, options?.skipAutoInit]);

  const confirmRecoveryKit = useCallback(() => {
    manager.confirmSetupKit();
  }, [manager]);

  const retrySetup = useCallback(() => {
    void manager.retrySetup();
  }, [manager]);

  const unlockWithPrf = useCallback(async () => {
    const activeVault = manager.getVault() ?? (await client.getKeyVault({}));
    manager.setVault(activeVault);
    if (
      !activeVault.exists ||
      activeVault.prfWrappedMasterKey.byteLength === 0 ||
      activeVault.prfSalt.byteLength === 0
    ) {
      throw new Error(
        "Passkey fast-unlock is not configured yet. Use QR pairing or your Recovery Kit.",
      );
    }
    const prfResult = await evaluateWebAuthnPrf(
      auth,
      webauthn,
      activeVault.prfSalt,
      activeVault.prfCredentialId,
    );
    if (!prfResult) {
      throw new Error(
        "This browser or passkey does not support fast-unlock. Use QR pairing or your Recovery Kit.",
      );
    }
    await manager.unlockWithPrf(
      {
        identityBinding: activeVault.identityBinding,
        prfWrappedMasterKey: activeVault.prfWrappedMasterKey,
        prfSalt: activeVault.prfSalt,
        prfCredentialId: activeVault.prfCredentialId,
      },
      prfResult.prfOutput,
    );
    manager.syncAfterUnlock();
  }, [auth, client, manager, webauthn]);

  const enablePrfUnlock = useCallback(async (): Promise<boolean> => {
    const salt = (options?.rng ?? defaultRng)(32);
    const prfResult = await evaluateWebAuthnPrf(auth, webauthn, salt);
    if (!prfResult) {
      return false;
    }
    await manager.enablePrfUnlock(
      prfResult.prfOutput,
      prfResult.credentialId,
      salt,
    );
    const refreshed = await client.getKeyVault({});
    manager.setVault(refreshed);
    return true;
  }, [auth, client, manager, options?.rng, webauthn]);

  const startPairingSession = useCallback(async () => {
    return manager.startPairingSession();
  }, [manager]);

  const cancelPairingSession = useCallback(() => {
    manager.cancelPairingSession();
  }, [manager]);

  const clearPairingError = useCallback(() => {
    manager.clearPairingError();
  }, [manager]);

  const claimPairingSession = useCallback(async (): Promise<boolean> => {
    const activeVault = manager.getVault() ?? (await client.getKeyVault({}));
    manager.setVault(activeVault);
    const unlocked = await manager.claimActivePairingSession(
      activeVault.identityBinding,
    );
    if (unlocked) {
      manager.syncAfterUnlock();
    }
    return unlocked;
  }, [client, manager]);

  const handlePairingPayloadSubmitted = useCallback(
    async (payload: PairingPayloadSubmitted): Promise<boolean> => {
      if (manager.getVaultState().phase !== "locked") {
        return false;
      }
      const active = manager.getActivePairingSession();
      if (!active || active.sessionId !== payload.sessionId) {
        return false;
      }
      try {
        const activeVault =
          manager.getVault() ?? (await client.getKeyVault({}));
        manager.setVault(activeVault);
        const unlocked = await manager.completePairingWithPayload(
          payload.sessionId,
          payload.sealedMkPayload,
          activeVault.identityBinding,
        );
        if (unlocked) {
          manager.syncAfterUnlock();
        }
        return unlocked;
      } catch {
        return false;
      }
    },
    [client, manager],
  );

  const unlockFromRecoveryInput = useCallback(
    async (input: string) => {
      await manager.unlockFromRecoveryInput(
        input,
        manager.getVault()?.identityBinding,
      );
      manager.syncAfterUnlock();
    },
    [manager],
  );

  const handleSenderKeyDistribution = useCallback(
    (dist: PendingSenderKeyDistribution) =>
      manager.handleIncomingSenderKeyDistribution(dist),
    [manager],
  );

  const signOut = useCallback(async () => {
    await manager.signOut();
  }, [manager]);

  const resetLocalFreshnessMarks = useCallback(async () => {
    await manager.resetLocalFreshnessMarks();
  }, [manager]);

  const { vaultState, vault, version, scopeVersions, decryptErrorCount } =
    snapshot;
  const status: E2EEStatus = vaultState.phase;
  const pairingState: PairingClientState =
    vaultState.phase === "locked" ? vaultState.pairing : IDLE_PAIRING_STATE;

  const prfAvailableOnVault =
    Boolean(vault?.exists) &&
    (vault?.prfWrappedMasterKey.byteLength ?? 0) > 0 &&
    (vault?.prfSalt.byteLength ?? 0) > 0;

  const value = useMemo<E2EEContextValue>(
    () => ({
      vaultState,
      pairingState,
      status,
      manager,
      vault,
      version,
      scopeVersions,
      decryptErrorCount,
      prfAvailableOnVault,
      confirmRecoveryKit,
      retrySetup,
      unlockWithPrf,
      enablePrfUnlock,
      startPairingSession,
      cancelPairingSession,
      claimPairingSession,
      clearPairingError,
      handlePairingPayloadSubmitted,
      unlockFromRecoveryInput,
      handleSenderKeyDistribution,
      resetLocalFreshnessMarks,
      signOut,
    }),
    [
      vaultState,
      pairingState,
      status,
      manager,
      vault,
      version,
      scopeVersions,
      decryptErrorCount,
      prfAvailableOnVault,
      confirmRecoveryKit,
      retrySetup,
      unlockWithPrf,
      enablePrfUnlock,
      startPairingSession,
      cancelPairingSession,
      claimPairingSession,
      clearPairingError,
      handlePairingPayloadSubmitted,
      unlockFromRecoveryInput,
      handleSenderKeyDistribution,
      resetLocalFreshnessMarks,
      signOut,
    ],
  );

  return <E2EEContext value={value}>{children}</E2EEContext>;
}

export function useE2EE(): E2EEContextValue {
  const ctx = use(E2EEContext);
  if (!ctx) {
    throw new Error("useE2EE must be used inside E2EEProvider");
  }
  return ctx;
}
