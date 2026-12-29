import { Code, ConnectError } from "@connectrpc/connect";
import {
  createContext,
  type ReactNode,
  use,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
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
import { E2EEManager, type RecoveryKitBundle } from "./manager";
import type { PairingSessionInfo } from "./pairing";
import type { KeyCache } from "./storage";

export type E2EEStatus = "checking" | "needs_setup" | "locked" | "unlocked";

export interface E2EEContextValue {
  status: E2EEStatus;
  manager: E2EEManager;
  vault: GetKeyVaultResponse | null;
  setupKit: RecoveryKitBundle | null;
  setupError: string | null;
  pairingError: string | null;
  version: number;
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

const E2EEContext = createContext<E2EEContextValue | null>(null);

export function E2EEProvider({
  options,
  children,
}: {
  options?: E2EEProviderOptions;
  children: ReactNode;
}) {
  const { auth, client, webauthn } = useWicketClients();

  const [manager] = useState<E2EEManager>(
    () =>
      options?.manager ??
      new E2EEManager({
        client,
        keyCache: options?.keyCache,
        rng: options?.rng,
        clock: options?.clock,
        generateId: options?.generateId,
        yieldFn: options?.yieldFn,
      }),
  );

  const [status, setStatus] = useState<E2EEStatus>(
    options?.initialStatus ?? (manager.isUnlocked() ? "unlocked" : "checking"),
  );
  const [vault, setVault] = useState<GetKeyVaultResponse | null>(null);
  const [setupKit, setSetupKit] = useState<RecoveryKitBundle | null>(null);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [pairingError, setPairingError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const [decryptErrorCount, setDecryptErrorCount] = useState(() =>
    manager.getDecryptErrorCount(),
  );
  const [retryCount, setRetryCount] = useState(0);
  const inflightBootRef = useRef<Promise<void> | null>(null);
  const mountedRef = useRef(true);

  const syncAfterUnlock = useCallback(() => {
    void manager.processPendingSenderKeyDistributions().catch(() => {});
    void manager.retryPendingRotations().catch(() => {});
  }, [manager]);

  const boot = useCallback(async () => {
    if (options?.skipAutoInit) {
      return;
    }
    if (inflightBootRef.current) {
      return inflightBootRef.current;
    }

    const run = (async () => {
      if (mountedRef.current) {
        setSetupError(null);
      }
      try {
        const vaultResp = await client.getKeyVault({});
        if (vaultResp.identityBinding?.signingKeyId) {
          manager.setLocalSigningKeyId(vaultResp.identityBinding.signingKeyId);
        }
        if (mountedRef.current) {
          setVault(vaultResp);
        }

        if (!vaultResp.exists) {
          if (mountedRef.current) {
            setStatus("needs_setup");
          }
          let kit: RecoveryKitBundle;
          try {
            kit = await manager.initializeNewVault();
          } catch (initErr) {
            if (
              initErr instanceof ConnectError &&
              initErr.code === Code.FailedPrecondition
            ) {
              const refreshed = await client.getKeyVault({});
              if (refreshed.identityBinding?.signingKeyId) {
                manager.setLocalSigningKeyId(
                  refreshed.identityBinding.signingKeyId,
                );
              }
              if (mountedRef.current) {
                setVault(refreshed);
                setSetupKit(null);
                setSetupError(null);
                setStatus("locked");
              }
              return;
            }
            throw initErr;
          }
          if (mountedRef.current) {
            setSetupKit(kit);
          }
          const refreshed = await client.getKeyVault({});
          if (mountedRef.current) {
            setVault(refreshed);
          }
          return;
        }

        if (manager.isUnlocked()) {
          if (!manager.isSetupKitConfirmed()) {
            if (mountedRef.current) {
              setStatus("needs_setup");
            }
            const kit = await manager.completePendingSetup();
            if (mountedRef.current) {
              setSetupKit(kit);
            }
            return;
          }
          if (mountedRef.current) {
            setStatus("unlocked");
          }
          syncAfterUnlock();
          return;
        }

        const unlockedFromCache = await manager.tryUnlockFromCache(
          vaultResp.identityBinding,
        );
        if (mountedRef.current) {
          if (unlockedFromCache) {
            setStatus("unlocked");
            syncAfterUnlock();
          } else {
            setStatus("locked");
          }
        }
      } catch (err) {
        if (mountedRef.current) {
          setSetupError(
            err instanceof Error
              ? err.message
              : "Could not initialize encryption keys.",
          );
          setStatus((prev) => (prev === "checking" ? "locked" : prev));
        }
      }
    })().finally(() => {
      inflightBootRef.current = null;
    });

    inflightBootRef.current = run;
    return run;
  }, [client, manager, options?.skipAutoInit, syncAfterUnlock]);

  useEffect(() => {
    mountedRef.current = true;
    if (retryCount >= 0) {
      void boot();
    }
    return () => {
      mountedRef.current = false;
    };
  }, [boot, retryCount]);

  useEffect(() => {
    return manager.subscribe(() => {
      setVersion((v) => v + 1);
      setDecryptErrorCount(manager.getDecryptErrorCount());
    });
  }, [manager]);

  const confirmRecoveryKit = useCallback(() => {
    manager.confirmSetupKit();
    setSetupKit(null);
    setStatus("unlocked");
    syncAfterUnlock();
  }, [manager, syncAfterUnlock]);

  const retrySetup = useCallback(() => {
    setRetryCount((n) => n + 1);
  }, []);

  const unlockWithPrf = useCallback(async () => {
    const activeVault = vault ?? (await client.getKeyVault({}));
    setVault(activeVault);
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
    setStatus("unlocked");
    syncAfterUnlock();
  }, [auth, client, manager, syncAfterUnlock, vault, webauthn]);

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
    setVault(refreshed);
    return true;
  }, [auth, client, manager, options?.rng, webauthn]);

  const startPairingSession = useCallback(async () => {
    setPairingError(null);
    return manager.startPairingSession();
  }, [manager]);

  const cancelPairingSession = useCallback(() => {
    setPairingError(null);
    manager.cancelPairingSession();
  }, [manager]);

  const clearPairingError = useCallback(() => {
    setPairingError(null);
  }, []);

  const claimPairingSession = useCallback(async (): Promise<boolean> => {
    setPairingError(null);
    const activeVault = vault ?? (await client.getKeyVault({}));
    setVault(activeVault);
    const unlocked = await manager.claimActivePairingSession(
      activeVault.identityBinding,
    );
    if (unlocked) {
      setStatus("unlocked");
      syncAfterUnlock();
    }
    return unlocked;
  }, [client, manager, syncAfterUnlock, vault]);

  const handlePairingPayloadSubmitted = useCallback(
    async (payload: PairingPayloadSubmitted): Promise<boolean> => {
      if (status !== "locked") {
        return false;
      }
      const active = manager.getActivePairingSession();
      if (!active || active.sessionId !== payload.sessionId) {
        return false;
      }
      try {
        const activeVault = vault ?? (await client.getKeyVault({}));
        if (mountedRef.current) {
          setVault(activeVault);
        }
        const unlocked = await manager.completePairingWithPayload(
          payload.sessionId,
          payload.sealedMkPayload,
          activeVault.identityBinding,
        );
        if (unlocked && mountedRef.current) {
          setPairingError(null);
          setStatus("unlocked");
          syncAfterUnlock();
        }
        return unlocked;
      } catch (err) {
        if (mountedRef.current) {
          setPairingError(
            err instanceof Error
              ? err.message
              : "Could not complete device pairing.",
          );
        }
        return false;
      }
    },
    [client, manager, status, syncAfterUnlock, vault],
  );

  const unlockFromRecoveryInput = useCallback(
    async (input: string) => {
      await manager.unlockFromRecoveryInput(input, vault?.identityBinding);
      setStatus("unlocked");
      syncAfterUnlock();
    },
    [manager, syncAfterUnlock, vault?.identityBinding],
  );

  const handleSenderKeyDistribution = useCallback(
    (dist: PendingSenderKeyDistribution) =>
      manager.handleIncomingSenderKeyDistribution(dist),
    [manager],
  );

  const signOut = useCallback(async () => {
    await manager.signOut();
    setStatus("locked");
  }, [manager]);

  const resetLocalFreshnessMarks = useCallback(async () => {
    await manager.resetLocalFreshnessMarks();
  }, [manager]);

  const prfAvailableOnVault =
    Boolean(vault?.exists) &&
    (vault?.prfWrappedMasterKey.byteLength ?? 0) > 0 &&
    (vault?.prfSalt.byteLength ?? 0) > 0;

  const value = useMemo<E2EEContextValue>(
    () => ({
      status,
      manager,
      vault,
      setupKit,
      setupError,
      pairingError,
      version,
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
      status,
      manager,
      vault,
      setupKit,
      setupError,
      pairingError,
      version,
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
