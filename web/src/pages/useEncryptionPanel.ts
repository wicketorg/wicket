import {
  type FormEvent,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import type { E2EEContextValue } from "../lib/e2ee/context";
import type { RecoveryKitBundle } from "../lib/e2ee/manager";
import type { PairingApprovalPreview } from "../lib/e2ee/pairing";
import { isStepUpRequiredError } from "../lib/errors";

interface BarcodeResult {
  rawValue?: string;
}

interface BarcodeDetectorLike {
  detect: (source: ImageBitmapSource) => Promise<BarcodeResult[]>;
}

type BarcodeDetectorConstructor = new (options?: {
  formats?: string[];
}) => BarcodeDetectorLike;

function getBarcodeDetector(): BarcodeDetectorConstructor | null {
  if (typeof globalThis === "undefined") {
    return null;
  }
  const ctor = (
    globalThis as unknown as { BarcodeDetector?: BarcodeDetectorConstructor }
  ).BarcodeDetector;
  return typeof ctor === "function" ? ctor : null;
}

export type PairingApprovalActiveState =
  | { phase: "input_idle"; input: string }
  | { phase: "camera_scanning"; input: string }
  | { phase: "verifying_code"; input: string }
  | {
      phase: "preview_active";
      input: string;
      preview: PairingApprovalPreview;
    }
  | {
      phase: "approving";
      input: string;
      preview: PairingApprovalPreview;
    }
  | {
      phase: "preview_expired";
      input: string;
      preview: PairingApprovalPreview;
    };

export type EncryptionSubPanel =
  | { kind: "none" }
  | { kind: "pairing"; state: PairingApprovalActiveState }
  | { kind: "recovery_kit"; kit: RecoveryKitBundle }
  | { kind: "reset_freshness"; busy: boolean };

type NextPanelResolver =
  EncryptionSubPanel | ((prev: EncryptionSubPanel) => EncryptionSubPanel);

export interface UseEncryptionPanelOptions {
  e2ee: E2EEContextValue;
  onRequirePrfStepUp: (retry: () => void) => void;
  onVaultLocked: () => void;
}

export function useEncryptionPanel({
  e2ee,
  onRequirePrfStepUp,
  onVaultLocked,
}: UseEncryptionPanelOptions) {
  const [encryptionPanel, setEncryptionPanel] = useState<EncryptionSubPanel>({
    kind: "none",
  });
  const [pairingNowMs, setPairingNowMs] = useState(() => e2ee.manager.nowMs());
  const pairingVideoRef = useRef<HTMLVideoElement | null>(null);
  const pairingStreamRef = useRef<MediaStream | null>(null);
  const opSeqRef = useRef(0);
  const [e2eeNotice, setE2eeNotice] = useState<string | null>(null);
  const [e2eeError, setE2eeError] = useState<string | null>(null);
  const [prfBusy, setPrfBusy] = useState(false);

  const onRequirePrfStepUpRef = useRef(onRequirePrfStepUp);
  onRequirePrfStepUpRef.current = onRequirePrfStepUp;
  const onVaultLockedRef = useRef(onVaultLocked);
  onVaultLockedRef.current = onVaultLocked;

  const stopCameraStream = useCallback(() => {
    if (pairingStreamRef.current) {
      for (const track of pairingStreamRef.current.getTracks()) {
        track.stop();
      }
      pairingStreamRef.current = null;
    }
    if (pairingVideoRef.current) {
      pairingVideoRef.current.srcObject = null;
    }
  }, []);

  const isCurrentOp = useCallback(
    (reqId: number) =>
      reqId === opSeqRef.current &&
      e2ee.manager.getVaultState().phase === "unlocked",
    [e2ee.manager],
  );

  const beginOp = useCallback(
    (nextPanel: NextPanelResolver, options?: { prfBusy?: boolean }): number => {
      const reqId = ++opSeqRef.current;
      stopCameraStream();
      setPrfBusy(options?.prfBusy ?? false);
      setE2eeError(null);
      setE2eeNotice(null);
      setEncryptionPanel(nextPanel);
      return reqId;
    },
    [stopCameraStream],
  );

  const closeEncryptionPanel = useCallback(() => {
    opSeqRef.current += 1;
    stopCameraStream();
    setPrfBusy(false);
    setEncryptionPanel({ kind: "none" });
  }, [stopCameraStream]);

  const stopPairingScan = useCallback(() => {
    opSeqRef.current += 1;
    stopCameraStream();
    setEncryptionPanel((prev) =>
      prev.kind === "pairing" && prev.state.phase === "camera_scanning"
        ? {
            kind: "pairing",
            state: { phase: "input_idle", input: prev.state.input },
          }
        : prev,
    );
  }, [stopCameraStream]);

  const openPairingPanel = useCallback(() => {
    if (e2ee.manager.getVaultState().phase !== "unlocked") {
      return;
    }
    beginOp({
      kind: "pairing",
      state: { phase: "input_idle", input: "" },
    });
  }, [beginOp, e2ee.manager]);

  const openResetFreshnessPanel = useCallback(() => {
    if (e2ee.manager.getVaultState().phase !== "unlocked") {
      return;
    }
    beginOp({
      kind: "reset_freshness",
      busy: false,
    });
  }, [beginOp, e2ee.manager]);

  const updatePairingInput = useCallback((nextValue: string) => {
    setEncryptionPanel((prev) =>
      prev.kind === "pairing" &&
      (prev.state.phase === "input_idle" ||
        prev.state.phase === "camera_scanning")
        ? {
            kind: "pairing",
            state: { ...prev.state, input: nextValue },
          }
        : prev,
    );
  }, []);

  const backToPairingInput = useCallback(() => {
    setEncryptionPanel((prev) =>
      prev.kind === "pairing" &&
      (prev.state.phase === "preview_active" ||
        prev.state.phase === "preview_expired")
        ? {
            kind: "pairing",
            state: { phase: "input_idle", input: prev.state.input },
          }
        : prev,
    );
    setE2eeError(null);
  }, []);

  useEffect(
    () => () => {
      opSeqRef.current += 1;
      stopCameraStream();
    },
    [stopCameraStream],
  );

  // Close and clean up all encryption sub-panels whenever the vault locks.
  useEffect(() => {
    if (e2ee.vaultState.phase !== "unlocked") {
      opSeqRef.current += 1;
      stopCameraStream();
      setEncryptionPanel({ kind: "none" });
      setPrfBusy(false);
      onVaultLockedRef.current();
    }
  }, [e2ee.vaultState.phase, stopCameraStream]);

  const pairingApproval =
    encryptionPanel.kind === "pairing" ? encryptionPanel.state : null;

  useEffect(() => {
    if (pairingApproval?.phase !== "preview_active") {
      return;
    }
    const { preview, input } = pairingApproval;
    const checkExpiry = () => {
      const now = e2ee.manager.nowMs();
      setPairingNowMs(now);
      if (now >= preview.expiresAtMs) {
        setEncryptionPanel((prev) =>
          prev.kind === "pairing" &&
          prev.state.phase === "preview_active" &&
          prev.state.preview.sessionId === preview.sessionId
            ? {
                kind: "pairing",
                state: { phase: "preview_expired", input, preview },
              }
            : prev,
        );
        return true;
      }
      return false;
    };
    if (checkExpiry()) {
      return;
    }
    const interval = setInterval(() => {
      if (checkExpiry()) {
        clearInterval(interval);
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [pairingApproval, e2ee.manager]);

  const pairingRemainingMs =
    pairingApproval &&
    (pairingApproval.phase === "preview_active" ||
      pairingApproval.phase === "approving")
      ? pairingApproval.preview.expiresAtMs - pairingNowMs
      : 0;

  const preparePairingFromCode = useCallback(
    async (rawCode: string) => {
      if (e2ee.manager.getVaultState().phase !== "unlocked") {
        return;
      }
      const reqId = beginOp({
        kind: "pairing",
        state: { phase: "verifying_code", input: rawCode },
      });
      try {
        const preview = await e2ee.manager.preparePairingApproval(rawCode);
        if (!isCurrentOp(reqId)) {
          return;
        }
        const now = e2ee.manager.nowMs();
        setPairingNowMs(now);
        if (now >= preview.expiresAtMs) {
          setEncryptionPanel({
            kind: "pairing",
            state: {
              phase: "preview_expired",
              input: rawCode,
              preview,
            },
          });
        } else {
          setEncryptionPanel({
            kind: "pairing",
            state: {
              phase: "preview_active",
              input: rawCode,
              preview,
            },
          });
        }
      } catch (err) {
        if (!isCurrentOp(reqId)) {
          return;
        }
        setEncryptionPanel({
          kind: "pairing",
          state: { phase: "input_idle", input: rawCode },
        });
        setE2eeError(
          err instanceof Error ? err.message : "Invalid pairing code.",
        );
      }
    },
    [beginOp, e2ee.manager, isCurrentOp],
  );

  const handleVerifyPairingCode = useCallback(
    async (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (
        !pairingApproval ||
        (pairingApproval.phase !== "input_idle" &&
          pairingApproval.phase !== "camera_scanning")
      ) {
        return;
      }
      await preparePairingFromCode(pairingApproval.input);
    },
    [pairingApproval, preparePairingFromCode],
  );

  const handleStartPairingScan = useCallback(async () => {
    if (
      e2ee.manager.getVaultState().phase !== "unlocked" ||
      !pairingApproval ||
      pairingApproval.phase !== "input_idle"
    ) {
      return;
    }
    const Detector = getBarcodeDetector();
    if (!Detector || !navigator.mediaDevices?.getUserMedia) {
      setE2eeError(
        "Camera QR scanning is not available here. Paste the pairing code below.",
      );
      return;
    }
    const currentInput = pairingApproval.input;
    const reqId = beginOp({
      kind: "pairing",
      state: {
        phase: "camera_scanning",
        input: currentInput,
      },
    });
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment" },
      });
      if (!isCurrentOp(reqId)) {
        for (const track of stream.getTracks()) {
          track.stop();
        }
        return;
      }
      pairingStreamRef.current = stream;
      const video = pairingVideoRef.current;
      if (video) {
        video.srcObject = stream;
        await video.play();
        if (!isCurrentOp(reqId)) {
          stopCameraStream();
          return;
        }
      }
      const detector = new Detector({ formats: ["qr_code"] });
      const scanFrame = async () => {
        if (
          !isCurrentOp(reqId) ||
          !pairingStreamRef.current ||
          !pairingVideoRef.current
        ) {
          return;
        }
        let value: string | undefined;
        try {
          const codes = await detector.detect(pairingVideoRef.current);
          value = codes[0]?.rawValue?.trim();
        } catch {
          // Keep waiting for a valid QR frame.
        }
        if (!isCurrentOp(reqId)) {
          return;
        }
        if (value) {
          stopCameraStream();
          await preparePairingFromCode(value);
          return;
        }
        if (pairingStreamRef.current) {
          requestAnimationFrame(() => void scanFrame());
        }
      };
      void scanFrame();
    } catch {
      if (!isCurrentOp(reqId)) {
        return;
      }
      stopCameraStream();
      setEncryptionPanel({
        kind: "pairing",
        state: { phase: "input_idle", input: currentInput },
      });
      setE2eeError(
        "Could not access the camera. Paste the pairing code below.",
      );
    }
  }, [
    beginOp,
    e2ee.manager,
    isCurrentOp,
    pairingApproval,
    preparePairingFromCode,
    stopCameraStream,
  ]);

  const handleApprovePairing = useCallback(async () => {
    if (
      e2ee.manager.getVaultState().phase !== "unlocked" ||
      !pairingApproval ||
      pairingApproval.phase !== "preview_active"
    ) {
      return;
    }
    const { preview, input } = pairingApproval;
    const reqId = beginOp({
      kind: "pairing",
      state: { phase: "approving", input, preview },
    });
    try {
      await e2ee.manager.approvePairingRequest(preview);
      if (!isCurrentOp(reqId)) {
        return;
      }
      closeEncryptionPanel();
      setE2eeNotice(
        "Pairing approval sent. Your new device will unlock shortly.",
      );
    } catch (err) {
      if (!isCurrentOp(reqId)) {
        return;
      }
      const now = e2ee.manager.nowMs();
      setPairingNowMs(now);
      setEncryptionPanel({
        kind: "pairing",
        state:
          now >= preview.expiresAtMs
            ? { phase: "preview_expired", input, preview }
            : { phase: "preview_active", input, preview },
      });
      setE2eeError(
        err instanceof Error
          ? err.message
          : "Could not approve device pairing.",
      );
    }
  }, [
    beginOp,
    closeEncryptionPanel,
    e2ee.manager,
    isCurrentOp,
    pairingApproval,
  ]);

  const handleViewRecoveryKit = useCallback(async () => {
    if (e2ee.manager.getVaultState().phase !== "unlocked") {
      return;
    }
    const reqId = beginOp((prev) =>
      prev.kind === "recovery_kit" ? prev : { kind: "none" },
    );
    try {
      const kit = await e2ee.manager.getRecoveryKit();
      if (!isCurrentOp(reqId)) {
        return;
      }
      setEncryptionPanel({ kind: "recovery_kit", kit });
    } catch (err) {
      if (!isCurrentOp(reqId)) {
        return;
      }
      setE2eeError(
        err instanceof Error ? err.message : "Could not load Recovery Kit.",
      );
    }
  }, [beginOp, e2ee.manager, isCurrentOp]);

  const handleResetFreshness = useCallback(async () => {
    if (e2ee.manager.getVaultState().phase !== "unlocked") {
      return;
    }
    const reqId = beginOp({ kind: "reset_freshness", busy: true });
    try {
      await e2ee.resetLocalFreshnessMarks();
      if (!isCurrentOp(reqId)) {
        return;
      }
      setEncryptionPanel({ kind: "none" });
      setE2eeNotice(
        "Local sync state reset. This browser will accept the server's current encrypted session versions.",
      );
    } catch (err) {
      if (!isCurrentOp(reqId)) {
        return;
      }
      setEncryptionPanel({ kind: "reset_freshness", busy: false });
      setE2eeError(
        err instanceof Error
          ? err.message
          : "Could not reset local sync state.",
      );
    }
  }, [beginOp, e2ee, isCurrentOp]);

  const handleEnablePrf = useCallback(async () => {
    if (e2ee.manager.getVaultState().phase !== "unlocked") {
      return;
    }
    const reqId = beginOp({ kind: "none" }, { prfBusy: true });
    try {
      const enabled = await e2ee.enablePrfUnlock();
      if (!isCurrentOp(reqId)) {
        return;
      }
      setPrfBusy(false);
      if (enabled) {
        setE2eeNotice("Passkey fast-unlock enabled for this device.");
      } else {
        setE2eeError(
          "This browser or passkey does not support PRF fast-unlock. Use QR pairing or your Recovery Kit instead.",
        );
      }
    } catch (err) {
      if (!isCurrentOp(reqId)) {
        return;
      }
      setPrfBusy(false);
      if (isStepUpRequiredError(err)) {
        onRequirePrfStepUpRef.current(() => {
          void handleEnablePrf();
        });
        return;
      }
      setE2eeError(
        err instanceof Error
          ? err.message
          : "Could not enable passkey fast-unlock.",
      );
    }
  }, [beginOp, e2ee, isCurrentOp]);

  const canScanPairingQr =
    getBarcodeDetector() !== null &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.mediaDevices?.getUserMedia);

  return {
    encryptionPanel,
    pairingApproval,
    pairingRemainingMs,
    pairingVideoRef,
    e2eeNotice,
    e2eeError,
    prfBusy,
    canScanPairingQr,
    openPairingPanel,
    openResetFreshnessPanel,
    closeEncryptionPanel,
    stopPairingScan,
    updatePairingInput,
    backToPairingInput,
    handleVerifyPairingCode,
    handleStartPairingScan,
    handleApprovePairing,
    handleViewRecoveryKit,
    handleResetFreshness,
    handleEnablePrf,
  };
}
