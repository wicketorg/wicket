import {
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { useE2EE } from "../lib/e2ee/context";
import { LockIcon } from "./Icons";
import { QrCode } from "./QrCode";

function formatRemainingTime(remainingMs: number): string {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${seconds.toString().padStart(2, "0")}`;
}

type UnlockUiState =
  | { kind: "choose"; prfUnlocking: boolean }
  | { kind: "pair"; copied: boolean }
  | { kind: "recovery"; codeInput: string; submitting: boolean };

export function UnlockBanner() {
  const e2ee = useE2EE();
  const [ui, setUi] = useState<UnlockUiState>({
    kind: "choose",
    prfUnlocking: false,
  });
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pairingNowMs, setPairingNowMs] = useState(() => e2ee.manager.nowMs());
  const inputId = useId();
  const pairingCodeInputId = useId();
  const actionReqIdRef = useRef(0);
  const cancelPairingRef = useRef(e2ee.cancelPairingSession);
  cancelPairingRef.current = e2ee.cancelPairingSession;

  const stopPairing = useCallback(() => {
    actionReqIdRef.current += 1;
    e2ee.cancelPairingSession();
  }, [e2ee]);

  useEffect(() => {
    return () => {
      actionReqIdRef.current += 1;
      cancelPairingRef.current();
    };
  }, []);

  const { vaultState } = e2ee;
  const activePairingSession =
    vaultState.phase === "locked" &&
    (vaultState.pairing.phase === "active" ||
      vaultState.pairing.phase === "unlocking")
      ? vaultState.pairing.session
      : null;

  useEffect(() => {
    if (!activePairingSession) {
      return;
    }
    const checkExpiry = () => {
      const now = e2ee.manager.nowMs();
      setPairingNowMs(now);
      return e2ee.manager.expirePairingSessionIfNeeded();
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
  }, [activePairingSession, e2ee.manager]);

  useEffect(() => {
    if (vaultState.phase !== "locked") {
      actionReqIdRef.current += 1;
      setUi({ kind: "choose", prfUnlocking: false });
      setNotice(null);
      setError(null);
    }
  }, [vaultState.phase]);

  switch (vaultState.phase) {
    case "checking":
      return (
        <section
          aria-label="Encryption status"
          className="border-b border-wk-line bg-wk-side px-4 py-2 text-sm"
        >
          <div className="mx-auto flex max-w-3xl items-center gap-2 text-wk-muted">
            <LockIcon className="h-4 w-4 shrink-0" />
            <p role="status">Checking encryption keys…</p>
          </div>
        </section>
      );
    case "needs_setup":
    case "unlocked":
      return null;
    case "locked":
      break;
  }

  const pairing = vaultState.pairing;
  const remainingMs = activePairingSession
    ? activePairingSession.expiresAtMs - pairingNowMs
    : 0;

  const handleStartPairing = async () => {
    const reqId = ++actionReqIdRef.current;
    setError(null);
    setNotice(null);
    setUi({ kind: "pair", copied: false });
    try {
      await e2ee.startPairingSession();
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setPairingNowMs(e2ee.manager.nowMs());
    } catch (err) {
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setError(
        err instanceof Error ? err.message : "Could not start pairing session.",
      );
    }
  };

  const handleCheckPairing = async () => {
    const reqId = ++actionReqIdRef.current;
    setError(null);
    setNotice(null);
    try {
      const unlocked = await e2ee.claimPairingSession();
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      if (!unlocked) {
        setNotice("Waiting for approval from your other device.");
      }
    } catch (err) {
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setError(
        err instanceof Error
          ? err.message
          : "No pairing approval received yet.",
      );
    }
  };

  const handlePrfUnlock = async () => {
    const reqId = ++actionReqIdRef.current;
    setUi({ kind: "choose", prfUnlocking: true });
    setError(null);
    setNotice(null);
    try {
      await e2ee.unlockWithPrf();
    } catch (err) {
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setError(
        err instanceof Error
          ? err.message
          : "Could not unlock with passkey. Try QR pairing or your Recovery Kit.",
      );
    } finally {
      if (reqId === actionReqIdRef.current) {
        setUi((prev) =>
          prev.kind === "choose"
            ? { kind: "choose", prfUnlocking: false }
            : prev,
        );
      }
    }
  };

  const handleRecoverySubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (ui.kind !== "recovery") {
      return;
    }
    const reqId = ++actionReqIdRef.current;
    const input = ui.codeInput;
    setUi({ kind: "recovery", codeInput: input, submitting: true });
    setError(null);
    setNotice(null);
    try {
      await e2ee.unlockFromRecoveryInput(input);
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setUi({ kind: "recovery", codeInput: "", submitting: false });
    } catch (err) {
      if (reqId !== actionReqIdRef.current) {
        return;
      }
      setError(
        err instanceof Error ? err.message : "Invalid Recovery Kit key.",
      );
      setUi((prev) =>
        prev.kind === "recovery" ? { ...prev, submitting: false } : prev,
      );
    }
  };

  const activeError =
    error ?? (pairing.phase === "error" ? pairing.message : null);

  return (
    <section
      aria-label="Unlock encryption keys"
      className="border-b border-wk-line bg-wk-side px-4 py-3 text-sm"
    >
      <div className="mx-auto flex max-w-3xl flex-col gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-wk-text">
            <LockIcon className="h-4 w-4 text-wk-muted" />
            <p className="font-medium">Messages are locked on this browser</p>
          </div>
          {ui.kind === "choose" ? (
            <div className="flex flex-wrap items-center gap-2">
              {e2ee.prfAvailableOnVault ? (
                <button
                  type="button"
                  disabled={ui.prfUnlocking}
                  onClick={() => void handlePrfUnlock()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-3.5 py-2 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {ui.prfUnlocking ? "Unlocking…" : "Unlock with passkey"}
                </button>
              ) : null}
              <button
                type="button"
                disabled={ui.prfUnlocking}
                onClick={() => void handleStartPairing()}
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised"
              >
                Pair device
              </button>
              <button
                type="button"
                disabled={ui.prfUnlocking}
                onClick={() => {
                  setError(null);
                  setNotice(null);
                  e2ee.clearPairingError();
                  setUi({ kind: "recovery", codeInput: "", submitting: false });
                }}
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised"
              >
                Use Recovery Kit
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => {
                stopPairing();
                setError(null);
                setNotice(null);
                e2ee.clearPairingError();
                setUi({ kind: "choose", prfUnlocking: false });
              }}
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text hover:bg-wk-raised"
            >
              Cancel
            </button>
          )}
        </div>

        {ui.kind === "pair" ? (
          <div className="space-y-3 rounded-xl border border-wk-line bg-wk-bg p-4">
            {pairing.phase === "starting" ? (
              <p role="status" className="text-xs text-wk-muted">
                Starting pairing session…
              </p>
            ) : pairing.phase === "expired" ? (
              <div className="space-y-2 text-sm text-wk-muted">
                <p>This pairing code has expired.</p>
                <button
                  type="button"
                  onClick={() => void handleStartPairing()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised disabled:opacity-60"
                >
                  Generate new code
                </button>
              </div>
            ) : pairing.phase === "active" || pairing.phase === "unlocking" ? (
              <div className="flex flex-col items-center gap-3">
                <p className="text-center text-xs text-wk-muted">
                  On your unlocked device, open{" "}
                  <span className="font-medium text-wk-text">
                    Settings &gt; Pair another device
                  </span>{" "}
                  and scan this QR code or paste the pairing code below.
                </p>
                <QrCode
                  value={pairing.session.uri}
                  label="Device pairing QR code"
                  size={192}
                />
                <div className="rounded-xl border border-wk-line bg-wk-side px-4 py-2 text-center">
                  <p
                    id={`${pairingCodeInputId}-sas-label`}
                    className="text-[11px] font-medium uppercase tracking-wide text-wk-muted"
                  >
                    Confirmation code
                  </p>
                  <output
                    aria-labelledby={`${pairingCodeInputId}-sas-label`}
                    className="mt-0.5 block font-mono text-2xl font-semibold tracking-widest tabular-nums text-wk-text"
                  >
                    {pairing.session.sas}
                  </output>
                </div>
                <p className="text-xs text-wk-muted">
                  Expires in{" "}
                  <span className="font-medium tabular-nums text-wk-text">
                    {formatRemainingTime(remainingMs)}
                  </span>
                  . Confirm the code matches before approving on your other
                  device.
                </p>
                <div className="flex w-full flex-wrap gap-2">
                  <label htmlFor={pairingCodeInputId} className="sr-only">
                    Pairing code
                  </label>
                  <input
                    id={pairingCodeInputId}
                    type="text"
                    readOnly
                    aria-label="Pairing code"
                    value={pairing.session.uri}
                    className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-side px-3 py-2 font-mono text-xs text-wk-text"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(
                          pairing.session.uri,
                        );
                        setUi((prev) =>
                          prev.kind === "pair"
                            ? { kind: "pair", copied: true }
                            : prev,
                        );
                      } catch {
                        setUi((prev) =>
                          prev.kind === "pair"
                            ? { kind: "pair", copied: false }
                            : prev,
                        );
                      }
                    }}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised"
                  >
                    {ui.copied ? "Copied" : "Copy pairing code"}
                  </button>
                  <button
                    type="button"
                    disabled={pairing.phase === "unlocking"}
                    onClick={() => void handleCheckPairing()}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text disabled:opacity-50"
                  >
                    {pairing.phase === "unlocking" ? "Checking…" : "Check now"}
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-2 text-sm text-wk-muted">
                <button
                  type="button"
                  onClick={() => void handleStartPairing()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised disabled:opacity-60"
                >
                  Generate new code
                </button>
              </div>
            )}
          </div>
        ) : null}

        {ui.kind === "recovery" ? (
          <form
            onSubmit={(e) => void handleRecoverySubmit(e)}
            className="space-y-2.5"
          >
            <label
              htmlFor={inputId}
              className="block text-xs font-medium text-wk-muted"
            >
              Recovery Kit key or QR URI
            </label>
            <div className="flex flex-wrap gap-2">
              <input
                id={inputId}
                type="text"
                autoComplete="off"
                spellCheck={false}
                value={ui.codeInput}
                onChange={(e) =>
                  setUi({
                    kind: "recovery",
                    codeInput: e.target.value,
                    submitting: ui.submitting,
                  })
                }
                placeholder="XXXX-XXXX-… or wicket-recovery:v1:…"
                className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-bg px-3 py-2 font-mono text-xs text-wk-text placeholder:text-wk-muted"
              />
              <button
                type="submit"
                disabled={ui.submitting || !ui.codeInput.trim()}
                className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text disabled:opacity-50"
              >
                {ui.submitting ? "Unlocking…" : "Unlock"}
              </button>
            </div>
          </form>
        ) : null}

        {notice ? (
          <p
            role="status"
            className="rounded-xl border border-wk-line bg-wk-bg px-3 py-2 text-xs text-wk-muted"
          >
            {notice}
          </p>
        ) : null}

        {activeError ? (
          <p
            role="alert"
            className="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {activeError}
          </p>
        ) : null}
      </div>
    </section>
  );
}
