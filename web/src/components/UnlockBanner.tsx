import {
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";
import { useE2EE } from "../lib/e2ee/context";
import type { PairingSessionInfo } from "../lib/e2ee/pairing";
import { LockIcon } from "./Icons";
import { QrCode } from "./QrCode";

function formatRemainingTime(remainingMs: number): string {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${seconds.toString().padStart(2, "0")}`;
}

type UnlockMode = "choose" | "pair" | "recovery";

export function UnlockBanner() {
  const e2ee = useE2EE();
  const [mode, setMode] = useState<UnlockMode>("choose");
  const [codeInput, setCodeInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pairingSession, setPairingSession] =
    useState<PairingSessionInfo | null>(null);
  const [pairingNowMs, setPairingNowMs] = useState(() => e2ee.manager.nowMs());
  const [pairingCopied, setPairingCopied] = useState(false);
  const inputId = useId();
  const pairingCodeInputId = useId();
  const startReqIdRef = useRef(0);
  const cancelPairingRef = useRef(e2ee.cancelPairingSession);
  cancelPairingRef.current = e2ee.cancelPairingSession;

  const stopPairing = useCallback(() => {
    startReqIdRef.current += 1;
    e2ee.cancelPairingSession();
    setPairingSession(null);
    setPairingCopied(false);
    setBusy(false);
  }, [e2ee]);

  useEffect(() => {
    return () => {
      startReqIdRef.current += 1;
      cancelPairingRef.current();
    };
  }, []);

  useEffect(() => {
    if (!pairingSession) {
      return;
    }
    const checkExpiry = () => {
      const now = e2ee.manager.nowMs();
      setPairingNowMs(now);
      if (now >= pairingSession.expiresAtMs) {
        cancelPairingRef.current();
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
  }, [pairingSession, e2ee.manager]);

  useEffect(() => {
    if (e2ee.status !== "locked") {
      startReqIdRef.current += 1;
      setPairingSession(null);
      setPairingCopied(false);
      setBusy(false);
      setMode("choose");
      setNotice(null);
      setError(null);
    }
  }, [e2ee.status]);

  if (e2ee.status === "checking") {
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
  }

  if (e2ee.status !== "locked") {
    return null;
  }

  const remainingMs = pairingSession
    ? pairingSession.expiresAtMs - pairingNowMs
    : 0;
  const pairingExpired = pairingSession !== null && remainingMs <= 0;

  const handleStartPairing = async () => {
    const reqId = ++startReqIdRef.current;
    setBusy(true);
    setError(null);
    setNotice(null);
    setPairingCopied(false);
    setMode("pair");
    try {
      const session = await e2ee.startPairingSession();
      if (reqId !== startReqIdRef.current) {
        cancelPairingRef.current();
        return;
      }
      setPairingSession(session);
      setPairingNowMs(e2ee.manager.nowMs());
    } catch (err) {
      if (reqId !== startReqIdRef.current) {
        return;
      }
      setPairingSession(null);
      setError(
        err instanceof Error ? err.message : "Could not start pairing session.",
      );
    } finally {
      if (reqId === startReqIdRef.current) {
        setBusy(false);
      }
    }
  };

  const handleCheckPairing = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const unlocked = await e2ee.claimPairingSession();
      if (unlocked) {
        setPairingSession(null);
      } else {
        setNotice("Waiting for approval from your other device.");
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "No pairing approval received yet.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handlePrfUnlock = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await e2ee.unlockWithPrf();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not unlock with passkey. Try QR pairing or your Recovery Kit.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleRecoverySubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await e2ee.unlockFromRecoveryInput(codeInput);
      setCodeInput("");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Invalid Recovery Kit key.",
      );
    } finally {
      setBusy(false);
    }
  };

  const activeError = error ?? e2ee.pairingError;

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
          {mode === "choose" ? (
            <div className="flex flex-wrap items-center gap-2">
              {e2ee.prfAvailableOnVault ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handlePrfUnlock()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-3.5 py-2 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 disabled:opacity-60"
                >
                  {busy ? "Unlocking…" : "Unlock with passkey"}
                </button>
              ) : null}
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleStartPairing()}
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised"
              >
                Pair device
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setNotice(null);
                  e2ee.clearPairingError();
                  setCodeInput("");
                  setMode("recovery");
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
                setCodeInput("");
                setMode("choose");
              }}
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text hover:bg-wk-raised"
            >
              Cancel
            </button>
          )}
        </div>

        {mode === "pair" ? (
          <div className="space-y-3 rounded-xl border border-wk-line bg-wk-bg p-4">
            {busy && !pairingSession ? (
              <p role="status" className="text-xs text-wk-muted">
                Starting pairing session…
              </p>
            ) : pairingSession && pairingExpired ? (
              <div className="space-y-2 text-sm text-wk-muted">
                <p>This pairing code has expired.</p>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleStartPairing()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised disabled:opacity-60"
                >
                  Generate new code
                </button>
              </div>
            ) : pairingSession ? (
              <div className="flex flex-col items-center gap-3">
                <p className="text-center text-xs text-wk-muted">
                  On your unlocked device, open{" "}
                  <span className="font-medium text-wk-text">
                    Settings &gt; Pair another device
                  </span>{" "}
                  and scan this QR code or paste the pairing code below.
                </p>
                <QrCode
                  value={pairingSession.uri}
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
                    {pairingSession.sas}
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
                    value={pairingSession.uri}
                    className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-side px-3 py-2 font-mono text-xs text-wk-text"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(pairingSession.uri);
                        setPairingCopied(true);
                      } catch {
                        setPairingCopied(false);
                      }
                    }}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised"
                  >
                    {pairingCopied ? "Copied" : "Copy pairing code"}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleCheckPairing()}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text disabled:opacity-50"
                  >
                    {busy ? "Checking…" : "Check now"}
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-2 text-sm text-wk-muted">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleStartPairing()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text hover:bg-wk-raised disabled:opacity-60"
                >
                  Generate new code
                </button>
              </div>
            )}
          </div>
        ) : null}

        {mode === "recovery" ? (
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
                value={codeInput}
                onChange={(e) => setCodeInput(e.target.value)}
                placeholder="XXXX-XXXX-… or wicket-recovery:v1:…"
                className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-bg px-3 py-2 font-mono text-xs text-wk-text placeholder:text-wk-muted"
              />
              <button
                type="submit"
                disabled={busy || !codeInput.trim()}
                className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text disabled:opacity-50"
              >
                {busy ? "Unlocking…" : "Unlock"}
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
