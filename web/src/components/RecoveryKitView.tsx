import { useId, useState } from "react";
import { QrCode } from "./QrCode";

export interface RecoveryKitViewProps {
  recoveryText: string;
  recoveryUri: string;
  requireConfirmation?: boolean;
  onContinue?: () => void;
  onClose?: () => void;
}

export function RecoveryKitView({
  recoveryText,
  recoveryUri,
  requireConfirmation = false,
  onContinue,
  onClose,
}: RecoveryKitViewProps) {
  const confirmId = useId();
  const [confirmed, setConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(recoveryText);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  const handlePrint = () => {
    if (typeof window !== "undefined" && typeof window.print === "function") {
      window.print();
    }
  };

  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <h2 className="text-lg font-semibold tracking-tight text-wk-text">
          Save your Recovery Kit
        </h2>
        <p className="text-sm text-wk-muted">
          Store this key offline on paper or in a password manager. Your server
          never receives it, and you need it to restore encrypted history if you
          lose all signed-in devices.
        </p>
      </div>

      <div className="flex flex-col items-center gap-4 rounded-2xl border border-wk-line bg-wk-side p-5 print:border-black print:bg-white">
        <QrCode value={recoveryUri} label="Recovery Kit QR code" size={192} />
        <div className="w-full rounded-xl border border-wk-line bg-wk-bg px-4 py-3 text-center">
          <p className="mb-1 text-xs font-medium text-wk-muted">
            Recovery Kit key
          </p>
          <p
            translate="no"
            data-testid="recovery-kit-text"
            className="break-all font-mono text-sm font-medium tracking-wide text-wk-text select-all"
          >
            {recoveryText}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 print:hidden">
        <button
          type="button"
          onClick={handlePrint}
          className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
        >
          Print Recovery Kit
        </button>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
        >
          {copied ? "Copied" : "Copy key"}
        </button>
        {onClose ? (
          <button
            type="button"
            onClick={onClose}
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
          >
            Close
          </button>
        ) : null}
      </div>

      {requireConfirmation ? (
        <div className="space-y-3 border-t border-wk-line pt-4 print:hidden">
          <label
            htmlFor={confirmId}
            className="flex min-h-11 cursor-pointer items-center gap-3 text-sm text-wk-text"
          >
            <input
              id={confirmId}
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="h-4 w-4 shrink-0 accent-[var(--wk-accent)]"
            />
            <span>I have saved my Recovery Kit</span>
          </label>
          <button
            type="button"
            disabled={!confirmed}
            onClick={onContinue}
            className="inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-wk-own px-4 py-2.5 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:cursor-not-allowed disabled:opacity-50"
          >
            Continue to Wicket
          </button>
        </div>
      ) : null}
    </div>
  );
}
