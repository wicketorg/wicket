import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useRef, useState } from "react";
import { Link } from "react-router";
import { WicketMark } from "../components/WicketMark";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError } from "../lib/errors";
import {
  decodeWebAuthnOptions,
  encodeWebAuthnCredential,
} from "../lib/webauthn";

interface SetupPageProps {
  mode: "setup" | "recovery";
}

interface SetupFieldErrors {
  token?: string;
  displayName?: string;
}

export function SetupPage({ mode }: SetupPageProps) {
  const { auth, webauthn } = useWicketClients();
  const queryClient = useQueryClient();

  const [token, setToken] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [passkeyName, setPasskeyName] = useState("");
  const [fieldErrors, setFieldErrors] = useState<SetupFieldErrors>({});

  const tokenInputRef = useRef<HTMLInputElement>(null);
  const displayNameInputRef = useRef<HTMLInputElement>(null);

  const isRecovery = mode === "recovery";

  const setupMutation = useMutation({
    mutationFn: async (input: {
      token: string;
      displayName: string;
      passkeyName: string;
    }) => {
      const beginResp = await auth.beginSetup({
        token: input.token,
        displayName: input.displayName,
      });
      const optionsJSON =
        decodeWebAuthnOptions<PublicKeyCredentialCreationOptionsJSON>(
          beginResp.creationOptionsJson,
        );
      const credential = await webauthn.startRegistration(optionsJSON);
      return auth.finishSetup({
        challengeId: beginResp.challengeId,
        passkeyName: input.passkeyName,
        credentialJson: encodeWebAuthnCredential(credential),
      });
    },
    onSuccess: () => {
      queryClient.setQueryData(
        queryKeys.authStatus,
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: true,
        }),
      );
      void queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedToken = token.trim();
    const trimmedDisplayName = displayName.trim();
    const nextErrors: SetupFieldErrors = {};

    if (!trimmedToken) {
      nextErrors.token = isRecovery
        ? "Enter your recovery token."
        : "Enter your bootstrap setup token.";
    }
    if (!isRecovery && !trimmedDisplayName) {
      nextErrors.displayName = "Enter a display name.";
    }

    if (nextErrors.token || nextErrors.displayName) {
      setupMutation.reset();
      setFieldErrors(nextErrors);
      if (nextErrors.token) {
        tokenInputRef.current?.focus();
      } else if (nextErrors.displayName) {
        displayNameInputRef.current?.focus();
      }
      return;
    }

    setFieldErrors({});
    setupMutation.mutate({
      token: trimmedToken,
      displayName: isRecovery ? "" : trimmedDisplayName,
      passkeyName: passkeyName.trim(),
    });
  };

  const errorMessage = setupMutation.error
    ? formatConnectError(
        setupMutation.error,
        isRecovery
          ? "Could not complete account recovery. Check your token and try again."
          : "Could not complete setup. Check your token and try again.",
      )
    : null;

  return (
    <div className="flex min-h-dvh items-center justify-center bg-wk-side px-4 pt-[calc(2rem+env(safe-area-inset-top))] pb-[calc(2rem+env(safe-area-inset-bottom))]">
      <main className="w-full max-w-md rounded-2xl border border-wk-line bg-wk-bg p-6 shadow-sm sm:p-8">
        <div className="mb-6">
          <div className="mb-4 flex items-center gap-2.5">
            <WicketMark size={36} className="text-wk-text" />
            <span
              translate="no"
              className="font-mono text-2xl font-semibold tracking-[-0.04em] text-wk-text"
            >
              wicket
            </span>
          </div>
          <h1 className="text-balance text-xl font-semibold tracking-tight text-wk-text">
            {isRecovery ? "Recover Wicket access" : "Set up Wicket"}
          </h1>
          <p className="mt-1 text-sm text-wk-muted">
            {isRecovery
              ? "Register a new passkey using a one-time recovery token."
              : "Initialize your server and register your first passkey."}
          </p>
        </div>

        {isRecovery ? (
          <p className="mb-5 rounded-xl bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900 dark:bg-amber-950/50 dark:text-amber-200">
            Your display name and contacts stay intact. Existing passkeys and
            sessions will be removed once your new passkey is registered. To
            read your encrypted messages, you will need your Recovery Kit or
            another unlocked device.
          </p>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="setup-token"
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              {isRecovery ? "Recovery token" : "Bootstrap token"}
            </label>
            <input
              ref={tokenInputRef}
              id="setup-token"
              name="token"
              type="text"
              autoComplete="off"
              spellCheck={false}
              aria-invalid={fieldErrors.token ? true : undefined}
              aria-describedby={
                fieldErrors.token ? "setup-token-error" : undefined
              }
              value={token}
              onChange={(e) => {
                setToken(e.target.value);
                if (fieldErrors.token) {
                  setFieldErrors((prev) => ({ ...prev, token: undefined }));
                }
              }}
              disabled={setupMutation.isPending}
              placeholder={
                isRecovery
                  ? "Paste token from wicket recover"
                  : "Paste token from server startup log"
              }
              className={`min-h-11 w-full rounded-xl border bg-wk-side px-3.5 py-2.5 font-mono text-sm text-wk-text placeholder:font-sans placeholder:text-wk-muted focus:outline-none focus-visible:ring-2 disabled:opacity-60 ${
                fieldErrors.token
                  ? "border-red-500 focus:border-red-600 focus-visible:ring-red-600/30 dark:border-red-500 dark:focus:border-red-400 dark:focus-visible:ring-red-400/30"
                  : "border-wk-line focus:border-wk-accent focus-visible:ring-wk-accent/30"
              }`}
            />
            {fieldErrors.token ? (
              <p
                id="setup-token-error"
                className="mt-1.5 text-sm text-red-700 dark:text-red-400"
              >
                {fieldErrors.token}
              </p>
            ) : null}
          </div>

          {!isRecovery ? (
            <div>
              <label
                htmlFor="setup-display-name"
                className="mb-1.5 block text-sm font-medium text-wk-text"
              >
                Display name
              </label>
              <input
                ref={displayNameInputRef}
                id="setup-display-name"
                name="displayName"
                type="text"
                autoComplete="name"
                aria-invalid={fieldErrors.displayName ? true : undefined}
                aria-describedby={
                  fieldErrors.displayName
                    ? "setup-display-name-error"
                    : undefined
                }
                value={displayName}
                onChange={(e) => {
                  setDisplayName(e.target.value);
                  if (fieldErrors.displayName) {
                    setFieldErrors((prev) => ({
                      ...prev,
                      displayName: undefined,
                    }));
                  }
                }}
                disabled={setupMutation.isPending}
                placeholder="e.g. Alice"
                className={`min-h-11 w-full rounded-xl border bg-wk-side px-3.5 py-2.5 text-sm text-wk-text placeholder:text-wk-muted focus:outline-none focus-visible:ring-2 disabled:opacity-60 ${
                  fieldErrors.displayName
                    ? "border-red-500 focus:border-red-600 focus-visible:ring-red-600/30 dark:border-red-500 dark:focus:border-red-400 dark:focus-visible:ring-red-400/30"
                    : "border-wk-line focus:border-wk-accent focus-visible:ring-wk-accent/30"
                }`}
              />
              {fieldErrors.displayName ? (
                <p
                  id="setup-display-name-error"
                  className="mt-1.5 text-sm text-red-700 dark:text-red-400"
                >
                  {fieldErrors.displayName}
                </p>
              ) : null}
            </div>
          ) : null}

          <div>
            <label
              htmlFor="setup-passkey-name"
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              Passkey label{" "}
              <span className="font-normal text-wk-muted">(optional)</span>
            </label>
            <input
              id="setup-passkey-name"
              name="passkeyName"
              type="text"
              autoComplete="off"
              value={passkeyName}
              onChange={(e) => setPasskeyName(e.target.value)}
              disabled={setupMutation.isPending}
              placeholder="e.g. Phone or Laptop"
              className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2.5 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
          </div>

          {errorMessage ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {errorMessage}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={setupMutation.isPending}
            className="inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-wk-own px-4 py-2.5 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {setupMutation.isPending
              ? "Waiting for passkey…"
              : isRecovery
                ? "Register new passkey"
                : "Create passkey & finish setup"}
          </button>
        </form>

        {isRecovery ? (
          <div className="mt-5 text-center">
            <Link
              to="/login"
              className="inline-flex min-h-11 items-center justify-center rounded-xl px-3 text-sm font-medium text-wk-accent-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
            >
              Back to sign in
            </Link>
          </div>
        ) : null}
      </main>
    </div>
  );
}
