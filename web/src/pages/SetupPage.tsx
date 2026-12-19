import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useRef, useState } from "react";
import { Link, useNavigate } from "react-router";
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
  const navigate = useNavigate();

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
    onSuccess: async () => {
      queryClient.setQueryData(
        queryKeys.authStatus,
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: true,
        }),
      );
      await queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
      navigate("/chats", { replace: true });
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
    <div className="safe-pt safe-pb flex min-h-dvh items-center justify-center bg-slate-50 px-4 py-8 dark:bg-slate-950">
      <main className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-6 flex items-center gap-3">
          <span
            aria-hidden="true"
            className="flex h-10 w-10 items-center justify-center rounded-xl bg-teal-700 text-base font-bold text-white"
          >
            W
          </span>
          <div>
            <h1 className="text-balance text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              {isRecovery ? "Recover Wicket access" : "Set up Wicket"}
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {isRecovery
                ? "Register a new passkey using a one-time recovery token."
                : "Initialize your server and register your first passkey."}
            </p>
          </div>
        </div>

        {isRecovery ? (
          <p className="mb-5 rounded-lg bg-amber-50 px-3.5 py-2.5 text-sm text-amber-900 dark:bg-amber-950/50 dark:text-amber-200">
            Your display name and contacts stay intact. Existing passkeys and
            sessions will be removed once your new passkey is registered.
          </p>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="setup-token"
              className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300"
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
              className={`w-full rounded-lg border bg-white px-3.5 py-2.5 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 disabled:opacity-60 dark:bg-slate-950 dark:text-slate-100 ${
                fieldErrors.token
                  ? "border-red-500 focus:border-red-600 focus-visible:ring-red-600/30 dark:border-red-500 dark:focus:border-red-400 dark:focus-visible:ring-red-400/30"
                  : "border-slate-300 focus:border-teal-600 focus-visible:ring-teal-600/30 dark:border-slate-700 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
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
                className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300"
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
                className={`w-full rounded-lg border bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 disabled:opacity-60 dark:bg-slate-950 dark:text-slate-100 ${
                  fieldErrors.displayName
                    ? "border-red-500 focus:border-red-600 focus-visible:ring-red-600/30 dark:border-red-500 dark:focus:border-red-400 dark:focus-visible:ring-red-400/30"
                    : "border-slate-300 focus:border-teal-600 focus-visible:ring-teal-600/30 dark:border-slate-700 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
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
              className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300"
            >
              Passkey label{" "}
              <span className="font-normal text-slate-500">(optional)</span>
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
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-600/30 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
            />
          </div>

          {errorMessage ? (
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {errorMessage}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={setupMutation.isPending}
            className="w-full rounded-lg bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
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
              className="rounded text-sm font-medium text-teal-700 hover:text-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:text-teal-400 dark:hover:text-teal-300 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
            >
              Back to sign in
            </Link>
          </div>
        ) : null}
      </main>
    </div>
  );
}
