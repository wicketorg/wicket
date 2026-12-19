import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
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

export function SetupPage({ mode }: SetupPageProps) {
  const { auth, webauthn } = useWicketClients();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const [token, setToken] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [passkeyName, setPasskeyName] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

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
    if (!trimmedToken) {
      setValidationError(
        isRecovery
          ? "Enter your recovery token."
          : "Enter your bootstrap setup token.",
      );
      return;
    }
    if (!isRecovery && !trimmedDisplayName) {
      setValidationError("Enter a display name.");
      return;
    }
    setValidationError(null);
    setupMutation.mutate({
      token: trimmedToken,
      displayName: isRecovery ? "" : trimmedDisplayName,
      passkeyName: passkeyName.trim(),
    });
  };

  const errorMessage =
    validationError ??
    (setupMutation.error
      ? formatConnectError(
          setupMutation.error,
          isRecovery
            ? "Could not complete account recovery. Check your token and try again."
            : "Could not complete setup. Check your token and try again.",
        )
      : null);

  return (
    <div className="safe-pt safe-pb flex min-h-dvh items-center justify-center bg-slate-50 px-4 py-8 dark:bg-slate-950">
      <main className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-6 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-teal-700 text-base font-bold text-white">
            W
          </span>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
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
              id="setup-token"
              name="token"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={token}
              onChange={(e) => setToken(e.target.value)}
              disabled={setupMutation.isPending}
              placeholder={
                isRecovery
                  ? "Paste token from wicket recover"
                  : "Paste token from server startup log"
              }
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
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
                id="setup-display-name"
                name="displayName"
                type="text"
                autoComplete="name"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                disabled={setupMutation.isPending}
                placeholder="e.g. Alice"
                className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
              />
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
              value={passkeyName}
              onChange={(e) => setPasskeyName(e.target.value)}
              disabled={setupMutation.isPending}
              placeholder="e.g. Phone or Laptop"
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus:ring-2 focus:ring-teal-600/20 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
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
            className="w-full rounded-lg bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus:outline-none focus:ring-2 focus:ring-teal-600 focus:ring-offset-2 disabled:opacity-60 dark:focus:ring-offset-slate-900"
          >
            {setupMutation.isPending
              ? "Waiting for passkey..."
              : isRecovery
                ? "Register new passkey"
                : "Create passkey & finish setup"}
          </button>
        </form>

        {isRecovery ? (
          <div className="mt-5 text-center">
            <Link
              to="/login"
              className="text-sm font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400 dark:hover:text-teal-300"
            >
              Back to sign in
            </Link>
          </div>
        ) : null}
      </main>
    </div>
  );
}
