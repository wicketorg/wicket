import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError } from "../lib/errors";
import {
  decodeWebAuthnOptions,
  encodeWebAuthnCredential,
} from "../lib/webauthn";

interface LoginPageProps {
  recoveryAvailable: boolean;
}

export function LoginPage({ recoveryAvailable }: LoginPageProps) {
  const { auth, webauthn } = useWicketClients();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const loginMutation = useMutation({
    mutationFn: async () => {
      const beginResp = await auth.beginLogin({});
      const optionsJSON =
        decodeWebAuthnOptions<PublicKeyCredentialRequestOptionsJSON>(
          beginResp.requestOptionsJson,
        );
      const credential = await webauthn.startAuthentication(optionsJSON);
      return auth.finishLogin({
        challengeId: beginResp.challengeId,
        credentialJson: encodeWebAuthnCredential(credential),
      });
    },
    onSuccess: async () => {
      queryClient.setQueryData(
        queryKeys.authStatus,
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable,
          authenticated: true,
        }),
      );
      await queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
      navigate("/chats", { replace: true });
    },
  });

  const errorMessage = loginMutation.error
    ? formatConnectError(
        loginMutation.error,
        "Sign in failed. Please try again.",
      )
    : null;

  return (
    <div className="safe-pt safe-pb flex min-h-dvh items-center justify-center bg-slate-50 px-4 py-8 dark:bg-slate-950">
      <main className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-6 flex flex-col items-center text-center">
          <span
            aria-hidden="true"
            className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-teal-700 text-lg font-bold text-white"
          >
            W
          </span>
          <h1 className="text-balance text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Sign in to Wicket
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Use your registered passkey to unlock your server.
          </p>
        </div>

        {errorMessage ? (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {errorMessage}
          </div>
        ) : null}

        <button
          type="button"
          onClick={() => loginMutation.mutate()}
          disabled={loginMutation.isPending}
          className="w-full rounded-lg bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
        >
          {loginMutation.isPending
            ? "Waiting for passkey…"
            : "Sign in with passkey"}
        </button>

        {recoveryAvailable ? (
          <div className="mt-5 border-t border-slate-200 pt-4 text-center dark:border-slate-800">
            <Link
              to="/recover"
              className="rounded text-sm font-medium text-teal-700 hover:text-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:text-teal-400 dark:hover:text-teal-300 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
            >
              Recover with token
            </Link>
          </div>
        ) : null}
      </main>
    </div>
  );
}
