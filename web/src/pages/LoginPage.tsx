import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router";
import { WicketMark } from "../components/WicketMark";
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
    <div className="flex min-h-dvh items-center justify-center bg-wk-side px-4 pt-[calc(2rem+env(safe-area-inset-top))] pb-[calc(2rem+env(safe-area-inset-bottom))]">
      <main className="w-full max-w-sm rounded-2xl border border-wk-line bg-wk-bg p-6 shadow-sm sm:p-8">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-4 flex items-center justify-center gap-2.5">
            <WicketMark size={36} className="text-wk-text" />
            <span
              translate="no"
              className="font-mono text-2xl font-semibold tracking-[-0.04em] text-wk-text"
            >
              wicket
            </span>
          </div>
          <h1 className="text-balance text-xl font-semibold tracking-tight text-wk-text">
            Sign in to Wicket
          </h1>
          <p className="mt-1 text-sm text-wk-muted">
            Use your registered passkey to unlock your server.
          </p>
        </div>

        {errorMessage ? (
          <div
            role="alert"
            className="mb-4 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {errorMessage}
          </div>
        ) : null}

        <button
          type="button"
          onClick={() => loginMutation.mutate()}
          disabled={loginMutation.isPending}
          className="inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-wk-own px-4 py-2.5 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
        >
          {loginMutation.isPending
            ? "Waiting for passkey…"
            : "Sign in with passkey"}
        </button>

        {recoveryAvailable ? (
          <div className="mt-5 border-t border-wk-line pt-4 text-center">
            <Link
              to="/recover"
              className="inline-flex min-h-11 items-center justify-center rounded-xl px-3 text-sm font-medium text-wk-accent-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
            >
              Recover with token
            </Link>
          </div>
        ) : null}
      </main>
    </div>
  );
}
