import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { RecoveryKitView } from "../components/RecoveryKitView";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import {
  type GetProfileResponse,
  GetProfileResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import {
  formatConnectError,
  formatTimestamp,
  isStepUpRequiredError,
} from "../lib/errors";
import {
  getThemePreference,
  setThemePreference,
  type ThemePreference,
} from "../lib/theme";
import {
  decodeWebAuthnOptions,
  encodeWebAuthnCredential,
  signInWithPasskey,
} from "../lib/webauthn";
import {
  type EncryptionSubPanel,
  useEncryptionPanel,
} from "./useEncryptionPanel";

export type { EncryptionSubPanel };

const THEME_OPTIONS: ReadonlyArray<{ value: ThemePreference; label: string }> =
  [
    { value: "system", label: "System" },
    { value: "light", label: "Light" },
    { value: "dark", label: "Dark" },
  ];

export type StepUpSection = "passkeys" | "session" | "serverKey" | "encryption";

export interface StepUpRequest {
  section: StepUpSection;
  onConfirmed: () => void;
  // Element to focus when the prompt closes; null focuses the section heading.
  returnFocus: (confirmed: boolean) => HTMLElement | null;
}

export type StepUpState =
  | { phase: "idle" }
  | { phase: "prompting"; request: StepUpRequest; error: unknown | null }
  | { phase: "verifying"; request: StepUpRequest };

export type ServerKeyRotationFocusState =
  { phase: "idle" } | { phase: "confirming" } | { phase: "restore_focus" };

class LocalKeyClearError extends Error {
  constructor(cause: unknown) {
    super(
      "Signed out of your server session, but could not clear local encryption keys from this browser. Clear site data for this site before leaving a shared device.",
      { cause },
    );
    this.name = "LocalKeyClearError";
  }
}

function formatRemainingTime(remainingMs: number): string {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${seconds.toString().padStart(2, "0")}`;
}

const secondaryButtonClass =
  "inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-semibold text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60";

export function SettingsPage() {
  const { auth, client, webauthn } = useWicketClients();
  const e2ee = useE2EE();
  const queryClient = useQueryClient();

  const profileQuery = useQuery({
    queryKey: queryKeys.profile,
    queryFn: () => client.getProfile({}),
  });

  const passkeysQuery = useQuery({
    queryKey: queryKeys.passkeys,
    queryFn: () => client.listPasskeys({}),
  });

  const [draftName, setDraftName] = useState<string | null>(null);
  const [profileNotice, setProfileNotice] = useState<string | null>(null);
  const [profileError, setProfileError] = useState<string | null>(null);

  const [newPasskeyName, setNewPasskeyName] = useState("");
  const [passkeyNotice, setPasskeyNotice] = useState<string | null>(null);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const [serverKeyFocus, setServerKeyFocus] =
    useState<ServerKeyRotationFocusState>({ phase: "idle" });
  const [serverKeyNotice, setServerKeyNotice] = useState<string | null>(null);
  const [serverKeyError, setServerKeyError] = useState<string | null>(null);

  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState<StepUpState>({ phase: "idle" });
  const stepUpSeqRef = useRef(0);

  useEffect(
    () => () => {
      stepUpSeqRef.current += 1;
    },
    [],
  );

  const addPasskeyButtonRef = useRef<HTMLButtonElement>(null);
  const enablePrfButtonRef = useRef<HTMLButtonElement>(null);
  const rotateServerKeyButtonRef = useRef<HTMLButtonElement>(null);
  const confirmRotateServerKeyButtonRef = useRef<HTMLButtonElement>(null);
  const signOutEverywhereButtonRef = useRef<HTMLButtonElement>(null);
  const confirmStepUpButtonRef = useRef<HTMLButtonElement>(null);
  const passkeysHeadingRef = useRef<HTMLHeadingElement>(null);
  const encryptionHeadingRef = useRef<HTMLHeadingElement>(null);
  const serverKeyHeadingRef = useRef<HTMLHeadingElement>(null);
  const sessionHeadingRef = useRef<HTMLHeadingElement>(null);

  const {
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
  } = useEncryptionPanel({
    e2ee,
    onRequirePrfStepUp: (retry) => {
      startStepUp({
        section: "encryption",
        onConfirmed: retry,
        returnFocus: () => enablePrfButtonRef.current,
      });
    },
    onVaultLocked: () => {
      setStepUp((prev) => {
        if (prev.phase !== "idle" && prev.request.section === "encryption") {
          stepUpSeqRef.current += 1;
          return { phase: "idle" };
        }
        return prev;
      });
    },
  });

  const activeStepUpRequest =
    stepUp.phase === "prompting" ? stepUp.request : null;

  useEffect(() => {
    if (activeStepUpRequest) {
      confirmStepUpButtonRef.current?.focus();
    }
  }, [activeStepUpRequest]);

  const [themePreference, setThemePreferenceState] = useState<ThemePreference>(
    () => getThemePreference(),
  );

  const handleThemeChange = (next: ThemePreference) => {
    setThemePreference(next);
    setThemePreferenceState(next);
  };

  const displayName = draftName ?? profileQuery.data?.displayName ?? "";

  const updateNameMutation = useMutation({
    mutationFn: (name: string) =>
      client.updateDisplayName({ displayName: name }),
    onSuccess: async (resp) => {
      queryClient.setQueryData<GetProfileResponse>(
        queryKeys.profile,
        (previous) =>
          previous
            ? { ...previous, displayName: resp.displayName }
            : create(GetProfileResponseSchema, {
                displayName: resp.displayName,
              }),
      );
      setDraftName(null);
      setProfileError(null);
      setProfileNotice("Display name updated.");
      await queryClient.invalidateQueries({ queryKey: queryKeys.profile });
    },
    onError: (err) => {
      setProfileNotice(null);
      setProfileError(
        formatConnectError(err, "Could not update display name."),
      );
    },
  });

  const addPasskeyMutation = useMutation({
    mutationFn: async (name: string) => {
      const beginResp = await client.beginAddPasskey({});
      const optionsJSON =
        decodeWebAuthnOptions<PublicKeyCredentialCreationOptionsJSON>(
          beginResp.creationOptionsJson,
        );
      const credential = await webauthn.startRegistration(optionsJSON);
      return client.finishAddPasskey({
        challengeId: beginResp.challengeId,
        name,
        credentialJson: encodeWebAuthnCredential(credential),
      });
    },
    onSuccess: async () => {
      setNewPasskeyName("");
      setPasskeyError(null);
      setPasskeyNotice("Passkey added.");
      await queryClient.invalidateQueries({ queryKey: queryKeys.passkeys });
    },
    onError: (err) => {
      setPasskeyNotice(null);
      if (isStepUpRequiredError(err)) {
        // WebKit allows one WebAuthn call per user gesture, so the user
        // must select Add passkey again after the step-up.
        startStepUp({
          section: "passkeys",
          onConfirmed: () =>
            setPasskeyNotice("Confirmed. Select Add passkey again."),
          returnFocus: () => addPasskeyButtonRef.current,
        });
        return;
      }
      setPasskeyError(formatConnectError(err, "Could not add passkey."));
    },
  });

  const deletePasskeyMutation = useMutation({
    mutationFn: (id: string) => client.deletePasskey({ id }),
    onSuccess: async () => {
      setConfirmDeleteId(null);
      setPasskeyError(null);
      setPasskeyNotice("Passkey deleted.");
      await queryClient.invalidateQueries({ queryKey: queryKeys.passkeys });
    },
    onError: (err, id) => {
      setConfirmDeleteId(null);
      setPasskeyNotice(null);
      if (isStepUpRequiredError(err)) {
        startStepUp({
          section: "passkeys",
          onConfirmed: () => deletePasskeyMutation.mutate(id),
          returnFocus: (confirmed) =>
            confirmed
              ? null
              : document.querySelector<HTMLElement>(
                  `[data-delete-passkey="${id}"]`,
                ),
        });
        return;
      }
      setPasskeyError(formatConnectError(err, "Could not delete passkey."));
    },
  });

  const rotateServerKeyMutation = useMutation({
    mutationFn: () => client.rotateServerKey({}),
    onSuccess: async (resp) => {
      setServerKeyFocus({ phase: "restore_focus" });
      setServerKeyError(null);
      const peerCount = resp.notifiedPeerCount;
      const peerLabel = peerCount === 1 ? "peer" : "peers";
      const keyLabel = resp.keyId ? ` New key ID: ${resp.keyId}.` : "";
      setServerKeyNotice(
        `Server key rotated.${keyLabel} Notifying ${peerCount} ${peerLabel}.`,
      );
      if (resp.keyId) {
        await e2ee.manager
          .handleLocalServerKeyRotated(resp.keyId)
          .catch(() => {});
        queryClient.setQueryData<GetProfileResponse>(
          queryKeys.profile,
          (previous) =>
            previous
              ? { ...previous, keyId: resp.keyId }
              : create(GetProfileResponseSchema, { keyId: resp.keyId }),
        );
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.profile }),
        queryClient.invalidateQueries({ queryKey: queryKeys.invites }),
      ]);
    },
    onError: (err) => {
      setServerKeyNotice(null);
      if (isStepUpRequiredError(err)) {
        setServerKeyFocus({ phase: "idle" });
        startStepUp({
          section: "serverKey",
          onConfirmed: () => rotateServerKeyMutation.mutate(),
          returnFocus: (confirmed) =>
            confirmed ? null : rotateServerKeyButtonRef.current,
        });
        return;
      }
      setServerKeyFocus({ phase: "restore_focus" });
      setServerKeyError(
        formatConnectError(err, "Could not rotate server key."),
      );
    },
  });

  const isRotatingServerKey = rotateServerKeyMutation.isPending;
  const stepUpSection = stepUp.phase !== "idle" ? stepUp.request.section : null;

  useEffect(() => {
    if (serverKeyFocus.phase === "confirming") {
      confirmRotateServerKeyButtonRef.current?.focus();
      return;
    }
    if (
      serverKeyFocus.phase === "restore_focus" &&
      !isRotatingServerKey &&
      stepUpSection !== "serverKey"
    ) {
      rotateServerKeyButtonRef.current?.focus();
      setServerKeyFocus({ phase: "idle" });
    }
  }, [serverKeyFocus, isRotatingServerKey, stepUpSection]);

  const signOutEverywhereMutation = useMutation({
    mutationFn: () => client.signOutEverywhere({}),
    onSuccess: () => {
      setSessionError(null);
      setSessionNotice("Signed out on all other devices.");
    },
    onError: (err) => {
      setSessionNotice(null);
      if (isStepUpRequiredError(err)) {
        startStepUp({
          section: "session",
          onConfirmed: () => signOutEverywhereMutation.mutate(),
          returnFocus: () => signOutEverywhereButtonRef.current,
        });
        return;
      }
      setSessionError(
        formatConnectError(err, "Could not sign out everywhere."),
      );
    },
  });

  const restoreStepUpFocus = (request: StepUpRequest, confirmed: boolean) => {
    const heading =
      request.section === "passkeys"
        ? passkeysHeadingRef
        : request.section === "encryption"
          ? encryptionHeadingRef
          : request.section === "serverKey"
            ? serverKeyHeadingRef
            : sessionHeadingRef;
    const target = request.returnFocus(confirmed);
    (target && !target.matches(":disabled")
      ? target
      : heading.current
    )?.focus();
  };

  const stepUpMutation = useMutation({
    mutationFn: async (_vars: { request: StepUpRequest; seq: number }) =>
      signInWithPasskey(auth, webauthn),
    meta: { skipAuthRedirect: true },
    onSuccess: (_data, { request, seq }) => {
      if (
        seq !== stepUpSeqRef.current ||
        (request.section === "encryption" &&
          e2ee.manager.getVaultState().phase !== "unlocked")
      ) {
        return;
      }
      stepUpSeqRef.current += 1;
      request.onConfirmed();
      restoreStepUpFocus(request, true);
      setStepUp({ phase: "idle" });
      stepUpMutation.reset();
    },
    onError: (err, { request, seq }) => {
      if (
        seq !== stepUpSeqRef.current ||
        (request.section === "encryption" &&
          e2ee.manager.getVaultState().phase !== "unlocked")
      ) {
        return;
      }
      setStepUp({ phase: "prompting", request, error: err });
    },
  });

  const startStepUp = (request: StepUpRequest) => {
    if (stepUp.phase !== "idle") {
      restoreStepUpFocus(stepUp.request, false);
    }
    stepUpSeqRef.current += 1;
    stepUpMutation.reset();
    setStepUp({ phase: "prompting", request, error: null });
  };

  const closeStepUp = (confirmed: boolean) => {
    if (stepUp.phase === "idle") {
      return;
    }
    stepUpSeqRef.current += 1;
    restoreStepUpFocus(stepUp.request, confirmed);
    setStepUp({ phase: "idle" });
    stepUpMutation.reset();
  };

  const stepUpPrompt = (section: StepUpSection) => {
    if (stepUp.phase === "idle" || stepUp.request.section !== section) {
      return null;
    }
    const isVerifying = stepUp.phase === "verifying";
    const stepUpError = stepUp.phase === "prompting" ? stepUp.error : null;
    return (
      <div
        role="alert"
        className="mt-3 rounded-xl border border-wk-line bg-wk-side px-3.5 py-3 text-sm text-wk-text"
      >
        <p>This action needs a recent passkey sign-in.</p>
        {stepUpError ? (
          <p className="mt-1 text-red-700 dark:text-red-400">
            {formatConnectError(
              stepUpError,
              "Sign in failed. Please try again.",
            )}
          </p>
        ) : null}
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            ref={confirmStepUpButtonRef}
            onClick={() => {
              if (stepUp.phase !== "prompting") {
                return;
              }
              const req = stepUp.request;
              const seq = stepUpSeqRef.current;
              setStepUp({ phase: "verifying", request: req });
              stepUpMutation.mutate({ request: req, seq });
            }}
            disabled={isVerifying}
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {isVerifying ? "Waiting for passkey…" : "Confirm with your passkey"}
          </button>
          <button
            type="button"
            onClick={() => closeStepUp(false)}
            disabled={isVerifying}
            className={secondaryButtonClass}
          >
            Cancel
          </button>
        </div>
      </div>
    );
  };

  const logoutMutation = useMutation({
    mutationFn: async () => {
      let signOutErr: unknown = null;
      try {
        await e2ee.signOut();
      } catch (err) {
        signOutErr = err;
      } finally {
        await auth.logout({});
      }
      if (signOutErr) {
        throw new LocalKeyClearError(signOutErr);
      }
    },
    onMutate: () => {
      setSessionNotice(null);
      setSessionError(null);
    },
    onSuccess: () => {
      queryClient.setQueryData(
        queryKeys.authStatus,
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: false,
        }),
      );
      queryClient.removeQueries({
        predicate: (query) => query.queryKey[0] !== queryKeys.authStatus[0],
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
    },
    onError: (err) => {
      setSessionNotice(null);
      if (err instanceof LocalKeyClearError) {
        setSessionError(err.message);
        return;
      }
      setSessionError(formatConnectError(err, "Could not sign out."));
    },
  });

  const handleSaveName = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = displayName.trim();
    if (!trimmed) {
      setProfileNotice(null);
      setProfileError("Display name cannot be empty.");
      return;
    }
    setProfileNotice(null);
    setProfileError(null);
    updateNameMutation.mutate(trimmed);
  };

  const handleAddPasskey = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPasskeyNotice(null);
    setPasskeyError(null);
    addPasskeyMutation.mutate(newPasskeyName.trim());
  };

  const passkeys = passkeysQuery.data?.passkeys ?? [];
  const isLastPasskey = passkeys.length <= 1;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-wk-text">
          Settings
        </h1>
        <p className="mt-1 text-sm text-wk-muted">
          Manage your profile, appearance, registered passkeys, and active
          session.
        </p>
      </div>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <h2 className="text-base font-semibold text-wk-text">Profile</h2>

        {profileQuery.isLoading ? (
          <p className="mt-3 text-sm text-wk-muted">Loading profile…</p>
        ) : profileQuery.isError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {formatConnectError(profileQuery.error, "Could not load profile.")}
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            <form
              onSubmit={handleSaveName}
              className="flex flex-col gap-3 sm:flex-row sm:items-end"
            >
              <div className="flex-1">
                <label
                  htmlFor="profile-display-name"
                  className="mb-1.5 block text-sm font-medium text-wk-text"
                >
                  Display name
                </label>
                <input
                  id="profile-display-name"
                  name="displayName"
                  type="text"
                  autoComplete="name"
                  value={displayName}
                  onChange={(e) => setDraftName(e.target.value)}
                  disabled={updateNameMutation.isPending}
                  className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2 text-sm text-wk-text focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={updateNameMutation.isPending}
                className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
              >
                {updateNameMutation.isPending ? "Saving…" : "Save"}
              </button>
            </form>

            {profileNotice ? (
              <p
                role="status"
                className="text-sm font-medium text-wk-accent-text"
              >
                {profileNotice}
              </p>
            ) : null}

            {profileError ? (
              <div
                role="alert"
                className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
              >
                {profileError}
              </div>
            ) : null}

            {profileQuery.data ? (
              <dl className="grid gap-3 border-t border-wk-line pt-4 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-xs font-medium uppercase tracking-wide text-wk-muted">
                    Server URL
                  </dt>
                  <dd
                    translate="no"
                    className="mt-0.5 break-all font-mono text-xs text-wk-text"
                  >
                    {profileQuery.data.publicUrl || "-"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium uppercase tracking-wide text-wk-muted">
                    Identity key fingerprint
                  </dt>
                  <dd
                    translate="no"
                    className="mt-0.5 break-all font-mono text-xs text-wk-text"
                  >
                    {profileQuery.data.keyId || "-"}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium uppercase tracking-wide text-wk-muted">
                    Server version
                  </dt>
                  <dd
                    translate="no"
                    className="mt-0.5 break-all font-mono text-xs text-wk-text"
                  >
                    {profileQuery.data.serverVersion || "-"}
                  </dd>
                </div>
              </dl>
            ) : null}
          </div>
        )}
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <div className="flex flex-col gap-1">
          <h2 className="text-base font-semibold text-wk-text">Appearance</h2>
          <p className="text-sm text-wk-muted">
            Choose whether Wicket follows your system theme or uses light or
            dark mode.
          </p>
        </div>

        <fieldset
          aria-label="Theme"
          className="mt-4 inline-grid w-full grid-cols-3 gap-1 rounded-xl border border-wk-line bg-wk-side p-1 sm:w-auto"
        >
          {THEME_OPTIONS.map((option) => {
            const isSelected = themePreference === option.value;
            return (
              <button
                key={option.value}
                type="button"
                aria-pressed={isSelected}
                onClick={() => handleThemeChange(option.value)}
                className={`min-h-11 rounded-lg px-4 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side ${
                  isSelected
                    ? "bg-wk-own text-wk-own-text"
                    : "text-wk-muted hover:bg-wk-raised hover:text-wk-text"
                }`}
              >
                {option.label}
              </button>
            );
          })}
        </fieldset>
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <div className="flex flex-col gap-1">
          <h2
            ref={passkeysHeadingRef}
            tabIndex={-1}
            className="text-base font-semibold text-wk-text"
          >
            Passkeys
          </h2>
          <p className="text-sm text-wk-muted">
            Register passkeys on multiple devices so you never lose access.
          </p>
        </div>

        <form
          onSubmit={handleAddPasskey}
          className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label
              htmlFor="new-passkey-label"
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              New passkey label{" "}
              <span className="font-normal text-wk-muted">(optional)</span>
            </label>
            <input
              id="new-passkey-label"
              name="passkeyName"
              type="text"
              autoComplete="off"
              value={newPasskeyName}
              onChange={(e) => setNewPasskeyName(e.target.value)}
              disabled={addPasskeyMutation.isPending}
              placeholder="e.g. Work laptop"
              className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
          </div>
          <button
            ref={addPasskeyButtonRef}
            type="submit"
            disabled={addPasskeyMutation.isPending}
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {addPasskeyMutation.isPending
              ? "Waiting for passkey…"
              : "Add passkey"}
          </button>
        </form>

        {passkeyNotice ? (
          <p
            role="status"
            className="mt-3 text-sm font-medium text-wk-accent-text"
          >
            {passkeyNotice}
          </p>
        ) : null}

        {passkeyError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {passkeyError}
          </div>
        ) : null}

        {stepUpPrompt("passkeys")}

        {passkeysQuery.isLoading ? (
          <p className="mt-4 text-sm text-wk-muted">Loading passkeys…</p>
        ) : passkeysQuery.isError ? (
          <div
            role="alert"
            className="mt-4 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {formatConnectError(
              passkeysQuery.error,
              "Could not load passkeys.",
            )}
          </div>
        ) : (
          <div className="mt-4 space-y-2.5">
            {isLastPasskey && passkeys.length === 1 ? (
              <p className="text-xs text-wk-muted">
                At least one passkey must remain registered.
              </p>
            ) : null}
            <ul className="divide-y divide-wk-line rounded-xl border border-wk-line">
              {passkeys.map((pk) => {
                const isConfirming = confirmDeleteId === pk.id;
                const isDeletingThis =
                  deletePasskeyMutation.isPending &&
                  deletePasskeyMutation.variables === pk.id;
                return (
                  <li
                    key={pk.id}
                    className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-wk-text">
                        {pk.name || "Passkey"}
                      </p>
                      <p className="text-xs tabular-nums text-wk-muted">
                        Added {formatTimestamp(pk.createdAtUnixMs)} - Last used{" "}
                        {formatTimestamp(pk.lastUsedAtUnixMs)}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {isConfirming ? (
                        <>
                          <button
                            type="button"
                            onClick={() => deletePasskeyMutation.mutate(pk.id)}
                            disabled={isDeletingThis}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-red-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:focus-visible:ring-red-400"
                          >
                            {isDeletingThis ? "Deleting…" : "Confirm delete"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            disabled={isDeletingThis}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          data-delete-passkey={pk.id}
                          onClick={() => {
                            setPasskeyError(null);
                            setPasskeyNotice(null);
                            setConfirmDeleteId(pk.id);
                          }}
                          disabled={
                            isLastPasskey || deletePasskeyMutation.isPending
                          }
                          title={
                            isLastPasskey
                              ? "Cannot delete your last remaining passkey"
                              : `Delete ${pk.name || "Passkey"}`
                          }
                          className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:cursor-not-allowed disabled:opacity-45 dark:text-red-400 dark:hover:bg-red-950/40 dark:focus-visible:ring-red-400"
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              ref={encryptionHeadingRef}
              tabIndex={-1}
              className="text-base font-semibold text-wk-text"
            >
              Encryption &amp; recovery
            </h2>
            <p className="text-sm text-wk-muted">
              Status:{" "}
              <span className="font-medium text-wk-text">
                {e2ee.status === "unlocked" ? "Unlocked" : "Locked"}
              </span>{" "}
              · Decrypt errors:{" "}
              <span className="tabular-nums">{e2ee.decryptErrorCount}</span>
            </p>
          </div>
          {e2ee.vaultState.phase === "unlocked" ? (
            <div className="flex shrink-0 flex-wrap gap-2">
              <button
                type="button"
                onClick={openPairingPanel}
                className={secondaryButtonClass}
              >
                Pair another device
              </button>
              <button
                type="button"
                onClick={() => void handleViewRecoveryKit()}
                className={secondaryButtonClass}
              >
                View Recovery Kit
              </button>
              <button
                ref={enablePrfButtonRef}
                type="button"
                disabled={prfBusy}
                onClick={() => void handleEnablePrf()}
                className={secondaryButtonClass}
              >
                {prfBusy ? "Enabling…" : "Enable passkey fast-unlock"}
              </button>
              {encryptionPanel.kind === "reset_freshness" ? (
                <>
                  <button
                    type="button"
                    disabled={encryptionPanel.busy}
                    onClick={() => void handleResetFreshness()}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl bg-red-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:focus-visible:ring-red-400"
                  >
                    {encryptionPanel.busy
                      ? "Resetting…"
                      : "Confirm reset sync state"}
                  </button>
                  <button
                    type="button"
                    disabled={encryptionPanel.busy}
                    onClick={closeEncryptionPanel}
                    className={secondaryButtonClass}
                  >
                    Cancel
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  onClick={openResetFreshnessPanel}
                  className={secondaryButtonClass}
                >
                  Reset local sync state
                </button>
              )}
            </div>
          ) : null}
        </div>

        {encryptionPanel.kind === "reset_freshness" ? (
          <p className="mt-3 text-sm text-wk-muted">
            Only reset local sync state after restoring your server from an
            older backup. This clears local rollback protection marks on this
            browser.
          </p>
        ) : null}

        {e2eeNotice ? (
          <p
            role="status"
            className="mt-3 text-sm font-medium text-wk-accent-text"
          >
            {e2eeNotice}
          </p>
        ) : null}
        {e2eeError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {e2eeError}
          </div>
        ) : null}
        {stepUpPrompt("encryption")}

        {e2ee.vaultState.phase === "unlocked" && pairingApproval ? (
          <div className="mt-4 space-y-3 rounded-xl border border-wk-line bg-wk-side p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-wk-text">
                Pair another device
              </h3>
              <button
                type="button"
                disabled={pairingApproval.phase === "approving"}
                onClick={closeEncryptionPanel}
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text hover:bg-wk-raised disabled:opacity-50"
              >
                Close
              </button>
            </div>

            {pairingApproval.phase === "preview_active" ||
            pairingApproval.phase === "approving" ||
            pairingApproval.phase === "preview_expired" ? (
              <div className="space-y-3">
                <div className="rounded-xl border border-wk-line bg-wk-bg px-4 py-3 text-center">
                  <p
                    id="pairing-sas-label"
                    className="text-[11px] font-medium uppercase tracking-wide text-wk-muted"
                  >
                    Confirmation code
                  </p>
                  <output
                    aria-labelledby="pairing-sas-label"
                    className="mt-1 block font-mono text-2xl font-semibold tracking-widest tabular-nums text-wk-text"
                  >
                    {pairingApproval.preview.sas}
                  </output>
                </div>
                {pairingApproval.phase === "preview_expired" ? (
                  <p
                    role="alert"
                    className="text-xs text-red-700 dark:text-red-400"
                  >
                    This pairing code has expired. Generate a new code on the
                    device you want to unlock.
                  </p>
                ) : (
                  <p className="text-xs text-wk-muted">
                    Check that this code matches the new device before
                    approving. Expires in{" "}
                    <span className="font-medium tabular-nums text-wk-text">
                      {formatRemainingTime(pairingRemainingMs)}
                    </span>
                    .
                  </p>
                )}
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={
                      pairingApproval.phase === "approving" ||
                      pairingApproval.phase === "preview_expired"
                    }
                    onClick={() => void handleApprovePairing()}
                    className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 disabled:opacity-50"
                  >
                    {pairingApproval.phase === "approving"
                      ? "Sending…"
                      : "Approve & send"}
                  </button>
                  <button
                    type="button"
                    disabled={pairingApproval.phase === "approving"}
                    onClick={backToPairingInput}
                    className={secondaryButtonClass}
                  >
                    Back
                  </button>
                </div>
              </div>
            ) : (
              <form
                onSubmit={(e) => void handleVerifyPairingCode(e)}
                className="space-y-3"
              >
                <p className="text-xs text-wk-muted">
                  Open Wicket on your new device, choose{" "}
                  <span className="font-medium text-wk-text">Pair device</span>,
                  then scan its QR code or paste its one-time pairing code
                  below.
                </p>
                {pairingApproval.phase === "camera_scanning" ? (
                  <div className="space-y-2">
                    <video
                      ref={pairingVideoRef}
                      playsInline
                      muted
                      className="max-h-48 w-full rounded-xl border border-wk-line bg-black object-cover"
                    />
                    <button
                      type="button"
                      onClick={stopPairingScan}
                      className={secondaryButtonClass}
                    >
                      Stop camera
                    </button>
                  </div>
                ) : null}
                <div className="flex w-full flex-wrap gap-2">
                  <label htmlFor="pairing-code-input" className="sr-only">
                    Pairing code from new device
                  </label>
                  <input
                    id="pairing-code-input"
                    type="text"
                    autoComplete="off"
                    spellCheck={false}
                    value={pairingApproval.input}
                    disabled={pairingApproval.phase === "verifying_code"}
                    onChange={(e) => updatePairingInput(e.target.value)}
                    placeholder="wicket-pair-v2:…"
                    className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-bg px-3 py-2 font-mono text-xs text-wk-text placeholder:text-wk-muted"
                  />
                  {canScanPairingQr &&
                  pairingApproval.phase === "input_idle" ? (
                    <button
                      type="button"
                      onClick={() => void handleStartPairingScan()}
                      className={secondaryButtonClass}
                    >
                      Scan QR
                    </button>
                  ) : null}
                  <button
                    type="submit"
                    disabled={
                      pairingApproval.phase === "verifying_code" ||
                      !pairingApproval.input.trim()
                    }
                    className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-xs font-semibold text-wk-own-text disabled:opacity-50"
                  >
                    {pairingApproval.phase === "verifying_code"
                      ? "Checking…"
                      : "Verify code"}
                  </button>
                </div>
              </form>
            )}
          </div>
        ) : null}

        {e2ee.vaultState.phase === "unlocked" &&
        encryptionPanel.kind === "recovery_kit" ? (
          <div className="mt-4 rounded-xl border border-wk-line bg-wk-side p-4">
            <RecoveryKitView
              recoveryText={encryptionPanel.kit.recoveryText}
              recoveryUri={encryptionPanel.kit.recoveryUri}
              onClose={closeEncryptionPanel}
            />
          </div>
        ) : null}
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              ref={serverKeyHeadingRef}
              tabIndex={-1}
              className="text-base font-semibold text-wk-text"
            >
              Server key
            </h2>
            <p className="text-sm text-wk-muted">
              Generates a new server signing key and automatically notifies your
              contacts and group peers.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            {serverKeyFocus.phase === "confirming" ? (
              <>
                <button
                  ref={confirmRotateServerKeyButtonRef}
                  type="button"
                  onClick={() => {
                    setServerKeyNotice(null);
                    setServerKeyError(null);
                    rotateServerKeyMutation.mutate();
                  }}
                  disabled={rotateServerKeyMutation.isPending}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
                >
                  {rotateServerKeyMutation.isPending
                    ? "Rotating…"
                    : "Confirm rotation"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setServerKeyFocus({ phase: "restore_focus" });
                  }}
                  disabled={rotateServerKeyMutation.isPending}
                  className={secondaryButtonClass}
                >
                  Cancel
                </button>
              </>
            ) : (
              <button
                ref={rotateServerKeyButtonRef}
                type="button"
                onClick={() => {
                  setServerKeyNotice(null);
                  setServerKeyError(null);
                  if (
                    stepUp.phase !== "idle" &&
                    stepUp.request.section === "serverKey"
                  ) {
                    stepUpSeqRef.current += 1;
                    setStepUp({ phase: "idle" });
                    stepUpMutation.reset();
                  }
                  setServerKeyFocus({ phase: "confirming" });
                }}
                disabled={rotateServerKeyMutation.isPending}
                className={secondaryButtonClass}
              >
                Rotate server key
              </button>
            )}
          </div>
        </div>
        {serverKeyNotice ? (
          <p
            role="status"
            className="mt-3 text-sm font-medium text-wk-accent-text"
          >
            {serverKeyNotice}
          </p>
        ) : null}
        {serverKeyError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {serverKeyError}
          </div>
        ) : null}
        {stepUpPrompt("serverKey")}
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2
              ref={sessionHeadingRef}
              tabIndex={-1}
              className="text-base font-semibold text-wk-text"
            >
              Session
            </h2>
            <p className="text-sm text-wk-muted">
              Sign out on this browser, or sign out on all other devices. You
              can sign back in with your passkey.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <button
              ref={signOutEverywhereButtonRef}
              type="button"
              onClick={() => {
                setSessionNotice(null);
                setSessionError(null);
                signOutEverywhereMutation.mutate();
              }}
              disabled={signOutEverywhereMutation.isPending}
              className={secondaryButtonClass}
            >
              {signOutEverywhereMutation.isPending
                ? "Signing out…"
                : "Sign out everywhere"}
            </button>
            <button
              type="button"
              onClick={() => logoutMutation.mutate()}
              disabled={logoutMutation.isPending}
              className={secondaryButtonClass}
            >
              {logoutMutation.isPending ? "Signing out…" : "Sign out"}
            </button>
          </div>
        </div>
        {sessionNotice ? (
          <p
            role="status"
            className="mt-3 text-sm font-medium text-wk-accent-text"
          >
            {sessionNotice}
          </p>
        ) : null}
        {sessionError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {sessionError}
          </div>
        ) : null}
        {stepUpPrompt("session")}
      </section>
    </div>
  );
}
