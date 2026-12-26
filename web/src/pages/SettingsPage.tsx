import { create } from "@bufbuild/protobuf";
import type { PublicKeyCredentialCreationOptionsJSON } from "@simplewebauthn/browser";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import {
  type GetProfileResponse,
  GetProfileResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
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

const THEME_OPTIONS: ReadonlyArray<{ value: ThemePreference; label: string }> =
  [
    { value: "system", label: "System" },
    { value: "light", label: "Light" },
    { value: "dark", label: "Dark" },
  ];

interface StepUpRequest {
  section: "passkeys" | "session";
  onConfirmed: () => void;
  // Element to focus when the prompt closes; null focuses the section heading.
  returnFocus: (confirmed: boolean) => HTMLElement | null;
}

const secondaryButtonClass =
  "inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-semibold text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60";

export function SettingsPage() {
  const { auth, client, webauthn } = useWicketClients();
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

  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState<StepUpRequest | null>(null);

  const addPasskeyButtonRef = useRef<HTMLButtonElement>(null);
  const signOutEverywhereButtonRef = useRef<HTMLButtonElement>(null);
  const confirmStepUpButtonRef = useRef<HTMLButtonElement>(null);
  const passkeysHeadingRef = useRef<HTMLHeadingElement>(null);
  const sessionHeadingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (stepUp) {
      confirmStepUpButtonRef.current?.focus();
    }
  }, [stepUp]);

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

  const stepUpMutation = useMutation({
    mutationFn: () => signInWithPasskey(auth, webauthn),
    meta: { skipAuthRedirect: true },
    onSuccess: () => {
      stepUp?.onConfirmed();
      closeStepUp(true);
    },
  });

  const startStepUp = (request: StepUpRequest) => {
    stepUpMutation.reset();
    setStepUp(request);
  };

  const closeStepUp = (confirmed: boolean) => {
    if (!stepUp) {
      return;
    }
    const heading =
      stepUp.section === "passkeys" ? passkeysHeadingRef : sessionHeadingRef;
    const target = stepUp.returnFocus(confirmed);
    (target && !target.matches(":disabled")
      ? target
      : heading.current
    )?.focus();
    setStepUp(null);
    stepUpMutation.reset();
  };

  const stepUpPrompt = (section: StepUpRequest["section"]) =>
    stepUp?.section === section ? (
      <div
        role="alert"
        className="mt-3 rounded-xl border border-wk-line bg-wk-side px-3.5 py-3 text-sm text-wk-text"
      >
        <p>This action needs a recent passkey sign-in.</p>
        {stepUpMutation.isError ? (
          <p className="mt-1 text-red-700 dark:text-red-400">
            {formatConnectError(
              stepUpMutation.error,
              "Sign in failed. Please try again.",
            )}
          </p>
        ) : null}
        <div className="mt-3 flex flex-wrap gap-2">
          <button
            type="button"
            ref={confirmStepUpButtonRef}
            onClick={() => stepUpMutation.mutate()}
            disabled={stepUpMutation.isPending}
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {stepUpMutation.isPending
              ? "Waiting for passkey…"
              : "Confirm with your passkey"}
          </button>
          <button
            type="button"
            onClick={() => closeStepUp(false)}
            disabled={stepUpMutation.isPending}
            className={secondaryButtonClass}
          >
            Cancel
          </button>
        </div>
      </div>
    ) : null;

  const logoutMutation = useMutation({
    mutationFn: () => auth.logout({}),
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
        {logoutMutation.isError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {formatConnectError(logoutMutation.error, "Could not sign out.")}
          </div>
        ) : null}
      </section>
    </div>
  );
}
