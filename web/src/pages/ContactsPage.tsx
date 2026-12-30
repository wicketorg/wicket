import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";
import { Avatar } from "../components/Avatar";
import { CheckIcon, CopyIcon } from "../components/Icons";
import type { CreateInviteResponse } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import { useDecryptedContactNames } from "../lib/e2ee/hooks";
import {
  extractInviteHost,
  formatConnectError,
  formatTimestamp,
} from "../lib/errors";

export type ContactRowAction =
  | { kind: "idle" }
  | { kind: "editing_nickname"; contactId: string; draft: string }
  | { kind: "confirming_remove"; contactId: string };

export type CreatedInviteState =
  | { kind: "none" }
  | {
      kind: "ready";
      invite: CreateInviteResponse;
      copiedTarget: "link" | "code" | null;
      actionStatus: string | null;
    };

export function ContactsPage() {
  const { client } = useWicketClients();
  const e2ee = useE2EE();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });
  const decryptedContactNames = useDecryptedContactNames(
    contactsQuery.data?.contacts ?? [],
  );

  const invitesQuery = useQuery({
    queryKey: queryKeys.invites,
    queryFn: () => client.listInvites({}),
  });

  const [inviteInput, setInviteInput] = useState("");
  const [connectingHost, setConnectingHost] = useState<string | null>(null);
  const [redeemError, setRedeemError] = useState<string | null>(null);

  const [inviteLabel, setInviteLabel] = useState("");
  const [createdInviteState, setCreatedInviteState] =
    useState<CreatedInviteState>({ kind: "none" });
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);

  const [rowAction, setRowAction] = useState<ContactRowAction>({
    kind: "idle",
  });
  const [contactError, setContactError] = useState<string | null>(null);

  // Auto-close inline nickname editing whenever E2EE locks.
  useEffect(() => {
    if (e2ee.status !== "unlocked") {
      setRowAction((prev) =>
        prev.kind === "editing_nickname" ? { kind: "idle" } : prev,
      );
    }
  }, [e2ee.status]);

  const updateNicknameMutation = useMutation({
    mutationFn: (vars: { contactId: string; nickname: string }) =>
      e2ee.manager.updateContactNickname(vars.contactId, vars.nickname),
    onSuccess: async (_data, vars) => {
      setRowAction((prev) =>
        prev.kind === "editing_nickname" && prev.contactId === vars.contactId
          ? { kind: "idle" }
          : prev,
      );
      setContactError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
        queryClient.invalidateQueries({ queryKey: queryKeys.conversations }),
      ]);
    },
    onError: (err) => {
      setContactError(
        formatConnectError(err, "Could not update encrypted nickname."),
      );
    },
  });

  const redeemMutation = useMutation({
    mutationFn: (rawInvite: string) =>
      client.redeemInvite({ invite: rawInvite }),
    onSuccess: async (resp) => {
      setInviteInput("");
      setConnectingHost(null);
      setRedeemError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
        queryClient.invalidateQueries({ queryKey: queryKeys.conversations }),
      ]);
      navigate(`/chat/${encodeURIComponent(resp.conversationId)}`);
    },
    onError: (err) => {
      setConnectingHost(null);
      setRedeemError(
        formatConnectError(
          err,
          "Could not add contact. Check the invite and try again.",
        ),
      );
    },
  });

  const createInviteMutation = useMutation({
    mutationFn: (label: string) => client.createInvite({ label }),
    onSuccess: async (resp) => {
      setInviteLabel("");
      setInviteError(null);
      setCreatedInviteState({
        kind: "ready",
        invite: resp,
        copiedTarget: null,
        actionStatus: null,
      });
      await queryClient.invalidateQueries({ queryKey: queryKeys.invites });
    },
    onError: (err) => {
      setInviteError(formatConnectError(err, "Could not create invite."));
    },
  });

  const revokeInviteMutation = useMutation({
    mutationFn: (id: string) => client.revokeInvite({ id }),
    onSuccess: async (_data, revokedId) => {
      setConfirmRevokeId(null);
      setInviteError(null);
      setCreatedInviteState((prev) =>
        prev.kind === "ready" && prev.invite.invite?.id === revokedId
          ? { kind: "none" }
          : prev,
      );
      await queryClient.invalidateQueries({ queryKey: queryKeys.invites });
    },
    onError: (err) => {
      setConfirmRevokeId(null);
      setInviteError(formatConnectError(err, "Could not revoke invite."));
    },
  });

  const removeContactMutation = useMutation({
    mutationFn: (id: string) => client.removeContact({ id }),
    onSuccess: async (_data, id) => {
      setRowAction((prev) =>
        prev.kind === "confirming_remove" && prev.contactId === id
          ? { kind: "idle" }
          : prev,
      );
      setContactError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
        queryClient.invalidateQueries({ queryKey: queryKeys.conversations }),
      ]);
    },
    onError: (err, id) => {
      setRowAction((prev) =>
        prev.kind === "confirming_remove" && prev.contactId === id
          ? { kind: "idle" }
          : prev,
      );
      setContactError(formatConnectError(err, "Could not remove contact."));
    },
  });

  const handleRedeem = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = inviteInput.trim();
    if (!trimmed) {
      setRedeemError("Paste an invite link or code first.");
      return;
    }
    setRedeemError(null);
    setConnectingHost(extractInviteHost(trimmed));
    redeemMutation.mutate(trimmed);
  };

  const handleCreateInvite = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setInviteError(null);
    setCreatedInviteState((prev) =>
      prev.kind === "ready" ? { ...prev, actionStatus: null } : prev,
    );
    createInviteMutation.mutate(inviteLabel.trim());
  };

  const handleCopy = async (
    inviteId: string | undefined,
    text: string,
    what: string,
    target: "link" | "code",
  ) => {
    try {
      await navigator.clipboard.writeText(text);
      setCreatedInviteState((prev) =>
        prev.kind === "ready" && prev.invite.invite?.id === inviteId
          ? {
              ...prev,
              copiedTarget: target,
              actionStatus: `${what} copied to clipboard.`,
            }
          : prev,
      );
    } catch {
      setCreatedInviteState((prev) =>
        prev.kind === "ready" && prev.invite.invite?.id === inviteId
          ? {
              ...prev,
              copiedTarget: null,
              actionStatus: `Could not copy automatically. Select and copy the ${what.toLowerCase()} manually.`,
            }
          : prev,
      );
    }
  };

  const canShare = typeof navigator.share === "function";

  const handleShare = async (invite: CreateInviteResponse) => {
    if (!canShare) {
      return;
    }
    try {
      await navigator.share({
        title: "Wicket invite",
        text: "Connect with me on Wicket",
        url: invite.inviteUrl,
      });
      setCreatedInviteState((prev) =>
        prev.kind === "ready" && prev.invite.invite?.id === invite.invite?.id
          ? { ...prev, actionStatus: "Invite shared." }
          : prev,
      );
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      setCreatedInviteState((prev) =>
        prev.kind === "ready" && prev.invite.invite?.id === invite.invite?.id
          ? {
              ...prev,
              actionStatus:
                "Could not open share sheet. Copy the link instead.",
            }
          : prev,
      );
    }
  };

  const contacts = contactsQuery.data?.contacts ?? [];
  const invites = invitesQuery.data?.invites ?? [];

  const connectingLabel = connectingHost
    ? `Connecting to ${connectingHost}…`
    : "Connecting…";

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-wk-text">
          Contacts
        </h1>
        <p className="mt-1 text-sm text-wk-muted">
          Link with another Wicket server using a single-use invite link or raw
          code.
        </p>
      </div>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <h2 className="text-base font-semibold text-wk-text">Add contact</h2>
        <p className="mt-1 text-sm text-wk-muted">
          Paste a full HTTPS invite link or raw code from someone else.
        </p>

        <form onSubmit={handleRedeem} className="mt-4 space-y-3" noValidate>
          <div>
            <label
              htmlFor="add-contact-invite"
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              Invite link or code
            </label>
            <input
              id="add-contact-invite"
              name="invite"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={inviteInput}
              onChange={(e) => setInviteInput(e.target.value)}
              disabled={redeemMutation.isPending}
              placeholder="https://alice.example.com/invite#… or alice.example.com#…"
              className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2.5 font-mono text-sm text-wk-text placeholder:font-sans placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
          </div>

          {redeemMutation.isPending ? (
            <p
              role="status"
              className="text-sm font-medium text-wk-accent-text"
            >
              {connectingLabel}
            </p>
          ) : null}

          {redeemError ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {redeemError}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={redeemMutation.isPending}
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {redeemMutation.isPending ? connectingLabel : "Add contact"}
          </button>
        </form>
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <h2 className="text-base font-semibold text-wk-text">Invite someone</h2>
        <p className="mt-1 text-sm text-wk-muted">
          Create a single-use invite valid for 24 hours and send it out of band.
        </p>

        <form
          onSubmit={handleCreateInvite}
          className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label
              htmlFor="invite-label"
              className="mb-1.5 block text-sm font-medium text-wk-text"
            >
              Label{" "}
              <span className="font-normal text-wk-muted">(optional)</span>
            </label>
            <input
              id="invite-label"
              name="inviteLabel"
              type="text"
              autoComplete="off"
              value={inviteLabel}
              onChange={(e) => setInviteLabel(e.target.value)}
              disabled={createInviteMutation.isPending}
              placeholder="e.g. Bob"
              className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-side px-3.5 py-2 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
          </div>
          <button
            type="submit"
            disabled={createInviteMutation.isPending}
            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
          >
            {createInviteMutation.isPending ? "Creating…" : "Create invite"}
          </button>
        </form>

        {inviteError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {inviteError}
          </div>
        ) : null}

        {createdInviteState.kind === "ready" ? (
          <div className="mt-4 space-y-3 rounded-xl border border-wk-line bg-wk-side p-4">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-wk-text">
                  Invite ready to share
                </h3>
                <p className="text-xs text-wk-muted">
                  Shown once. Copy or share this invite now.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setCreatedInviteState({ kind: "none" })}
                className="inline-flex min-h-11 items-center justify-center rounded-xl px-3 text-xs font-medium text-wk-accent-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
              >
                Dismiss
              </button>
            </div>

            <div className="space-y-2">
              <div>
                <span className="block text-xs font-medium text-wk-muted">
                  Invite link
                </span>
                <code
                  translate="no"
                  className="mt-1 block break-all rounded-xl border border-wk-line bg-wk-bg p-2.5 font-mono text-xs text-wk-text"
                >
                  {createdInviteState.invite.inviteUrl}
                </code>
              </div>
              <div>
                <span className="block text-xs font-medium text-wk-muted">
                  Raw code
                </span>
                <code
                  translate="no"
                  className="mt-1 block break-all rounded-xl border border-wk-line bg-wk-bg p-2.5 font-mono text-xs text-wk-text"
                >
                  {createdInviteState.invite.inviteCode}
                </code>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              {canShare ? (
                <button
                  type="button"
                  onClick={() => void handleShare(createdInviteState.invite)}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-3.5 py-2 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
                >
                  Share invite
                </button>
              ) : null}
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    createdInviteState.invite.invite?.id,
                    createdInviteState.invite.inviteUrl,
                    "Link",
                    "link",
                  )
                }
                className="inline-flex min-h-11 items-center justify-center gap-1.5 rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-semibold text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
              >
                {createdInviteState.copiedTarget === "link" ? (
                  <CheckIcon className="h-4 w-4 text-wk-ok" />
                ) : (
                  <CopyIcon className="h-4 w-4 text-wk-muted" />
                )}
                <span>Copy link</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    createdInviteState.invite.invite?.id,
                    createdInviteState.invite.inviteCode,
                    "Code",
                    "code",
                  )
                }
                className="inline-flex min-h-11 items-center justify-center gap-1.5 rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-semibold text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
              >
                {createdInviteState.copiedTarget === "code" ? (
                  <CheckIcon className="h-4 w-4 text-wk-ok" />
                ) : (
                  <CopyIcon className="h-4 w-4 text-wk-muted" />
                )}
                <span>Copy code</span>
              </button>
            </div>

            {createdInviteState.actionStatus ? (
              <p
                role="status"
                className="text-xs font-medium text-wk-accent-text"
              >
                {createdInviteState.actionStatus}
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="mt-5 border-t border-wk-line pt-4">
          <h3 className="text-sm font-semibold text-wk-text">
            Pending invites
          </h3>
          {invitesQuery.isLoading ? (
            <p className="mt-2 text-sm text-wk-muted">Loading invites…</p>
          ) : invitesQuery.isError ? (
            <div
              role="alert"
              className="mt-2 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {formatConnectError(
                invitesQuery.error,
                "Could not load pending invites.",
              )}
            </div>
          ) : invites.length === 0 ? (
            <p className="mt-2 text-sm text-wk-muted">No pending invites.</p>
          ) : (
            <ul className="mt-2 divide-y divide-wk-line rounded-xl border border-wk-line">
              {invites.map((inv) => {
                const isConfirming = confirmRevokeId === inv.id;
                const isRevoking =
                  revokeInviteMutation.isPending &&
                  revokeInviteMutation.variables === inv.id;
                return (
                  <li
                    key={inv.id}
                    className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <p className="truncate text-sm font-medium text-wk-text">
                        {inv.label || "Untitled invite"}
                      </p>
                      <p className="text-xs tabular-nums text-wk-muted">
                        Expires {formatTimestamp(inv.expiresAtUnixMs)}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {isConfirming ? (
                        <>
                          <button
                            type="button"
                            onClick={() => revokeInviteMutation.mutate(inv.id)}
                            disabled={isRevoking}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-red-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:focus-visible:ring-red-400"
                          >
                            {isRevoking ? "Revoking…" : "Confirm revoke"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(null)}
                            disabled={isRevoking}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setInviteError(null);
                            setConfirmRevokeId(inv.id);
                          }}
                          disabled={revokeInviteMutation.isPending}
                          className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:text-red-400 dark:hover:bg-red-950/40 dark:focus-visible:ring-red-400"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </section>

      <section className="rounded-2xl border border-wk-line bg-wk-bg p-5">
        <h2 className="text-base font-semibold text-wk-text">
          Linked contacts
        </h2>

        {contactError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {contactError}
          </div>
        ) : null}

        {contactsQuery.isLoading ? (
          <p className="mt-3 text-sm text-wk-muted">Loading contacts…</p>
        ) : contactsQuery.isError ? (
          <div
            role="alert"
            className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {formatConnectError(
              contactsQuery.error,
              "Could not load contacts.",
            )}
          </div>
        ) : contacts.length === 0 ? (
          <p className="mt-3 text-sm text-wk-muted">
            No contacts yet. Create an invite or paste one above to link with a
            peer.
          </p>
        ) : (
          <ul className="mt-3 divide-y divide-wk-line rounded-xl border border-wk-line">
            {contacts.map((contact) => {
              const displayLabel =
                decryptedContactNames.get(contact.id) || contact.displayName;
              const isEditingNickname =
                rowAction.kind === "editing_nickname" &&
                rowAction.contactId === contact.id;
              const isConfirming =
                rowAction.kind === "confirming_remove" &&
                rowAction.contactId === contact.id;
              const isRemoving =
                removeContactMutation.isPending &&
                removeContactMutation.variables === contact.id;
              return (
                <li
                  key={contact.id}
                  className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-3">
                    <Avatar name={displayLabel} size="md" />
                    <div className="min-w-0 flex-1">
                      {isEditingNickname ? (
                        <form
                          onSubmit={(e) => {
                            e.preventDefault();
                            if (e2ee.status !== "unlocked") {
                              return;
                            }
                            updateNicknameMutation.mutate({
                              contactId: contact.id,
                              nickname: rowAction.draft,
                            });
                          }}
                          className="flex flex-wrap items-center gap-2"
                        >
                          <input
                            type="text"
                            aria-label="Encrypted nickname"
                            value={rowAction.draft}
                            onChange={(e) =>
                              setRowAction({
                                kind: "editing_nickname",
                                contactId: contact.id,
                                draft: e.target.value,
                              })
                            }
                            disabled={updateNicknameMutation.isPending}
                            placeholder={contact.displayName}
                            className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-sm text-wk-text"
                          />
                          <button
                            type="submit"
                            disabled={
                              updateNicknameMutation.isPending ||
                              e2ee.status !== "unlocked"
                            }
                            className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-3 py-1.5 text-xs font-semibold text-wk-own-text disabled:opacity-60"
                          >
                            Save
                          </button>
                          <button
                            type="button"
                            onClick={() => setRowAction({ kind: "idle" })}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text"
                          >
                            Cancel
                          </button>
                        </form>
                      ) : (
                        <p className="truncate text-sm font-medium text-wk-text">
                          <bdi>{displayLabel}</bdi>
                        </p>
                      )}
                      <p
                        translate="no"
                        className="truncate font-mono text-xs text-wk-muted"
                      >
                        {contact.baseUrl}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {e2ee.status === "unlocked" && !isEditingNickname ? (
                      <button
                        type="button"
                        onClick={() => {
                          setContactError(null);
                          setRowAction({
                            kind: "editing_nickname",
                            contactId: contact.id,
                            draft:
                              decryptedContactNames.get(contact.id) ??
                              contact.displayName,
                          });
                        }}
                        className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised"
                      >
                        Rename
                      </button>
                    ) : null}
                    <Link
                      to={`/chat/${encodeURIComponent(contact.conversationId)}`}
                      className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-soft px-3.5 py-2 text-xs font-semibold text-wk-soft-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
                    >
                      Open chat
                    </Link>
                    {isConfirming ? (
                      <>
                        <button
                          type="button"
                          onClick={() =>
                            removeContactMutation.mutate(contact.id)
                          }
                          disabled={isRemoving}
                          className="inline-flex min-h-11 items-center justify-center rounded-xl bg-red-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:focus-visible:ring-red-400"
                        >
                          {isRemoving ? "Removing…" : "Confirm remove"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setRowAction({ kind: "idle" })}
                          disabled={isRemoving}
                          className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setContactError(null);
                          setRowAction({
                            kind: "confirming_remove",
                            contactId: contact.id,
                          });
                        }}
                        disabled={removeContactMutation.isPending}
                        className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3.5 py-2 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:text-red-400 dark:hover:bg-red-950/40 dark:focus-visible:ring-red-400"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
