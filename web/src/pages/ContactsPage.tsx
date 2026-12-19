import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router";
import type { CreateInviteResponse } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import {
  extractInviteHost,
  formatConnectError,
  formatTimestamp,
} from "../lib/errors";

export function ContactsPage() {
  const { client } = useWicketClients();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const invitesQuery = useQuery({
    queryKey: queryKeys.invites,
    queryFn: () => client.listInvites({}),
  });

  const [inviteInput, setInviteInput] = useState("");
  const [connectingHost, setConnectingHost] = useState<string | null>(null);
  const [redeemError, setRedeemError] = useState<string | null>(null);

  const [inviteLabel, setInviteLabel] = useState("");
  const [createdInvite, setCreatedInvite] =
    useState<CreateInviteResponse | null>(null);
  const [inviteActionStatus, setInviteActionStatus] = useState<string | null>(
    null,
  );
  const [inviteError, setInviteError] = useState<string | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);

  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [contactError, setContactError] = useState<string | null>(null);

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
      navigate(`/chat/${resp.conversationId}`);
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
      setInviteActionStatus(null);
      setCreatedInvite(resp);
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
      if (createdInvite?.invite?.id === revokedId) {
        setCreatedInvite(null);
        setInviteActionStatus(null);
      }
      await queryClient.invalidateQueries({ queryKey: queryKeys.invites });
    },
    onError: (err) => {
      setConfirmRevokeId(null);
      setInviteError(formatConnectError(err, "Could not revoke invite."));
    },
  });

  const removeContactMutation = useMutation({
    mutationFn: (id: string) => client.removeContact({ id }),
    onSuccess: async () => {
      setConfirmRemoveId(null);
      setContactError(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
        queryClient.invalidateQueries({ queryKey: queryKeys.conversations }),
      ]);
    },
    onError: (err) => {
      setConfirmRemoveId(null);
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
    setInviteActionStatus(null);
    createInviteMutation.mutate(inviteLabel.trim());
  };

  const handleCopy = async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setInviteActionStatus(`${what} copied to clipboard.`);
    } catch {
      setInviteActionStatus(
        `Could not copy automatically. Select and copy the ${what.toLowerCase()} manually.`,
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
      setInviteActionStatus("Invite shared.");
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        return;
      }
      setInviteActionStatus(
        "Could not open share sheet. Copy the link instead.",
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
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Contacts
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Link with another Wicket server using a single-use invite link or raw
          code.
        </p>
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Add contact
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Paste a full HTTPS invite link or raw code from someone else.
        </p>

        <form onSubmit={handleRedeem} className="mt-4 space-y-3" noValidate>
          <div>
            <label
              htmlFor="add-contact-invite"
              className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300"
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
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-600/30 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
            />
          </div>

          {redeemMutation.isPending ? (
            <p
              role="status"
              className="text-sm font-medium text-teal-700 dark:text-teal-400"
            >
              {connectingLabel}
            </p>
          ) : null}

          {redeemError ? (
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {redeemError}
            </div>
          ) : null}

          <button
            type="submit"
            disabled={redeemMutation.isPending}
            className="rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
          >
            {redeemMutation.isPending ? connectingLabel : "Add contact"}
          </button>
        </form>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Invite someone
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Create a single-use invite valid for 24 hours and send it out of band.
        </p>

        <form
          onSubmit={handleCreateInvite}
          className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end"
        >
          <div className="flex-1">
            <label
              htmlFor="invite-label"
              className="mb-1.5 block text-sm font-medium text-slate-700 dark:text-slate-300"
            >
              Label{" "}
              <span className="font-normal text-slate-500">(optional)</span>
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
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-600/30 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
            />
          </div>
          <button
            type="submit"
            disabled={createInviteMutation.isPending}
            className="rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
          >
            {createInviteMutation.isPending ? "Creating…" : "Create invite"}
          </button>
        </form>

        {inviteError ? (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {inviteError}
          </div>
        ) : null}

        {createdInvite ? (
          <div className="mt-4 space-y-3 rounded-xl border border-teal-200 bg-teal-50/60 p-4 dark:border-teal-900/70 dark:bg-teal-950/30">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-teal-950 dark:text-teal-100">
                  Invite ready to share
                </h3>
                <p className="text-xs text-teal-900/80 dark:text-teal-200/80">
                  Shown once. Copy or share this invite now.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setCreatedInvite(null);
                  setInviteActionStatus(null);
                }}
                className="rounded-md px-2 py-1 text-xs font-medium text-teal-900 hover:bg-teal-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:text-teal-200 dark:hover:bg-teal-900/50 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
              >
                Dismiss
              </button>
            </div>

            <div className="space-y-2">
              <div>
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Invite link
                </span>
                <code
                  translate="no"
                  className="mt-1 block break-all rounded-lg border border-slate-200 bg-white p-2.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                >
                  {createdInvite.inviteUrl}
                </code>
              </div>
              <div>
                <span className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  Raw code
                </span>
                <code
                  translate="no"
                  className="mt-1 block break-all rounded-lg border border-slate-200 bg-white p-2.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                >
                  {createdInvite.inviteCode}
                </code>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              {canShare ? (
                <button
                  type="button"
                  onClick={() => void handleShare(createdInvite)}
                  className="rounded-lg bg-teal-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
                >
                  Share invite
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => void handleCopy(createdInvite.inviteUrl, "Link")}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
              >
                Copy link
              </button>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(createdInvite.inviteCode, "Code")
                }
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
              >
                Copy code
              </button>
            </div>

            {inviteActionStatus ? (
              <p
                role="status"
                className="text-xs font-medium text-teal-800 dark:text-teal-300"
              >
                {inviteActionStatus}
              </p>
            ) : null}
          </div>
        ) : null}

        <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Pending invites
          </h3>
          {invitesQuery.isLoading ? (
            <p className="mt-2 text-sm text-slate-500">Loading invites…</p>
          ) : invitesQuery.isError ? (
            <div
              role="alert"
              className="mt-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {formatConnectError(
                invitesQuery.error,
                "Could not load pending invites.",
              )}
            </div>
          ) : invites.length === 0 ? (
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
              No pending invites.
            </p>
          ) : (
            <ul className="mt-2 divide-y divide-slate-200 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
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
                      <p className="truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                        {inv.label || "Untitled invite"}
                      </p>
                      <p className="text-xs tabular-nums text-slate-500 dark:text-slate-400">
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
                            className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-slate-900"
                          >
                            {isRevoking ? "Revoking…" : "Confirm revoke"}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(null)}
                            disabled={isRevoking}
                            className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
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
                          className="shrink-0 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:border-slate-700 dark:text-red-400 dark:hover:bg-red-950/40 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-slate-900"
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

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-800 dark:bg-slate-900">
        <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
          Linked contacts
        </h2>

        {contactError ? (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {contactError}
          </div>
        ) : null}

        {contactsQuery.isLoading ? (
          <p className="mt-3 text-sm text-slate-500">Loading contacts…</p>
        ) : contactsQuery.isError ? (
          <div
            role="alert"
            className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {formatConnectError(
              contactsQuery.error,
              "Could not load contacts.",
            )}
          </div>
        ) : contacts.length === 0 ? (
          <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
            No contacts yet. Create an invite or paste one above to link with a
            peer.
          </p>
        ) : (
          <ul className="mt-3 divide-y divide-slate-200 rounded-xl border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {contacts.map((contact) => {
              const isConfirming = confirmRemoveId === contact.id;
              const isRemoving =
                removeContactMutation.isPending &&
                removeContactMutation.variables === contact.id;
              return (
                <li
                  key={contact.id}
                  className="flex flex-col gap-3 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                      {contact.displayName}
                    </p>
                    <p
                      translate="no"
                      className="truncate font-mono text-xs text-slate-500 dark:text-slate-400"
                    >
                      {contact.baseUrl}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Link
                      to={`/chat/${contact.conversationId}`}
                      className="rounded-lg bg-teal-50 px-3 py-1.5 text-xs font-semibold text-teal-800 hover:bg-teal-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:bg-teal-950/60 dark:text-teal-300 dark:hover:bg-teal-900/60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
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
                          className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-slate-900"
                        >
                          {isRemoving ? "Removing…" : "Confirm remove"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmRemoveId(null)}
                          disabled={isRemoving}
                          className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
                        >
                          Cancel
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setContactError(null);
                          setConfirmRemoveId(contact.id);
                        }}
                        disabled={removeContactMutation.isPending}
                        className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:border-slate-700 dark:text-red-400 dark:hover:bg-red-950/40 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-slate-900"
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
