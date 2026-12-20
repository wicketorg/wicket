import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useId, useState } from "react";
import { useNavigate } from "react-router";
import type { Conversation } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatServerHost } from "../lib/errors";
import { getUtf8ByteLength } from "../lib/messages";
import { Avatar } from "./Avatar";
import { CloseIcon } from "./Icons";
import { MAX_GROUP_NAME_BYTES } from "./NewGroupDialog";

export interface GroupMembersPanelProps {
  conversation: Conversation;
  open: boolean;
  onClose: () => void;
}

export function GroupMembersPanel({
  conversation,
  open,
  onClose,
}: GroupMembersPanelProps) {
  if (!open) {
    return null;
  }
  return (
    <GroupMembersPanelContent conversation={conversation} onClose={onClose} />
  );
}

function GroupMembersPanelContent({
  conversation,
  onClose,
}: {
  conversation: Conversation;
  onClose: () => void;
}) {
  const { client } = useWicketClients();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const headingId = useId();
  const renameInputId = useId();
  const inviteSelectId = useId();
  const successorSelectId = useId();

  const [renameDraft, setRenameDraft] = useState(conversation.name);
  const [inviteContactId, setInviteContactId] = useState("");
  const [confirmRemovePeerId, setConfirmRemovePeerId] = useState<string | null>(
    null,
  );
  const [confirmStepDown, setConfirmStepDown] = useState(false);
  const [confirmLeave, setConfirmLeave] = useState(false);
  const [successorPeerId, setSuccessorPeerId] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  useEffect(() => {
    setRenameDraft(conversation.name);
  }, [conversation.name]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.key === "Escape" &&
        !document.querySelector('[role="dialog"][aria-modal="true"]')
      ) {
        onClose();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [onClose]);

  const membersQuery = useQuery({
    queryKey: queryKeys.groupMembers(conversation.id),
    queryFn: () => client.listGroupMembers({ conversationId: conversation.id }),
  });

  const isLeft = conversation.leftAtUnixMs > 0n;
  const isAdmin = !isLeft && conversation.ownRole === "admin";

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
    enabled: isAdmin,
  });

  const dmRequestsQuery = useQuery({
    queryKey: queryKeys.dmRequests,
    queryFn: () => client.listDMRequests({}),
    enabled: !isLeft,
  });

  const refreshGroupState = () => {
    void queryClient.invalidateQueries({
      queryKey: queryKeys.groupMembers(conversation.id),
    });
    void queryClient.invalidateQueries({ queryKey: queryKeys.conversations });
    void queryClient.invalidateQueries({
      queryKey: queryKeys.messages(conversation.id),
    });
  };

  const renameMutation = useMutation({
    mutationFn: (name: string) =>
      client.renameGroup({ conversationId: conversation.id, name }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Group renamed.");
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not rename group."));
    },
  });

  const inviteMutation = useMutation({
    mutationFn: (contactId: string) =>
      client.inviteToGroup({ conversationId: conversation.id, contactId }),
    onSuccess: () => {
      setActionError(null);
      setInviteContactId("");
      setStatusNotice("Invite sent.");
      void queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites });
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not send invite."));
    },
  });

  const promoteMutation = useMutation({
    mutationFn: (peerId: string) =>
      client.promoteGroupMember({ conversationId: conversation.id, peerId }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Member promoted to admin.");
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not promote member."));
    },
  });

  const removeMutation = useMutation({
    mutationFn: (peerId: string) =>
      client.removeGroupMember({ conversationId: conversation.id, peerId }),
    onSuccess: () => {
      setActionError(null);
      setConfirmRemovePeerId(null);
      setStatusNotice("Member removed.");
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not remove member."));
    },
  });

  const stepDownMutation = useMutation({
    mutationFn: () =>
      client.stepDownGroupAdmin({ conversationId: conversation.id }),
    onSuccess: () => {
      setActionError(null);
      setConfirmStepDown(false);
      setStatusNotice("You stepped down from admin.");
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not step down."));
    },
  });

  const leaveMutation = useMutation({
    mutationFn: (nextAdminPeerId: string) =>
      client.leaveGroup({
        conversationId: conversation.id,
        successorPeerId: nextAdminPeerId,
      }),
    onSuccess: () => {
      setActionError(null);
      setConfirmLeave(false);
      refreshGroupState();
      onClose();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not leave group."));
    },
  });

  const sendDMMutation = useMutation({
    mutationFn: (peerId: string) =>
      client.sendDMRequest({
        peerId,
        sharedGroupId: conversation.id,
      }),
    onSuccess: (resp) => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests });
      void queryClient.invalidateQueries({ queryKey: queryKeys.contacts });
      void queryClient.invalidateQueries({ queryKey: queryKeys.conversations });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupMembersRoot,
      });
      if (resp.conversationId) {
        onClose();
        void navigate(`/chat/${resp.conversationId}`);
        return;
      }
      setStatusNotice("Direct message request sent.");
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(
        formatConnectError(err, "Could not send message request."),
      );
    },
  });

  const rawMembers = membersQuery.data?.members ?? [];
  const members = [...rawMembers].sort(
    (a, b) => Number(b.isSelf) - Number(a.isSelf),
  );
  const adminCount = members.filter((m) => m.role === "admin").length;
  const otherMembers = members.filter((m) => !m.isSelf);
  const isLastAdminWithOthers =
    isAdmin && adminCount === 1 && otherMembers.length > 0;

  const outgoingPendingDMPeerIds = new Set(
    (dmRequestsQuery.data?.requests ?? [])
      .filter((r) => r.direction === "outgoing" && r.status === "pending")
      .map((r) => r.peerId),
  );

  const memberPeerIds = new Set(
    members.filter((m) => !m.isSelf && m.peerId).map((m) => m.peerId),
  );
  const memberKeyIds = new Set(
    members.filter((m) => !m.isSelf && m.keyId).map((m) => m.keyId),
  );
  const invitableContacts = (contactsQuery.data?.contacts ?? []).filter(
    (contact) =>
      !memberPeerIds.has(contact.id) &&
      (!contact.keyId || !memberKeyIds.has(contact.keyId)),
  );
  const effectiveInviteContactId = invitableContacts.some(
    (contact) => contact.id === inviteContactId,
  )
    ? inviteContactId
    : "";
  const effectiveSuccessorPeerId = otherMembers.some(
    (member) => member.peerId === successorPeerId,
  )
    ? successorPeerId
    : "";

  const trimmedRename = renameDraft.trim();
  const isRenameOverLimit =
    getUtf8ByteLength(trimmedRename) > MAX_GROUP_NAME_BYTES;

  const isBusy =
    renameMutation.isPending ||
    inviteMutation.isPending ||
    promoteMutation.isPending ||
    removeMutation.isPending ||
    stepDownMutation.isPending ||
    leaveMutation.isPending ||
    sendDMMutation.isPending;

  const handleRenameSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (isBusy) {
      return;
    }
    if (!trimmedRename) {
      setActionError("Enter a group name.");
      return;
    }
    if (isRenameOverLimit) {
      setActionError(
        `Group name must be ${MAX_GROUP_NAME_BYTES} bytes or less.`,
      );
      return;
    }
    if (trimmedRename === conversation.name) {
      return;
    }
    setStatusNotice(null);
    setActionError(null);
    renameMutation.mutate(trimmedRename);
  };

  const handleInviteSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (isBusy || !effectiveInviteContactId) {
      return;
    }
    setStatusNotice(null);
    setActionError(null);
    inviteMutation.mutate(effectiveInviteContactId);
  };

  return (
    <div className="fixed inset-0 z-30 flex justify-end md:static md:inset-auto md:z-auto md:flex md:shrink-0">
      <button
        type="button"
        tabIndex={-1}
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 bg-black/40 md:hidden"
      />
      <aside
        id="group-members-panel"
        aria-labelledby={headingId}
        className="relative z-10 flex h-full w-full max-w-xs flex-col border-l border-wk-line bg-wk-side md:w-80 md:max-w-none"
      >
        <div className="flex shrink-0 items-center justify-between border-b border-wk-line px-4 pt-[calc(0.625rem+env(safe-area-inset-top))] pb-2.5 md:py-3">
          <h2 id={headingId} className="text-sm font-semibold text-wk-text">
            Members
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close members"
            className="inline-flex h-11 w-11 min-h-11 min-w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
          >
            <CloseIcon />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4 pb-[calc(1rem+env(safe-area-inset-bottom))]">
          {actionError ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {actionError}
            </div>
          ) : null}

          {statusNotice ? (
            <p
              role="status"
              className="rounded-xl border border-wk-line bg-wk-bg px-3 py-2 text-xs text-wk-muted"
            >
              {statusNotice}
            </p>
          ) : null}

          {isAdmin ? (
            <form
              onSubmit={handleRenameSubmit}
              className="space-y-2 rounded-xl border border-wk-line bg-wk-bg p-3"
              noValidate
            >
              <label
                htmlFor={renameInputId}
                className="block text-xs font-medium text-wk-text"
              >
                Group name
              </label>
              <div className="flex items-center gap-2">
                <input
                  id={renameInputId}
                  type="text"
                  value={renameDraft}
                  onChange={(e) => {
                    setRenameDraft(e.target.value);
                    if (actionError) {
                      setActionError(null);
                    }
                  }}
                  disabled={isBusy}
                  className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-side px-3 py-2 text-sm text-wk-text focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                />
                <button
                  type="submit"
                  disabled={
                    isBusy ||
                    !trimmedRename ||
                    isRenameOverLimit ||
                    trimmedRename === conversation.name
                  }
                  className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-2 text-xs font-semibold text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                >
                  Save
                </button>
              </div>
              {isRenameOverLimit ? (
                <p className="text-xs text-red-700 dark:text-red-400">
                  Group name must be {MAX_GROUP_NAME_BYTES} bytes or less.
                </p>
              ) : null}
            </form>
          ) : null}

          {isAdmin && invitableContacts.length > 0 ? (
            <form
              onSubmit={handleInviteSubmit}
              className="space-y-2 rounded-xl border border-wk-line bg-wk-bg p-3"
              noValidate
            >
              <label
                htmlFor={inviteSelectId}
                className="block text-xs font-medium text-wk-text"
              >
                Invite contact
              </label>
              <div className="flex items-center gap-2">
                <select
                  id={inviteSelectId}
                  value={effectiveInviteContactId}
                  onChange={(e) => setInviteContactId(e.target.value)}
                  disabled={isBusy}
                  className="min-h-11 min-w-0 flex-1 rounded-xl border border-wk-line bg-wk-side px-2.5 py-2 text-sm text-wk-text focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                >
                  <option value="">Select a contact…</option>
                  {invitableContacts.map((contact) => {
                    const host = formatServerHost(contact.baseUrl);
                    return (
                      <option key={contact.id} value={contact.id}>
                        {host
                          ? `${contact.displayName} (${host})`
                          : contact.displayName}
                      </option>
                    );
                  })}
                </select>
                <button
                  type="submit"
                  disabled={isBusy || !effectiveInviteContactId}
                  className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl bg-wk-own px-3 py-2 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                >
                  Invite
                </button>
              </div>
            </form>
          ) : null}

          {membersQuery.isLoading ? (
            <p role="status" className="text-sm text-wk-muted">
              Loading members…
            </p>
          ) : membersQuery.isError ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 p-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {formatConnectError(
                membersQuery.error,
                "Could not load members.",
              )}
            </div>
          ) : (
            <ul className="space-y-2" aria-label="Group members">
              {members.map((member) => {
                const host = formatServerHost(member.baseUrl);
                const isMemberAdmin = member.role === "admin";
                const isUnreachable =
                  !member.isSelf && member.consecutiveFailures >= 2;
                const canMessageDirectly =
                  !isLeft && !member.isSelf && !member.isContact;
                const hasPendingDMRequest =
                  canMessageDirectly &&
                  outgoingPendingDMPeerIds.has(member.peerId);
                const canManageMember =
                  isAdmin && !member.isSelf && !isMemberAdmin;
                const isConfirmingRemove =
                  confirmRemovePeerId === member.peerId;

                return (
                  <li
                    key={member.isSelf ? "self" : member.peerId || member.keyId}
                    className="rounded-xl border border-wk-line bg-wk-bg p-3"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar name={member.displayName} size="sm" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-medium text-wk-text">
                            {member.displayName}
                          </span>
                          {member.isSelf ? (
                            <span className="rounded-full bg-wk-raised px-2 py-0.5 text-[11px] font-medium text-wk-muted">
                              You
                            </span>
                          ) : null}
                          {isMemberAdmin ? (
                            <span className="rounded-full bg-wk-soft px-2 py-0.5 text-[11px] font-medium text-wk-soft-text">
                              Admin
                            </span>
                          ) : null}
                        </div>
                        <p className="mt-0.5 truncate text-xs text-wk-muted">
                          {member.isSelf ? "Your server" : null}
                          {member.isSelf && host ? " · " : null}
                          {host ? (
                            <span translate="no" className="font-mono">
                              {host}
                            </span>
                          ) : null}
                        </p>
                        {isUnreachable ? (
                          <p className="mt-1 text-xs text-wk-muted">
                            Unreachable
                          </p>
                        ) : null}
                      </div>
                    </div>

                    {canMessageDirectly || canManageMember ? (
                      <div className="mt-2.5 flex flex-wrap items-center gap-2">
                        {canMessageDirectly ? (
                          hasPendingDMRequest ? (
                            <span className="text-xs text-wk-muted">
                              Request sent
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() =>
                                sendDMMutation.mutate(member.peerId)
                              }
                              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Message directly
                            </button>
                          )
                        ) : null}

                        {canManageMember && !isConfirmingRemove ? (
                          <>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() =>
                                promoteMutation.mutate(member.peerId)
                              }
                              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Promote
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() =>
                                setConfirmRemovePeerId(member.peerId)
                              }
                              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50"
                            >
                              Remove
                            </button>
                          </>
                        ) : null}

                        {canManageMember && isConfirmingRemove ? (
                          <div className="flex w-full items-center gap-2">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() =>
                                removeMutation.mutate(member.peerId)
                              }
                              className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-red-700 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Confirm remove
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmRemovePeerId(null)}
                              className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}

          {!isLeft ? (
            <div className="space-y-2 border-t border-wk-line pt-4">
              {isAdmin && adminCount >= 2 ? (
                confirmStepDown ? (
                  <div className="space-y-2 rounded-xl border border-wk-line bg-wk-bg p-3">
                    <p className="text-xs text-wk-muted">
                      Step down from admin? You will remain a member.
                    </p>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => stepDownMutation.mutate()}
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-wk-own px-3 py-1.5 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                      >
                        Confirm step down
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => setConfirmStepDown(false)}
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                ) : (
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => setConfirmStepDown(true)}
                    className="inline-flex min-h-11 w-full items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                  >
                    Step down from admin
                  </button>
                )
              ) : null}

              {confirmLeave ? (
                <div className="space-y-2 rounded-xl border border-red-200 bg-red-50/70 p-3 dark:border-red-900/60 dark:bg-red-950/40">
                  <p className="text-xs text-red-900 dark:text-red-200">
                    {isLastAdminWithOthers
                      ? "You are the last admin. Choose a new admin before leaving."
                      : "Leave this group? Past messages will remain read-only."}
                  </p>
                  {isLastAdminWithOthers ? (
                    <div>
                      <label
                        htmlFor={successorSelectId}
                        className="mb-1 block text-xs font-medium text-red-900 dark:text-red-200"
                      >
                        Choose new admin
                      </label>
                      <select
                        id={successorSelectId}
                        value={effectiveSuccessorPeerId}
                        onChange={(e) => setSuccessorPeerId(e.target.value)}
                        disabled={isBusy}
                        className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-bg px-2.5 py-2 text-sm text-wk-text focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                      >
                        <option value="">Select a member…</option>
                        {otherMembers.map((member) => {
                          const host = formatServerHost(member.baseUrl);
                          return (
                            <option key={member.peerId} value={member.peerId}>
                              {host
                                ? `${member.displayName} (${host})`
                                : member.displayName}
                            </option>
                          );
                        })}
                      </select>
                    </div>
                  ) : null}
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={
                        isBusy ||
                        membersQuery.isLoading ||
                        membersQuery.isError ||
                        (isLastAdminWithOthers && !effectiveSuccessorPeerId)
                      }
                      onClick={() =>
                        leaveMutation.mutate(
                          isLastAdminWithOthers ? effectiveSuccessorPeerId : "",
                        )
                      }
                      className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-red-700 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                    >
                      Confirm leave
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => {
                        setConfirmLeave(false);
                        setSuccessorPeerId("");
                      }}
                      className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  type="button"
                  disabled={
                    isBusy || membersQuery.isLoading || membersQuery.isError
                  }
                  onClick={() => setConfirmLeave(true)}
                  className="inline-flex min-h-11 w-full items-center justify-center rounded-xl border border-red-300 px-3 py-2 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50"
                >
                  Leave group
                </button>
              )}
            </div>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
