import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useEffect, useId, useState } from "react";
import { useNavigate } from "react-router";
import type { Conversation } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import {
  useDecryptedContactNames,
  useDecryptedGroupNames,
} from "../lib/e2ee/hooks";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import {
  extractVerifiedHost,
  findCollidingPeerIds,
  getGroupNameCollisionWarning,
  type PeerIdentityEntry,
} from "../lib/identity";
import { getUtf8ByteLength } from "../lib/messages";
import { Avatar } from "./Avatar";
import { CloseIcon } from "./Icons";
import { MAX_GROUP_NAME_BYTES } from "./NewGroupDialog";

export type GroupMemberConfirmation =
  | { kind: "none" }
  | { kind: "promote"; peerId: string }
  | { kind: "remove"; peerId: string }
  | { kind: "step_down" }
  | { kind: "leave"; successorPeerId: string };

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
    <GroupMembersPanelContent
      key={conversation.id}
      conversation={conversation}
      onClose={onClose}
    />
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
  const e2ee = useE2EE();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const headingId = useId();
  const renameInputId = useId();
  const inviteSelectId = useId();
  const successorSelectId = useId();

  const currentGroupNames = useDecryptedGroupNames([conversation]);
  const currentGroupName = currentGroupNames.get(conversation.id) ?? "";
  const [renameDraft, setRenameDraft] = useState(currentGroupName);
  const [renameDirty, setRenameDirty] = useState(false);
  const [inviteContactId, setInviteContactId] = useState("");
  const [confirmation, setConfirmation] = useState<GroupMemberConfirmation>({
    kind: "none",
  });
  const [actionError, setActionError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  useEffect(() => {
    if (e2ee.status !== "unlocked") {
      return;
    }
    let cancelled = false;
    void e2ee.manager.loadGroupRotationWarning(conversation.id).catch((err) => {
      if (!cancelled) {
        setActionError(
          formatConnectError(
            err,
            "Could not check pending key rotation status.",
          ),
        );
      }
    });
    return () => {
      cancelled = true;
    };
  }, [conversation.id, e2ee.manager, e2ee.status]);

  const rotationWarningText = e2ee.manager.getGroupRotationWarning(
    conversation.id,
  );

  useEffect(() => {
    if (!renameDirty) {
      setRenameDraft(currentGroupName);
    }
  }, [currentGroupName, renameDirty]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) {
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
  const isOwner = !isLeft && conversation.ownRole === "owner";
  const isAdminOnly = !isLeft && conversation.ownRole === "admin";
  const isAdminOrOwner = isOwner || isAdminOnly;

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
    enabled: isAdminOrOwner,
  });

  const groupInvitesQuery = useQuery({
    queryKey: queryKeys.groupInvites,
    queryFn: () => client.listGroupInvites({}),
    enabled: isAdminOrOwner,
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
      e2ee.manager.renameGroupEncrypted(conversation.id, name),
    onSuccess: () => {
      setRenameDirty(false);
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
    mutationFn: async (contactId: string) => {
      const contact = (contactsQuery.data?.contacts ?? []).find(
        (c) => c.id === contactId,
      );
      if (!contact) {
        throw new Error("Contact not found.");
      }
      await e2ee.manager.inviteToGroupEncrypted(conversation.id, contact);
    },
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

  const revokeInviteMutation = useMutation({
    mutationFn: (inviteId: string) => client.revokeGroupInvite({ inviteId }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Invite revoked.");
      void queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites });
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not revoke invite."));
    },
  });

  const promoteMutation = useMutation({
    mutationFn: (peerId: string) =>
      client.promoteGroupMember({ conversationId: conversation.id, peerId }),
    onSuccess: () => {
      setActionError(null);
      setConfirmation({ kind: "none" });
      setStatusNotice("Member promoted to admin.");
      refreshGroupState();
    },
    onError: (err) => {
      setConfirmation({ kind: "none" });
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not promote member."));
    },
  });

  const demoteMutation = useMutation({
    mutationFn: (peerId: string) =>
      client.demoteGroupAdmin({ conversationId: conversation.id, peerId }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Admin demoted to member.");
      refreshGroupState();
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not demote admin."));
    },
  });

  const removeMutation = useMutation({
    mutationFn: async (peerId: string) =>
      e2ee.manager.removeGroupMemberAndRotate(conversation.id, peerId),
    onSuccess: (result) => {
      setActionError(null);
      setConfirmation({ kind: "none" });
      if (result.rotationError) {
        setStatusNotice(null);
      } else {
        setStatusNotice("Member removed.");
      }
      void queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites });
      refreshGroupState();
    },
    onError: (err) => {
      setConfirmation({ kind: "none" });
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not remove member."));
    },
  });

  const retryRotationMutation = useMutation({
    mutationFn: () =>
      e2ee.manager.rotateGroupKeys(conversation.id, {
        rotateMetaKey: true,
      }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Group keys rotated.");
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(
        formatConnectError(err, "Could not rotate group keys. Try again."),
      );
    },
  });

  const dismissRotationWarningMutation = useMutation({
    mutationFn: () =>
      e2ee.manager.setGroupRotationWarning(conversation.id, null),
    onError: (err) => {
      setActionError(
        formatConnectError(err, "Could not dismiss rotation warning."),
      );
    },
  });

  const stepDownMutation = useMutation({
    mutationFn: () =>
      client.stepDownGroupAdmin({ conversationId: conversation.id }),
    onSuccess: () => {
      setActionError(null);
      setConfirmation({ kind: "none" });
      setStatusNotice("You stepped down from admin.");
      refreshGroupState();
    },
    onError: (err) => {
      setConfirmation({ kind: "none" });
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not step down."));
    },
  });

  const leaveMutation = useMutation({
    mutationFn: async (nextAdminPeerId: string) => {
      await client.leaveGroup({
        conversationId: conversation.id,
        successorPeerId: nextAdminPeerId,
      });
    },
    onSuccess: () => {
      setActionError(null);
      setConfirmation({ kind: "none" });
      refreshGroupState();
      onClose();
    },
    onError: (err) => {
      setConfirmation({ kind: "none" });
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
        void navigate(`/chat/${encodeURIComponent(resp.conversationId)}`);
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

  const cancelDMMutation = useMutation({
    mutationFn: (requestId: string) => client.cancelDMRequest({ requestId }),
    onSuccess: () => {
      setActionError(null);
      setStatusNotice("Direct message request cancelled.");
      void queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests });
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(
        formatConnectError(err, "Could not cancel message request."),
      );
    },
  });

  const blockMutation = useMutation({
    mutationFn: (vars: { peerId: string; blocked: boolean }) =>
      client.setPeerBlocked(vars),
    onSuccess: (_resp, vars) => {
      setActionError(null);
      setStatusNotice(vars.blocked ? "Peer blocked." : "Peer unblocked.");
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupMembersRoot,
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests });
    },
    onError: (err) => {
      setStatusNotice(null);
      setActionError(formatConnectError(err, "Could not update block status."));
    },
  });

  const rawMembers = membersQuery.data?.members ?? [];
  const members = [...rawMembers].sort(
    (a, b) => Number(b.isSelf) - Number(a.isSelf),
  );
  const contacts = contactsQuery.data?.contacts ?? [];
  const decryptedContactNames = useDecryptedContactNames(contacts);
  const contactLabel = (contact: { id: string; displayName: string }) =>
    decryptedContactNames.get(contact.id) || contact.displayName;
  const memberLabel = (member: {
    peerId: string;
    isSelf: boolean;
    displayName: string;
  }) =>
    !member.isSelf && member.peerId
      ? decryptedContactNames.get(member.peerId) || member.displayName
      : member.displayName;

  const identityEntries: PeerIdentityEntry[] = [
    ...members.map((member) => ({
      peerId: member.peerId,
      keyId: member.keyId,
      displayName: memberLabel(member),
      isSelf: member.isSelf,
    })),
    ...contacts.map((contact) => ({
      peerId: contact.id,
      keyId: contact.keyId,
      displayName: contactLabel(contact),
    })),
  ];
  const collidingPeerIds = findCollidingPeerIds(identityEntries);

  const ownerOrAdminCount = members.filter(
    (m) => m.role === "owner" || m.role === "admin",
  ).length;
  const otherMembers = members.filter((m) => !m.isSelf);
  const mustChooseSuccessor = isAdminOrOwner && otherMembers.length > 0;

  const outgoingPendingDMByPeerId = new Map<string, string>();
  for (const req of dmRequestsQuery.data?.requests ?? []) {
    if (req.direction === "outgoing" && req.status === "pending") {
      outgoingPendingDMByPeerId.set(req.peerId, req.requestId);
    }
  }

  const pendingOutgoingInvites = (groupInvitesQuery.data?.invites ?? []).filter(
    (inv) =>
      inv.direction === "outgoing" &&
      inv.status === "pending" &&
      inv.groupId === conversation.id,
  );

  const memberPeerIds = new Set(
    members.filter((m) => !m.isSelf && m.peerId).map((m) => m.peerId),
  );
  const memberKeyIds = new Set(
    members.filter((m) => !m.isSelf && m.keyId).map((m) => m.keyId),
  );
  const invitableContacts = contacts.filter(
    (contact) =>
      !memberPeerIds.has(contact.id) &&
      (!contact.keyId || !memberKeyIds.has(contact.keyId)),
  );
  const effectiveInviteContactId = invitableContacts.some(
    (contact) => contact.id === inviteContactId,
  )
    ? inviteContactId
    : "";
  const leaveSuccessorPeerId =
    confirmation.kind === "leave" ? confirmation.successorPeerId : "";
  const effectiveSuccessorPeerId = otherMembers.some(
    (member) => member.peerId === leaveSuccessorPeerId,
  )
    ? leaveSuccessorPeerId
    : "";

  const trimmedRename = renameDraft.trim();
  const isRenameOverLimit =
    getUtf8ByteLength(trimmedRename) > MAX_GROUP_NAME_BYTES;
  const contactNames = contacts.map((contact) => contactLabel(contact));
  const allConversations = conversationsQuery.data?.conversations ?? [];
  const decryptedGroupNames = useDecryptedGroupNames(allConversations);
  const otherGroupNames = allConversations
    .filter((c) => c.kind === "group" && c.id !== conversation.id)
    .map((c) => decryptedGroupNames.get(c.id) ?? "");
  const renameCollisionWarning = getGroupNameCollisionWarning(
    trimmedRename,
    contactNames,
    otherGroupNames,
  );

  const isBusy =
    renameMutation.isPending ||
    inviteMutation.isPending ||
    revokeInviteMutation.isPending ||
    promoteMutation.isPending ||
    demoteMutation.isPending ||
    removeMutation.isPending ||
    retryRotationMutation.isPending ||
    dismissRotationWarningMutation.isPending ||
    stepDownMutation.isPending ||
    leaveMutation.isPending ||
    sendDMMutation.isPending ||
    cancelDMMutation.isPending ||
    blockMutation.isPending;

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
    if (trimmedRename === currentGroupName) {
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

          {rotationWarningText ? (
            <div
              role="alert"
              className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-200"
            >
              <p>{rotationWarningText}</p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => retryRotationMutation.mutate()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-amber-400 bg-wk-bg px-3 py-1.5 text-xs font-semibold text-amber-900 transition-colors hover:bg-amber-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-600 disabled:opacity-50 dark:border-amber-700 dark:text-amber-200 dark:hover:bg-amber-900/50"
                >
                  {retryRotationMutation.isPending
                    ? "Rotating keys…"
                    : "Retry key rotation"}
                </button>
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => dismissRotationWarningMutation.mutate()}
                  className="inline-flex min-h-11 items-center justify-center rounded-xl border border-amber-300 bg-transparent px-3 py-1.5 text-xs font-medium text-amber-900 transition-colors hover:bg-amber-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-600 disabled:opacity-50 dark:border-amber-700 dark:text-amber-200 dark:hover:bg-amber-900/50"
                >
                  Dismiss
                </button>
              </div>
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

          {isAdminOrOwner ? (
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
                    setRenameDirty(true);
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
                    trimmedRename === currentGroupName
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
              ) : renameCollisionWarning ? (
                <p
                  role="status"
                  className="text-xs text-amber-800 dark:text-amber-300"
                >
                  {renameCollisionWarning}
                </p>
              ) : null}
            </form>
          ) : null}

          {isAdminOrOwner && invitableContacts.length > 0 ? (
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
                    const host = extractVerifiedHost(contact.baseUrl);
                    const label = contactLabel(contact);
                    return (
                      <option key={contact.id} value={contact.id}>
                        {host ? `${label} (${host})` : label}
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

          {isAdminOrOwner && pendingOutgoingInvites.length > 0 ? (
            <div className="space-y-2 rounded-xl border border-wk-line bg-wk-bg p-3">
              <h3 className="text-xs font-medium text-wk-text">
                Pending invites
              </h3>
              <ul aria-label="Pending group invites" className="space-y-2">
                {pendingOutgoingInvites.map((inv) => {
                  const host = extractVerifiedHost(inv.inviteeBaseUrl);
                  const matchedContact = inv.inviteeBaseUrl
                    ? contacts.find((c) => c.baseUrl === inv.inviteeBaseUrl)
                    : undefined;
                  const inviteeName = matchedContact
                    ? contactLabel(matchedContact)
                    : inv.inviteeDisplayName || "Unknown";
                  const isRevoking =
                    revokeInviteMutation.isPending &&
                    revokeInviteMutation.variables === inv.inviteId;
                  return (
                    <li
                      key={inv.inviteId}
                      className="flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-medium text-wk-text">
                          <bdi>{inviteeName}</bdi>
                        </p>
                        {host ? (
                          <p
                            translate="no"
                            className="truncate font-mono text-[11px] text-wk-muted"
                          >
                            {host}
                          </p>
                        ) : null}
                        {inv.expiresAtUnixMs > 0n ? (
                          <p className="truncate tabular-nums text-[11px] text-wk-muted">
                            Expires {formatTimestamp(inv.expiresAtUnixMs)}
                          </p>
                        ) : null}
                      </div>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() =>
                          revokeInviteMutation.mutate(inv.inviteId)
                        }
                        className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50"
                      >
                        {isRevoking ? "Revoking…" : "Revoke"}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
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
                const host = extractVerifiedHost(member.baseUrl);
                const isMemberOwner = member.role === "owner";
                const isMemberAdmin = member.role === "admin";
                const isMemberRegular = !isMemberOwner && !isMemberAdmin;
                const isGroupOnlyPeer = !member.isSelf && !member.isContact;
                const isColliding =
                  !member.isSelf && collidingPeerIds.has(member.peerId);
                const showInlineHost =
                  Boolean(host) && (isGroupOnlyPeer || isColliding);
                const isUnreachable =
                  !member.isSelf && member.consecutiveFailures >= 2;
                const canMessageDirectly = !isLeft && isGroupOnlyPeer;
                const pendingDMRequestId = canMessageDirectly
                  ? outgoingPendingDMByPeerId.get(member.peerId)
                  : undefined;
                const canPromote =
                  isAdminOrOwner && !member.isSelf && isMemberRegular;
                const canDemote = isOwner && !member.isSelf && isMemberAdmin;
                const canRemove =
                  !member.isSelf &&
                  ((isOwner && !isMemberOwner) ||
                    (isAdminOnly && isMemberRegular));
                const isConfirmingPromote =
                  confirmation.kind === "promote" &&
                  confirmation.peerId === member.peerId;
                const isConfirmingRemove =
                  confirmation.kind === "remove" &&
                  confirmation.peerId === member.peerId;
                const hasActions =
                  canMessageDirectly ||
                  isGroupOnlyPeer ||
                  canPromote ||
                  canDemote ||
                  canRemove;

                return (
                  <li
                    key={member.isSelf ? "self" : member.peerId || member.keyId}
                    className="rounded-xl border border-wk-line bg-wk-bg p-3"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar name={memberLabel(member)} size="sm" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-medium text-wk-text">
                            <bdi>{memberLabel(member)}</bdi>
                          </span>
                          {showInlineHost ? (
                            <span
                              translate="no"
                              className="truncate font-mono text-[11px] text-wk-muted"
                            >
                              {host}
                            </span>
                          ) : null}
                          {member.isSelf ? (
                            <span className="rounded-full bg-wk-raised px-2 py-0.5 text-[11px] font-medium text-wk-muted">
                              You
                            </span>
                          ) : null}
                          {isMemberOwner ? (
                            <span className="rounded-full bg-wk-soft px-2 py-0.5 text-[11px] font-medium text-wk-soft-text">
                              Owner
                            </span>
                          ) : isMemberAdmin ? (
                            <span className="rounded-full bg-wk-soft px-2 py-0.5 text-[11px] font-medium text-wk-soft-text">
                              Admin
                            </span>
                          ) : null}
                          {member.isBlocked ? (
                            <span className="rounded-full bg-red-100 px-2 py-0.5 text-[11px] font-medium text-red-800 dark:bg-red-950/70 dark:text-red-300">
                              Blocked
                            </span>
                          ) : null}
                        </div>
                        {member.isSelf || (host && !showInlineHost) ? (
                          <p className="mt-0.5 truncate text-xs text-wk-muted">
                            {member.isSelf ? "Your server" : null}
                            {member.isSelf && host ? " · " : null}
                            {host ? (
                              <span translate="no" className="font-mono">
                                {host}
                              </span>
                            ) : null}
                          </p>
                        ) : null}
                        {isUnreachable ? (
                          <p className="mt-1 text-xs text-wk-muted">
                            Unreachable
                          </p>
                        ) : null}
                      </div>
                    </div>

                    {hasActions ? (
                      <div className="mt-2.5 flex flex-wrap items-center gap-2">
                        {canMessageDirectly ? (
                          pendingDMRequestId ? (
                            <>
                              <span className="text-xs text-wk-muted">
                                Request sent
                              </span>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  cancelDMMutation.mutate(pendingDMRequestId)
                                }
                                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                              >
                                Cancel request
                              </button>
                            </>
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

                        {isGroupOnlyPeer ? (
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() =>
                              blockMutation.mutate({
                                peerId: member.peerId,
                                blocked: !member.isBlocked,
                              })
                            }
                            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                          >
                            {member.isBlocked ? "Unblock" : "Block"}
                          </button>
                        ) : null}

                        {!isConfirmingPromote && !isConfirmingRemove ? (
                          <>
                            {canPromote ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  setConfirmation({
                                    kind: "promote",
                                    peerId: member.peerId,
                                  })
                                }
                                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                              >
                                Promote
                              </button>
                            ) : null}
                            {canDemote ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  demoteMutation.mutate(member.peerId)
                                }
                                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-side px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                              >
                                Demote
                              </button>
                            ) : null}
                            {canRemove ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() =>
                                  setConfirmation({
                                    kind: "remove",
                                    peerId: member.peerId,
                                  })
                                }
                                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-red-300 px-3 py-1.5 text-xs font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50"
                              >
                                Remove
                              </button>
                            ) : null}
                          </>
                        ) : null}

                        {canPromote && isConfirmingPromote ? (
                          <div className="flex w-full items-center gap-2">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() =>
                                promoteMutation.mutate(member.peerId)
                              }
                              className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-wk-own px-3 py-1.5 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Confirm promote
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmation({ kind: "none" })}
                              className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : null}

                        {canRemove && isConfirmingRemove ? (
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
                              onClick={() => setConfirmation({ kind: "none" })}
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
              {isAdminOnly && ownerOrAdminCount >= 2 ? (
                confirmation.kind === "step_down" ? (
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
                        onClick={() => setConfirmation({ kind: "none" })}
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
                    onClick={() => setConfirmation({ kind: "step_down" })}
                    className="inline-flex min-h-11 w-full items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                  >
                    Step down from admin
                  </button>
                )
              ) : null}

              {confirmation.kind === "leave" ? (
                <div className="space-y-2 rounded-xl border border-red-200 bg-red-50/70 p-3 dark:border-red-900/60 dark:bg-red-950/40">
                  <p className="text-xs text-red-900 dark:text-red-200">
                    {mustChooseSuccessor
                      ? "Choose a successor before leaving this group."
                      : "Leave this group? Past messages will remain read-only."}
                  </p>
                  {mustChooseSuccessor ? (
                    <div>
                      <label
                        htmlFor={successorSelectId}
                        className="mb-1 block text-xs font-medium text-red-900 dark:text-red-200"
                      >
                        {isOwner ? "Choose new owner" : "Choose new admin"}
                      </label>
                      <select
                        id={successorSelectId}
                        value={effectiveSuccessorPeerId}
                        onChange={(e) =>
                          setConfirmation({
                            kind: "leave",
                            successorPeerId: e.target.value,
                          })
                        }
                        disabled={isBusy}
                        className="min-h-11 w-full rounded-xl border border-wk-line bg-wk-bg px-2.5 py-2 text-sm text-wk-text focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                      >
                        <option value="">Select a member…</option>
                        {otherMembers.map((member) => {
                          const host = extractVerifiedHost(member.baseUrl);
                          const label = memberLabel(member);
                          return (
                            <option key={member.peerId} value={member.peerId}>
                              {host ? `${label} (${host})` : label}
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
                        (mustChooseSuccessor && !effectiveSuccessorPeerId)
                      }
                      onClick={() =>
                        leaveMutation.mutate(
                          mustChooseSuccessor ? effectiveSuccessorPeerId : "",
                        )
                      }
                      className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-red-700 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                    >
                      Confirm leave
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => setConfirmation({ kind: "none" })}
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
                  onClick={() =>
                    setConfirmation({ kind: "leave", successorPeerId: "" })
                  }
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
