import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import {
  useDecryptedGroupNames,
  useDecryptedInviteNames,
} from "../lib/e2ee/hooks";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import {
  extractVerifiedHost,
  findCollidingPeerIds,
  type PeerIdentityEntry,
} from "../lib/identity";
import { Avatar } from "./Avatar";
import { ChevronDownIcon } from "./Icons";

export function PendingRequestsSection() {
  const { client } = useWicketClients();
  const e2ee = useE2EE();
  const queryClient = useQueryClient();
  const navigate = useNavigate();

  const [expanded, setExpanded] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const groupInvitesQuery = useQuery({
    queryKey: queryKeys.groupInvites,
    queryFn: () => client.listGroupInvites({}),
  });

  const dmRequestsQuery = useQuery({
    queryKey: queryKeys.dmRequests,
    queryFn: () => client.listDMRequests({}),
  });

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const respondInviteMutation = useMutation({
    mutationFn: async (vars: { inviteId: string; accept: boolean }) => {
      if (vars.accept) {
        if (e2ee.status !== "unlocked") {
          throw new Error(
            "Unlock your encryption keys before accepting this invite.",
          );
        }
        const inv = (groupInvitesQuery.data?.invites ?? []).find(
          (item) => item.inviteId === vars.inviteId,
        );
        if (inv) {
          const decrypted = await e2ee.manager.decryptGroupInviteMetadata(
            inv,
            contactsQuery.data?.contacts ?? [],
          );
          if (decrypted === null) {
            throw new Error(
              "Could not decrypt this group invite. Try again before accepting.",
            );
          }
        }
      }
      return client.respondGroupInvite(vars);
    },
    onSuccess: (resp, vars) => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites });
      if (vars.accept) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.conversations,
        });
        if (resp.conversation?.id) {
          void navigate(`/chat/${encodeURIComponent(resp.conversation.id)}`);
        }
      }
    },
    onError: (err) => {
      setActionError(
        formatConnectError(err, "Could not respond to group invite."),
      );
    },
  });

  const respondDMMutation = useMutation({
    mutationFn: (vars: { requestId: string; accept: boolean }) =>
      client.respondDMRequest(vars),
    onSuccess: (resp, vars) => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests });
      if (vars.accept) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.contacts });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.conversations,
        });
        void queryClient.invalidateQueries({
          queryKey: queryKeys.groupMembersRoot,
        });
        if (resp.conversationId) {
          void navigate(`/chat/${encodeURIComponent(resp.conversationId)}`);
        }
      }
    },
    onError: (err) => {
      setActionError(
        formatConnectError(err, "Could not respond to message request."),
      );
    },
  });

  const cancelDMMutation = useMutation({
    mutationFn: (requestId: string) => client.cancelDMRequest({ requestId }),
    onSuccess: () => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests });
    },
    onError: (err) => {
      setActionError(
        formatConnectError(err, "Could not cancel message request."),
      );
    },
  });

  const contacts = contactsQuery.data?.contacts ?? [];
  const conversations = conversationsQuery.data?.conversations ?? [];
  const decryptedGroupNames = useDecryptedGroupNames(conversations);
  const allGroupInvites = groupInvitesQuery.data?.invites ?? [];
  const decryptedInviteNames = useDecryptedInviteNames(
    allGroupInvites,
    contacts,
  );
  const contactByPeerId = new Map<string, (typeof contacts)[number]>();
  const contactByKeyId = new Map<string, (typeof contacts)[number]>();
  const contactByBaseUrl = new Map<string, (typeof contacts)[number]>();
  for (const contact of contacts) {
    if (contact.id) {
      contactByPeerId.set(contact.id, contact);
    }
    if (contact.keyId) {
      contactByKeyId.set(contact.keyId, contact);
    }
    if (contact.baseUrl) {
      contactByBaseUrl.set(contact.baseUrl, contact);
    }
  }

  const pendingInvites = (groupInvitesQuery.data?.invites ?? []).filter(
    (inv) => inv.direction === "incoming" && inv.status === "pending",
  );
  const incomingDMRequests = (dmRequestsQuery.data?.requests ?? []).filter(
    (req) => req.direction === "incoming" && req.status === "pending",
  );
  const outgoingDMRequests = (dmRequestsQuery.data?.requests ?? []).filter(
    (req) => req.direction === "outgoing" && req.status === "pending",
  );

  const totalCount =
    pendingInvites.length +
    incomingDMRequests.length +
    outgoingDMRequests.length;
  if (totalCount === 0) {
    return null;
  }

  const resolveRosterContact = (member: { keyId?: string; peerId?: string }) =>
    (member.keyId ? contactByKeyId.get(member.keyId) : undefined) ??
    (member.peerId ? contactByPeerId.get(member.peerId) : undefined);

  const identityEntries: PeerIdentityEntry[] = contacts.map((contact) => ({
    peerId: contact.id,
    keyId: contact.keyId,
    displayName: contact.displayName,
  }));
  for (const inv of pendingInvites) {
    const matchedInviter = inv.inviterBaseUrl
      ? contactByBaseUrl.get(inv.inviterBaseUrl)
      : undefined;
    identityEntries.push({
      peerId: matchedInviter?.id ?? `inviter:${inv.inviteId}`,
      keyId: matchedInviter?.keyId,
      displayName: inv.inviterDisplayName,
    });
    for (const member of inv.roster) {
      const matchedContact = resolveRosterContact(member);
      identityEntries.push({
        peerId:
          matchedContact?.id || member.peerId || member.keyId || member.baseUrl,
        keyId: matchedContact?.keyId || member.keyId,
        displayName: matchedContact?.displayName || member.displayName,
        isSelf: member.isSelf,
      });
    }
  }
  for (const req of [...incomingDMRequests, ...outgoingDMRequests]) {
    identityEntries.push({
      peerId: req.peerId || `dm:${req.requestId}`,
      displayName: req.peerDisplayName,
    });
  }
  const collidingPeerIds = findCollidingPeerIds(identityEntries);

  const isBusy =
    respondInviteMutation.isPending ||
    respondDMMutation.isPending ||
    cancelDMMutation.isPending;

  return (
    <section
      aria-label="Pending invites and message requests"
      className="mb-2 rounded-xl border border-wk-line bg-wk-bg"
    >
      <button
        type="button"
        aria-expanded={expanded}
        aria-controls="pending-requests-panel"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex min-h-11 w-full items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-wk-accent"
      >
        <span className="flex items-center gap-2">
          <span>Pending</span>
          <span className="rounded-full bg-wk-soft px-2 py-0.5 text-xs font-semibold tabular-nums text-wk-soft-text">
            {totalCount}
          </span>
        </span>
        <ChevronDownIcon
          className={`h-4 w-4 text-wk-muted transition-transform ${
            expanded ? "rotate-180" : ""
          }`}
        />
      </button>

      {expanded ? (
        <div
          id="pending-requests-panel"
          className="space-y-2 border-t border-wk-line p-2"
        >
          {actionError ? (
            <div
              role="alert"
              className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {actionError}
            </div>
          ) : null}

          {pendingInvites.length > 0 ? (
            <ul className="space-y-2" aria-label="Group invites">
              {pendingInvites.map((inv) => {
                const inviterHost = extractVerifiedHost(inv.inviterBaseUrl);
                const matchedInviter = inv.inviterBaseUrl
                  ? contactByBaseUrl.get(inv.inviterBaseUrl)
                  : undefined;
                const inviterIdentityId =
                  matchedInviter?.id ?? `inviter:${inv.inviteId}`;
                const showInviterHost =
                  Boolean(inviterHost) &&
                  (!matchedInviter || collidingPeerIds.has(inviterIdentityId));
                const memberCountLabel = `${inv.memberCount} ${inv.memberCount === 1 ? "member" : "members"}`;
                const isRespondingThis =
                  respondInviteMutation.isPending &&
                  respondInviteMutation.variables?.inviteId === inv.inviteId;

                const decryptedInviteGroupName =
                  decryptedInviteNames.get(inv.inviteId) || "Untitled group";
                return (
                  <li
                    key={inv.inviteId}
                    className="rounded-xl border border-wk-line bg-wk-side/60 p-3 text-sm"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar
                        name={decryptedInviteGroupName}
                        shape="group"
                        size="sm"
                      />
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-semibold text-wk-text">
                          <bdi>{decryptedInviteGroupName}</bdi>
                        </p>
                        <p className="mt-0.5 text-xs text-wk-muted">
                          Invited by{" "}
                          <span className="font-medium text-wk-text">
                            <bdi>{inv.inviterDisplayName || "Unknown"}</bdi>
                          </span>
                          {showInviterHost ? (
                            <>
                              {" "}
                              <span translate="no" className="font-mono">
                                {inviterHost}
                              </span>
                            </>
                          ) : null}
                        </p>
                        {inv.memberCount > 0 ? (
                          <p className="mt-0.5 text-xs text-wk-muted">
                            {memberCountLabel}
                          </p>
                        ) : null}
                        {inv.roster.length > 0 ? (
                          <ul
                            aria-label="Invite roster"
                            className="mt-1.5 space-y-1"
                          >
                            {inv.roster.map((member, idx) => {
                              const matchedContact =
                                resolveRosterContact(member);
                              const isKnownContact =
                                member.isContact || Boolean(matchedContact);
                              const memberId =
                                matchedContact?.id ||
                                member.peerId ||
                                member.keyId ||
                                member.baseUrl;
                              const isColliding =
                                collidingPeerIds.has(memberId);
                              const memberHost = extractVerifiedHost(
                                member.baseUrl,
                              );
                              const showMemberHost =
                                Boolean(memberHost) &&
                                !member.isSelf &&
                                (!isKnownContact || isColliding);
                              const memberLabel =
                                matchedContact?.displayName ||
                                member.displayName ||
                                "Unknown";

                              return (
                                <li
                                  key={
                                    member.keyId ||
                                    member.peerId ||
                                    member.baseUrl ||
                                    `roster-${idx}`
                                  }
                                  className="flex flex-wrap items-center gap-1.5 text-xs text-wk-muted"
                                >
                                  <span className="font-medium text-wk-text">
                                    <bdi>{memberLabel}</bdi>
                                  </span>
                                  {isKnownContact ? (
                                    <span className="rounded-full bg-wk-soft px-1.5 py-0.5 text-[10px] font-medium text-wk-soft-text">
                                      Contact
                                    </span>
                                  ) : member.isSelf ? (
                                    <span className="rounded-full bg-wk-raised px-1.5 py-0.5 text-[10px] font-medium text-wk-muted">
                                      You
                                    </span>
                                  ) : null}
                                  {showMemberHost ? (
                                    <span
                                      translate="no"
                                      className="font-mono text-[11px] text-wk-muted"
                                    >
                                      {memberHost}
                                    </span>
                                  ) : null}
                                </li>
                              );
                            })}
                          </ul>
                        ) : null}
                      </div>
                    </div>
                    <div className="mt-2.5 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy || e2ee.status !== "unlocked"}
                        onClick={() =>
                          respondInviteMutation.mutate({
                            inviteId: inv.inviteId,
                            accept: true,
                          })
                        }
                        title={
                          e2ee.status !== "unlocked"
                            ? "Unlock your encryption keys to accept this invite."
                            : undefined
                        }
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-wk-own px-3 py-1.5 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                      >
                        {isRespondingThis &&
                        respondInviteMutation.variables?.accept
                          ? "Joining…"
                          : "Accept"}
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() =>
                          respondInviteMutation.mutate({
                            inviteId: inv.inviteId,
                            accept: false,
                          })
                        }
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                      >
                        Decline
                      </button>
                    </div>
                    {e2ee.status !== "unlocked" ? (
                      <p className="mt-1.5 text-[11px] text-wk-muted">
                        Unlock encryption keys to accept.
                      </p>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          ) : null}

          {incomingDMRequests.length > 0 ? (
            <ul className="space-y-2" aria-label="Direct message requests">
              {incomingDMRequests.map((req) => {
                const peerHost = extractVerifiedHost(req.peerBaseUrl);
                const sharedGroupList = req.sharedGroupIds
                  .map((id) => decryptedGroupNames.get(id) ?? "")
                  .filter(Boolean);
                const sharedGroupsLabel =
                  sharedGroupList.length === 1
                    ? "Shared group:"
                    : "Shared groups:";
                const isRespondingThis =
                  respondDMMutation.isPending &&
                  respondDMMutation.variables?.requestId === req.requestId;

                return (
                  <li
                    key={req.requestId}
                    className="rounded-xl border border-wk-line bg-wk-side/60 p-3 text-sm"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar
                        name={req.peerDisplayName || "Unknown"}
                        size="sm"
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-[11px] font-medium uppercase tracking-wide text-wk-muted">
                          Direct message request
                        </p>
                        <p className="mt-0.5 truncate font-semibold text-wk-text">
                          <bdi>{req.peerDisplayName || "Unknown"}</bdi>
                        </p>
                        {peerHost ? (
                          <p
                            translate="no"
                            className="truncate font-mono text-xs text-wk-muted"
                          >
                            {peerHost}
                          </p>
                        ) : null}
                        {sharedGroupList.length > 0 ? (
                          <p className="mt-1 text-xs text-wk-muted">
                            {sharedGroupsLabel}{" "}
                            <span className="text-wk-text">
                              <bdi>{sharedGroupList.join(", ")}</bdi>
                            </span>
                          </p>
                        ) : null}
                        {req.expiresAtUnixMs > 0n ? (
                          <p className="mt-1 text-xs tabular-nums text-wk-muted">
                            Expires {formatTimestamp(req.expiresAtUnixMs)}
                          </p>
                        ) : null}
                      </div>
                    </div>
                    <div className="mt-2.5 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() =>
                          respondDMMutation.mutate({
                            requestId: req.requestId,
                            accept: true,
                          })
                        }
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl bg-wk-own px-3 py-1.5 text-xs font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                      >
                        {isRespondingThis && respondDMMutation.variables?.accept
                          ? "Accepting…"
                          : "Accept"}
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() =>
                          respondDMMutation.mutate({
                            requestId: req.requestId,
                            accept: false,
                          })
                        }
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                      >
                        Decline
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : null}

          {outgoingDMRequests.length > 0 ? (
            <ul
              className="space-y-2"
              aria-label="Outgoing direct message requests"
            >
              {outgoingDMRequests.map((req) => {
                const peerHost = extractVerifiedHost(req.peerBaseUrl);
                const sharedGroupList = req.sharedGroupIds
                  .map((id) => decryptedGroupNames.get(id) ?? "")
                  .filter(Boolean);
                const sharedGroupsLabel =
                  sharedGroupList.length === 1
                    ? "Shared group:"
                    : "Shared groups:";
                const isCancellingThis =
                  cancelDMMutation.isPending &&
                  cancelDMMutation.variables === req.requestId;

                return (
                  <li
                    key={req.requestId}
                    className="rounded-xl border border-wk-line bg-wk-side/60 p-3 text-sm"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar
                        name={req.peerDisplayName || "Unknown"}
                        size="sm"
                      />
                      <div className="min-w-0 flex-1">
                        <p className="text-[11px] font-medium uppercase tracking-wide text-wk-muted">
                          Sent message request
                        </p>
                        <p className="mt-0.5 truncate font-semibold text-wk-text">
                          <bdi>{req.peerDisplayName || "Unknown"}</bdi>
                        </p>
                        {peerHost ? (
                          <p
                            translate="no"
                            className="truncate font-mono text-xs text-wk-muted"
                          >
                            {peerHost}
                          </p>
                        ) : null}
                        {sharedGroupList.length > 0 ? (
                          <p className="mt-1 text-xs text-wk-muted">
                            {sharedGroupsLabel}{" "}
                            <span className="text-wk-text">
                              <bdi>{sharedGroupList.join(", ")}</bdi>
                            </span>
                          </p>
                        ) : null}
                        {req.expiresAtUnixMs > 0n ? (
                          <p className="mt-1 text-xs tabular-nums text-wk-muted">
                            Expires {formatTimestamp(req.expiresAtUnixMs)}
                          </p>
                        ) : null}
                      </div>
                    </div>
                    <div className="mt-2.5 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => cancelDMMutation.mutate(req.requestId)}
                        className="inline-flex min-h-11 flex-1 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-3 py-1.5 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side disabled:opacity-50"
                      >
                        {isCancellingThis ? "Cancelling…" : "Cancel"}
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
