import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatServerHost } from "../lib/errors";
import { Avatar } from "./Avatar";
import { ChevronDownIcon } from "./Icons";

export function PendingRequestsSection() {
  const { client } = useWicketClients();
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

  const respondInviteMutation = useMutation({
    mutationFn: (vars: { inviteId: string; accept: boolean }) =>
      client.respondGroupInvite(vars),
    onSuccess: (resp, vars) => {
      setActionError(null);
      void queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites });
      if (vars.accept) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.conversations,
        });
        if (resp.conversation?.id) {
          void navigate(`/chat/${resp.conversation.id}`);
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
          void navigate(`/chat/${resp.conversationId}`);
        }
      }
    },
    onError: (err) => {
      setActionError(
        formatConnectError(err, "Could not respond to message request."),
      );
    },
  });

  const pendingInvites = (groupInvitesQuery.data?.invites ?? []).filter(
    (inv) => inv.direction === "incoming" && inv.status === "pending",
  );
  const pendingDMRequests = (dmRequestsQuery.data?.requests ?? []).filter(
    (req) => req.direction === "incoming" && req.status === "pending",
  );

  const totalCount = pendingInvites.length + pendingDMRequests.length;
  if (totalCount === 0) {
    return null;
  }

  const isBusy = respondInviteMutation.isPending || respondDMMutation.isPending;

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
                const inviterHost = formatServerHost(inv.inviterBaseUrl);
                const rosterPreview = inv.roster
                  .map((m) => m.displayName)
                  .filter(Boolean)
                  .join(", ");
                const memberCountLabel = `${inv.memberCount} ${inv.memberCount === 1 ? "member" : "members"}`;
                const isRespondingThis =
                  respondInviteMutation.isPending &&
                  respondInviteMutation.variables?.inviteId === inv.inviteId;

                return (
                  <li
                    key={inv.inviteId}
                    className="rounded-xl border border-wk-line bg-wk-side/60 p-3 text-sm"
                  >
                    <div className="flex items-start gap-2.5">
                      <Avatar
                        name={inv.groupName || "Group"}
                        shape="group"
                        size="sm"
                      />
                      <div className="min-w-0 flex-1">
                        <p className="truncate font-semibold text-wk-text">
                          {inv.groupName || "Untitled group"}
                        </p>
                        <p className="mt-0.5 text-xs text-wk-muted">
                          Invited by{" "}
                          <span className="font-medium text-wk-text">
                            {inv.inviterDisplayName || "Unknown"}
                          </span>
                          {inviterHost ? (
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
                        {rosterPreview ? (
                          <p className="mt-1 truncate text-xs text-wk-muted">
                            Members: {rosterPreview}
                          </p>
                        ) : null}
                      </div>
                    </div>
                    <div className="mt-2.5 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() =>
                          respondInviteMutation.mutate({
                            inviteId: inv.inviteId,
                            accept: true,
                          })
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
                  </li>
                );
              })}
            </ul>
          ) : null}

          {pendingDMRequests.length > 0 ? (
            <ul className="space-y-2" aria-label="Direct message requests">
              {pendingDMRequests.map((req) => {
                const peerHost = formatServerHost(req.peerBaseUrl);
                const sharedGroupList = req.sharedGroupNames.filter(Boolean);
                const sharedGroups = sharedGroupList.join(", ");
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
                          {req.peerDisplayName || "Unknown"}
                        </p>
                        {peerHost ? (
                          <p
                            translate="no"
                            className="truncate font-mono text-xs text-wk-muted"
                          >
                            {peerHost}
                          </p>
                        ) : null}
                        {sharedGroups ? (
                          <p className="mt-1 text-xs text-wk-muted">
                            {sharedGroupsLabel}{" "}
                            <span className="text-wk-text">{sharedGroups}</span>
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
        </div>
      ) : null}
    </section>
  );
}
