import { useQuery } from "@tanstack/react-query";
import { Link, NavLink } from "react-router";
import { MessageDirection, MessageStatus } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import { formatMessageStatus } from "../lib/messages";
import { Avatar } from "./Avatar";

function statusBadgeClass(status: MessageStatus): string {
  switch (status) {
    case MessageStatus.FAILED:
      return "bg-red-100 text-red-800 dark:bg-red-950/70 dark:text-red-300";
    case MessageStatus.SENT:
      return "bg-wk-soft text-wk-soft-text";
    case MessageStatus.PENDING:
      return "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200";
    default:
      return "bg-wk-raised text-wk-muted";
  }
}

export interface ConversationListProps {
  className?: string;
}

export function ConversationList({ className }: ConversationListProps) {
  const { client } = useWicketClients();

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const conversations = conversationsQuery.data?.conversations ?? [];

  if (conversationsQuery.isLoading) {
    return (
      <div
        role="status"
        className={`rounded-xl border border-wk-line bg-wk-bg px-4 py-5 text-sm text-wk-muted ${className ?? ""}`}
      >
        Loading conversations…
      </div>
    );
  }

  if (conversationsQuery.isError) {
    return (
      <div
        role="alert"
        className={`rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200 ${className ?? ""}`}
      >
        <p>
          {formatConnectError(
            conversationsQuery.error,
            "Could not load conversations.",
          )}
        </p>
        <button
          type="button"
          onClick={() => void conversationsQuery.refetch()}
          className="mt-3 min-h-11 rounded-xl bg-red-700 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
        >
          Try again
        </button>
      </div>
    );
  }

  if (conversations.length === 0) {
    return (
      <div
        className={`rounded-xl border border-wk-line bg-wk-bg p-5 text-sm text-wk-muted ${className ?? ""}`}
      >
        <p>
          No conversations yet. Start by adding a contact or creating an invite
          link.
        </p>
        <Link
          to="/contacts"
          className="mt-3 inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
        >
          Go to Contacts
        </Link>
      </div>
    );
  }

  return (
    <nav
      aria-label="Chats"
      className={`flex flex-col gap-0.5 ${className ?? ""}`}
    >
      {conversations.map((conv) => {
        const peerName = conv.peer?.displayName || "Unknown contact";
        const lastMsg = conv.lastMessage;
        const statusLabel =
          lastMsg?.direction === MessageDirection.OUTGOING
            ? formatMessageStatus(lastMsg.status)
            : null;
        const timestampMs =
          lastMsg && lastMsg.createdAtUnixMs > 0n
            ? lastMsg.createdAtUnixMs
            : conv.updatedAtUnixMs;

        return (
          <NavLink
            key={conv.id}
            to={`/chat/${conv.id}`}
            className={({ isActive }) =>
              `flex min-h-11 items-center gap-3 rounded-xl px-3 py-2.5 text-wk-text transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-wk-accent ${
                isActive ? "bg-wk-raised" : "hover:bg-wk-raised/60"
              }`
            }
          >
            <Avatar name={peerName} size="lg" />
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <div className="flex items-baseline justify-between gap-2">
                <span className="min-w-0 flex-1 truncate text-[15px] font-semibold text-wk-text">
                  {peerName}
                </span>
                {timestampMs > 0n ? (
                  <span className="shrink-0 text-xs tabular-nums text-wk-muted">
                    {formatTimestamp(timestampMs)}
                  </span>
                ) : null}
              </div>
              <div className="flex items-center gap-2">
                {lastMsg ? (
                  <p className="min-w-0 flex-1 truncate text-[13px] text-wk-muted">
                    {lastMsg.body}
                  </p>
                ) : (
                  <p className="min-w-0 flex-1 truncate text-[13px] italic text-wk-muted">
                    No messages yet
                  </p>
                )}
                {statusLabel && lastMsg ? (
                  <span
                    className={`shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(lastMsg.status)}`}
                  >
                    {statusLabel}
                  </span>
                ) : null}
              </div>
            </div>
          </NavLink>
        );
      })}
    </nav>
  );
}
