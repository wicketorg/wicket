import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { MessageDirection, MessageStatus } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import { formatMessageStatus } from "../lib/messages";

function statusBadgeClass(status: MessageStatus): string {
  switch (status) {
    case MessageStatus.FAILED:
      return "bg-red-100 text-red-800 dark:bg-red-950/70 dark:text-red-300";
    case MessageStatus.SENT:
      return "bg-teal-50 text-teal-800 dark:bg-teal-950/70 dark:text-teal-300";
    case MessageStatus.PENDING:
      return "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200";
    default:
      return "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300";
  }
}

export function ChatsPage() {
  const { client } = useWicketClients();

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const conversations = conversationsQuery.data?.conversations ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Chats
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Your 1-on-1 conversations.
        </p>
      </div>

      {conversationsQuery.isLoading ? (
        <div
          role="status"
          className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-500 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400"
        >
          Loading conversations…
        </div>
      ) : conversationsQuery.isError ? (
        <div
          role="alert"
          className="rounded-2xl border border-red-200 bg-red-50 p-5 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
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
            className="mt-3 rounded-lg bg-red-700 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-red-950"
          >
            Try again
          </button>
        </div>
      ) : conversations.length === 0 ? (
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          <p>
            No conversations yet. Start by adding a contact or creating an
            invite link.
          </p>
          <Link
            to="/contacts"
            className="mt-3 inline-flex rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
          >
            Go to Contacts
          </Link>
        </div>
      ) : (
        <ul className="divide-y divide-slate-200 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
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
              <li key={conv.id}>
                <Link
                  to={`/chat/${conv.id}`}
                  className="flex items-start justify-between gap-3 px-4 py-3.5 transition-colors hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-teal-600 dark:hover:bg-slate-800/60 dark:focus-visible:ring-teal-400"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {peerName}
                      </span>
                      {timestampMs > 0n ? (
                        <span className="shrink-0 text-xs tabular-nums text-slate-500 dark:text-slate-400">
                          {formatTimestamp(timestampMs)}
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-1 flex items-center gap-2">
                      {lastMsg ? (
                        <p className="min-w-0 flex-1 truncate text-sm text-slate-600 dark:text-slate-400">
                          {lastMsg.body}
                        </p>
                      ) : (
                        <p className="min-w-0 flex-1 truncate text-sm italic text-slate-400 dark:text-slate-500">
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
                </Link>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
