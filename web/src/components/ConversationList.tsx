import { useQuery } from "@tanstack/react-query";
import { Link, NavLink } from "react-router";
import {
  type Contact,
  type Conversation,
  MessageDirection,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import {
  useDecryptedContactNames,
  useDecryptedGroupNames,
  useDecryptedMessages,
} from "../lib/e2ee/hooks";
import {
  DECRYPTING_PREVIEW,
  ENCRYPTED_PREVIEW_LOCKED,
  UNDECRYPTABLE_TEXT,
} from "../lib/e2ee/manager";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import { extractVerifiedHost, formatSystemEvent } from "../lib/identity";
import { formatMessageStatus } from "../lib/messages";
import { Avatar } from "./Avatar";
import { PendingRequestsSection } from "./PendingRequestsSection";

function statusBadgeClass(status: MessageStatus, hasFailed = false): string {
  if (hasFailed || status === MessageStatus.FAILED) {
    return "bg-red-100 text-red-800 dark:bg-red-950/70 dark:text-red-300";
  }
  switch (status) {
    case MessageStatus.SENT:
      return "bg-wk-soft text-wk-soft-text";
    case MessageStatus.PENDING:
      return "bg-amber-100 text-amber-900 dark:bg-amber-950/70 dark:text-amber-200";
    default:
      return "bg-wk-raised text-wk-muted";
  }
}

function formatConversationPreview(
  conv: Conversation,
  resolvePeerName: (peerId: string, convPeer?: Conversation["peer"]) => string,
  decryptedBody: string | undefined,
  unlocked: boolean,
  isUndecryptable: boolean,
): string | null {
  const lastMsg = conv.lastMessage;
  if (!lastMsg) {
    return null;
  }
  if (lastMsg.systemEvent) {
    return formatSystemEvent(lastMsg.systemEvent, (peerId) =>
      resolvePeerName(peerId, conv.peer),
    );
  }
  const body =
    decryptedBody ??
    (!unlocked
      ? ENCRYPTED_PREVIEW_LOCKED
      : isUndecryptable
        ? UNDECRYPTABLE_TEXT
        : DECRYPTING_PREVIEW);
  if (conv.kind !== "group" || lastMsg.isSystem) {
    return body;
  }
  if (lastMsg.direction === MessageDirection.OUTGOING) {
    return `You: ${body}`;
  }
  const senderName =
    (lastMsg.senderPeerId
      ? resolvePeerName(lastMsg.senderPeerId, conv.peer)
      : "") || lastMsg.senderDisplayName;
  if (senderName) {
    return `${senderName}: ${body}`;
  }
  return body;
}

export interface ConversationListProps {
  className?: string;
}

export function ConversationList({ className }: ConversationListProps) {
  const { client } = useWicketClients();
  const e2ee = useE2EE();

  const conversationsQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
  });

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
  });

  const conversations = conversationsQuery.data?.conversations ?? [];
  const contacts = contactsQuery.data?.contacts ?? [];
  const decryptedGroupNames = useDecryptedGroupNames(conversations);
  const decryptedContactNames = useDecryptedContactNames(contacts);
  const lastMessages = conversations
    .map((c) => c.lastMessage)
    .filter((m): m is NonNullable<typeof m> => Boolean(m));
  const decryptedLastMessages = useDecryptedMessages(lastMessages);

  const contactById = new Map<string, Contact>();
  for (const contact of contacts) {
    if (contact.id) {
      contactById.set(contact.id, contact);
    }
  }
  const resolvePeerName = (
    peerId: string,
    convPeer?: Conversation["peer"],
  ): string => {
    const contact = contactById.get(peerId);
    const matchingPeer = convPeer?.id === peerId ? convPeer : undefined;
    const name =
      decryptedContactNames.get(peerId)?.trim() ||
      contact?.displayName.trim() ||
      matchingPeer?.displayName.trim();
    if (name) {
      return name;
    }
    return extractVerifiedHost(contact?.baseUrl || matchingPeer?.baseUrl || "");
  };

  return (
    <div className={className}>
      <PendingRequestsSection />

      {conversationsQuery.isLoading ? (
        <div
          role="status"
          className="rounded-xl border border-wk-line bg-wk-bg px-4 py-5 text-sm text-wk-muted"
        >
          Loading conversations…
        </div>
      ) : conversationsQuery.isError ? (
        <div
          role="alert"
          className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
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
      ) : conversations.length === 0 ? (
        <div className="rounded-xl border border-wk-line bg-wk-bg p-5 text-sm text-wk-muted">
          <p>
            No conversations yet. Start by adding a contact or creating an
            invite link.
          </p>
          <Link
            to="/contacts"
            className="mt-3 inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
          >
            Go to Contacts
          </Link>
        </div>
      ) : (
        <nav aria-label="Chats" className="flex flex-col gap-0.5">
          {conversations.map((conv) => {
            const isGroup = conv.kind === "group";
            const title = isGroup
              ? decryptedGroupNames.get(conv.id) || "Untitled group"
              : (conv.peer?.id
                  ? decryptedContactNames.get(conv.peer.id)
                  : undefined) ||
                conv.peer?.displayName ||
                "Unknown contact";
            const lastMsg = conv.lastMessage;
            const preview = formatConversationPreview(
              conv,
              resolvePeerName,
              lastMsg ? decryptedLastMessages.get(lastMsg.id) : undefined,
              e2ee.status === "unlocked",
              lastMsg
                ? e2ee.manager.isMessageUndecryptable(
                    lastMsg.conversationId,
                    lastMsg.id,
                  )
                : false,
            );
            const hasGroupFailure =
              isGroup &&
              lastMsg?.direction === MessageDirection.OUTGOING &&
              lastMsg.failedCount > 0;
            const statusLabel =
              lastMsg?.direction === MessageDirection.OUTGOING &&
              !lastMsg.isSystem
                ? hasGroupFailure
                  ? "Failed"
                  : formatMessageStatus(lastMsg.status)
                : null;
            const timestampMs =
              lastMsg && lastMsg.createdAtUnixMs > 0n
                ? lastMsg.createdAtUnixMs
                : conv.updatedAtUnixMs;
            const memberCountLabel = isGroup
              ? `${conv.memberCount} ${conv.memberCount === 1 ? "member" : "members"}`
              : null;

            return (
              <NavLink
                key={conv.id}
                to={`/chat/${encodeURIComponent(conv.id)}`}
                className={({ isActive }) =>
                  `flex min-h-11 items-center gap-3 rounded-xl px-3 py-2.5 text-wk-text transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-wk-accent ${
                    isActive ? "bg-wk-raised" : "hover:bg-wk-raised/60"
                  }`
                }
              >
                <Avatar
                  name={title}
                  size="lg"
                  shape={isGroup ? "group" : "circle"}
                />
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <div className="flex min-w-0 flex-1 items-center gap-1.5">
                      <span className="min-w-0 truncate text-[15px] font-semibold text-wk-text">
                        <bdi>{title}</bdi>
                      </span>
                      {isGroup ? (
                        <span className="shrink-0 rounded-full bg-wk-raised px-1.5 py-0.5 text-[10px] font-medium text-wk-muted">
                          Group
                        </span>
                      ) : null}
                    </div>
                    {timestampMs > 0n ? (
                      <span className="shrink-0 text-xs tabular-nums text-wk-muted">
                        {formatTimestamp(timestampMs)}
                      </span>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    {preview !== null ? (
                      <p className="min-w-0 flex-1 truncate text-[13px] text-wk-muted">
                        <bdi>{preview}</bdi>
                      </p>
                    ) : (
                      <p className="min-w-0 flex-1 truncate text-[13px] italic text-wk-muted">
                        {memberCountLabel ?? "No messages yet"}
                      </p>
                    )}
                    {isGroup && preview !== null && memberCountLabel ? (
                      <span className="shrink-0 text-[11px] tabular-nums text-wk-muted">
                        {memberCountLabel}
                      </span>
                    ) : null}
                    {statusLabel && lastMsg ? (
                      <span
                        className={`shrink-0 rounded-full px-2 py-0.5 text-[11px] font-medium ${statusBadgeClass(lastMsg.status, hasGroupFailure)}`}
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
      )}
    </div>
  );
}
