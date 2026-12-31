import type { InfiniteData, QueryClient } from "@tanstack/react-query";
import {
  type ListMessagesResponse,
  type Message,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { queryKeys } from "./api";

export const MAX_MESSAGE_BYTES = 64 * 1024;
export const MESSAGE_PAGE_SIZE = 50;

const utf8Encoder = new TextEncoder();

export function getUtf8ByteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

export function formatMessageStatus(status: MessageStatus): string | null {
  switch (status) {
    case MessageStatus.PENDING:
      return "Pending";
    case MessageStatus.SENT:
      return "Sent";
    case MessageStatus.FAILED:
      return "Failed";
    default:
      return null;
  }
}

/**
 * Flattens newest-first infinite query pages into a deduplicated oldest-to-newest
 * list for chronological rendering.
 */
export function flattenChronologicalMessages(
  data: InfiniteData<ListMessagesResponse> | undefined,
): Message[] {
  if (!data) {
    return [];
  }
  const seen = new Set<string>();
  const newestFirst: Message[] = [];
  for (const page of data.pages) {
    for (const msg of page.messages) {
      if (!seen.has(msg.id)) {
        seen.add(msg.id);
        newestFirst.push(msg);
      }
    }
  }
  return newestFirst.reverse();
}

export interface MessageStatusSnapshot {
  status: MessageStatus;
  errorMessage: string;
  deliveredCount: number;
  pendingCount: number;
  failedCount: number;
  statusVersion?: bigint;
}

function toStatusSnapshot(msg: Message): MessageStatusSnapshot {
  return {
    status: msg.status,
    errorMessage: msg.errorMessage,
    deliveredCount: msg.deliveredCount,
    pendingCount: msg.pendingCount,
    failedCount: msg.failedCount,
    statusVersion: msg.statusVersion,
  };
}

/**
 * Pure monotonic state transition for cached message delivery status and
 * per-recipient counts. When both snapshots carry a positive server-assigned
 * statusVersion, higher versions always win (handling FAILED -> PENDING
 * retries deterministically) and equal/lower versions are ignored. When either
 * snapshot is unversioned (0n), safe monotonic guards apply.
 */
export function mergeMessageStatus(
  current: MessageStatusSnapshot,
  incoming: MessageStatusSnapshot,
): MessageStatusSnapshot {
  const currentVersion = current.statusVersion ?? 0n;
  const incomingVersion = incoming.statusVersion ?? 0n;

  if (currentVersion > 0n && incomingVersion > 0n) {
    if (incomingVersion < currentVersion) {
      return current;
    }
    if (incomingVersion > currentVersion) {
      return incoming;
    }
    return current;
  }

  if (current.status === MessageStatus.RECEIVED) {
    if (incoming.status !== MessageStatus.RECEIVED) {
      return current;
    }
    return incoming;
  }

  if (current.status === MessageStatus.SENT) {
    if (
      incoming.status !== MessageStatus.SENT ||
      incoming.deliveredCount < current.deliveredCount
    ) {
      return current;
    }
    return incoming;
  }

  if (incoming.deliveredCount < current.deliveredCount) {
    return current;
  }

  if (current.status === MessageStatus.FAILED) {
    if (incoming.status === MessageStatus.PENDING) {
      return current;
    }
    return incoming;
  }

  if (
    current.status === MessageStatus.PENDING &&
    incoming.status === MessageStatus.PENDING &&
    incoming.failedCount < current.failedCount
  ) {
    return current;
  }

  return incoming;
}

/**
 * Inserts or updates a message in the conversation's infinite query cache.
 * Returns true if the conversation already had cached pages that were updated.
 */
export function upsertMessageInCache(
  queryClient: QueryClient,
  message: Message,
): boolean {
  let updated = false;
  queryClient.setQueryData<InfiniteData<ListMessagesResponse>>(
    queryKeys.messages(message.conversationId),
    (existing) => {
      if (!existing || existing.pages.length === 0) {
        return existing;
      }
      updated = true;

      let replaced = false;
      const pagesWithReplace = existing.pages.map((page) => {
        const idx = page.messages.findIndex((m) => m.id === message.id);
        if (idx === -1) {
          return page;
        }
        replaced = true;
        const current = page.messages[idx];
        const nextMessage = current
          ? (() => {
              const merged = mergeMessageStatus(
                toStatusSnapshot(current),
                toStatusSnapshot(message),
              );
              return {
                ...message,
                ...merged,
                statusVersion: merged.statusVersion ?? current.statusVersion,
              };
            })()
          : message;
        const nextMessages = [...page.messages];
        nextMessages[idx] = nextMessage;
        return { ...page, messages: nextMessages };
      });

      if (replaced) {
        return { ...existing, pages: pagesWithReplace };
      }

      const [firstPage, ...restPages] = existing.pages;
      if (!firstPage) {
        return existing;
      }
      return {
        ...existing,
        pages: [
          { ...firstPage, messages: [message, ...firstPage.messages] },
          ...restPages,
        ],
      };
    },
  );
  return updated;
}

/**
 * Updates the delivery status and error message of a cached message.
 * Returns true if the message was found in cache and updated.
 */
export function updateMessageStatusInCache(
  queryClient: QueryClient,
  update: {
    conversationId: string;
    messageId: string;
    status: MessageStatus;
    errorMessage: string;
    statusVersion?: bigint;
  },
): boolean {
  let found = false;
  queryClient.setQueryData<InfiniteData<ListMessagesResponse>>(
    queryKeys.messages(update.conversationId),
    (existing) => {
      if (!existing || existing.pages.length === 0) {
        return existing;
      }
      const nextPages = existing.pages.map((page) => {
        const idx = page.messages.findIndex((m) => m.id === update.messageId);
        if (idx === -1) {
          return page;
        }
        found = true;
        const nextMessages = [...page.messages];
        const current = nextMessages[idx];
        if (current) {
          const currentSnapshot = toStatusSnapshot(current);
          const incomingVersion = update.statusVersion ?? 0n;
          const merged =
            currentSnapshot.statusVersion &&
            incomingVersion === currentSnapshot.statusVersion &&
            currentSnapshot.status === update.status
              ? {
                  ...currentSnapshot,
                  errorMessage: update.errorMessage,
                }
              : mergeMessageStatus(currentSnapshot, {
                  ...currentSnapshot,
                  status: update.status,
                  errorMessage: update.errorMessage,
                  statusVersion: incomingVersion,
                });
          nextMessages[idx] = {
            ...current,
            ...merged,
            statusVersion: merged.statusVersion ?? current.statusVersion,
          };
        }
        return { ...page, messages: nextMessages };
      });
      return found ? { ...existing, pages: nextPages } : existing;
    },
  );
  return found;
}

/**
 * Updates per-recipient delivery counts and aggregated status of a cached message.
 * Returns true if the message was found in cache and updated.
 */
export function updateMessageDeliveryInCache(
  queryClient: QueryClient,
  update: {
    conversationId: string;
    messageId: string;
    status: MessageStatus;
    deliveredCount: number;
    pendingCount: number;
    failedCount: number;
    statusVersion?: bigint;
  },
): boolean {
  let found = false;
  queryClient.setQueryData<InfiniteData<ListMessagesResponse>>(
    queryKeys.messages(update.conversationId),
    (existing) => {
      if (!existing || existing.pages.length === 0) {
        return existing;
      }
      const nextPages = existing.pages.map((page) => {
        const idx = page.messages.findIndex((m) => m.id === update.messageId);
        if (idx === -1) {
          return page;
        }
        found = true;
        const nextMessages = [...page.messages];
        const current = nextMessages[idx];
        if (current) {
          const currentSnapshot = toStatusSnapshot(current);
          const incomingVersion = update.statusVersion ?? 0n;
          const merged =
            currentSnapshot.statusVersion &&
            incomingVersion === currentSnapshot.statusVersion &&
            currentSnapshot.status === update.status
              ? {
                  ...currentSnapshot,
                  deliveredCount: update.deliveredCount,
                  pendingCount: update.pendingCount,
                  failedCount: update.failedCount,
                }
              : mergeMessageStatus(currentSnapshot, {
                  ...currentSnapshot,
                  status: update.status,
                  deliveredCount: update.deliveredCount,
                  pendingCount: update.pendingCount,
                  failedCount: update.failedCount,
                  statusVersion: incomingVersion,
                });
          nextMessages[idx] = {
            ...current,
            ...merged,
            statusVersion: merged.statusVersion ?? current.statusVersion,
          };
        }
        return { ...page, messages: nextMessages };
      });
      return found ? { ...existing, pages: nextPages } : existing;
    },
  );
  return found;
}
