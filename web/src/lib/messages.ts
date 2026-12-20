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

export interface UpsertMessageOptions {
  allowRetryTransition?: boolean;
}

function shouldKeepExistingStatus(
  existing: Message,
  incoming: Message,
  options?: UpsertMessageOptions,
): boolean {
  if (incoming.status !== MessageStatus.PENDING) {
    return false;
  }
  if (existing.status === MessageStatus.SENT) {
    return true;
  }
  if (
    existing.status === MessageStatus.FAILED &&
    !options?.allowRetryTransition
  ) {
    return true;
  }
  if (
    existing.status === MessageStatus.PENDING &&
    (existing.deliveredCount > incoming.deliveredCount ||
      (!options?.allowRetryTransition &&
        existing.failedCount > incoming.failedCount))
  ) {
    return true;
  }
  return false;
}

/**
 * Inserts or updates a message in the conversation's infinite query cache.
 * Returns true if the conversation already had cached pages that were updated.
 */
export function upsertMessageInCache(
  queryClient: QueryClient,
  message: Message,
  options?: UpsertMessageOptions,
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
        const nextMessage =
          current && shouldKeepExistingStatus(current, message, options)
            ? {
                ...message,
                status: current.status,
                errorMessage: current.errorMessage,
                deliveredCount: current.deliveredCount,
                pendingCount: current.pendingCount,
                failedCount: current.failedCount,
              }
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
          nextMessages[idx] = {
            ...current,
            status: update.status,
            errorMessage: update.errorMessage,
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
          nextMessages[idx] = {
            ...current,
            status: update.status,
            deliveredCount: update.deliveredCount,
            pendingCount: update.pendingCount,
            failedCount: update.failedCount,
          };
        }
        return { ...page, messages: nextMessages };
      });
      return found ? { ...existing, pages: nextPages } : existing;
    },
  );
  return found;
}
