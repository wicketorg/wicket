import { Code, ConnectError } from "@connectrpc/connect";
import { type QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import type { SubscribeEventsResponse } from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "./api";
import { isUnauthenticatedError } from "./errors";
import {
  updateMessageDeliveryInCache,
  updateMessageStatusInCache,
  upsertMessageInCache,
} from "./messages";

export type WaitFn = (ms: number, signal: AbortSignal) => Promise<void>;

export interface EventStreamOptions {
  enabled?: boolean;
  // Resolves to true when the session is still valid; the stream then reconnects.
  onUnauthenticated?: () => Promise<boolean>;
  initialRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  wait?: WaitFn;
}

const DEFAULT_INITIAL_RETRY_DELAY_MS = 1000;
const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;

export function defaultWait(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.reject(new DOMException("Aborted", "AbortError"));
  }
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export function applyEventToCache(
  queryClient: QueryClient,
  resp: SubscribeEventsResponse,
): void {
  switch (resp.event.case) {
    case "messageCreated": {
      const msg = resp.event.value.message;
      if (msg) {
        const updated = upsertMessageInCache(queryClient, msg);
        if (!updated) {
          void queryClient.invalidateQueries({
            queryKey: queryKeys.messages(msg.conversationId),
          });
        }
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      break;
    }
    case "messageStatusChanged": {
      const change = resp.event.value;
      const updated = updateMessageStatusInCache(queryClient, change);
      if (!updated) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.messages(change.conversationId),
        });
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      break;
    }
    case "contactAdded": {
      void queryClient.invalidateQueries({ queryKey: queryKeys.contacts });
      void queryClient.invalidateQueries({ queryKey: queryKeys.invites });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupMembersRoot,
      });
      break;
    }
    case "contactRemoved": {
      const removed = resp.event.value;
      queryClient.removeQueries({
        queryKey: queryKeys.messages(removed.conversationId),
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.contacts });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupMembersRoot,
      });
      break;
    }
    case "groupUpdated": {
      const convId = resp.event.value.conversation?.id;
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      if (convId) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.groupMembers(convId),
        });
      }
      break;
    }
    case "groupInviteReceived": {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupInvites,
      });
      break;
    }
    case "groupInviteUpdated": {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupInvites,
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      break;
    }
    case "dmRequestReceived": {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.dmRequests,
      });
      break;
    }
    case "dmRequestUpdated": {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.dmRequests,
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.contacts });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.groupMembersRoot,
      });
      break;
    }
    case "messageDeliveryChanged": {
      const change = resp.event.value;
      const updated = updateMessageDeliveryInCache(queryClient, change);
      if (!updated) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.messages(change.conversationId),
        });
      }
      if (change.conversationId) {
        void queryClient.invalidateQueries({
          queryKey: queryKeys.groupMembers(change.conversationId),
        });
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.messageDeliveries(change.messageId),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
      break;
    }
    default:
      break;
  }
}

export function useEventStream(options: EventStreamOptions = {}): void {
  const {
    enabled = true,
    onUnauthenticated,
    initialRetryDelayMs = DEFAULT_INITIAL_RETRY_DELAY_MS,
    maxRetryDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
    wait = defaultWait,
  } = options;

  const { client } = useWicketClients();
  const queryClient = useQueryClient();

  const onUnauthenticatedRef = useRef(onUnauthenticated);
  const waitRef = useRef(wait);

  useEffect(() => {
    onUnauthenticatedRef.current = onUnauthenticated;
    waitRef.current = wait;
  }, [onUnauthenticated, wait]);

  useEffect(() => {
    if (!enabled) {
      return;
    }

    const controller = new AbortController();

    const run = async () => {
      let afterEventId = 0n;
      let retryDelayMs = initialRetryDelayMs;
      let needsResync = false;

      while (!controller.signal.aborted) {
        try {
          const stream = client.subscribeEvents(
            { afterEventId },
            { signal: controller.signal },
          );
          if (needsResync) {
            needsResync = false;
            void Promise.all([
              queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
              queryClient.invalidateQueries({
                queryKey: queryKeys.conversations,
              }),
              queryClient.invalidateQueries({ queryKey: queryKeys.invites }),
              queryClient.invalidateQueries({
                queryKey: queryKeys.groupInvites,
              }),
              queryClient.invalidateQueries({
                queryKey: queryKeys.dmRequests,
              }),
              queryClient.invalidateQueries({
                queryKey: queryKeys.groupMembersRoot,
              }),
              queryClient.invalidateQueries({
                queryKey: queryKeys.messagesRoot,
              }),
            ]);
          }
          for await (const resp of stream) {
            if (controller.signal.aborted) {
              return;
            }
            retryDelayMs = initialRetryDelayMs;
            if (resp.eventId > 0n && resp.eventId <= afterEventId) {
              continue;
            }
            if (resp.eventId > afterEventId) {
              afterEventId = resp.eventId;
            }
            applyEventToCache(queryClient, resp);
          }
        } catch (err) {
          if (controller.signal.aborted) {
            return;
          }
          if (isUnauthenticatedError(err)) {
            const stillSignedIn = await onUnauthenticatedRef.current?.();
            if (!stillSignedIn || controller.signal.aborted) {
              return;
            }
          }
          if (
            err instanceof ConnectError &&
            err.code === Code.FailedPrecondition
          ) {
            afterEventId = 0n;
            needsResync = true;
          }
        }

        if (controller.signal.aborted) {
          return;
        }

        if (afterEventId === 0n) {
          needsResync = true;
        }

        const delay = retryDelayMs;
        retryDelayMs = Math.min(retryDelayMs * 2, maxRetryDelayMs);

        try {
          await waitRef.current(delay, controller.signal);
        } catch {
          return;
        }
      }
    };

    void run();

    return () => {
      controller.abort();
    };
  }, [client, enabled, initialRetryDelayMs, maxRetryDelayMs, queryClient]);
}
