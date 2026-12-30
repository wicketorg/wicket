import { Code, ConnectError } from "@connectrpc/connect";
import { type QueryClient, useQueryClient } from "@tanstack/react-query";
import {
  createContext,
  startTransition,
  use,
  useEffect,
  useRef,
  useState,
} from "react";
import type {
  Message,
  PairingPayloadSubmitted,
  PendingSenderKeyDistribution,
  SubscribeEventsResponse,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "./api";
import { isUnauthenticatedError } from "./errors";
import {
  updateMessageDeliveryInCache,
  updateMessageStatusInCache,
  upsertMessageInCache,
} from "./messages";

export type EventStreamStatus =
  "connecting" | "connected" | "reconnecting" | "offline";

export const EventStreamStatusContext =
  createContext<EventStreamStatus>("connected");

export function useEventStreamStatus(): EventStreamStatus {
  return use(EventStreamStatusContext);
}

export type WaitFn = (ms: number, signal: AbortSignal) => Promise<void>;

export interface EventStreamOptions {
  enabled?: boolean;
  // Resolves to true when the session is still valid; the stream then reconnects.
  onUnauthenticated?: () => Promise<boolean>;
  onSenderKeyDistribution?: (dist: PendingSenderKeyDistribution) => void;
  onPairingPayloadSubmitted?: (payload: PairingPayloadSubmitted) => void;
  onGroupMembershipChange?: (msg: Message) => void;
  onPeerKeyRotated?: (actorIsSelf: boolean, actorPeerId: string) => void;
  onReconnect?: () => void;
  initialRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  wait?: WaitFn;
  random?: () => number;
}

const DEFAULT_INITIAL_RETRY_DELAY_MS = 1000;
const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;

function isNavigatorOffline(): boolean {
  return typeof navigator !== "undefined" && navigator.onLine === false;
}

function getInitialStatus(): EventStreamStatus {
  return isNavigatorOffline() ? "offline" : "connecting";
}

function invalidateAllStreamQueries(queryClient: QueryClient): void {
  void Promise.all([
    queryClient.invalidateQueries({ queryKey: queryKeys.contacts }),
    queryClient.invalidateQueries({ queryKey: queryKeys.conversations }),
    queryClient.invalidateQueries({ queryKey: queryKeys.invites }),
    queryClient.invalidateQueries({ queryKey: queryKeys.groupInvites }),
    queryClient.invalidateQueries({ queryKey: queryKeys.dmRequests }),
    queryClient.invalidateQueries({ queryKey: queryKeys.groupMembersRoot }),
    queryClient.invalidateQueries({ queryKey: queryKeys.messagesRoot }),
  ]);
}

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
      const updated = updateMessageStatusInCache(queryClient, change, {
        allowRetryTransition: true,
      });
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
      const updated = updateMessageDeliveryInCache(queryClient, change, {
        allowRetryTransition: true,
      });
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

export function useEventStream(
  options: EventStreamOptions = {},
): EventStreamStatus {
  const {
    enabled = true,
    onUnauthenticated,
    onSenderKeyDistribution,
    onPairingPayloadSubmitted,
    onGroupMembershipChange,
    onPeerKeyRotated,
    onReconnect,
    initialRetryDelayMs = DEFAULT_INITIAL_RETRY_DELAY_MS,
    maxRetryDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
    wait = defaultWait,
    random = Math.random,
  } = options;

  const { client } = useWicketClients();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<EventStreamStatus>(getInitialStatus);

  const onUnauthenticatedRef = useRef(onUnauthenticated);
  const onSenderKeyDistributionRef = useRef(onSenderKeyDistribution);
  const onPairingPayloadSubmittedRef = useRef(onPairingPayloadSubmitted);
  const onGroupMembershipChangeRef = useRef(onGroupMembershipChange);
  const onPeerKeyRotatedRef = useRef(onPeerKeyRotated);
  const onReconnectRef = useRef(onReconnect);
  const waitRef = useRef(wait);
  const randomRef = useRef(random);

  useEffect(() => {
    onUnauthenticatedRef.current = onUnauthenticated;
    onSenderKeyDistributionRef.current = onSenderKeyDistribution;
    onPairingPayloadSubmittedRef.current = onPairingPayloadSubmitted;
    onGroupMembershipChangeRef.current = onGroupMembershipChange;
    onPeerKeyRotatedRef.current = onPeerKeyRotated;
    onReconnectRef.current = onReconnect;
    waitRef.current = wait;
    randomRef.current = random;
  }, [
    onUnauthenticated,
    onSenderKeyDistribution,
    onPairingPayloadSubmitted,
    onGroupMembershipChange,
    onPeerKeyRotated,
    onReconnect,
    wait,
    random,
  ]);

  useEffect(() => {
    if (!enabled) {
      return;
    }

    const controller = new AbortController();
    let sleepController: AbortController | null = null;

    const cancelSleep = () => {
      sleepController?.abort();
    };

    const setStatusTransition = (
      next:
        | EventStreamStatus
        | ((prev: EventStreamStatus) => EventStreamStatus),
    ) => {
      startTransition(() => {
        setStatus(next);
      });
    };

    const onOffline = () => {
      setStatusTransition("offline");
    };

    const onOnline = () => {
      if (!isNavigatorOffline()) {
        setStatusTransition((prev) =>
          prev === "offline" ? "reconnecting" : prev,
        );
      }
      cancelSleep();
    };

    const onVisibilityChange = () => {
      if (
        typeof document !== "undefined" &&
        document.visibilityState === "visible"
      ) {
        cancelSleep();
      }
    };

    if (typeof window !== "undefined") {
      window.addEventListener("offline", onOffline);
      window.addEventListener("online", onOnline);
    }
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }

    setStatusTransition(getInitialStatus());

    const run = async () => {
      let afterEventId = 0n;
      let retryDelayMs = initialRetryDelayMs;
      let needsResync = false;
      let hasConnectedOnce = false;

      while (!controller.signal.aborted) {
        try {
          const stream = client.subscribeEvents(
            { afterEventId },
            { signal: controller.signal },
          );
          for await (const resp of stream) {
            if (controller.signal.aborted) {
              return;
            }
            setStatusTransition("connected");
            if (resp.event.case === "streamReady") {
              retryDelayMs = initialRetryDelayMs;
              const cursor = resp.event.value.cursor;
              if (cursor > afterEventId) {
                afterEventId = cursor;
              }
              if (needsResync) {
                needsResync = false;
                invalidateAllStreamQueries(queryClient);
              }
              if (hasConnectedOnce) {
                onReconnectRef.current?.();
              } else {
                hasConnectedOnce = true;
              }
              continue;
            }
            if (resp.eventId > 0n && resp.eventId <= afterEventId) {
              continue;
            }
            if (resp.eventId > afterEventId) {
              afterEventId = resp.eventId;
            }
            if (
              resp.event.case === "senderKeyDistributionReceived" &&
              resp.event.value.distribution
            ) {
              onSenderKeyDistributionRef.current?.(
                resp.event.value.distribution,
              );
            }
            if (resp.event.case === "pairingPayloadSubmitted") {
              onPairingPayloadSubmittedRef.current?.(resp.event.value);
            }
            if (resp.event.case === "messageCreated") {
              const createdMsg = resp.event.value.message;
              const evType = createdMsg?.systemEvent?.type;
              if (
                createdMsg?.isSystem &&
                (evType === "MEMBER_REMOVED" ||
                  evType === "MEMBER_LEFT" ||
                  evType === "MEMBER_JOINED")
              ) {
                onGroupMembershipChangeRef.current?.(createdMsg);
              } else if (
                createdMsg?.isSystem &&
                evType === "peer_key_rotated"
              ) {
                onPeerKeyRotatedRef.current?.(
                  Boolean(createdMsg.systemEvent?.actorIsSelf),
                  createdMsg.systemEvent?.actorPeerId ?? "",
                );
              }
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

        setStatusTransition(isNavigatorOffline() ? "offline" : "reconnecting");

        const halfDelay = retryDelayMs / 2;
        const delay = halfDelay + randomRef.current() * halfDelay;
        retryDelayMs = Math.min(retryDelayMs * 2, maxRetryDelayMs);

        const sleepAbort = new AbortController();
        sleepController = sleepAbort;
        const onEffectAbort = () => sleepAbort.abort();
        controller.signal.addEventListener("abort", onEffectAbort, {
          once: true,
        });

        try {
          await waitRef.current(delay, sleepAbort.signal);
        } catch {
          // Interrupted by online, visibilitychange, or unmount.
        } finally {
          controller.signal.removeEventListener("abort", onEffectAbort);
          if (sleepController === sleepAbort) {
            sleepController = null;
          }
        }
      }
    };

    void run();

    return () => {
      controller.abort();
      if (typeof window !== "undefined") {
        window.removeEventListener("offline", onOffline);
        window.removeEventListener("online", onOnline);
      }
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [client, enabled, initialRetryDelayMs, maxRetryDelayMs, queryClient]);

  return status;
}
