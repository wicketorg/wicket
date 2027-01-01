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
  | "disabled"
  | "offline"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "unauthenticated";

export interface ActiveEventStreamFields {
  readonly afterEventId: bigint;
  readonly retryDelayMs: number;
  readonly needsResync: boolean;
  readonly hasConnectedOnce: boolean;
}

export type EventStreamState =
  | { readonly phase: "disabled" }
  | ({ readonly phase: "offline" } & ActiveEventStreamFields)
  | ({ readonly phase: "connecting" } & ActiveEventStreamFields)
  | ({ readonly phase: "connected" } & ActiveEventStreamFields)
  | ({ readonly phase: "reconnecting" } & ActiveEventStreamFields)
  | { readonly phase: "unauthenticated" };

export interface EventStreamConfig {
  readonly initialRetryDelayMs: number;
  readonly maxRetryDelayMs: number;
}

export type EventStreamAction =
  | { readonly type: "STREAM_READY"; readonly cursor: bigint }
  | { readonly type: "STREAM_EVENT"; readonly eventId: bigint }
  | {
      readonly type: "STREAM_DISCONNECTED";
      readonly offline: boolean;
      readonly cursorPruned: boolean;
    }
  | { readonly type: "UNAUTHENTICATED" }
  | { readonly type: "BROWSER_OFFLINE" }
  | { readonly type: "BROWSER_ONLINE"; readonly offline: boolean };

export interface EventStreamTransition {
  readonly state: EventStreamState;
  readonly shouldResync: boolean;
  readonly shouldNotifyReconnect: boolean;
  readonly isDuplicateEvent: boolean;
  readonly backoffBaseMs: number;
}

export function createInitialEventStreamState(
  enabled: boolean,
  offline: boolean,
  config: EventStreamConfig,
): EventStreamState {
  if (!enabled) {
    return { phase: "disabled" };
  }
  return {
    phase: offline ? "offline" : "connecting",
    afterEventId: 0n,
    retryDelayMs: config.initialRetryDelayMs,
    needsResync: false,
    hasConnectedOnce: false,
  };
}

function maxBigInt(a: bigint, b: bigint): bigint {
  if (a > b) {
    return a;
  }
  return b;
}

function isActiveStreamState(
  state: EventStreamState,
): state is Extract<
  EventStreamState,
  { phase: "offline" | "connecting" | "connected" | "reconnecting" }
> {
  return state.phase !== "disabled" && state.phase !== "unauthenticated";
}

function noEffectTransition(state: EventStreamState): EventStreamTransition {
  return {
    state,
    shouldResync: false,
    shouldNotifyReconnect: false,
    isDuplicateEvent: false,
    backoffBaseMs: 0,
  };
}

export function reduceEventStreamState(
  state: EventStreamState,
  action: EventStreamAction,
  config: EventStreamConfig,
): EventStreamTransition {
  switch (action.type) {
    case "STREAM_READY": {
      if (!isActiveStreamState(state)) {
        console.warn(
          "[events] Ignoring STREAM_READY in stopped phase:",
          state.phase,
        );
        return noEffectTransition(state);
      }
      const afterEventId = maxBigInt(action.cursor, state.afterEventId);
      return {
        state: {
          phase: "connected",
          afterEventId,
          retryDelayMs: config.initialRetryDelayMs,
          needsResync: false,
          hasConnectedOnce: true,
        },
        shouldResync: state.needsResync,
        shouldNotifyReconnect: state.hasConnectedOnce,
        isDuplicateEvent: false,
        backoffBaseMs: 0,
      };
    }
    case "STREAM_EVENT": {
      if (!isActiveStreamState(state)) {
        console.warn(
          "[events] Ignoring STREAM_EVENT in stopped phase:",
          state.phase,
        );
        return {
          ...noEffectTransition(state),
          isDuplicateEvent: true,
        };
      }
      const isDuplicateEvent =
        action.eventId > 0n && action.eventId <= state.afterEventId;
      const afterEventId = maxBigInt(action.eventId, state.afterEventId);
      return {
        state: {
          ...state,
          phase: "connected",
          afterEventId,
        },
        shouldResync: false,
        shouldNotifyReconnect: false,
        isDuplicateEvent,
        backoffBaseMs: 0,
      };
    }
    case "STREAM_DISCONNECTED": {
      if (!isActiveStreamState(state)) {
        console.warn(
          "[events] Ignoring STREAM_DISCONNECTED in stopped phase:",
          state.phase,
        );
        return noEffectTransition(state);
      }
      const afterEventId = action.cursorPruned ? 0n : state.afterEventId;
      const needsResync =
        state.needsResync || action.cursorPruned || afterEventId === 0n;
      const backoffBaseMs = state.retryDelayMs;
      const nextRetryDelayMs = Math.min(
        state.retryDelayMs * 2,
        config.maxRetryDelayMs,
      );
      return {
        state: {
          phase: action.offline ? "offline" : "reconnecting",
          afterEventId,
          retryDelayMs: nextRetryDelayMs,
          needsResync,
          hasConnectedOnce: state.hasConnectedOnce,
        },
        shouldResync: false,
        shouldNotifyReconnect: false,
        isDuplicateEvent: false,
        backoffBaseMs,
      };
    }
    case "UNAUTHENTICATED": {
      if (state.phase === "disabled") {
        console.warn("[events] Ignoring UNAUTHENTICATED in disabled phase");
        return noEffectTransition(state);
      }
      return noEffectTransition({ phase: "unauthenticated" });
    }
    case "BROWSER_OFFLINE": {
      if (!isActiveStreamState(state)) {
        return noEffectTransition(state);
      }
      return noEffectTransition({
        ...state,
        phase: "offline",
      });
    }
    case "BROWSER_ONLINE": {
      if (action.offline || state.phase !== "offline") {
        return noEffectTransition(state);
      }
      return noEffectTransition({
        ...state,
        phase: "reconnecting",
      });
    }
  }
}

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
  const [status, setStatus] = useState<EventStreamStatus>(
    () =>
      createInitialEventStreamState(enabled, isNavigatorOffline(), {
        initialRetryDelayMs,
        maxRetryDelayMs,
      }).phase,
  );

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
    const config: EventStreamConfig = {
      initialRetryDelayMs,
      maxRetryDelayMs,
    };

    if (!enabled) {
      startTransition(() => {
        setStatus("disabled");
      });
      return;
    }

    const controller = new AbortController();
    let sleepController: AbortController | null = null;
    let machineState: EventStreamState = createInitialEventStreamState(
      true,
      isNavigatorOffline(),
      config,
    );

    const cancelSleep = () => {
      sleepController?.abort();
    };

    const syncStatus = (next: EventStreamStatus) => {
      if (controller.signal.aborted) {
        return;
      }
      startTransition(() => {
        setStatus(next);
      });
    };

    const dispatch = (action: EventStreamAction): EventStreamTransition => {
      const transition = reduceEventStreamState(machineState, action, config);
      machineState = transition.state;
      syncStatus(machineState.phase);
      return transition;
    };

    const onOffline = () => {
      dispatch({ type: "BROWSER_OFFLINE" });
    };

    const onOnline = () => {
      dispatch({ type: "BROWSER_ONLINE", offline: isNavigatorOffline() });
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

    syncStatus(machineState.phase);

    const run = async () => {
      while (!controller.signal.aborted && isActiveStreamState(machineState)) {
        let cursorPruned = false;
        try {
          const stream = client.subscribeEvents(
            { afterEventId: machineState.afterEventId },
            { signal: controller.signal },
          );
          for await (const resp of stream) {
            if (controller.signal.aborted) {
              return;
            }
            if (resp.event.case === "streamReady") {
              const transition = dispatch({
                type: "STREAM_READY",
                cursor: resp.event.value.cursor,
              });
              if (transition.shouldResync) {
                invalidateAllStreamQueries(queryClient);
              }
              if (transition.shouldNotifyReconnect) {
                onReconnectRef.current?.();
              }
              continue;
            }
            const transition = dispatch({
              type: "STREAM_EVENT",
              eventId: resp.eventId,
            });
            if (transition.isDuplicateEvent) {
              continue;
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
            const unauthHandler = onUnauthenticatedRef.current;
            if (!unauthHandler) {
              dispatch({ type: "UNAUTHENTICATED" });
              return;
            }
            let stillSignedIn = false;
            try {
              stillSignedIn = await unauthHandler();
            } catch (handlerErr) {
              console.warn(
                "[events] onUnauthenticated handler failed:",
                handlerErr,
              );
              stillSignedIn = false;
            }
            if (controller.signal.aborted) {
              return;
            }
            if (!stillSignedIn) {
              dispatch({ type: "UNAUTHENTICATED" });
              return;
            }
          }
          if (
            err instanceof ConnectError &&
            err.code === Code.FailedPrecondition
          ) {
            cursorPruned = true;
          }
        }

        if (controller.signal.aborted) {
          return;
        }

        const disconnectTransition = dispatch({
          type: "STREAM_DISCONNECTED",
          offline: isNavigatorOffline(),
          cursorPruned,
        });

        const halfDelay = disconnectTransition.backoffBaseMs / 2;
        const delay = halfDelay + randomRef.current() * halfDelay;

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

  if (!enabled) {
    return "disabled";
  }
  if (status === "disabled") {
    return createInitialEventStreamState(true, isNavigatorOffline(), {
      initialRetryDelayMs,
      maxRetryDelayMs,
    }).phase;
  }
  return status;
}
