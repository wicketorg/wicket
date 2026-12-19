import { Code, ConnectError } from "@connectrpc/connect";
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  type FormEvent,
  type KeyboardEvent,
  type UIEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Link, useParams } from "react-router";
import { Avatar } from "../components/Avatar";
import { BackIcon, SendIcon } from "../components/Icons";
import {
  type ListContactsResponse,
  type ListConversationsResponse,
  MessageDirection,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import {
  flattenChronologicalMessages,
  formatMessageStatus,
  getUtf8ByteLength,
  MAX_MESSAGE_BYTES,
  MESSAGE_PAGE_SIZE,
  upsertMessageInCache,
} from "../lib/messages";

const NEAR_BOTTOM_THRESHOLD_PX = 96;

function isNearBottom(element: HTMLElement): boolean {
  return (
    element.scrollHeight - element.scrollTop - element.clientHeight <=
    NEAR_BOTTOM_THRESHOLD_PX
  );
}

export function ChatPage() {
  const { conversationId = "" } = useParams();
  return <ChatThread key={conversationId} conversationId={conversationId} />;
}

function ChatThread({ conversationId }: { conversationId: string }) {
  const { client } = useWicketClients();
  const queryClient = useQueryClient();

  const [draft, setDraft] = useState("");
  const [sendError, setSendError] = useState<string | null>(null);
  const [retryError, setRetryError] = useState<string | null>(null);

  const selectConversationPeer = useCallback(
    (data: ListConversationsResponse) =>
      data.conversations.find((c) => c.id === conversationId)?.peer,
    [conversationId],
  );

  const selectContactPeer = useCallback(
    (data: ListContactsResponse) =>
      data.contacts.find((c) => c.conversationId === conversationId),
    [conversationId],
  );

  const conversationPeerQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
    select: selectConversationPeer,
  });

  const contactPeerQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
    select: selectContactPeer,
  });

  const messagesQuery = useInfiniteQuery({
    queryKey: queryKeys.messages(conversationId),
    queryFn: ({ pageParam }) =>
      client.listMessages({
        conversationId,
        beforeId: pageParam,
        limit: MESSAGE_PAGE_SIZE,
      }),
    initialPageParam: "",
    getNextPageParam: (lastPage) => {
      if (!lastPage.hasMore || lastPage.messages.length === 0) {
        return undefined;
      }
      return lastPage.messages[lastPage.messages.length - 1]?.id;
    },
    enabled: conversationId.length > 0,
  });

  const peer = conversationPeerQuery.data ?? contactPeerQuery.data;

  const messages = useMemo(
    () => flattenChronologicalMessages(messagesQuery.data),
    [messagesQuery.data],
  );

  const newestMessageId = messages[messages.length - 1]?.id ?? null;
  const [sendScrollCount, setSendScrollCount] = useState(0);
  const previousNewestIdRef = useRef<string | null>(null);
  const handledSendScrollCountRef = useRef(0);
  const isNearBottomRef = useRef(true);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const handleMessageScroll = (event: UIEvent<HTMLDivElement>) => {
    isNearBottomRef.current = isNearBottom(event.currentTarget);
  };

  useEffect(() => {
    const hasNewMessage =
      newestMessageId !== null &&
      newestMessageId !== previousNewestIdRef.current;
    const isUserSend = sendScrollCount !== handledSendScrollCountRef.current;

    if (!hasNewMessage && !isUserSend) {
      return;
    }

    const isInitialLoad = hasNewMessage && previousNewestIdRef.current === null;
    if (hasNewMessage) {
      previousNewestIdRef.current = newestMessageId;
    }
    handledSendScrollCountRef.current = sendScrollCount;

    const shouldScroll = isInitialLoad || isUserSend || isNearBottomRef.current;

    if (shouldScroll) {
      isNearBottomRef.current = true;
      const el = bottomRef.current;
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ block: "end" });
      }
    }
  }, [newestMessageId, sendScrollCount]);

  const sendMutation = useMutation({
    mutationFn: (body: string) =>
      client.sendMessage({
        conversationId,
        contentType: "text/plain",
        body,
      }),
    onSuccess: (resp) => {
      setDraft("");
      setSendError(null);
      if (resp.message) {
        upsertMessageInCache(queryClient, resp.message);
        setSendScrollCount((count) => count + 1);
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
    },
    onError: (err) => {
      setSendError(formatConnectError(err, "Could not send message."));
    },
  });

  const retryMutation = useMutation({
    mutationFn: (messageId: string) => client.retryMessage({ messageId }),
    onSuccess: (resp) => {
      setRetryError(null);
      if (resp.message) {
        upsertMessageInCache(queryClient, resp.message, {
          allowRetryTransition: true,
        });
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.conversations,
      });
    },
    onError: (err) => {
      setRetryError(formatConnectError(err, "Could not retry message."));
    },
  });

  const byteLength = useMemo(() => getUtf8ByteLength(draft), [draft]);
  const isOverLimit = byteLength > MAX_MESSAGE_BYTES;

  const submitMessage = () => {
    if (sendMutation.isPending) {
      return;
    }
    if (draft.trim().length === 0) {
      return;
    }
    if (isOverLimit) {
      setSendError("Message exceeds the 64 KB limit.");
      return;
    }
    setSendError(null);
    sendMutation.mutate(draft);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    submitMessage();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (
      event.key === "Enter" &&
      !event.shiftKey &&
      !event.nativeEvent.isComposing
    ) {
      event.preventDefault();
      submitMessage();
    }
  };

  const isNotFound =
    !conversationId ||
    (messagesQuery.isError &&
      messagesQuery.error instanceof ConnectError &&
      messagesQuery.error.code === Code.NotFound);

  if (isNotFound) {
    return (
      <div className="mx-auto w-full max-w-2xl space-y-4 px-4 pt-[calc(1rem+env(safe-area-inset-top))] pb-4 md:px-8 md:py-6">
        <div className="flex items-center gap-3">
          <Link
            to="/chats"
            className="inline-flex min-h-11 items-center gap-1.5 rounded-xl border border-wk-line bg-wk-bg px-3 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
          >
            <BackIcon />
            <span>Back</span>
          </Link>
          <h1 className="text-xl font-semibold tracking-tight text-wk-text">
            Conversation not found
          </h1>
        </div>
        <div className="rounded-2xl border border-wk-line bg-wk-side p-6 text-sm text-wk-muted">
          <p>This conversation no longer exists or the contact was removed.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Link
              to="/chats"
              className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
            >
              Back to Chats
            </Link>
            <Link
              to="/contacts"
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-side"
            >
              Go to Contacts
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const peerName = peer ? peer.displayName : "Conversation";

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-wk-bg">
      <header className="flex shrink-0 items-center gap-3 border-b border-wk-line bg-wk-bg px-3 pt-[calc(0.625rem+env(safe-area-inset-top))] pb-2.5 md:px-6 md:py-3">
        <Link
          to="/chats"
          aria-label="Back to chats"
          className="inline-flex h-11 w-11 min-h-11 min-w-11 shrink-0 items-center justify-center rounded-xl text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg md:hidden"
        >
          <BackIcon />
        </Link>
        <Avatar name={peerName} size="md" />
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-base font-semibold tracking-tight text-wk-text">
            {peerName}
          </h1>
          {peer?.baseUrl ? (
            <p
              translate="no"
              className="truncate font-mono text-xs text-wk-muted"
            >
              {peer.baseUrl}
            </p>
          ) : null}
        </div>
      </header>

      <div
        onScroll={handleMessageScroll}
        className="flex min-h-0 flex-1 flex-col overflow-y-auto overscroll-contain px-4 py-4 md:px-6"
      >
        {messages.length > 0 && messagesQuery.isFetchNextPageError ? (
          <div
            role="alert"
            className="mx-auto mb-3 flex w-full max-w-3xl flex-wrap items-center justify-between gap-2 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            <span>
              {formatConnectError(
                messagesQuery.error,
                "Could not load earlier messages.",
              )}
            </span>
            <button
              type="button"
              onClick={() => void messagesQuery.fetchNextPage()}
              disabled={messagesQuery.isFetchingNextPage}
              className="inline-flex min-h-11 items-center justify-center rounded-xl bg-red-700 px-3.5 py-2 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:focus-visible:ring-red-400"
            >
              Try again
            </button>
          </div>
        ) : messagesQuery.hasNextPage ? (
          <div className="mx-auto mb-3 flex w-full max-w-3xl justify-center">
            <button
              type="button"
              onClick={() => void messagesQuery.fetchNextPage()}
              disabled={messagesQuery.isFetchingNextPage}
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60"
            >
              {messagesQuery.isFetchingNextPage
                ? "Loading earlier messages…"
                : "Load earlier messages"}
            </button>
          </div>
        ) : null}

        <div
          role="log"
          aria-live="polite"
          aria-label="Messages"
          className="mx-auto mt-auto flex w-full max-w-3xl flex-col"
        >
          {messagesQuery.isLoading ? (
            <p role="status" className="py-8 text-center text-sm text-wk-muted">
              Loading messages…
            </p>
          ) : messagesQuery.isError && messages.length === 0 ? (
            <div
              role="alert"
              className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              <p>
                {formatConnectError(
                  messagesQuery.error,
                  "Could not load messages.",
                )}
              </p>
              <button
                type="button"
                onClick={() => void messagesQuery.refetch()}
                className="mt-3 inline-flex min-h-11 items-center justify-center rounded-xl bg-red-700 px-4 py-2 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg dark:focus-visible:ring-red-400"
              >
                Try again
              </button>
            </div>
          ) : messages.length === 0 ? (
            <p className="py-8 text-center text-sm text-wk-muted">
              No messages yet. Send a message to start the conversation.
            </p>
          ) : (
            <ol className="flex flex-col">
              {messages.map((msg, index) => {
                const prevMsg = messages[index - 1];
                const nextMsg = messages[index + 1];
                const isFirstInRun =
                  !prevMsg || prevMsg.direction !== msg.direction;
                const isLastInRun =
                  !nextMsg || nextMsg.direction !== msg.direction;
                const isOutgoing = msg.direction === MessageDirection.OUTGOING;
                const statusLabel = isOutgoing
                  ? formatMessageStatus(msg.status)
                  : null;
                const isFailed =
                  isOutgoing && msg.status === MessageStatus.FAILED;
                const isPending =
                  isOutgoing && msg.status === MessageStatus.PENDING;
                const isRetrying =
                  retryMutation.isPending && retryMutation.variables === msg.id;
                const showStatus =
                  Boolean(statusLabel) &&
                  (isLastInRun ||
                    isFailed ||
                    isPending ||
                    nextMsg?.status !== msg.status);
                const showMetaRow = isLastInRun || showStatus || isFailed;

                const spacingClass =
                  index === 0 ? "" : isFirstInRun ? "mt-3" : "mt-0.5";
                const tailClass = isLastInRun
                  ? isOutgoing
                    ? "rounded-br-[var(--wk-radius-bubble-tail)]"
                    : "rounded-bl-[var(--wk-radius-bubble-tail)]"
                  : "";

                return (
                  <li
                    key={msg.id}
                    className={`message-item flex flex-col ${spacingClass} ${isOutgoing ? "items-end" : "items-start"}`}
                  >
                    <div
                      className={`max-w-[85%] rounded-[var(--wk-radius-bubble)] px-3.5 py-2.5 text-sm leading-relaxed sm:max-w-[75%] ${tailClass} ${
                        isOutgoing
                          ? "bg-wk-own text-wk-own-text"
                          : "bg-wk-raised text-wk-text"
                      }`}
                    >
                      <p className="whitespace-pre-wrap break-words">
                        {msg.body}
                      </p>
                    </div>

                    {showMetaRow ? (
                      <div
                        className={`mt-1 flex flex-wrap items-center gap-2 text-xs text-wk-muted ${
                          isOutgoing ? "justify-end" : ""
                        }`}
                      >
                        {isLastInRun ? (
                          <span className="tabular-nums">
                            {formatTimestamp(msg.createdAtUnixMs)}
                          </span>
                        ) : null}
                        {showStatus && statusLabel ? (
                          <span
                            className={
                              isFailed
                                ? "font-medium text-red-700 dark:text-red-400"
                                : isPending
                                  ? "font-medium text-amber-700 dark:text-amber-400"
                                  : "font-medium text-wk-accent-text"
                            }
                          >
                            {statusLabel}
                          </span>
                        ) : null}
                        {isFailed ? (
                          <button
                            type="button"
                            onClick={() => retryMutation.mutate(msg.id)}
                            disabled={retryMutation.isPending}
                            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-red-300 px-3 py-1 text-xs font-semibold text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-60 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50 dark:focus-visible:ring-red-400"
                          >
                            {isRetrying ? "Retrying…" : "Retry"}
                          </button>
                        ) : null}
                      </div>
                    ) : null}

                    {isFailed && msg.errorMessage ? (
                      <p className="mt-0.5 max-w-[85%] text-right text-xs text-red-700 dark:text-red-400">
                        {msg.errorMessage}
                      </p>
                    ) : null}
                  </li>
                );
              })}
            </ol>
          )}
        </div>

        <div ref={bottomRef} />
      </div>

      <footer className="shrink-0 border-t border-wk-line bg-wk-bg px-3 pt-3 pb-[calc(0.75rem+env(safe-area-inset-bottom))] md:px-6">
        <div className="mx-auto w-full max-w-3xl">
          {retryError ? (
            <div
              role="alert"
              className="mb-2 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {retryError}
            </div>
          ) : null}

          {isOverLimit || sendError ? (
            <div
              role="alert"
              className="mb-2 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
            >
              {isOverLimit ? "Message exceeds the 64 KB limit." : sendError}
            </div>
          ) : null}

          <form
            onSubmit={handleSubmit}
            className="flex items-end gap-2"
            noValidate
          >
            <textarea
              name="message"
              autoComplete="off"
              aria-label="Message"
              rows={2}
              value={draft}
              onChange={(e) => {
                setDraft(e.target.value);
                if (sendError) {
                  setSendError(null);
                }
              }}
              onKeyDown={handleKeyDown}
              disabled={sendMutation.isPending}
              placeholder="Write a message…"
              className="min-h-11 flex-1 resize-none rounded-xl border border-wk-line bg-wk-side px-3.5 py-2.5 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={sendMutation.isPending || draft.trim().length === 0}
              className="inline-flex h-11 min-h-11 min-w-11 shrink-0 items-center justify-center gap-1.5 rounded-xl bg-wk-own px-4 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
            >
              <SendIcon className="h-4 w-4" />
              <span>{sendMutation.isPending ? "Sending…" : "Send"}</span>
            </button>
          </form>
        </div>
      </footer>
    </div>
  );
}
