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
      <div className="space-y-4">
        <div className="flex items-center gap-3">
          <Link
            to="/chats"
            className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-950"
          >
            Back
          </Link>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            Conversation not found
          </h1>
        </div>
        <div className="rounded-2xl border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          <p>This conversation no longer exists or the contact was removed.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Link
              to="/chats"
              className="rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
            >
              Back to Chats
            </Link>
            <Link
              to="/contacts"
              className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
            >
              Go to Contacts
            </Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm dark:border-slate-800 dark:bg-slate-900">
      <header className="flex shrink-0 items-center gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
        <Link
          to="/chats"
          className="shrink-0 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
        >
          Back
        </Link>
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100">
            {peer ? peer.displayName : "Conversation"}
          </h1>
          {peer?.baseUrl ? (
            <p
              translate="no"
              className="truncate font-mono text-xs text-slate-500 dark:text-slate-400"
            >
              {peer.baseUrl}
            </p>
          ) : null}
        </div>
      </header>

      <div
        onScroll={handleMessageScroll}
        className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain px-4 py-4"
      >
        {messages.length > 0 && messagesQuery.isFetchNextPageError ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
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
              className="rounded-lg bg-red-700 px-3 py-1 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-red-950"
            >
              Try again
            </button>
          </div>
        ) : messagesQuery.hasNextPage ? (
          <div className="flex justify-center">
            <button
              type="button"
              onClick={() => void messagesQuery.fetchNextPage()}
              disabled={messagesQuery.isFetchingNextPage}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
            >
              {messagesQuery.isFetchingNextPage
                ? "Loading earlier messages…"
                : "Load earlier messages"}
            </button>
          </div>
        ) : null}

        <div role="log" aria-live="polite" aria-label="Messages">
          {messagesQuery.isLoading ? (
            <p
              role="status"
              className="py-8 text-center text-sm text-slate-500 dark:text-slate-400"
            >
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
                className="mt-2 rounded-lg bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-red-950"
              >
                Try again
              </button>
            </div>
          ) : messages.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500 dark:text-slate-400">
              No messages yet. Send a message to start the conversation.
            </p>
          ) : (
            <ol className="space-y-3">
              {messages.map((msg) => {
                const isOutgoing = msg.direction === MessageDirection.OUTGOING;
                const statusLabel = isOutgoing
                  ? formatMessageStatus(msg.status)
                  : null;
                const isFailed =
                  isOutgoing && msg.status === MessageStatus.FAILED;
                const isRetrying =
                  retryMutation.isPending && retryMutation.variables === msg.id;

                return (
                  <li
                    key={msg.id}
                    className={`message-item flex flex-col ${isOutgoing ? "items-end" : "items-start"}`}
                  >
                    <div
                      className={`max-w-[85%] rounded-2xl px-3.5 py-2.5 text-sm shadow-xs sm:max-w-[75%] ${
                        isOutgoing
                          ? "bg-teal-700 text-white"
                          : "border border-slate-200 bg-slate-50 text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                      }`}
                    >
                      <p className="whitespace-pre-wrap break-words">
                        {msg.body}
                      </p>
                    </div>

                    <div
                      className={`mt-1 flex flex-wrap items-center gap-2 text-xs ${
                        isOutgoing
                          ? "justify-end text-slate-500 dark:text-slate-400"
                          : "text-slate-500 dark:text-slate-400"
                      }`}
                    >
                      <span className="tabular-nums">
                        {formatTimestamp(msg.createdAtUnixMs)}
                      </span>
                      {statusLabel ? (
                        <span
                          className={
                            isFailed
                              ? "font-medium text-red-700 dark:text-red-400"
                              : msg.status === MessageStatus.PENDING
                                ? "font-medium text-amber-700 dark:text-amber-400"
                                : "font-medium text-teal-700 dark:text-teal-400"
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
                          className="rounded-md border border-red-300 px-2 py-0.5 text-xs font-semibold text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50 dark:focus-visible:ring-red-400 dark:focus-visible:ring-offset-slate-900"
                        >
                          {isRetrying ? "Retrying…" : "Retry"}
                        </button>
                      ) : null}
                    </div>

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

      <footer className="shrink-0 border-t border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
        {retryError ? (
          <div
            role="alert"
            className="mb-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
          >
            {retryError}
          </div>
        ) : null}

        {isOverLimit || sendError ? (
          <div
            role="alert"
            className="mb-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-200"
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
            className="min-h-11 flex-1 resize-none rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-teal-600 focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-600/30 disabled:opacity-60 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100 dark:focus:border-teal-400 dark:focus-visible:ring-teal-400/30"
          />
          <button
            type="submit"
            disabled={sendMutation.isPending || draft.trim().length === 0}
            className="h-11 shrink-0 rounded-xl bg-teal-700 px-4 text-sm font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 disabled:opacity-60 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-950"
          >
            {sendMutation.isPending ? "Sending…" : "Send"}
          </button>
        </form>
      </footer>
    </div>
  );
}
