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
  type MouseEvent,
  type TouchEvent,
  type UIEvent,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Link, useParams } from "react-router";
import { Avatar } from "../components/Avatar";
import { GroupMembersPanel } from "../components/GroupMembersPanel";
import {
  BackIcon,
  CloseIcon,
  GroupIcon,
  LockIcon,
  SendIcon,
} from "../components/Icons";
import {
  type ListContactsResponse,
  type ListConversationsResponse,
  type Message,
  MessageDirection,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { queryKeys, useWicketClients } from "../lib/api";
import { useE2EE } from "../lib/e2ee/context";
import {
  useDecryptedContactNames,
  useDecryptedGroupNames,
  useDecryptedMessages,
  useDecryptedSystemEventNames,
} from "../lib/e2ee/hooks";
import {
  DECRYPTING_PREVIEW,
  ENCRYPTED_PREVIEW_LOCKED,
  UNDECRYPTABLE_TEXT,
} from "../lib/e2ee/manager";
import { formatConnectError, formatTimestamp } from "../lib/errors";
import {
  extractVerifiedHost,
  findCollidingPeerIds,
  formatDeliveryError,
  formatSystemEvent,
  type PeerIdentityEntry,
} from "../lib/identity";
import {
  flattenChronologicalMessages,
  formatMessageStatus,
  getUtf8ByteLength,
  MAX_MESSAGE_BYTES,
  MESSAGE_PAGE_SIZE,
  upsertMessageInCache,
} from "../lib/messages";
import { useModalFocus } from "../lib/useModalFocus";

const NEAR_BOTTOM_THRESHOLD_PX = 96;
const DOUBLE_TAP_WINDOW_MS = 300;
const POPOVER_MARGIN_PX = 12;

export type ChatOverlay =
  | { kind: "none" }
  | { kind: "menu"; messageId: string; anchor: { x: number; y: number } }
  | { kind: "details"; messageId: string }
  | { kind: "members" };

export type ThreadScrollPhase =
  "initial_load" | "stick_to_bottom" | "scrolled_up";

function MessageActionPopover({
  anchorX,
  anchorY,
  canRetry,
  isRetrying,
  retryDisabled,
  onOpenDetails,
  onRetry,
  onClose,
}: {
  anchorX: number;
  anchorY: number;
  canRetry: boolean;
  isRetrying: boolean;
  retryDisabled: boolean;
  onOpenDetails: () => void;
  onRetry: () => void;
  onClose: () => void;
}) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const [coords, setCoords] = useState({ left: anchorX, top: anchorY });

  useLayoutEffect(() => {
    const el = menuRef.current;
    if (!el) {
      return;
    }
    const rect = el.getBoundingClientRect();
    const maxLeft = Math.max(
      POPOVER_MARGIN_PX,
      window.innerWidth - rect.width - POPOVER_MARGIN_PX,
    );
    const left = Math.min(Math.max(anchorX, POPOVER_MARGIN_PX), maxLeft);

    const fitsBelow =
      anchorY + rect.height + POPOVER_MARGIN_PX <= window.innerHeight;
    const preferredTop = fitsBelow ? anchorY : anchorY - rect.height;
    const maxTop = Math.max(
      POPOVER_MARGIN_PX,
      window.innerHeight - rect.height - POPOVER_MARGIN_PX,
    );
    const top = Math.min(Math.max(preferredTop, POPOVER_MARGIN_PX), maxTop);

    setCoords({ left, top });
  }, [anchorX, anchorY]);

  return (
    <div
      ref={menuRef}
      role="menu"
      aria-label="Message actions"
      data-message-menu="true"
      style={{ left: coords.left, top: coords.top }}
      className="fixed z-40 flex min-w-40 max-w-[calc(100vw-24px)] flex-col rounded-xl border border-wk-line bg-wk-bg p-1 text-xs shadow-lg"
    >
      <button
        type="button"
        role="menuitem"
        onClick={onOpenDetails}
        className="flex min-h-9 items-center rounded-lg px-3 py-1.5 text-left font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent"
      >
        Details
      </button>
      {canRetry ? (
        <button
          type="button"
          role="menuitem"
          disabled={retryDisabled}
          onClick={() => {
            onRetry();
            onClose();
          }}
          className="flex min-h-9 items-center rounded-lg px-3 py-1.5 text-left font-medium text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 disabled:opacity-60 dark:text-red-300 dark:hover:bg-red-950/50 dark:focus-visible:ring-red-400"
        >
          {isRetrying ? "Retrying…" : "Retry"}
        </button>
      ) : null}
    </div>
  );
}

function isNearBottom(element: HTMLElement): boolean {
  return (
    element.scrollHeight - element.scrollTop - element.clientHeight <=
    NEAR_BOTTOM_THRESHOLD_PX
  );
}

function isSameMessageRun(a: Message, b: Message, isGroup: boolean): boolean {
  if (a.isSystem || b.isSystem) {
    return false;
  }
  if (a.direction !== b.direction) {
    return false;
  }
  if (isGroup && a.direction === MessageDirection.INCOMING) {
    return a.senderPeerId === b.senderPeerId;
  }
  return true;
}

function formatGroupDeliveryLabel(msg: Message): string | null {
  const total = msg.deliveredCount + msg.pendingCount + msg.failedCount;
  if (total === 0) {
    return formatMessageStatus(msg.status);
  }
  if (msg.failedCount > 0) {
    return `Failed for ${msg.failedCount} ${msg.failedCount === 1 ? "member" : "members"}`;
  }
  if (msg.pendingCount > 0) {
    return `Sending to ${msg.pendingCount} of ${total}`;
  }
  return "Delivered";
}

function MessageDetailsDialog({
  conversationId,
  message,
  decryptedContactNames,
  canRetry,
  isRetrying,
  retryDisabled,
  onRetry,
  onClose,
}: {
  conversationId: string;
  message: Message;
  decryptedContactNames: ReadonlyMap<string, string>;
  canRetry: boolean;
  isRetrying: boolean;
  retryDisabled: boolean;
  onRetry: () => void;
  onClose: () => void;
}) {
  const { client } = useWicketClients();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);
  const isOutgoing = message.direction === MessageDirection.OUTGOING;

  const deliveriesQuery = useQuery({
    queryKey: queryKeys.messageDeliveries(message.id),
    queryFn: () => client.getMessageDeliveries({ messageId: message.id }),
    enabled: isOutgoing,
  });

  const membersQuery = useQuery({
    queryKey: queryKeys.groupMembers(conversationId),
    queryFn: () => client.listGroupMembers({ conversationId }),
    enabled: !isOutgoing,
  });

  const senderMember = useMemo(() => {
    if (isOutgoing || !message.senderPeerId) {
      return undefined;
    }
    return membersQuery.data?.members.find(
      (m) => m.peerId === message.senderPeerId,
    );
  }, [isOutgoing, membersQuery.data?.members, message.senderPeerId]);

  const senderName =
    (message.senderPeerId
      ? decryptedContactNames.get(message.senderPeerId)
      : undefined) ||
    senderMember?.displayName ||
    message.senderDisplayName ||
    "Unknown";
  const senderHost = extractVerifiedHost(
    senderMember?.baseUrl || message.senderBaseUrl,
  );
  const senderRoleLabel =
    senderMember?.role === "owner"
      ? "Owner"
      : senderMember?.role === "admin"
        ? "Admin"
        : "Member";

  useModalFocus({
    dialogRef,
    initialFocusRef: closeButtonRef,
    onClose,
  });

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <button
        type="button"
        tabIndex={-1}
        aria-hidden="true"
        onClick={onClose}
        className="fixed inset-0 bg-black/40"
      />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="message-details-title"
        className="relative z-10 flex max-h-[85dvh] w-full max-w-md flex-col overflow-hidden rounded-2xl border border-wk-line bg-wk-bg shadow-xl"
      >
        <div className="flex items-center justify-between border-b border-wk-line px-4 py-3">
          <h2
            id="message-details-title"
            className="text-base font-semibold text-wk-text"
          >
            Message details
          </h2>
          <button
            ref={closeButtonRef}
            type="button"
            aria-label="Close"
            onClick={onClose}
            className="inline-flex h-11 w-11 items-center justify-center rounded-xl text-wk-muted transition-colors hover:bg-wk-raised hover:text-wk-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent"
          >
            <CloseIcon />
          </button>
        </div>

        <div className="overflow-y-auto px-4 py-3 text-xs">
          {!isOutgoing ? (
            <dl className="divide-y divide-wk-line/60">
              <div className="flex items-center justify-between gap-3 py-2.5 first:pt-0">
                <dt className="text-wk-muted">Sender</dt>
                <dd className="flex min-w-0 items-center gap-2 font-medium text-wk-text">
                  <Avatar name={senderName} size="sm" />
                  <span className="truncate">
                    <bdi>{senderName}</bdi>
                  </span>
                </dd>
              </div>
              {senderHost ? (
                <div className="flex items-center justify-between gap-3 py-2.5">
                  <dt className="text-wk-muted">Server</dt>
                  <dd
                    translate="no"
                    className="min-w-0 truncate font-mono text-wk-text"
                  >
                    {senderHost}
                  </dd>
                </div>
              ) : null}
              {senderMember ? (
                <div className="flex items-center justify-between gap-3 py-2.5">
                  <dt className="text-wk-muted">Role</dt>
                  <dd className="text-wk-text">
                    {senderRoleLabel}
                    {" · "}
                    {senderMember.isContact ? "1-on-1 contact" : "Group member"}
                  </dd>
                </div>
              ) : null}
              <div className="flex items-center justify-between gap-3 py-2.5 last:pb-0">
                <dt className="text-wk-muted">Sent</dt>
                <dd className="tabular-nums text-wk-text">
                  {formatTimestamp(message.createdAtUnixMs)}
                </dd>
              </div>
            </dl>
          ) : deliveriesQuery.isLoading ? (
            <p role="status" className="py-4 text-center text-wk-muted">
              Loading delivery details…
            </p>
          ) : deliveriesQuery.isError ? (
            <p role="alert" className="text-red-700 dark:text-red-400">
              {formatConnectError(
                deliveriesQuery.error,
                "Could not load delivery details.",
              )}
            </p>
          ) : (deliveriesQuery.data?.deliveries ?? []).length === 0 ? (
            <p className="py-4 text-center text-wk-muted">
              No recipient details yet.
            </p>
          ) : (
            <ul
              aria-label="Delivery details"
              className="divide-y divide-wk-line/60"
            >
              {(deliveriesQuery.data?.deliveries ?? []).map((delivery) => {
                const host = extractVerifiedHost(delivery.baseUrl);
                const statusLabel =
                  formatMessageStatus(delivery.status) ?? "Unknown";
                const isDeliveryFailed =
                  delivery.status === MessageStatus.FAILED;
                const localError = formatDeliveryError(delivery.errorMessage);
                return (
                  <li
                    key={delivery.peerId}
                    className="space-y-0.5 py-2 first:pt-0 last:pb-0"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="min-w-0 truncate text-wk-text">
                        <span className="font-medium">
                          <bdi>
                            {(delivery.peerId
                              ? decryptedContactNames.get(delivery.peerId)
                              : undefined) ||
                              delivery.displayName ||
                              "Unknown"}
                          </bdi>
                        </span>
                        {host ? (
                          <>
                            {" "}
                            <span
                              translate="no"
                              className="font-mono text-wk-muted"
                            >
                              {host}
                            </span>
                          </>
                        ) : null}
                      </span>
                      <span
                        className={
                          isDeliveryFailed
                            ? "shrink-0 font-medium text-red-700 dark:text-red-400"
                            : delivery.status === MessageStatus.PENDING
                              ? "shrink-0 font-medium text-amber-700 dark:text-amber-400"
                              : "shrink-0 font-medium text-wk-accent-text"
                        }
                      >
                        {statusLabel}
                      </span>
                    </div>
                    {localError ? (
                      <p className="text-red-700 dark:text-red-400">
                        {localError}
                      </p>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-wk-line px-4 py-3">
          {canRetry ? (
            <button
              type="button"
              disabled={retryDisabled}
              onClick={onRetry}
              className="inline-flex min-h-11 items-center justify-center rounded-xl border border-red-300 px-4 py-2 text-xs font-semibold text-red-700 transition-colors hover:bg-red-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600 disabled:opacity-60 dark:border-red-800 dark:text-red-300 dark:hover:bg-red-950/50 dark:focus-visible:ring-red-400"
            >
              {isRetrying ? "Retrying…" : "Retry failed"}
            </button>
          ) : null}
          <button
            type="button"
            onClick={onClose}
            className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-xs font-medium text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent"
          >
            Done
          </button>
        </div>
      </div>
    </div>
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
  const [overlay, setOverlay] = useState<ChatOverlay>({ kind: "none" });
  const lastTapRef = useRef<{ messageId: string; at: number } | null>(null);

  const isMenuOpen = overlay.kind === "menu";
  const isMembersOpen = overlay.kind === "members";

  useEffect(() => {
    if (!isMenuOpen) {
      return;
    }
    const handleKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) {
        setOverlay({ kind: "none" });
      }
    };
    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target;
      if (
        target instanceof Element &&
        target.closest('[data-message-menu="true"]')
      ) {
        return;
      }
      setOverlay({ kind: "none" });
    };
    const handleResize = () => setOverlay({ kind: "none" });
    document.addEventListener("keydown", handleKeyDown);
    document.addEventListener("pointerdown", handlePointerDown);
    window.addEventListener("resize", handleResize);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.removeEventListener("pointerdown", handlePointerDown);
      window.removeEventListener("resize", handleResize);
    };
  }, [isMenuOpen]);

  const openMessageMenuAt = (
    element: HTMLElement,
    messageId: string,
    clientX: number,
    clientY: number,
  ) => {
    if (clientX === 0 && clientY === 0) {
      const rect = element.getBoundingClientRect();
      setOverlay({
        kind: "menu",
        messageId,
        anchor: { x: rect.left, y: rect.bottom + 4 },
      });
      return;
    }
    setOverlay({
      kind: "menu",
      messageId,
      anchor: { x: clientX, y: clientY },
    });
  };

  const handleMessageContextMenu = (
    event: MouseEvent<HTMLDivElement>,
    messageId: string,
  ) => {
    event.preventDefault();
    openMessageMenuAt(
      event.currentTarget,
      messageId,
      event.clientX,
      event.clientY,
    );
  };

  const handleMessageDoubleClick = (
    event: MouseEvent<HTMLDivElement>,
    messageId: string,
  ) => {
    openMessageMenuAt(
      event.currentTarget,
      messageId,
      event.clientX,
      event.clientY,
    );
  };

  const handleMessageTouchEnd = (
    event: TouchEvent<HTMLDivElement>,
    messageId: string,
  ) => {
    if (event.changedTouches.length !== 1) {
      return;
    }
    const touch = event.changedTouches[0];
    if (!touch) {
      return;
    }
    const now = Date.now();
    const prev = lastTapRef.current;
    if (
      prev &&
      prev.messageId === messageId &&
      now - prev.at <= DOUBLE_TAP_WINDOW_MS
    ) {
      event.preventDefault();
      lastTapRef.current = null;
      openMessageMenuAt(
        event.currentTarget,
        messageId,
        touch.clientX,
        touch.clientY,
      );
      return;
    }
    lastTapRef.current = { messageId, at: now };
  };

  const selectConversation = useCallback(
    (data: ListConversationsResponse) =>
      data.conversations.find((c) => c.id === conversationId),
    [conversationId],
  );

  const conversationQuery = useQuery({
    queryKey: queryKeys.conversations,
    queryFn: () => client.listConversations({}),
    select: selectConversation,
  });

  const conversation = conversationQuery.data;
  const isGroup = conversation?.kind === "group";
  const isLeft = isGroup && conversation.leftAtUnixMs > 0n;

  const selectContacts = useCallback(
    (data: ListContactsResponse) => data.contacts,
    [],
  );

  const contactsQuery = useQuery({
    queryKey: queryKeys.contacts,
    queryFn: () => client.listContacts({}),
    select: selectContacts,
  });

  const groupMembersQuery = useQuery({
    queryKey: queryKeys.groupMembers(conversationId),
    queryFn: () => client.listGroupMembers({ conversationId }),
    enabled: isGroup && conversationId.length > 0,
  });

  const contacts = contactsQuery.data ?? [];
  const groupMembers = groupMembersQuery.data?.members ?? [];

  const contactPeer = useMemo(
    () => contacts.find((c) => c.conversationId === conversationId),
    [contacts, conversationId],
  );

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

  const peer = conversation?.peer ?? contactPeer;
  const e2ee = useE2EE();

  const messages = useMemo(
    () => flattenChronologicalMessages(messagesQuery.data),
    [messagesQuery.data],
  );

  const decryptedMessages = useDecryptedMessages(messages);
  const decryptedGroupNames = useDecryptedGroupNames(
    conversation ? [conversation] : [],
  );
  const decryptedContactNames = useDecryptedContactNames(
    peer ? [...contacts, peer] : contacts,
  );
  const decryptedSystemNames = useDecryptedSystemEventNames(
    conversationId,
    messages,
  );

  const { memberByPeerId, contactByPeerId, collidingPeerIds, resolvePeerName } =
    useMemo(() => {
      const mByPeerId = new Map<string, (typeof groupMembers)[number]>();
      for (const m of groupMembers) {
        if (m.peerId) {
          mByPeerId.set(m.peerId, m);
        }
      }
      const cByPeerId = new Map<string, (typeof contacts)[number]>();
      for (const c of contacts) {
        if (c.id) {
          cByPeerId.set(c.id, c);
        }
      }
      const messageSenders: PeerIdentityEntry[] = [];
      const seenSenderIds = new Set<string>();
      for (const msg of messages) {
        if (
          msg.direction !== MessageDirection.INCOMING ||
          msg.isSystem ||
          !msg.senderPeerId ||
          seenSenderIds.has(msg.senderPeerId) ||
          mByPeerId.has(msg.senderPeerId) ||
          cByPeerId.has(msg.senderPeerId)
        ) {
          continue;
        }
        seenSenderIds.add(msg.senderPeerId);
        messageSenders.push({
          peerId: msg.senderPeerId,
          displayName: msg.senderDisplayName,
        });
      }
      const entries: PeerIdentityEntry[] = [
        ...groupMembers.map((m) => ({
          peerId: m.peerId,
          keyId: m.keyId,
          displayName: m.displayName,
          isSelf: m.isSelf,
        })),
        ...contacts.map((c) => ({
          peerId: c.id,
          keyId: c.keyId,
          displayName: c.displayName,
        })),
        ...messageSenders,
      ];
      const colliding = findCollidingPeerIds(entries);
      const resolve = (peerId: string): string => {
        const member = mByPeerId.get(peerId);
        const contact = cByPeerId.get(peerId);
        const convPeer = peer && peer.id === peerId ? peer : undefined;
        const name =
          decryptedContactNames.get(peerId)?.trim() ||
          member?.displayName.trim() ||
          contact?.displayName.trim() ||
          convPeer?.displayName.trim();
        if (name) {
          return name;
        }
        return extractVerifiedHost(
          member?.baseUrl || contact?.baseUrl || convPeer?.baseUrl || "",
        );
      };
      return {
        memberByPeerId: mByPeerId,
        contactByPeerId: cByPeerId,
        collidingPeerIds: colliding,
        resolvePeerName: resolve,
      };
    }, [contacts, decryptedContactNames, groupMembers, messages, peer]);

  // Auto-close message overlays if their target message leaves the cache.
  useEffect(() => {
    if (
      (overlay.kind === "menu" || overlay.kind === "details") &&
      !messages.some((m) => m.id === overlay.messageId)
    ) {
      setOverlay({ kind: "none" });
    }
  }, [messages, overlay]);

  const newestMessageId = messages[messages.length - 1]?.id ?? null;
  const scrollStateRef = useRef<{
    phase: ThreadScrollPhase;
    lastNewestId: string | null;
  }>({
    phase: "initial_load",
    lastNewestId: null,
  });
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const scrollToBottom = useCallback(() => {
    const el = bottomRef.current;
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "end" });
    }
  }, []);

  const handleMessageScroll = (event: UIEvent<HTMLDivElement>) => {
    scrollStateRef.current.phase = isNearBottom(event.currentTarget)
      ? "stick_to_bottom"
      : "scrolled_up";
    if (overlay.kind === "menu") {
      setOverlay({ kind: "none" });
    }
  };

  useEffect(() => {
    if (!messagesQuery.isSuccess) {
      return;
    }
    const state = scrollStateRef.current;
    if (state.phase === "initial_load") {
      state.phase = "stick_to_bottom";
      if (newestMessageId !== null) {
        state.lastNewestId = newestMessageId;
        scrollToBottom();
      }
      return;
    }
    if (newestMessageId !== null && newestMessageId !== state.lastNewestId) {
      state.lastNewestId = newestMessageId;
      if (state.phase === "stick_to_bottom") {
        scrollToBottom();
      }
    }
  }, [messagesQuery.isSuccess, newestMessageId, scrollToBottom]);

  const sendMutation = useMutation({
    mutationFn: async (body: string) => {
      if (!conversation) {
        throw new Error("Conversation not found.");
      }
      if (e2ee.status !== "unlocked") {
        throw new Error("Unlock your encryption keys before sending messages.");
      }
      return e2ee.manager.encryptAndSendMessage(conversation, body);
    },
    onSuccess: (message) => {
      setDraft("");
      setSendError(null);
      if (message) {
        const alreadyRendered =
          messages.some((m) => m.id === message.id) ||
          scrollStateRef.current.lastNewestId === message.id;
        scrollStateRef.current.phase = "stick_to_bottom";
        upsertMessageInCache(queryClient, message);
        if (alreadyRendered) {
          scrollToBottom();
        }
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
    onSuccess: (resp, messageId) => {
      setRetryError(null);
      if (resp.message) {
        upsertMessageInCache(queryClient, resp.message, {
          allowRetryTransition: true,
        });
      }
      void queryClient.invalidateQueries({
        queryKey: queryKeys.messageDeliveries(messageId),
      });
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

  const title = isGroup
    ? decryptedGroupNames.get(conversation.id) || "Untitled group"
    : peer
      ? decryptedContactNames.get(peer.id) || peer.displayName
      : "Conversation";
  const groupSubtitle = isGroup
    ? `${conversation.memberCount} ${conversation.memberCount === 1 ? "member" : "members"}`
    : null;

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden bg-wk-bg">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-wk-bg">
        <header className="flex shrink-0 items-center gap-3 border-b border-wk-line bg-wk-bg px-3 pt-[calc(0.625rem+env(safe-area-inset-top))] pb-2.5 md:px-6 md:py-3">
          <Link
            to="/chats"
            aria-label="Back to chats"
            className="inline-flex h-11 w-11 min-h-11 min-w-11 shrink-0 items-center justify-center rounded-xl text-wk-text transition-colors hover:bg-wk-raised focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg md:hidden"
          >
            <BackIcon />
          </Link>
          <Avatar name={title} size="md" shape={isGroup ? "group" : "circle"} />
          <div className="min-w-0 flex-1">
            <div className="flex min-w-0 items-center gap-1.5">
              <h1 className="truncate text-base font-semibold tracking-tight text-wk-text">
                <bdi>{title}</bdi>
              </h1>
              {isGroup ? (
                <span className="shrink-0 rounded-full bg-wk-raised px-2 py-0.5 text-[11px] font-medium text-wk-muted">
                  Group
                </span>
              ) : null}
              <span
                title="End-to-end encrypted"
                className="inline-flex shrink-0 items-center text-wk-muted"
              >
                <LockIcon className="h-3.5 w-3.5" />
                <span className="sr-only">End-to-end encrypted</span>
              </span>
            </div>
            {isGroup && groupSubtitle ? (
              <p className="truncate text-xs text-wk-muted">{groupSubtitle}</p>
            ) : peer?.baseUrl ? (
              <p
                translate="no"
                className="truncate font-mono text-xs text-wk-muted"
              >
                {peer.baseUrl}
              </p>
            ) : null}
          </div>
          {isGroup ? (
            <button
              type="button"
              aria-expanded={isMembersOpen}
              aria-controls="group-members-panel"
              onClick={() =>
                setOverlay((prev) =>
                  prev.kind === "members"
                    ? { kind: "none" }
                    : { kind: "members" },
                )
              }
              className={`inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-xl border border-wk-line px-3 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg ${
                isMembersOpen
                  ? "bg-wk-raised text-wk-text"
                  : "bg-wk-bg text-wk-text hover:bg-wk-raised/70"
              }`}
            >
              <GroupIcon className="h-4 w-4" />
              <span>Members</span>
            </button>
          ) : null}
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
              <p
                role="status"
                className="py-8 text-center text-sm text-wk-muted"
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
                  if (msg.isSystem) {
                    const systemText = msg.systemEvent
                      ? formatSystemEvent(
                          msg.systemEvent,
                          resolvePeerName,
                          decryptedSystemNames.get(msg.id),
                        )
                      : "Group updated";
                    return (
                      <li
                        key={msg.id}
                        className="message-item my-2.5 flex justify-center"
                      >
                        <p className="rounded-full bg-wk-raised/60 px-3 py-1 text-center text-xs text-wk-muted">
                          <bdi>{systemText}</bdi>
                        </p>
                      </li>
                    );
                  }

                  const prevMsg = messages[index - 1];
                  const nextMsg = messages[index + 1];
                  const isFirstInRun =
                    !prevMsg || !isSameMessageRun(prevMsg, msg, isGroup);
                  const isLastInRun =
                    !nextMsg || !isSameMessageRun(msg, nextMsg, isGroup);
                  const isOutgoing =
                    msg.direction === MessageDirection.OUTGOING;
                  const deliveryTotal =
                    msg.deliveredCount + msg.pendingCount + msg.failedCount;
                  const hasGroupCounts = isGroup && deliveryTotal > 0;
                  const statusLabel = isOutgoing
                    ? isGroup
                      ? formatGroupDeliveryLabel(msg)
                      : formatMessageStatus(msg.status)
                    : null;
                  const isFailed =
                    isOutgoing &&
                    (msg.status === MessageStatus.FAILED ||
                      (isGroup && msg.failedCount > 0));
                  const isPending =
                    isOutgoing &&
                    !isFailed &&
                    (msg.status === MessageStatus.PENDING ||
                      (isGroup && msg.pendingCount > 0));
                  const isRetrying =
                    retryMutation.isPending &&
                    retryMutation.variables === msg.id;
                  const canInspectMessage =
                    isGroup && (!isOutgoing || hasGroupCounts || isFailed);
                  const showStatus =
                    Boolean(statusLabel) &&
                    (isLastInRun ||
                      isFailed ||
                      isPending ||
                      nextMsg?.status !== msg.status ||
                      nextMsg?.deliveredCount !== msg.deliveredCount ||
                      nextMsg?.pendingCount !== msg.pendingCount ||
                      nextMsg?.failedCount !== msg.failedCount);
                  const showMetaRow = isLastInRun || showStatus || isFailed;

                  const showSenderHeader =
                    isGroup && !isOutgoing && isFirstInRun;
                  const senderMember =
                    showSenderHeader && msg.senderPeerId
                      ? memberByPeerId.get(msg.senderPeerId)
                      : undefined;
                  const senderContact =
                    showSenderHeader && msg.senderPeerId
                      ? contactByPeerId.get(msg.senderPeerId)
                      : undefined;
                  const senderIsContact = senderMember
                    ? senderMember.isContact
                    : Boolean(senderContact);
                  const senderColliding =
                    Boolean(msg.senderPeerId) &&
                    collidingPeerIds.has(msg.senderPeerId);
                  const senderDisplayName =
                    (senderContact?.id
                      ? decryptedContactNames.get(senderContact.id)
                      : undefined) ||
                    (msg.senderPeerId
                      ? decryptedContactNames.get(msg.senderPeerId)
                      : undefined) ||
                    senderMember?.displayName ||
                    senderContact?.displayName ||
                    msg.senderDisplayName ||
                    "Unknown";
                  const senderHost = extractVerifiedHost(
                    senderMember?.baseUrl ||
                      senderContact?.baseUrl ||
                      msg.senderBaseUrl,
                  );
                  const showSenderHost =
                    Boolean(senderHost) &&
                    (!senderIsContact || senderColliding);
                  const localDeliveryError =
                    isFailed && msg.errorMessage && !isGroup
                      ? formatDeliveryError(msg.errorMessage)
                      : "";

                  const spacingClass =
                    index === 0 ? "" : isFirstInRun ? "mt-3" : "mt-0.5";
                  const tailClass = isLastInRun
                    ? isOutgoing
                      ? "rounded-br-[var(--wk-radius-bubble-tail)]"
                      : "rounded-bl-[var(--wk-radius-bubble-tail)]"
                    : "";

                  const cachedMessageText = decryptedMessages.get(msg.id);
                  const isMessageUndecryptable =
                    cachedMessageText === UNDECRYPTABLE_TEXT ||
                    (cachedMessageText === undefined &&
                      e2ee.status === "unlocked" &&
                      e2ee.manager.isMessageUndecryptable(
                        msg.conversationId,
                        msg.id,
                      ));
                  const isMessageDecrypting =
                    cachedMessageText === undefined &&
                    e2ee.status === "unlocked" &&
                    !isMessageUndecryptable;
                  const messageText =
                    cachedMessageText ??
                    (e2ee.status !== "unlocked"
                      ? ENCRYPTED_PREVIEW_LOCKED
                      : isMessageUndecryptable
                        ? UNDECRYPTABLE_TEXT
                        : DECRYPTING_PREVIEW);

                  return (
                    <li
                      key={msg.id}
                      className={`message-item flex flex-col ${spacingClass} ${isOutgoing ? "items-end" : "items-start"}`}
                    >
                      {showSenderHeader ? (
                        <div className="mb-1 flex max-w-[85%] flex-wrap items-center gap-1.5 text-xs font-medium text-wk-muted">
                          <span className="truncate">
                            <bdi>{senderDisplayName}</bdi>
                          </span>
                          {showSenderHost ? (
                            <span
                              translate="no"
                              className="truncate font-mono text-[11px] font-normal text-wk-muted"
                            >
                              {senderHost}
                            </span>
                          ) : null}
                        </div>
                      ) : null}

                      {/* biome-ignore lint/a11y/noStaticElementInteractions: message bubble opens contextual action menu on right-click, double-click, or double-tap */}
                      <div
                        onContextMenu={
                          canInspectMessage
                            ? (event) => handleMessageContextMenu(event, msg.id)
                            : undefined
                        }
                        onDoubleClick={
                          canInspectMessage
                            ? (event) => handleMessageDoubleClick(event, msg.id)
                            : undefined
                        }
                        onTouchEnd={
                          canInspectMessage
                            ? (event) => handleMessageTouchEnd(event, msg.id)
                            : undefined
                        }
                        className={`max-w-[85%] rounded-[var(--wk-radius-bubble)] px-3.5 py-2.5 text-sm leading-relaxed sm:max-w-[75%] ${tailClass} ${
                          isOutgoing
                            ? "bg-wk-own text-wk-own-text"
                            : "bg-wk-raised text-wk-text"
                        }`}
                      >
                        <p
                          className={`whitespace-pre-wrap break-words ${
                            isMessageUndecryptable || isMessageDecrypting
                              ? "italic opacity-80"
                              : ""
                          }`}
                        >
                          {messageText}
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
                          {isFailed && !isLeft ? (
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

                      {localDeliveryError ? (
                        <p className="mt-0.5 max-w-[85%] text-right text-xs text-red-700 dark:text-red-400">
                          {localDeliveryError}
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
            {isLeft ? (
              <p
                role="status"
                className="rounded-xl border border-wk-line bg-wk-side px-4 py-3 text-center text-sm text-wk-muted"
              >
                You left this group. History is read-only.
              </p>
            ) : (
              <>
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
                    {isOverLimit
                      ? "Message exceeds the 64 KB limit."
                      : sendError}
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
                    disabled={
                      sendMutation.isPending || e2ee.status !== "unlocked"
                    }
                    placeholder={
                      e2ee.status !== "unlocked"
                        ? "Unlock encryption keys to send messages…"
                        : "Write a message…"
                    }
                    className="min-h-11 flex-1 resize-none rounded-xl border border-wk-line bg-wk-side px-3.5 py-2.5 text-sm text-wk-text placeholder:text-wk-muted focus:border-wk-accent focus:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent/30 disabled:opacity-60"
                  />
                  <button
                    type="submit"
                    disabled={
                      sendMutation.isPending ||
                      e2ee.status !== "unlocked" ||
                      draft.trim().length === 0
                    }
                    className="inline-flex h-11 min-h-11 min-w-11 shrink-0 items-center justify-center gap-1.5 rounded-xl bg-wk-own px-4 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg disabled:opacity-50"
                  >
                    <SendIcon className="h-4 w-4" />
                    <span>{sendMutation.isPending ? "Sending…" : "Send"}</span>
                  </button>
                </form>
              </>
            )}
          </div>
        </footer>
      </div>

      {isGroup && conversation ? (
        <GroupMembersPanel
          conversation={conversation}
          open={isMembersOpen}
          onClose={() =>
            setOverlay((prev) =>
              prev.kind === "members" ? { kind: "none" } : prev,
            )
          }
        />
      ) : null}

      {overlay.kind === "menu"
        ? (() => {
            const targetMsg = messages.find((m) => m.id === overlay.messageId);
            if (!targetMsg) {
              return null;
            }
            const targetFailed =
              targetMsg.direction === MessageDirection.OUTGOING &&
              (targetMsg.status === MessageStatus.FAILED ||
                (isGroup && targetMsg.failedCount > 0));
            return (
              <MessageActionPopover
                anchorX={overlay.anchor.x}
                anchorY={overlay.anchor.y}
                canRetry={targetFailed && !isLeft}
                isRetrying={
                  retryMutation.isPending &&
                  retryMutation.variables === targetMsg.id
                }
                retryDisabled={retryMutation.isPending}
                onOpenDetails={() =>
                  setOverlay({ kind: "details", messageId: targetMsg.id })
                }
                onRetry={() => retryMutation.mutate(targetMsg.id)}
                onClose={() => setOverlay({ kind: "none" })}
              />
            );
          })()
        : null}

      {overlay.kind === "details"
        ? (() => {
            const targetMsg = messages.find((m) => m.id === overlay.messageId);
            if (!targetMsg) {
              return null;
            }
            const targetFailed =
              targetMsg.direction === MessageDirection.OUTGOING &&
              (targetMsg.status === MessageStatus.FAILED ||
                (isGroup && targetMsg.failedCount > 0));
            return (
              <MessageDetailsDialog
                conversationId={conversationId}
                message={targetMsg}
                decryptedContactNames={decryptedContactNames}
                canRetry={targetFailed && !isLeft}
                isRetrying={
                  retryMutation.isPending &&
                  retryMutation.variables === overlay.messageId
                }
                retryDisabled={retryMutation.isPending}
                onRetry={() => retryMutation.mutate(overlay.messageId)}
                onClose={() => setOverlay({ kind: "none" })}
              />
            );
          })()
        : null}
    </div>
  );
}
