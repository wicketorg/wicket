import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import {
  onlineManager,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import {
  ContactAddedSchema,
  ContactRemovedSchema,
  ContactSchema,
  ConversationSchema,
  DMRequestReceivedSchema,
  DMRequestSchema,
  DMRequestUpdatedSchema,
  GroupInviteReceivedSchema,
  GroupInviteSchema,
  GroupInviteUpdatedSchema,
  GroupUpdatedSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListMessagesResponseSchema,
  MessageCreatedSchema,
  MessageDeliveryChangedSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  MessageStatusChangedSchema,
  StreamReadySchema,
  type SubscribeEventsResponse,
  SubscribeEventsResponseSchema,
} from "../gen/wicket/v1/client_pb";
import {
  createMockClients,
  encryptTestGroupName,
  encryptTestVaultBody,
  renderApp,
} from "../test/mockClients";
import { ApiProvider, queryKeys } from "./api";
import {
  applyEventToCache,
  createInitialEventStreamState,
  type EventStreamConfig,
  reduceEventStreamState,
  useEventStream,
} from "./events";

function streamReadyEvent(cursor = 0n): SubscribeEventsResponse {
  return create(SubscribeEventsResponseSchema, {
    eventId: 0n,
    event: {
      case: "streamReady",
      value: create(StreamReadySchema, { cursor }),
    },
  });
}

interface ControlledStream {
  afterEventId: bigint;
  signal: AbortSignal | undefined;
  aborted: boolean;
  push: (event: SubscribeEventsResponse) => void;
  end: () => void;
  fail: (err: unknown) => void;
  iterable: AsyncIterable<SubscribeEventsResponse>;
}

function createControlledStream(
  afterEventId: bigint,
  signal?: AbortSignal,
): ControlledStream {
  type QueueItem =
    | { kind: "value"; value: SubscribeEventsResponse }
    | { kind: "end" }
    | { kind: "error"; error: unknown };

  const queue: QueueItem[] = [];
  let waiter: (() => void) | null = null;
  let aborted = signal?.aborted ?? false;

  const wake = () => {
    if (waiter) {
      const fn = waiter;
      waiter = null;
      fn();
    }
  };

  signal?.addEventListener(
    "abort",
    () => {
      aborted = true;
      wake();
    },
    { once: true },
  );

  const iterable: AsyncIterable<SubscribeEventsResponse> = {
    async *[Symbol.asyncIterator]() {
      while (true) {
        if (signal?.aborted) {
          return;
        }
        const next = queue.shift();
        if (!next) {
          await new Promise<void>((resolve) => {
            waiter = resolve;
          });
          continue;
        }
        if (next.kind === "end") {
          return;
        }
        if (next.kind === "error") {
          throw next.error;
        }
        yield next.value;
      }
    },
  };

  return {
    afterEventId,
    signal,
    get aborted() {
      return aborted;
    },
    push(value) {
      queue.push({ kind: "value", value });
      wake();
    },
    end() {
      queue.push({ kind: "end" });
      wake();
    },
    fail(error) {
      queue.push({ kind: "error", error });
      wake();
    },
    iterable,
  };
}

describe("useEventStream live updates", () => {
  it("appends incoming MessageCreated and updates MessageStatusChanged live in an open thread", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-1",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
              conversationId: "conv-1",
            }),
            updatedAtUnixMs: 1700000000000n,
          }),
        ],
      }),
    );

    const outVault = await encryptTestVaultBody(
      "conv-1",
      "msg-out-1",
      "Hello Bob",
    );
    const inVault = await encryptTestVaultBody(
      "conv-1",
      "msg-in-1",
      "Hi Alice! Live reply.",
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-out-1",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            ...outVault,
            status: MessageStatus.PENDING,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    const { unmount } = renderApp(clients, "/chat/conv-1", {
      initialRetryDelayMs: 0,
    });

    expect(await screen.findByText("Hello Bob")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });
    const stream = streams[0];
    if (!stream) {
      throw new Error("expected stream");
    }
    expect(stream.afterEventId).toBe(0n);

    // Push incoming message event
    act(() => {
      stream.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 10n,
          event: {
            case: "messageCreated",
            value: create(MessageCreatedSchema, {
              message: create(MessageSchema, {
                id: "msg-in-1",
                conversationId: "conv-1",
                direction: MessageDirection.INCOMING,
                ...inVault,
                status: MessageStatus.RECEIVED,
                createdAtUnixMs: 1700000200000n,
              }),
            }),
          },
        }),
      );
    });

    expect(
      await screen.findByText("Hi Alice! Live reply."),
    ).toBeInTheDocument();

    // Push status change for outgoing message
    act(() => {
      stream.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 11n,
          event: {
            case: "messageStatusChanged",
            value: create(MessageStatusChangedSchema, {
              messageId: "msg-out-1",
              conversationId: "conv-1",
              status: MessageStatus.SENT,
              errorMessage: "",
            }),
          },
        }),
      );
    });

    expect(await screen.findByText("Sent")).toBeInTheDocument();
    expect(screen.queryByText("Pending")).not.toBeInTheDocument();

    // Verify clean abort on unmount
    unmount();
    expect(stream.aborted).toBe(true);
  });

  it("refreshes contacts and conversations on ContactAdded and clears thread on ContactRemoved", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    let contacts = [] as ReturnType<typeof create<typeof ContactSchema>>[];
    let conversations = [] as ReturnType<
      typeof create<typeof ConversationSchema>
    >[];

    client.listContacts.mockImplementation(async () =>
      create(ListContactsResponseSchema, { contacts }),
    );
    client.listConversations.mockImplementation(async () =>
      create(ListConversationsResponseSchema, { conversations }),
    );
    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", { initialRetryDelayMs: 0 });

    expect(
      await screen.findByText(/no conversations yet/i),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });
    const stream = streams[0];
    if (!stream) {
      throw new Error("expected stream");
    }

    const bobContact = create(ContactSchema, {
      id: "peer-bob",
      displayName: "Bob",
      baseUrl: "https://bob.example.com",
      conversationId: "conv-bob",
    });
    contacts = [bobContact];
    conversations = [
      create(ConversationSchema, {
        id: "conv-bob",
        kind: "dm",
        peer: bobContact,
        updatedAtUnixMs: 1700000100000n,
      }),
    ];

    act(() => {
      stream.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 5n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, { contact: bobContact }),
          },
        }),
      );
    });

    expect(await screen.findByText("Bob")).toBeInTheDocument();

    // Now remove Bob via ContactRemoved
    contacts = [];
    conversations = [];

    act(() => {
      stream.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 6n,
          event: {
            case: "contactRemoved",
            value: create(ContactRemovedSchema, {
              contactId: "peer-bob",
              conversationId: "conv-bob",
            }),
          },
        }),
      );
    });

    expect(
      await screen.findByText(/no conversations yet/i),
    ).toBeInTheDocument();
  });

  it("auto-reconnects after a transient drop passing the last eventId and backs off exponentially", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const recordedDelays: number[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 100,
      maxRetryDelayMs: 400,
      random: () => 1,
      wait: async (ms) => {
        recordedDelays.push(ms);
      },
    });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    // Deliver StreamReady and an event with eventId 42n, then fail with a transient Unavailable error
    act(() => {
      streams[0]?.push(streamReadyEvent(0n));
      streams[0]?.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 42n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, {}),
          },
        }),
      );
      streams[0]?.fail(new ConnectError("stream reset", Code.Unavailable));
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(streams[1]?.afterEventId).toBe(42n);
    expect(recordedDelays).toEqual([100]);

    // Fail again immediately without receiving StreamReady -> delay should double
    act(() => {
      streams[1]?.end();
    });

    await waitFor(() => {
      expect(streams).toHaveLength(3);
    });
    expect(streams[2]?.afterEventId).toBe(42n);
    expect(recordedDelays).toEqual([100, 200]);

    // Receive StreamReady on stream 3 -> backoff resets to initialRetryDelayMs on next drop
    act(() => {
      streams[2]?.push(streamReadyEvent(42n));
      streams[2]?.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 43n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, {}),
          },
        }),
      );
      streams[2]?.end();
    });

    await waitFor(() => {
      expect(streams).toHaveLength(4);
    });
    expect(streams[3]?.afterEventId).toBe(43n);
    expect(recordedDelays).toEqual([100, 200, 100]);
  });

  it("resets cursor to 0n and refetches queries on FailedPrecondition", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-1",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
              conversationId: "conv-1",
            }),
            updatedAtUnixMs: 1700000000000n,
          }),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [], hasMore: false }),
    );
    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chat/conv-1", { initialRetryDelayMs: 0 });

    expect(
      await screen.findByRole("heading", { name: "Bob" }),
    ).toBeInTheDocument();

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    const initialMessagesCalls = client.listMessages.mock.calls.length;
    const initialConversationsCalls =
      client.listConversations.mock.calls.length;

    // Advance cursor to 99n via StreamReady, then simulate pruned cursor error
    act(() => {
      streams[0]?.push(streamReadyEvent(99n));
      streams[0]?.fail(
        new ConnectError("event cursor pruned", Code.FailedPrecondition),
      );
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(streams[1]?.afterEventId).toBe(0n);

    // Resync must not fire until StreamReady arrives
    await act(async () => {
      await Promise.resolve();
    });
    expect(client.listMessages.mock.calls.length).toBe(initialMessagesCalls);
    expect(client.listConversations.mock.calls.length).toBe(
      initialConversationsCalls,
    );

    act(() => {
      streams[1]?.push(streamReadyEvent(150n));
    });

    await waitFor(() => {
      expect(client.listMessages.mock.calls.length).toBeGreaterThan(
        initialMessagesCalls,
      );
      expect(client.listConversations.mock.calls.length).toBeGreaterThan(
        initialConversationsCalls,
      );
    });
  });

  it("resyncs after disconnecting at cursor 0n, invalidates invites on ContactAdded, and skips duplicate event IDs", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/contacts", { initialRetryDelayMs: 0 });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    const invitesBeforeDrop = client.listInvites.mock.calls.length;
    const contactsBeforeDrop = client.listContacts.mock.calls.length;

    // Disconnect before receiving any event (afterEventId === 0n) -> reconnect should resync
    act(() => {
      streams[0]?.fail(new ConnectError("transient error", Code.Unavailable));
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(streams[1]?.afterEventId).toBe(0n);

    act(() => {
      streams[1]?.push(streamReadyEvent(10n));
    });

    await waitFor(() => {
      expect(client.listInvites.mock.calls.length).toBeGreaterThan(
        invitesBeforeDrop,
      );
      expect(client.listContacts.mock.calls.length).toBeGreaterThan(
        contactsBeforeDrop,
      );
    });

    const invitesBeforeEvent = client.listInvites.mock.calls.length;

    // Deliver ContactAdded at eventId 15n, then a duplicate/stale eventId 15n and 14n
    act(() => {
      streams[1]?.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 15n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, {}),
          },
        }),
      );
    });

    await waitFor(() => {
      expect(client.listInvites.mock.calls.length).toBeGreaterThan(
        invitesBeforeEvent,
      );
    });

    const contactsAfter15 = client.listContacts.mock.calls.length;

    act(() => {
      streams[1]?.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 15n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, {}),
          },
        }),
      );
      streams[1]?.push(
        create(SubscribeEventsResponseSchema, {
          eventId: 14n,
          event: {
            case: "contactAdded",
            value: create(ContactAddedSchema, {}),
          },
        }),
      );
    });

    // Wait a microtask flush and verify duplicate/stale events did not re-invalidate
    await act(async () => {
      await Promise.resolve();
    });
    expect(client.listContacts.mock.calls.length).toBe(contactsAfter15);
  });

  it("reconnects when the stream ends with Unauthenticated but the session is still valid", async () => {
    const { clients, auth, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const waitSpy = vi.fn(async () => undefined);

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: waitSpy,
    });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    act(() => {
      streams[0]?.fail(
        new ConnectError("authentication required", Code.Unauthenticated),
      );
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(auth.getAuthStatus).toHaveBeenCalledTimes(2);
    expect(
      screen.queryByRole("heading", { name: "Sign in to Wicket" }),
    ).not.toBeInTheDocument();
  });

  it("stops reconnecting and redirects to login on Unauthenticated", async () => {
    const { clients, auth, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const waitSpy = vi.fn(async () => undefined);

    let authed = true;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: authed,
      }),
    );
    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: waitSpy,
    });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    authed = false;
    act(() => {
      streams[0]?.fail(
        new ConnectError("session expired", Code.Unauthenticated),
      );
    });

    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();
    expect(streams).toHaveLength(1);
    expect(waitSpy).not.toHaveBeenCalled();
  });

  it("resyncs groupInvites and dmRequests on reconnect after cursor reset", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const waitSpy = vi.fn(async () => undefined);

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: waitSpy,
    });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });
    const initialGroupInviteCalls = client.listGroupInvites.mock.calls.length;
    const initialDMRequestCalls = client.listDMRequests.mock.calls.length;

    act(() => {
      streams[0]?.fail(
        new ConnectError("cursor expired", Code.FailedPrecondition),
      );
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    act(() => {
      streams[1]?.push(streamReadyEvent(0n));
    });
    await waitFor(() => {
      expect(client.listGroupInvites.mock.calls.length).toBeGreaterThan(
        initialGroupInviteCalls,
      );
      expect(client.listDMRequests.mock.calls.length).toBeGreaterThan(
        initialDMRequestCalls,
      );
    });
  });

  it("tracks connecting, connected, reconnecting, and offline status transitions", async () => {
    const onLineSpy = vi
      .spyOn(navigator, "onLine", "get")
      .mockReturnValue(true);
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    let releaseWait: (() => void) | null = null;
    let waitCalls = 0;

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    let unmount: (() => void) | undefined;
    try {
      ({ unmount } = renderApp(clients, "/chats", {
        initialRetryDelayMs: 500,
        wait: () => {
          waitCalls += 1;
          return new Promise<void>((resolve) => {
            releaseWait = resolve;
          });
        },
      }));

      expect(await screen.findByText("alice.example.com")).toBeInTheDocument();
      expect(await screen.findByText(/connecting to/i)).toHaveTextContent(
        "Connecting to alice.example.com…",
      );

      await waitFor(() => {
        expect(streams).toHaveLength(1);
      });

      act(() => {
        streams[0]?.push(streamReadyEvent(5n));
      });

      expect(await screen.findByText(/connected to/i)).toHaveTextContent(
        "Connected to alice.example.com",
      );

      act(() => {
        streams[0]?.fail(new ConnectError("dropped", Code.Unavailable));
      });

      expect(await screen.findByText(/reconnecting to/i)).toHaveTextContent(
        "Reconnecting to alice.example.com…",
      );

      act(() => {
        window.dispatchEvent(new Event("offline"));
      });

      expect(await screen.findByText("Offline")).toBeInTheDocument();

      act(() => {
        onLineSpy.mockReturnValue(false);
        releaseWait?.();
      });

      await waitFor(() => {
        expect(streams).toHaveLength(2);
      });
      expect(streams[1]?.afterEventId).toBe(5n);

      act(() => {
        streams[1]?.fail(new ConnectError("still offline", Code.Unavailable));
      });

      await waitFor(() => {
        expect(waitCalls).toBe(2);
      });
      expect(await screen.findByText("Offline")).toBeInTheDocument();
    } finally {
      unmount?.();
      onLineSpy.mockRestore();
      onlineManager.setOnline(true);
      window.dispatchEvent(new Event("online"));
    }
  });

  it("initializes status to offline when navigator.onLine is false", async () => {
    const onLineSpy = vi
      .spyOn(navigator, "onLine", "get")
      .mockReturnValue(false);
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    let unmount: (() => void) | undefined;
    try {
      ({ unmount } = renderApp(clients, "/chats", {
        initialRetryDelayMs: 500,
      }));

      expect(await screen.findByText("Offline")).toBeInTheDocument();
    } finally {
      unmount?.();
      onLineSpy.mockRestore();
      onlineManager.setOnline(true);
      window.dispatchEvent(new Event("online"));
    }
  });

  it("advances cursor from StreamReady only forward and skips resync on quiet proxy close", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", { initialRetryDelayMs: 0 });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    act(() => {
      streams[0]?.push(streamReadyEvent(100n));
    });
    expect(await screen.findByText(/connected to/i)).toHaveTextContent(
      "Connected to alice.example.com",
    );

    const conversationsBeforeDrop = client.listConversations.mock.calls.length;
    const contactsBeforeDrop = client.listContacts.mock.calls.length;

    // Quiet proxy close after StreamReady(100n)
    act(() => {
      streams[0]?.end();
    });

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(streams[1]?.afterEventId).toBe(100n);

    // Server sends an older cursor somehow -> must not move cursor backward
    act(() => {
      streams[1]?.push(streamReadyEvent(90n));
      streams[1]?.end();
    });

    await waitFor(() => {
      expect(streams).toHaveLength(3);
    });
    expect(streams[2]?.afterEventId).toBe(100n);

    await act(async () => {
      await Promise.resolve();
    });
    expect(client.listConversations.mock.calls.length).toBe(
      conversationsBeforeDrop,
    );
    expect(client.listContacts.mock.calls.length).toBe(contactsBeforeDrop);
  });

  it("does not trigger 7-query resync storm while reconnect attempts fail before StreamReady", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/contacts", { initialRetryDelayMs: 0 });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });
    await waitFor(() => {
      expect(client.listConversations.mock.calls.length).toBeGreaterThan(0);
      expect(client.listContacts.mock.calls.length).toBeGreaterThan(0);
      expect(client.listInvites.mock.calls.length).toBeGreaterThan(0);
    });

    const initialConversations = client.listConversations.mock.calls.length;
    const initialContacts = client.listContacts.mock.calls.length;
    const initialInvites = client.listInvites.mock.calls.length;

    // Fail 3 reconnect attempts before StreamReady
    for (let i = 0; i < 3; i++) {
      act(() => {
        streams[i]?.fail(new ConnectError("unreachable", Code.Unavailable));
      });
      await waitFor(() => {
        expect(streams).toHaveLength(i + 2);
      });
    }

    await act(async () => {
      await Promise.resolve();
    });
    expect(client.listConversations.mock.calls.length).toBe(
      initialConversations,
    );
    expect(client.listContacts.mock.calls.length).toBe(initialContacts);
    expect(client.listInvites.mock.calls.length).toBe(initialInvites);

    // Once StreamReady arrives, deferred resync runs
    act(() => {
      streams[3]?.push(streamReadyEvent(12n));
    });

    await waitFor(() => {
      expect(client.listConversations.mock.calls.length).toBeGreaterThan(
        initialConversations,
      );
      expect(client.listContacts.mock.calls.length).toBeGreaterThan(
        initialContacts,
      );
      expect(client.listInvites.mock.calls.length).toBeGreaterThan(
        initialInvites,
      );
    });
  });

  it("applies equal-jitter backoff delays using the injected random generator", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const recordedDelays: number[] = [];
    const randomValues = [0, 0.5, 1];
    let randomIndex = 0;

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 1000,
      maxRetryDelayMs: 4000,
      random: () => randomValues[randomIndex++] ?? 0,
      wait: async (ms) => {
        recordedDelays.push(ms);
      },
    });

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    for (let i = 0; i < 3; i++) {
      act(() => {
        streams[i]?.fail(new ConnectError("offline", Code.Unavailable));
      });
      await waitFor(() => {
        expect(streams).toHaveLength(i + 2);
      });
    }

    // Base delays: 1000, 2000, 4000
    // Equal jitter: base/2 + random * (base/2)
    // random=0   -> 500 + 0*500   = 500
    // random=0.5 -> 1000 + 0.5*1000 = 1500
    // random=1   -> 2000 + 1*2000 = 4000
    expect(recordedDelays).toEqual([500, 1500, 4000]);
  });

  it("interrupts backoff sleep on online and visibilitychange without aborting a healthy stream", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const sleepSignals: AbortSignal[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    const visibilitySpy = vi
      .spyOn(document, "visibilityState", "get")
      .mockReturnValue("visible");

    try {
      renderApp(clients, "/chats", {
        initialRetryDelayMs: 30_000,
        wait: (_ms, signal) => {
          sleepSignals.push(signal);
          return new Promise<void>((_resolve, reject) => {
            signal.addEventListener(
              "abort",
              () => reject(new DOMException("Aborted", "AbortError")),
              { once: true },
            );
          });
        },
      });

      await waitFor(() => {
        expect(streams).toHaveLength(1);
      });

      // Healthy stream must not be aborted by online or visibilitychange
      act(() => {
        streams[0]?.push(streamReadyEvent(1n));
        window.dispatchEvent(new Event("online"));
        document.dispatchEvent(new Event("visibilitychange"));
      });
      expect(streams[0]?.aborted).toBe(false);
      expect(sleepSignals).toHaveLength(0);

      // Disconnect -> enters sleep -> online interrupts sleep immediately
      act(() => {
        streams[0]?.fail(new ConnectError("dropped", Code.Unavailable));
      });
      await waitFor(() => {
        expect(sleepSignals).toHaveLength(1);
      });
      act(() => {
        window.dispatchEvent(new Event("online"));
      });
      await waitFor(() => {
        expect(streams).toHaveLength(2);
      });
      expect(sleepSignals[0]?.aborted).toBe(true);

      // Disconnect again -> hidden visibilitychange does NOT interrupt sleep
      act(() => {
        streams[1]?.fail(new ConnectError("dropped", Code.Unavailable));
      });
      await waitFor(() => {
        expect(sleepSignals).toHaveLength(2);
      });
      visibilitySpy.mockReturnValue("hidden");
      act(() => {
        document.dispatchEvent(new Event("visibilitychange"));
      });
      expect(sleepSignals[1]?.aborted).toBe(false);
      expect(streams).toHaveLength(2);

      // Visible visibilitychange interrupts sleep immediately
      visibilitySpy.mockReturnValue("visible");
      act(() => {
        document.dispatchEvent(new Event("visibilitychange"));
      });
      await waitFor(() => {
        expect(streams).toHaveLength(3);
      });
      expect(sleepSignals[1]?.aborted).toBe(true);
    } finally {
      visibilitySpy.mockRestore();
    }
  });
});

describe("applyEventToCache group and DM request events", () => {
  it("invalidates relevant queries for groupUpdated, invites, DM requests, and delivery updates", async () => {
    const queryClient = new QueryClient();
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");
    const tripEncName = await encryptTestGroupName("grp-1", "Trip");

    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 1n,
        event: {
          case: "groupUpdated",
          value: create(GroupUpdatedSchema, {
            conversation: create(ConversationSchema, {
              id: "grp-1",
              kind: "group",
              encryptedName: tripEncName,
            }),
          }),
        },
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.conversations,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.groupMembers("grp-1"),
    });

    invalidateSpy.mockClear();
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 2n,
        event: {
          case: "groupInviteReceived",
          value: create(GroupInviteReceivedSchema, {
            invite: create(GroupInviteSchema, { inviteId: "inv-1" }),
          }),
        },
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.groupInvites,
    });

    invalidateSpy.mockClear();
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 3n,
        event: {
          case: "groupInviteUpdated",
          value: create(GroupInviteUpdatedSchema, {
            invite: create(GroupInviteSchema, { inviteId: "inv-1" }),
          }),
        },
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.groupInvites,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.conversations,
    });

    invalidateSpy.mockClear();
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 4n,
        event: {
          case: "dmRequestReceived",
          value: create(DMRequestReceivedSchema, {
            request: create(DMRequestSchema, { requestId: "req-1" }),
          }),
        },
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.dmRequests,
    });

    invalidateSpy.mockClear();
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 5n,
        event: {
          case: "dmRequestUpdated",
          value: create(DMRequestUpdatedSchema, {
            request: create(DMRequestSchema, { requestId: "req-1" }),
          }),
        },
      }),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.dmRequests,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.contacts,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.conversations,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.groupMembersRoot,
    });

    invalidateSpy.mockClear();
    queryClient.setQueryData(queryKeys.messages("grp-1"), {
      pages: [
        create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-1",
              conversationId: "grp-1",
              direction: MessageDirection.OUTGOING,
              status: MessageStatus.PENDING,
              deliveredCount: 0,
              pendingCount: 2,
              failedCount: 0,
            }),
          ],
          hasMore: false,
        }),
      ],
      pageParams: [""],
    });
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 6n,
        event: {
          case: "messageDeliveryChanged",
          value: create(MessageDeliveryChangedSchema, {
            messageId: "msg-1",
            conversationId: "grp-1",
            status: MessageStatus.SENT,
            deliveredCount: 2,
            pendingCount: 0,
            failedCount: 0,
          }),
        },
      }),
    );
    const updatedMessages = queryClient.getQueryData<{
      pages: Array<{
        messages: Array<{ deliveredCount: number; status: MessageStatus }>;
      }>;
    }>(queryKeys.messages("grp-1"));
    expect(updatedMessages?.pages[0]?.messages[0]?.status).toBe(
      MessageStatus.SENT,
    );
    expect(updatedMessages?.pages[0]?.messages[0]?.deliveredCount).toBe(2);
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.groupMembers("grp-1"),
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.messageDeliveries("msg-1"),
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: queryKeys.conversations,
    });
  });

  it("uses statusVersion to reject stale SSE events while allowing FAILED -> PENDING retries", () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    queryClient.setQueryData(queryKeys.messages("dm-retry"), {
      pages: [
        create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-dm-fail",
              conversationId: "dm-retry",
              direction: MessageDirection.OUTGOING,
              status: MessageStatus.FAILED,
              errorMessage: "peer offline",
              statusVersion: 2n,
            }),
          ],
          hasMore: false,
        }),
      ],
      pageParams: [""],
    });

    // Stale PENDING (v1) after FAILED (v2) must be rejected.
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 9n,
        event: {
          case: "messageStatusChanged",
          value: create(MessageStatusChangedSchema, {
            messageId: "msg-dm-fail",
            conversationId: "dm-retry",
            status: MessageStatus.PENDING,
            errorMessage: "",
            statusVersion: 1n,
          }),
        },
      }),
    );

    let dmData = queryClient.getQueryData<{
      pages: Array<{
        messages: Array<{
          status: MessageStatus;
          errorMessage: string;
          statusVersion: bigint;
        }>;
      }>;
    }>(queryKeys.messages("dm-retry"));
    expect(dmData?.pages[0]?.messages[0]?.status).toBe(MessageStatus.FAILED);
    expect(dmData?.pages[0]?.messages[0]?.errorMessage).toBe("peer offline");
    expect(dmData?.pages[0]?.messages[0]?.statusVersion).toBe(2n);

    // Retry PENDING (v3) after FAILED (v2) must be accepted.
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 10n,
        event: {
          case: "messageStatusChanged",
          value: create(MessageStatusChangedSchema, {
            messageId: "msg-dm-fail",
            conversationId: "dm-retry",
            status: MessageStatus.PENDING,
            errorMessage: "",
            statusVersion: 3n,
          }),
        },
      }),
    );

    dmData = queryClient.getQueryData<{
      pages: Array<{
        messages: Array<{
          status: MessageStatus;
          errorMessage: string;
          statusVersion: bigint;
        }>;
      }>;
    }>(queryKeys.messages("dm-retry"));
    expect(dmData?.pages[0]?.messages[0]?.status).toBe(MessageStatus.PENDING);
    expect(dmData?.pages[0]?.messages[0]?.errorMessage).toBe("");
    expect(dmData?.pages[0]?.messages[0]?.statusVersion).toBe(3n);

    queryClient.setQueryData(queryKeys.messages("grp-retry"), {
      pages: [
        create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-grp-fail",
              conversationId: "grp-retry",
              direction: MessageDirection.OUTGOING,
              status: MessageStatus.FAILED,
              deliveredCount: 1,
              pendingCount: 0,
              failedCount: 1,
              statusVersion: 3n,
            }),
          ],
          hasMore: false,
        }),
      ],
      pageParams: [""],
    });

    // Stale delivery counts (v2) must be rejected after v3.
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 11n,
        event: {
          case: "messageDeliveryChanged",
          value: create(MessageDeliveryChangedSchema, {
            messageId: "msg-grp-fail",
            conversationId: "grp-retry",
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 1,
            failedCount: 0,
            statusVersion: 2n,
          }),
        },
      }),
    );

    let grpData = queryClient.getQueryData<{
      pages: Array<{
        messages: Array<{
          status: MessageStatus;
          deliveredCount: number;
          pendingCount: number;
          failedCount: number;
          statusVersion: bigint;
        }>;
      }>;
    }>(queryKeys.messages("grp-retry"));
    expect(grpData?.pages[0]?.messages[0]?.status).toBe(MessageStatus.FAILED);
    expect(grpData?.pages[0]?.messages[0]?.failedCount).toBe(1);
    expect(grpData?.pages[0]?.messages[0]?.statusVersion).toBe(3n);

    // Retry delivery counts (v4) must be accepted.
    applyEventToCache(
      queryClient,
      create(SubscribeEventsResponseSchema, {
        eventId: 12n,
        event: {
          case: "messageDeliveryChanged",
          value: create(MessageDeliveryChangedSchema, {
            messageId: "msg-grp-fail",
            conversationId: "grp-retry",
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 1,
            failedCount: 0,
            statusVersion: 4n,
          }),
        },
      }),
    );

    grpData = queryClient.getQueryData<{
      pages: Array<{
        messages: Array<{
          status: MessageStatus;
          deliveredCount: number;
          pendingCount: number;
          failedCount: number;
          statusVersion: bigint;
        }>;
      }>;
    }>(queryKeys.messages("grp-retry"));
    expect(grpData?.pages[0]?.messages[0]?.status).toBe(MessageStatus.PENDING);
    expect(grpData?.pages[0]?.messages[0]?.deliveredCount).toBe(1);
    expect(grpData?.pages[0]?.messages[0]?.pendingCount).toBe(1);
    expect(grpData?.pages[0]?.messages[0]?.failedCount).toBe(0);
    expect(grpData?.pages[0]?.messages[0]?.statusVersion).toBe(4n);
  });
});

describe("reduceEventStreamState", () => {
  const config: EventStreamConfig = {
    initialRetryDelayMs: 1000,
    maxRetryDelayMs: 4000,
  };

  it("models all stream phases and enforces transition guards", () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const disabled = createInitialEventStreamState(false, false, config);
      expect(disabled).toEqual({ phase: "disabled" });

      // Invalid transitions from disabled are ignored with a warning
      const readyWhileDisabled = reduceEventStreamState(
        disabled,
        { type: "STREAM_READY", cursor: 5n },
        config,
      );
      expect(readyWhileDisabled.state).toEqual({ phase: "disabled" });
      expect(warnSpy).toHaveBeenCalledTimes(1);

      const unauthWhileDisabled = reduceEventStreamState(
        disabled,
        { type: "UNAUTHENTICATED" },
        config,
      );
      expect(unauthWhileDisabled.state).toEqual({ phase: "disabled" });
      expect(warnSpy).toHaveBeenCalledTimes(2);

      // Browser offline/online are ignored when disabled
      expect(
        reduceEventStreamState(disabled, { type: "BROWSER_OFFLINE" }, config)
          .state,
      ).toEqual({ phase: "disabled" });

      // Connecting -> streamReady -> connected
      const enabled = createInitialEventStreamState(true, false, config);
      expect(enabled).toEqual({
        phase: "connecting",
        afterEventId: 0n,
        retryDelayMs: 1000,
        needsResync: false,
        hasConnectedOnce: false,
      });

      const ready1 = reduceEventStreamState(
        enabled,
        { type: "STREAM_READY", cursor: 10n },
        config,
      );
      expect(ready1.state).toEqual({
        phase: "connected",
        afterEventId: 10n,
        retryDelayMs: 1000,
        needsResync: false,
        hasConnectedOnce: true,
      });
      expect(ready1.shouldResync).toBe(false);
      expect(ready1.shouldNotifyReconnect).toBe(false);

      // Duplicate event is detected without regressing cursor
      const dup = reduceEventStreamState(
        ready1.state,
        { type: "STREAM_EVENT", eventId: 9n },
        config,
      );
      expect(dup.isDuplicateEvent).toBe(true);
      expect(dup.state.phase).toBe("connected");
      if (dup.state.phase === "connected") {
        expect(dup.state.afterEventId).toBe(10n);
      }

      // Disconnect with cursorPruned resets cursor to 0n and marks needsResync
      const disc = reduceEventStreamState(
        ready1.state,
        { type: "STREAM_DISCONNECTED", offline: false, cursorPruned: true },
        config,
      );
      expect(disc.backoffBaseMs).toBe(1000);
      expect(disc.state).toEqual({
        phase: "reconnecting",
        afterEventId: 0n,
        retryDelayMs: 2000,
        needsResync: true,
        hasConnectedOnce: true,
      });

      // Offline -> online transitions offline to reconnecting without losing cursor/backoff
      const off = reduceEventStreamState(
        disc.state,
        { type: "BROWSER_OFFLINE" },
        config,
      ).state;
      expect(off.phase).toBe("offline");
      const on = reduceEventStreamState(
        off,
        { type: "BROWSER_ONLINE", offline: false },
        config,
      ).state;
      expect(on.phase).toBe("reconnecting");

      // Next streamReady triggers resync and reconnect notification, resets backoff
      const ready2 = reduceEventStreamState(
        on,
        { type: "STREAM_READY", cursor: 25n },
        config,
      );
      expect(ready2.shouldResync).toBe(true);
      expect(ready2.shouldNotifyReconnect).toBe(true);
      expect(ready2.state).toEqual({
        phase: "connected",
        afterEventId: 25n,
        retryDelayMs: 1000,
        needsResync: false,
        hasConnectedOnce: true,
      });

      // Unauthenticated stops stream and ignores browser offline/online
      const unauth = reduceEventStreamState(
        ready2.state,
        { type: "UNAUTHENTICATED" },
        config,
      ).state;
      expect(unauth).toEqual({ phase: "unauthenticated" });
      expect(
        reduceEventStreamState(unauth, { type: "BROWSER_OFFLINE" }, config)
          .state,
      ).toEqual({ phase: "unauthenticated" });
    } finally {
      warnSpy.mockRestore();
    }
  });
});

function StreamHarness({
  enabled,
  onUnauthenticated,
  wait,
}: {
  enabled: boolean;
  onUnauthenticated?: () => Promise<boolean>;
  wait?: (ms: number, signal: AbortSignal) => Promise<void>;
}) {
  const status = useEventStream({
    enabled,
    onUnauthenticated,
    initialRetryDelayMs: 100,
    wait,
  });
  return <output data-testid="stream-status">{status}</output>;
}

describe("useEventStream explicit lifecycle transitions", () => {
  it("resets status to disabled when enabled flips true -> false and restarts cleanly on false -> true", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { rerender } = render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <StreamHarness enabled={true} wait={async () => undefined} />
        </QueryClientProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    act(() => {
      streams[0]?.push(streamReadyEvent(42n));
    });
    await waitFor(() => {
      expect(screen.getByTestId("stream-status")).toHaveTextContent(
        "connected",
      );
    });

    // Flip enabled true -> false: status must reset to "disabled" and abort active stream
    rerender(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <StreamHarness enabled={false} wait={async () => undefined} />
        </QueryClientProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("stream-status")).toHaveTextContent("disabled");
    });
    expect(streams[0]?.aborted).toBe(true);

    // Flip enabled false -> true: restarts cleanly from connecting with cursor 0n
    rerender(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <StreamHarness enabled={true} wait={async () => undefined} />
        </QueryClientProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(streams).toHaveLength(2);
    });
    expect(streams[1]?.afterEventId).toBe(0n);
    expect(screen.getByTestId("stream-status")).toHaveTextContent("connecting");
  });

  it("transitions to unauthenticated and stops retrying when onUnauthenticated is omitted", async () => {
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const waitSpy = vi.fn(async () => undefined);

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <StreamHarness enabled={true} wait={waitSpy} />
        </QueryClientProvider>
      </ApiProvider>,
    );

    await waitFor(() => {
      expect(streams).toHaveLength(1);
    });

    act(() => {
      streams[0]?.push(streamReadyEvent(7n));
    });
    await waitFor(() => {
      expect(screen.getByTestId("stream-status")).toHaveTextContent(
        "connected",
      );
    });

    // Fail with Unauthenticated without an onUnauthenticated handler
    act(() => {
      streams[0]?.fail(
        new ConnectError("session revoked", Code.Unauthenticated),
      );
    });

    await waitFor(() => {
      expect(screen.getByTestId("stream-status")).toHaveTextContent(
        "unauthenticated",
      );
    });
    expect(streams).toHaveLength(1);
    expect(waitSpy).not.toHaveBeenCalled();

    // Browser offline/online events must not overwrite unauthenticated status
    act(() => {
      window.dispatchEvent(new Event("offline"));
      window.dispatchEvent(new Event("online"));
    });
    expect(screen.getByTestId("stream-status")).toHaveTextContent(
      "unauthenticated",
    );
  });

  it("transitions to unauthenticated and logs a warning when onUnauthenticated rejects", async () => {
    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { clients, client } = createMockClients();
    const streams: ControlledStream[] = [];
    const waitSpy = vi.fn(async () => undefined);
    const handlerError = new Error("auth check failed");

    client.subscribeEvents.mockImplementation((req, opts) => {
      const s = createControlledStream(req.afterEventId ?? 0n, opts?.signal);
      streams.push(s);
      return s.iterable;
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    try {
      render(
        <ApiProvider clients={clients}>
          <QueryClientProvider client={queryClient}>
            <StreamHarness
              enabled={true}
              onUnauthenticated={async () => {
                throw handlerError;
              }}
              wait={waitSpy}
            />
          </QueryClientProvider>
        </ApiProvider>,
      );

      await waitFor(() => {
        expect(streams).toHaveLength(1);
      });

      act(() => {
        streams[0]?.push(streamReadyEvent(9n));
      });
      await waitFor(() => {
        expect(screen.getByTestId("stream-status")).toHaveTextContent(
          "connected",
        );
      });

      act(() => {
        streams[0]?.fail(
          new ConnectError("session revoked", Code.Unauthenticated),
        );
      });

      await waitFor(() => {
        expect(screen.getByTestId("stream-status")).toHaveTextContent(
          "unauthenticated",
        );
      });
      expect(streams).toHaveLength(1);
      expect(waitSpy).not.toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalledWith(
        "[events] onUnauthenticated handler failed:",
        handlerError,
      );
    } finally {
      warnSpy.mockRestore();
    }
  });
});
