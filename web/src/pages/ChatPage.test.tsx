import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  GetMessageDeliveriesResponseSchema,
  GroupMemberSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListGroupMembersResponseSchema,
  ListMessagesResponseSchema,
  MessageDeliverySchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  RetryMessageResponseSchema,
  SendMessageResponseSchema,
  SystemEventSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider, queryKeys } from "../lib/api";
import { createMemoryKeyCache } from "../lib/e2ee";
import { E2EEProvider } from "../lib/e2ee/context";
import { formatTimestamp } from "../lib/errors";
import { upsertMessageInCache } from "../lib/messages";
import {
  createMockClients,
  createTestPeerPreKeyBundle,
  createUnlockedTestE2EE,
  encryptTestContactNickname,
  encryptTestGroupName,
  encryptTestVaultBody,
  renderApp,
  seedTestGroupMetaState,
  TEST_MASTER_KEY,
} from "../test/mockClients";
import { ChatPage } from "./ChatPage";

async function vaultMsg(
  id: string,
  conversationId: string,
  body: string,
  extra: {
    direction?: MessageDirection;
    status?: MessageStatus;
    errorMessage?: string;
    createdAtUnixMs?: bigint;
    senderPeerId?: string;
    senderDisplayName?: string;
    senderBaseUrl?: string;
    isSystem?: boolean;
    deliveredCount?: number;
    pendingCount?: number;
    failedCount?: number;
    statusVersion?: bigint;
  } = {},
) {
  const vault = await encryptTestVaultBody(conversationId, id, body);
  return create(MessageSchema, {
    ...extra,
    id,
    conversationId,
    ...vault,
  });
}

function makeConversation(id = "conv-1", displayName = "Bob") {
  return create(ConversationSchema, {
    id,
    kind: "dm",
    peer: create(ContactSchema, {
      id: "peer-bob",
      displayName,
      baseUrl: "https://bob.example.com",
      conversationId: id,
    }),
    updatedAtUnixMs: 1700000000000n,
  });
}

describe("ChatPage", () => {
  it("loads messages chronologically and paginates earlier messages with beforeId", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );

    const [m4, m3, m2, m1] = await Promise.all([
      vaultMsg("msg-4", "conv-1", "Fourth message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.SENT,
        createdAtUnixMs: 1700000400000n,
      }),
      vaultMsg("msg-3", "conv-1", "Third message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000300000n,
      }),
      vaultMsg("msg-2", "conv-1", "Second message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.SENT,
        createdAtUnixMs: 1700000200000n,
      }),
      vaultMsg("msg-1", "conv-1", "First message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000100000n,
      }),
    ]);

    client.listMessages.mockImplementation(async (req) => {
      if (!req.beforeId) {
        return create(ListMessagesResponseSchema, {
          messages: [m4, m3],
          hasMore: true,
        });
      }
      if (req.beforeId === "msg-3") {
        return create(ListMessagesResponseSchema, {
          messages: [m2, m1],
          hasMore: false,
        });
      }
      return create(ListMessagesResponseSchema, {
        messages: [],
        hasMore: false,
      });
    });

    renderApp(clients, "/chat/conv-1");

    expect(
      await screen.findByRole("heading", { name: "Bob" }),
    ).toBeInTheDocument();
    expect(await screen.findByText("Third message")).toBeInTheDocument();

    const loadEarlierBtn = screen.getByRole("button", {
      name: /load earlier messages/i,
    });
    await user.click(loadEarlierBtn);

    expect(await screen.findByText("First message")).toBeInTheDocument();
    expect(client.listMessages).toHaveBeenCalledWith(
      expect.objectContaining({
        conversationId: "conv-1",
        beforeId: "msg-3",
      }),
    );

    const items = screen.getAllByRole("listitem");
    const bodies = items.map((li) => li.textContent ?? "");
    expect(bodies[0]).toContain("First message");
    expect(bodies[1]).toContain("Second message");
    expect(bodies[2]).toContain("Third message");
    expect(bodies[3]).toContain("Fourth message");

    expect(
      screen.queryByRole("button", { name: /load earlier messages/i }),
    ).not.toBeInTheDocument();
  });

  it("sends a message on Enter, allows Shift+Enter newlines, and enforces the 64 KB UTF-8 cap", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const bobBundle = await createTestPeerPreKeyBundle("bob-key-1");
    client.fetchPeerPreKeyBundle.mockResolvedValue(bobBundle.response);
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: bobBundle.serverKey.keyId,
            publicKey: bobBundle.serverKey.publicKey,
            suiteId: bobBundle.serverKey.suiteId,
          }),
        ],
      }),
    );

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [], hasMore: false }),
    );
    client.sendMessage.mockImplementation(async (req) =>
      create(SendMessageResponseSchema, {
        message: create(MessageSchema, {
          id: req.messageId || "msg-sent-1",
          conversationId: req.conversationId ?? "conv-1",
          direction: MessageDirection.OUTGOING,
          transitPayload: req.transitPayload,
          vaultNonce: req.vaultNonce ?? new Uint8Array(0),
          vaultCiphertext: req.vaultCiphertext ?? new Uint8Array(0),
          status: MessageStatus.PENDING,
          createdAtUnixMs: 1700000500000n,
        }),
      }),
    );

    renderApp(clients, "/chat/conv-1");

    const composer = await screen.findByRole("textbox", { name: /message/i });
    await waitFor(() => {
      expect(composer).toBeEnabled();
    });
    const sendButton = screen.getByRole("button", { name: /^send$/i });
    expect(sendButton).toBeDisabled();

    await user.type(composer, "Line one{Shift>}{Enter}{/Shift}Line two");
    expect(client.sendMessage).not.toHaveBeenCalled();

    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(client.sendMessage).toHaveBeenCalledTimes(1);
    });
    const sentReq = client.sendMessage.mock.calls[0]?.[0];
    expect(sentReq?.conversationId).toBe("conv-1");
    expect(sentReq?.messageId).toBeTruthy();
    expect(sentReq?.transitPayload?.cipherSuite).toBe("pqxdh-dr-v1");
    expect(sentReq?.vaultCiphertext?.byteLength).toBeGreaterThan(0);

    await waitFor(() => {
      expect(composer).toHaveValue("");
    });
    expect(await screen.findByText(/Line one/)).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();

    // Enforce 64 KB UTF-8 byte limit
    const oversized = "a".repeat(64 * 1024 + 1);
    fireEvent.change(composer, { target: { value: oversized } });

    expect(screen.getByRole("alert")).toHaveTextContent(/64 KB/i);
    await user.click(sendButton);
    expect(client.sendMessage).toHaveBeenCalledTimes(1);
  });

  it("displays delivery statuses and retries failed outgoing messages", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );
    const [msgFailed, msgSent, msgPending, msgRetried] = await Promise.all([
      vaultMsg("msg-failed", "conv-1", "Offline message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.FAILED,
        errorMessage: "Peer server is currently unavailable.",
        statusVersion: 2n,
        createdAtUnixMs: 1700000300000n,
      }),
      vaultMsg("msg-sent", "conv-1", "Delivered message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.SENT,
        createdAtUnixMs: 1700000200000n,
      }),
      vaultMsg("msg-pending", "conv-1", "Queued message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        createdAtUnixMs: 1700000100000n,
      }),
      vaultMsg("msg-failed", "conv-1", "Offline message", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        errorMessage: "",
        statusVersion: 3n,
        createdAtUnixMs: 1700000300000n,
      }),
    ]);
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [msgFailed, msgSent, msgPending],
        hasMore: false,
      }),
    );
    client.retryMessage.mockResolvedValue(
      create(RetryMessageResponseSchema, {
        message: msgRetried,
      }),
    );

    renderApp(clients, "/chat/conv-1");

    expect(await screen.findByText("Offline message")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
    expect(screen.getByText("Sent")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
    expect(
      screen.getByText("Peer server is currently unavailable."),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^retry$/i }));

    await waitFor(() => {
      expect(client.retryMessage).toHaveBeenCalledWith({
        messageId: "msg-failed",
      });
    });

    await waitFor(() => {
      expect(screen.queryByText("Failed")).not.toBeInTheDocument();
      expect(
        screen.queryByText("Peer server is currently unavailable."),
      ).not.toBeInTheDocument();
    });
  });

  it("keeps loaded messages visible with an inline retry banner when loading earlier messages fails", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );

    const [latestMsg, earlierMsg] = await Promise.all([
      vaultMsg("msg-2", "conv-1", "Latest message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000200000n,
      }),
      vaultMsg("msg-1", "conv-1", "Earlier message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000100000n,
      }),
    ]);
    let failSecondPage = true;
    client.listMessages.mockImplementation(async (req) => {
      if (!req.beforeId) {
        return create(ListMessagesResponseSchema, {
          messages: [latestMsg],
          hasMore: true,
        });
      }
      if (failSecondPage) {
        throw new ConnectError("could not load page", Code.FailedPrecondition);
      }
      return create(ListMessagesResponseSchema, {
        messages: [earlierMsg],
        hasMore: false,
      });
    });

    renderApp(clients, "/chat/conv-1");

    expect(await screen.findByText("Latest message")).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: /load earlier messages/i }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not load page/i,
    );
    expect(screen.getByText("Latest message")).toBeInTheDocument();

    failSecondPage = false;
    await user.click(screen.getByRole("button", { name: /try again/i }));

    expect(await screen.findByText("Earlier message")).toBeInTheDocument();
  });

  it("handles missing or removed conversations cleanly", async () => {
    const { clients, client } = createMockClients();

    client.listMessages.mockRejectedValue(
      new ConnectError("conversation not found", Code.NotFound),
    );

    renderApp(clients, "/chat/conv-missing");

    expect(
      await screen.findByRole("heading", { name: /conversation not found/i }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /back to chats/i }),
    ).toHaveAttribute("href", "/chats");
    expect(
      screen.queryByRole("textbox", { name: /message/i }),
    ).not.toBeInTheDocument();
  });

  it("exposes an accessible live message log, message-item styling, and input attributes", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          await vaultMsg("msg-1", "conv-1", "Hello Bob", {
            direction: MessageDirection.INCOMING,
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/conv-1");

    const log = await screen.findByRole("log", { name: /messages/i });
    expect(log).toHaveAttribute("aria-live", "polite");

    const item = await screen.findByRole("listitem");
    expect(item).toHaveClass("message-item");

    const peerUrl = screen.getByText("https://bob.example.com");
    expect(peerUrl).toHaveAttribute("translate", "no");

    const composer = screen.getByRole("textbox", { name: /message/i });
    await waitFor(() => {
      expect(composer).toBeEnabled();
    });
    expect(composer).toHaveAttribute("name", "message");
    expect(composer).toHaveAttribute("autocomplete", "off");
    expect(composer).toHaveAttribute("placeholder", "Write a message…");
  });

  it("resets local draft state when navigating directly to a different conversation", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          makeConversation("conv-1", "Bob"),
          makeConversation("conv-2", "Carol"),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [], hasMore: false }),
    );

    render(
      <QueryClientProvider client={queryClient}>
        <ApiProvider clients={clients}>
          <E2EEProvider
            options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
          >
            <MemoryRouter initialEntries={["/chat/conv-1"]}>
              <Link to="/chat/conv-2">Switch to Carol</Link>
              <Routes>
                <Route path="/chat/:conversationId" element={<ChatPage />} />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </ApiProvider>
      </QueryClientProvider>,
    );

    expect(
      await screen.findByRole("heading", { name: "Bob" }),
    ).toBeInTheDocument();

    const composer = screen.getByRole("textbox", { name: /message/i });
    await waitFor(() => {
      expect(composer).toBeEnabled();
    });
    await user.type(composer, "Unsent draft for Bob");
    expect(composer).toHaveValue("Unsent draft for Bob");

    await user.click(screen.getByRole("link", { name: /switch to carol/i }));

    expect(
      await screen.findByRole("heading", { name: "Carol" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: /message/i })).toHaveValue("");
  });

  it("auto-scrolls on initial load, when near bottom, or after sending, but not when scrolled up", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const bobBundle = await createTestPeerPreKeyBundle("bob-key-1");
    client.fetchPeerPreKeyBundle.mockResolvedValue(bobBundle.response);
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: bobBundle.serverKey.keyId,
            publicKey: bobBundle.serverKey.publicKey,
            suiteId: bobBundle.serverKey.suiteId,
          }),
        ],
      }),
    );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const scrollIntoViewSpy = vi.fn();
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scrollIntoViewSpy;

    try {
      const [mInit, mHist, mNear] = await Promise.all([
        vaultMsg("msg-1", "conv-1", "Initial message", {
          direction: MessageDirection.INCOMING,
          status: MessageStatus.RECEIVED,
          createdAtUnixMs: 1700000100000n,
        }),
        vaultMsg("msg-2", "conv-1", "Incoming while reading history", {
          direction: MessageDirection.INCOMING,
          status: MessageStatus.RECEIVED,
          createdAtUnixMs: 1700000200000n,
        }),
        vaultMsg("msg-4", "conv-1", "Incoming near bottom", {
          direction: MessageDirection.INCOMING,
          status: MessageStatus.RECEIVED,
          createdAtUnixMs: 1700000400000n,
        }),
      ]);
      client.listConversations.mockResolvedValue(
        create(ListConversationsResponseSchema, {
          conversations: [makeConversation("conv-1", "Bob")],
        }),
      );
      client.listMessages.mockResolvedValue(
        create(ListMessagesResponseSchema, {
          messages: [mInit],
          hasMore: false,
        }),
      );
      client.sendMessage.mockImplementation(async (req) =>
        create(SendMessageResponseSchema, {
          message: create(MessageSchema, {
            id: req.messageId || "msg-3",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            transitPayload: req.transitPayload,
            vaultNonce: req.vaultNonce ?? new Uint8Array(0),
            vaultCiphertext: req.vaultCiphertext ?? new Uint8Array(0),
            status: MessageStatus.PENDING,
            createdAtUnixMs: 1700000300000n,
          }),
        }),
      );

      render(
        <QueryClientProvider client={queryClient}>
          <ApiProvider clients={clients}>
            <E2EEProvider
              options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
            >
              <MemoryRouter initialEntries={["/chat/conv-1"]}>
                <Routes>
                  <Route path="/chat/:conversationId" element={<ChatPage />} />
                </Routes>
              </MemoryRouter>
            </E2EEProvider>
          </ApiProvider>
        </QueryClientProvider>,
      );

      expect(await screen.findByText("Initial message")).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(1);

      const log = screen.getByRole("log", { name: /messages/i });
      const scrollPane = log.parentElement;
      expect(scrollPane).not.toBeNull();
      if (!scrollPane) {
        return;
      }

      // Simulate scrolling up far from the bottom (distance = 500 > 96).
      Object.defineProperty(scrollPane, "scrollHeight", {
        configurable: true,
        value: 1000,
      });
      Object.defineProperty(scrollPane, "clientHeight", {
        configurable: true,
        value: 400,
      });
      Object.defineProperty(scrollPane, "scrollTop", {
        configurable: true,
        writable: true,
        value: 100,
      });
      fireEvent.scroll(scrollPane);

      // Incoming message while scrolled up must not hijack scroll position.
      act(() => {
        upsertMessageInCache(queryClient, mHist);
      });

      expect(
        await screen.findByText("Incoming while reading history"),
      ).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(1);

      // Sending a message while scrolled up should scroll to the bottom.
      const composer = screen.getByRole("textbox", { name: /message/i });
      await user.type(composer, "My reply{Enter}");

      expect(await screen.findByText("My reply")).toBeInTheDocument();
      await waitFor(() => {
        expect(scrollIntoViewSpy).toHaveBeenCalledTimes(2);
      });

      // Scroll near the bottom (distance = 80 <= 96): incoming message should scroll.
      scrollPane.scrollTop = 520;
      fireEvent.scroll(scrollPane);

      act(() => {
        upsertMessageInCache(queryClient, mNear);
      });

      expect(
        await screen.findByText("Incoming near bottom"),
      ).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(3);
    } finally {
      Element.prototype.scrollIntoView = originalScrollIntoView;
    }
  });

  it("scrolls after sendMessage resolves even if SSE delivers the sent message first while scrolled up", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const bobBundle = await createTestPeerPreKeyBundle("bob-key-1");
    client.fetchPeerPreKeyBundle.mockResolvedValue(bobBundle.response);
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: bobBundle.serverKey.keyId,
            publicKey: bobBundle.serverKey.publicKey,
            suiteId: bobBundle.serverKey.suiteId,
          }),
        ],
      }),
    );
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const scrollIntoViewSpy = vi.fn();
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scrollIntoViewSpy;

    const [sentMessage, initialMsg, laterMsg] = await Promise.all([
      vaultMsg("msg-2", "conv-1", "Race reply", {
        direction: MessageDirection.OUTGOING,
        status: MessageStatus.PENDING,
        createdAtUnixMs: 1700000200000n,
      }),
      vaultMsg("msg-1", "conv-1", "Initial message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000100000n,
      }),
      vaultMsg("msg-3", "conv-1", "Later peer message", {
        direction: MessageDirection.INCOMING,
        status: MessageStatus.RECEIVED,
        createdAtUnixMs: 1700000300000n,
      }),
    ]);

    let resolveSend:
      | ((
          value: ReturnType<typeof create<typeof SendMessageResponseSchema>>,
        ) => void)
      | undefined;

    try {
      client.listConversations.mockResolvedValue(
        create(ListConversationsResponseSchema, {
          conversations: [makeConversation("conv-1", "Bob")],
        }),
      );
      client.listMessages.mockResolvedValue(
        create(ListMessagesResponseSchema, {
          messages: [initialMsg],
          hasMore: false,
        }),
      );
      client.sendMessage.mockImplementation(
        () =>
          new Promise((resolve) => {
            resolveSend = resolve;
          }),
      );

      render(
        <QueryClientProvider client={queryClient}>
          <ApiProvider clients={clients}>
            <E2EEProvider
              options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
            >
              <MemoryRouter initialEntries={["/chat/conv-1"]}>
                <Routes>
                  <Route path="/chat/:conversationId" element={<ChatPage />} />
                </Routes>
              </MemoryRouter>
            </E2EEProvider>
          </ApiProvider>
        </QueryClientProvider>,
      );

      expect(await screen.findByText("Initial message")).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(1);

      const log = screen.getByRole("log", { name: /messages/i });
      const scrollPane = log.parentElement;
      expect(scrollPane).not.toBeNull();
      if (!scrollPane) {
        return;
      }

      Object.defineProperty(scrollPane, "scrollHeight", {
        configurable: true,
        value: 1000,
      });
      Object.defineProperty(scrollPane, "clientHeight", {
        configurable: true,
        value: 400,
      });
      Object.defineProperty(scrollPane, "scrollTop", {
        configurable: true,
        writable: true,
        value: 100,
      });
      fireEvent.scroll(scrollPane);

      const composer = screen.getByRole("textbox", { name: /message/i });
      await user.type(composer, "Race reply{Enter}");

      await waitFor(() => {
        expect(client.sendMessage).toHaveBeenCalledTimes(1);
      });

      // SSE delivers the sent message before sendMessage resolves.
      act(() => {
        upsertMessageInCache(queryClient, sentMessage);
      });

      expect(await screen.findByText("Race reply")).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(1);

      // Resolving sendMessage should still scroll to the bottom.
      act(() => {
        resolveSend?.(
          create(SendMessageResponseSchema, { message: sentMessage }),
        );
      });

      await waitFor(() => {
        expect(scrollIntoViewSpy).toHaveBeenCalledTimes(2);
      });

      // Scrolling up again and receiving a peer message must not hijack scroll.
      scrollPane.scrollTop = 100;
      fireEvent.scroll(scrollPane);

      act(() => {
        upsertMessageInCache(queryClient, laterMsg);
      });

      expect(await screen.findByText("Later peer message")).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(2);
    } finally {
      Element.prototype.scrollIntoView = originalScrollIntoView;
    }
  });

  it("groups consecutive sender runs with speaker-tail corners, tighter spacing, and timestamp on the last bubble", async () => {
    const { clients, client } = createMockClients();

    const ts1 = 1700000100000n;
    const ts2 = 1700000200000n;
    const ts3 = 1700000300000n;
    const ts4 = 1700000400000n;

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-1", "Bob")],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        // API returns newest-first; ChatPage renders chronologically.
        messages: await Promise.all([
          vaultMsg("msg-4", "conv-1", "Outgoing second", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.SENT,
            createdAtUnixMs: ts4,
          }),
          vaultMsg("msg-3", "conv-1", "Outgoing first", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.SENT,
            createdAtUnixMs: ts3,
          }),
          vaultMsg("msg-2", "conv-1", "Incoming second", {
            direction: MessageDirection.INCOMING,
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: ts2,
          }),
          vaultMsg("msg-1", "conv-1", "Incoming first", {
            direction: MessageDirection.INCOMING,
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: ts1,
          }),
        ]),
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/conv-1");

    const log = await screen.findByRole("log", { name: /messages/i });
    expect(log).toHaveClass("mt-auto");

    const items = await within(log).findAllByRole("listitem");
    expect(items).toHaveLength(4);

    const [inFirst, inLast, outFirst, outLast] = items;
    if (!inFirst || !inLast || !outFirst || !outLast) {
      throw new Error("expected 4 message items");
    }

    // Incoming run: first has no tail or timestamp; second has bottom-left tail and timestamp.
    const inFirstBubble = (await within(inFirst).findByText("Incoming first"))
      .parentElement;
    const inLastBubble = (await within(inLast).findByText("Incoming second"))
      .parentElement;
    expect(inFirstBubble).toHaveClass("bg-wk-raised", "text-wk-text");
    expect(inFirstBubble).not.toHaveClass(
      "rounded-bl-[var(--wk-radius-bubble-tail)]",
    );
    expect(
      within(inFirst).queryByText(formatTimestamp(ts1)),
    ).not.toBeInTheDocument();

    expect(inLast).toHaveClass("mt-0.5");
    expect(inLastBubble).toHaveClass(
      "bg-wk-raised",
      "text-wk-text",
      "rounded-bl-[var(--wk-radius-bubble-tail)]",
    );
    expect(within(inLast).getByText(formatTimestamp(ts2))).toBeInTheDocument();

    // Outgoing run: separated by mt-3; first has no tail or timestamp; second has bottom-right tail and timestamp.
    const outFirstBubble =
      within(outFirst).getByText("Outgoing first").parentElement;
    const outLastBubble =
      within(outLast).getByText("Outgoing second").parentElement;
    expect(outFirst).toHaveClass("mt-3");
    expect(outFirstBubble).toHaveClass("bg-wk-own", "text-wk-own-text");
    expect(outFirstBubble).not.toHaveClass(
      "rounded-br-[var(--wk-radius-bubble-tail)]",
    );
    expect(
      within(outFirst).queryByText(formatTimestamp(ts3)),
    ).not.toBeInTheDocument();

    expect(outLast).toHaveClass("mt-0.5");
    expect(outLastBubble).toHaveClass(
      "bg-wk-own",
      "text-wk-own-text",
      "rounded-br-[var(--wk-radius-bubble-tail)]",
    );
    expect(within(outLast).getByText(formatTimestamp(ts4))).toBeInTheDocument();
  });

  it("renders group header, Members toggle, system events, sender runs, and partial delivery details", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-1",
            kind: "group",
            encryptedName: await encryptTestGroupName("grp-1", "Weekend Crew"),
            ownRole: "admin",
            memberCount: 4,
            updatedAtUnixMs: 1700000400000n,
          }),
        ],
      }),
    );

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-sam",
            displayName: "Sam Okafor",
            baseUrl: "https://sam.example.com",
            keyId: "k-sam",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: await Promise.all([
          vaultMsg("msg-out-delivered", "grp-1", "All set!", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.SENT,
            deliveredCount: 3,
            pendingCount: 0,
            failedCount: 0,
            createdAtUnixMs: 1700000500000n,
          }),
          vaultMsg("msg-out-partial", "grp-1", "Heading out now", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 1,
            failedCount: 1,
            statusVersion: 3n,
            createdAtUnixMs: 1700000400000n,
          }),
          vaultMsg("msg-out-sending", "grp-1", "On my way", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 2,
            failedCount: 0,
            createdAtUnixMs: 1700000350000n,
          }),
          vaultMsg("msg-priya-3", "grp-1", "After system event", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000300000n,
          }),
          Promise.resolve(
            create(MessageSchema, {
              id: "msg-sys",
              conversationId: "grp-1",
              direction: MessageDirection.INCOMING,
              isSystem: true,
              systemEvent: create(SystemEventSchema, {
                type: "MEMBER_JOINED",
                targetPeerId: "peer-sam",
              }),
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000250000n,
            }),
          ),
          vaultMsg("msg-priya-2", "grp-1", "Second from Priya", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          vaultMsg("msg-priya-1", "grp-1", "First from Priya", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ]),
        hasMore: false,
      }),
    );

    client.getMessageDeliveries.mockResolvedValue(
      create(GetMessageDeliveriesResponseSchema, {
        deliveries: [
          create(MessageDeliverySchema, {
            peerId: "peer-sam",
            displayName: "Sam Okafor",
            baseUrl: "https://sam.example.com",
            status: MessageStatus.FAILED,
            errorMessage: "Server unreachable",
          }),
        ],
      }),
    );

    client.retryMessage.mockResolvedValue(
      create(RetryMessageResponseSchema, {
        message: await vaultMsg("msg-out-partial", "grp-1", "Heading out now", {
          direction: MessageDirection.OUTGOING,
          status: MessageStatus.PENDING,
          deliveredCount: 1,
          pendingCount: 2,
          failedCount: 0,
          statusVersion: 4n,
          createdAtUnixMs: 1700000400000n,
        }),
      }),
    );

    renderApp(clients, "/chat/grp-1");

    const main = await screen.findByRole("main");
    expect(
      await within(main).findByRole("heading", { name: "Weekend Crew" }),
    ).toBeInTheDocument();
    expect(within(main).getByText("Group")).toBeInTheDocument();
    expect(within(main).getByText("4 members")).toBeInTheDocument();

    // Members panel starts collapsed
    const membersBtn = screen.getByRole("button", { name: "Members" });
    expect(membersBtn).toHaveAttribute("aria-expanded", "false");
    await user.click(membersBtn);
    expect(membersBtn).toHaveAttribute("aria-expanded", "true");
    expect(
      await screen.findByRole("complementary", { name: "Members" }),
    ).toBeInTheDocument();
    await user.click(membersBtn);
    expect(membersBtn).toHaveAttribute("aria-expanded", "false");

    // System message rendered quietly and breaks sender run
    expect(screen.getByText("Sam Okafor joined")).toBeInTheDocument();
    // Sender header appears twice (known non-colliding contact hides inline host)
    await waitFor(() => {
      expect(screen.getAllByText("Priya Nair")).toHaveLength(2);
      expect(screen.queryByText("priya.example.com")).not.toBeInTheDocument();
    });

    // Right-clicking an incoming group message shows sender + server details in the modal
    const incomingBubble = await screen.findByText("First from Priya");
    await user.pointer({ keys: "[MouseRight]", target: incomingBubble });
    const incomingMenu = screen.getByRole("menu", { name: "Message actions" });
    await user.click(
      within(incomingMenu).getByRole("menuitem", { name: "Details" }),
    );
    const senderDialog = await screen.findByRole("dialog", {
      name: "Message details",
    });
    expect(within(senderDialog).getByText("Priya Nair")).toBeInTheDocument();
    expect(
      within(senderDialog).getByText("priya.example.com"),
    ).toBeInTheDocument();
    await user.click(
      within(senderDialog).getByRole("button", { name: "Close" }),
    );
    expect(
      screen.queryByRole("dialog", { name: "Message details" }),
    ).not.toBeInTheDocument();

    // Partial delivery labels
    expect(screen.getByText("Sending to 2 of 3")).toBeInTheDocument();
    expect(screen.getByText("Failed for 1 member")).toBeInTheDocument();
    expect(screen.getByText("Delivered")).toBeInTheDocument();

    // No obtrusive inline Details buttons on outgoing group messages
    expect(
      screen.queryByRole("button", { name: "Details" }),
    ).not.toBeInTheDocument();

    // Right-click opens floating popover message menu (position: fixed) and Escape closes it
    const deliveredBubble = screen.getByText("All set!");
    await user.pointer({ keys: "[MouseRight]", target: deliveredBubble });
    const rightClickMenu = screen.getByRole("menu", {
      name: "Message actions",
    });
    expect(rightClickMenu).toHaveClass("fixed");
    await user.keyboard("{Escape}");
    expect(
      screen.queryByRole("menu", { name: "Message actions" }),
    ).not.toBeInTheDocument();

    // Open delivery details modal via message popover menu (double-click)
    const partialBubble = screen.getByText("Heading out now");
    const partialItem = partialBubble.closest("li") as HTMLElement;
    await user.dblClick(partialBubble);
    const menu = screen.getByRole("menu", {
      name: "Message actions",
    });
    await user.click(within(menu).getByRole("menuitem", { name: "Details" }));
    expect(client.getMessageDeliveries).toHaveBeenCalledWith({
      messageId: "msg-out-partial",
    });
    const detailsDialog = await screen.findByRole("dialog", {
      name: "Message details",
    });
    expect(
      await within(detailsDialog).findByText("Delivery failed."),
    ).toBeInTheDocument();
    expect(
      within(detailsDialog).queryByText("Server unreachable"),
    ).not.toBeInTheDocument();
    expect(
      within(detailsDialog).getByText("sam.example.com"),
    ).toBeInTheDocument();

    // Close delivery details modal
    await user.click(
      within(detailsDialog).getByRole("button", { name: "Close" }),
    );
    expect(
      screen.queryByRole("dialog", { name: "Message details" }),
    ).not.toBeInTheDocument();

    // Retry button works even while pendingCount > 0
    await user.click(
      within(partialItem).getByRole("button", { name: "Retry" }),
    );
    expect(client.retryMessage).toHaveBeenCalledWith({
      messageId: "msg-out-partial",
    });
  });

  it("shows a calm read-only notice and hides Retry when the user has left the group", async () => {
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-left");

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-left",
            kind: "group",
            encryptedName: await encryptTestGroupName("grp-left", "Old Group"),
            memberCount: 2,
            leftAtUnixMs: 1700000900000n,
            updatedAtUnixMs: 1700000900000n,
          }),
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          await vaultMsg("msg-left-failed", "grp-left", "Old unsent message", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.FAILED,
            failedCount: 1,
            createdAtUnixMs: 1700000800000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/grp-left");

    expect(
      await screen.findByText("You left this group. History is read-only."),
    ).toBeInTheDocument();
    expect(await screen.findByText("Old unsent message")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Retry" }),
    ).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Message")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Send" }),
    ).not.toBeInTheDocument();
  });

  it("shows inline verified host for non-contact and colliding senders, formats SystemEvent locally, and shows Owner role", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-sec");

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-sec",
            kind: "group",
            encryptedName: await encryptTestGroupName(
              "grp-sec",
              "Security Team",
            ),
            ownRole: "member",
            memberCount: 3,
            updatedAtUnixMs: 1700000500000n,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya-real",
            keyId: "k-priya-real",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
          }),
        ],
      }),
    );

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-priya-real",
            keyId: "k-priya-real",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            role: "owner",
            isContact: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-priya-lookalike",
            keyId: "k-priya-imp",
            displayName: "Ｐｒｉｙａ Ｎａｉｒ",
            baseUrl: "https://imp.example.net",
            role: "member",
            isContact: false,
          }),
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: await Promise.all([
          Promise.resolve(
            create(MessageSchema, {
              id: "msg-sys-spoof",
              conversationId: "grp-sec",
              direction: MessageDirection.INCOMING,
              isSystem: true,
              systemEvent: create(SystemEventSchema, {
                type: "ADMIN_DEMOTED",
                targetPeerId: "peer-priya-lookalike",
              }),
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000300000n,
            }),
          ),
          vaultMsg("msg-from-lookalike", "grp-sec", "Hi from lookalike", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-lookalike",
            senderDisplayName: "Ｐｒｉｙａ Ｎａｉｒ",
            senderBaseUrl: "https://imp.example.net",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          vaultMsg("msg-from-owner", "grp-sec", "Hi from real owner", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-real",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ]),
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/grp-sec");

    // Local SystemEvent formatting ignores spoofed body
    expect(
      await screen.findByText("Ｐｒｉｙａ Ｎａｉｒ is no longer an admin"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/SPOOFED: Everyone send passwords/i),
    ).not.toBeInTheDocument();

    // Both colliding contact and non-contact lookalike show inline verified hosts
    expect(await screen.findByText("priya.example.com")).toBeInTheDocument();
    expect(await screen.findByText("imp.example.net")).toBeInTheDocument();

    // Owner role displayed in MessageDetailsDialog
    await user.pointer({
      keys: "[MouseRight]",
      target: await screen.findByText("Hi from real owner"),
    });
    const menu = screen.getByRole("menu", { name: "Message actions" });
    await user.click(within(menu).getByRole("menuitem", { name: "Details" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Message details",
    });
    expect(
      within(dialog).getByText(/Owner · 1-on-1 contact/),
    ).toBeInTheDocument();
  });

  it("hides unexpected raw delivery errors in DM failure banners", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-err", "Bob")],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          await vaultMsg("msg-raw-err", "conv-err", "Hello", {
            direction: MessageDirection.OUTGOING,
            status: MessageStatus.FAILED,
            errorMessage: "attacker injected fake error text",
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/conv-err");

    expect(await screen.findByText("Delivery failed.")).toBeInTheDocument();
    expect(
      screen.queryByText(/attacker injected fake error text/i),
    ).not.toBeInTheDocument();
  });

  it("disambiguates a contact when a departed lookalike sender appears only in message history", async () => {
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-departed");

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-departed",
            kind: "group",
            encryptedName: await encryptTestGroupName("grp-departed", "Alumni"),
            ownRole: "member",
            memberCount: 2,
            updatedAtUnixMs: 1700000300000n,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya-real",
            keyId: "k-priya-real",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
          }),
        ],
      }),
    );

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-priya-real",
            keyId: "k-priya-real",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            role: "owner",
            isContact: true,
          }),
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: await Promise.all([
          vaultMsg("msg-from-real", "grp-departed", "Hi from real Priya", {
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-real",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          vaultMsg(
            "msg-from-departed",
            "grp-departed",
            "Old message before leaving",
            {
              direction: MessageDirection.INCOMING,
              senderPeerId: "peer-priya-gone",
              senderDisplayName: "Ｐｒｉｙａ Ｎａｉｒ",
              senderBaseUrl: "https://gone.example.net",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000100000n,
            },
          ),
        ]),
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/grp-departed");

    expect(await screen.findByText("priya.example.com")).toBeInTheDocument();
    expect(await screen.findByText("gone.example.net")).toBeInTheDocument();
  });

  it("renders peer_key_rotated as a quiet verified system event using the resolved peer name", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "dm-bob",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              keyId: "k-bob-2",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
            }),
            updatedAtUnixMs: 1700000500000n,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            keyId: "k-bob-2",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
          }),
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-key-rotated",
            conversationId: "dm-bob",
            direction: MessageDirection.INCOMING,
            isSystem: true,
            systemEvent: create(SystemEventSchema, {
              type: "peer_key_rotated",
              actorPeerId: "peer-bob",
            }),
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000500000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/dm-bob");

    expect(
      await screen.findByText("Bob's server key changed (verified)"),
    ).toBeInTheDocument();
    expect(screen.queryByText("Untrusted prose")).not.toBeInTheDocument();
  });

  it("falls back to conversation.peer and then baseUrl host for peer_key_rotated when contacts lack the peer", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "dm-conv-peer",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-conv-only",
              keyId: "k-conv-2",
              displayName: "Dana",
              baseUrl: "https://dana.example.com",
            }),
            updatedAtUnixMs: 1700000500000n,
          }),
        ],
      }),
    );
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, { contacts: [] }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-key-rotated-conv-peer",
            conversationId: "dm-conv-peer",
            direction: MessageDirection.INCOMING,
            isSystem: true,
            systemEvent: create(SystemEventSchema, {
              type: "peer_key_rotated",
              actorPeerId: "peer-conv-only",
            }),
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000500000n,
          }),
        ],
        hasMore: false,
      }),
    );

    const { unmount } = renderApp(clients, "/chat/dm-conv-peer");
    expect(
      await screen.findByText("Dana's server key changed (verified)"),
    ).toBeInTheDocument();
    unmount();

    // When displayName is empty, fall back to the verified host before "Contact".
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "dm-host-only",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-host-only",
              keyId: "k-host-2",
              displayName: "   ",
              baseUrl: "https://host-only.example.com:8443",
            }),
            updatedAtUnixMs: 1700000600000n,
          }),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-key-rotated-host",
            conversationId: "dm-host-only",
            direction: MessageDirection.INCOMING,
            isSystem: true,
            systemEvent: create(SystemEventSchema, {
              type: "peer_key_rotated",
              actorPeerId: "peer-host-only",
            }),
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000600000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/dm-host-only");
    expect(
      await screen.findByText(
        "host-only.example.com:8443's server key changed (verified)",
      ),
    ).toBeInTheDocument();
  });

  it("N1: disables composer while locked", async () => {
    const { clients, client } = createMockClients();
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-locked", "Bob")],
      }),
    );

    renderApp(clients, "/chat/conv-locked", undefined, {
      keyCache: createMemoryKeyCache(),
    });

    // Wait for a locked-only signal (not the transient "checking" status bar).
    expect(
      await screen.findByText("Messages are locked on this browser"),
    ).toBeInTheDocument();

    const textarea = await screen.findByRole("textbox", { name: "Message" });
    expect(textarea).toBeDisabled();
    expect(textarea).toHaveAttribute(
      "placeholder",
      expect.stringMatching(/unlock/i),
    );
    expect(screen.getByRole("button", { name: "Send" })).toBeDisabled();
  });

  it("N1: shows decrypted contact nicknames in MessageDetailsDialog and traps Tab focus", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-nick");
    const bobNick = await encryptTestContactNickname("peer-bob", "Bobby Nick");
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            displayName: "Robert",
            encryptedNickname: bobNick,
            baseUrl: "https://bob.example.com",
          }),
        ],
      }),
    );
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-nick",
            kind: "group",
            encryptedName: await encryptTestGroupName("grp-nick", "Nick Group"),
            ownRole: "admin",
            memberCount: 2,
          }),
        ],
      }),
    );
    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-bob",
            displayName: "Robert",
            baseUrl: "https://bob.example.com",
            role: "member",
            isContact: true,
          }),
        ],
      }),
    );
    const msgIn = await vaultMsg("msg-nick-1", "grp-nick", "Hello there", {
      direction: MessageDirection.INCOMING,
      status: MessageStatus.RECEIVED,
      senderPeerId: "peer-bob",
      senderDisplayName: "Robert",
      senderBaseUrl: "https://bob.example.com",
      createdAtUnixMs: 1700000100000n,
    });
    const msgOut = await vaultMsg("msg-nick-2", "grp-nick", "Reply out", {
      direction: MessageDirection.OUTGOING,
      status: MessageStatus.SENT,
      deliveredCount: 1,
      createdAtUnixMs: 1700000200000n,
    });
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [msgOut, msgIn],
        hasMore: false,
      }),
    );
    client.getMessageDeliveries.mockResolvedValue(
      create(GetMessageDeliveriesResponseSchema, {
        deliveries: [
          create(MessageDeliverySchema, {
            peerId: "peer-bob",
            displayName: "Robert",
            baseUrl: "https://bob.example.com",
            status: MessageStatus.SENT,
          }),
        ],
      }),
    );

    renderApp(clients, "/chat/grp-nick");
    const bubble = await screen.findByText("Hello there");
    await user.pointer({ keys: "[MouseRight]", target: bubble });
    await user.click(await screen.findByRole("menuitem", { name: "Details" }));

    const dialog = await screen.findByRole("dialog", {
      name: "Message details",
    });
    expect(await within(dialog).findByText("Bobby Nick")).toBeInTheDocument();

    // Tab trap cycles between Close and Done.
    const closeBtn = within(dialog).getByRole("button", { name: "Close" });
    const doneBtn = within(dialog).getByRole("button", { name: "Done" });
    expect(closeBtn).toHaveFocus();
    await user.tab();
    expect(doneBtn).toHaveFocus();
    await user.tab();
    expect(closeBtn).toHaveFocus();
    await user.tab({ shift: true });
    expect(doneBtn).toHaveFocus();
    await user.click(closeBtn);

    // Outgoing delivery details also show decrypted contact nickname.
    const outBubble = await screen.findByText("Reply out");
    await user.pointer({ keys: "[MouseRight]", target: outBubble });
    await user.click(await screen.findByRole("menuitem", { name: "Details" }));
    const deliveryDialog = await screen.findByRole("dialog", {
      name: "Message details",
    });
    expect(
      await within(deliveryDialog).findByText("Bobby Nick"),
    ).toBeInTheDocument();
  });

  it("Tier 4 (#47): keeps members panel, message menu, and message details mutually exclusive and auto-closes when target message leaves cache", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-ovl");

    const groupConv = create(ConversationSchema, {
      id: "grp-ovl",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-ovl", "Overlay Group"),
      ownRole: "owner",
      memberCount: 2,
    });
    const m1 = await vaultMsg("msg-ovl-1", "grp-ovl", "Inspect me", {
      direction: MessageDirection.INCOMING,
      status: MessageStatus.RECEIVED,
      senderPeerId: "peer-bob",
      senderDisplayName: "Bob",
      senderBaseUrl: "https://bob.example.com",
      createdAtUnixMs: 1700000100000n,
    });

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, { conversations: [groupConv] }),
    );
    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            keyId: "k-alice",
            role: "owner",
            isSelf: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: "k-bob",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [m1], hasMore: false }),
    );

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const e2ee = await createUnlockedTestE2EE(clients.client);

    render(
      <QueryClientProvider client={queryClient}>
        <ApiProvider clients={clients}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={["/chat/grp-ovl"]}>
              <Routes>
                <Route path="/chat/:conversationId" element={<ChatPage />} />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </ApiProvider>
      </QueryClientProvider>,
    );

    const bubble = await screen.findByText("Inspect me");

    // Open Members panel.
    await user.click(screen.getByRole("button", { name: "Members" }));
    expect(
      await screen.findByRole("heading", { name: "Members" }),
    ).toBeInTheDocument();

    // Opening message menu closes Members panel.
    await user.pointer({ keys: "[MouseRight]", target: bubble });
    expect(
      screen.getByRole("menu", { name: "Message actions" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Members" }),
    ).not.toBeInTheDocument();

    // Clicking Details transitions menu -> details dialog.
    await user.click(screen.getByRole("menuitem", { name: "Details" }));
    expect(
      await screen.findByRole("dialog", { name: "Message details" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("menu", { name: "Message actions" }),
    ).not.toBeInTheDocument();

    // If the target message disappears from the cache, the details overlay auto-closes.
    act(() => {
      queryClient.setQueryData(queryKeys.messages("grp-ovl"), {
        pages: [
          create(ListMessagesResponseSchema, { messages: [], hasMore: false }),
        ],
        pageParams: [""],
      });
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Message details" }),
      ).not.toBeInTheDocument();
    });
  });

  it("Tier 4 (#48): empty initial conversation transitions out of initial_load so scrolling up prevents hijack on first arriving message", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [makeConversation("conv-empty", "Bob")],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [], hasMore: false }),
    );

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const e2ee = await createUnlockedTestE2EE(clients.client);

    const scrollIntoViewSpy = vi.fn();
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scrollIntoViewSpy;

    try {
      const firstMsg = await vaultMsg(
        "msg-first",
        "conv-empty",
        "First message later",
        {
          direction: MessageDirection.INCOMING,
          status: MessageStatus.RECEIVED,
          createdAtUnixMs: 1700000100000n,
        },
      );

      render(
        <QueryClientProvider client={queryClient}>
          <ApiProvider clients={clients}>
            <E2EEProvider options={e2ee.options}>
              <MemoryRouter initialEntries={["/chat/conv-empty"]}>
                <Routes>
                  <Route path="/chat/:conversationId" element={<ChatPage />} />
                </Routes>
              </MemoryRouter>
            </E2EEProvider>
          </ApiProvider>
        </QueryClientProvider>,
      );

      expect(await screen.findByText(/no messages yet/i)).toBeInTheDocument();
      expect(scrollIntoViewSpy).not.toHaveBeenCalled();

      // Simulate user scrolling up while conversation is empty.
      const log = screen.getByRole("log", { name: /messages/i });
      const scrollPane = log.parentElement as HTMLElement;
      Object.defineProperty(scrollPane, "scrollHeight", {
        value: 1000,
        configurable: true,
      });
      Object.defineProperty(scrollPane, "clientHeight", {
        value: 400,
        configurable: true,
      });
      scrollPane.scrollTop = 100;
      fireEvent.scroll(scrollPane);

      // First message arrives later: must NOT treat as initial_load and hijack scroll!
      act(() => {
        upsertMessageInCache(queryClient, firstMsg);
      });
      expect(
        await screen.findByText("First message later"),
      ).toBeInTheDocument();
      expect(scrollIntoViewSpy).not.toHaveBeenCalled();
    } finally {
      Element.prototype.scrollIntoView = originalScrollIntoView;
    }
  });

  it("ignores capture-phase defaultPrevented Escape while the message menu is open", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-esc");

    const groupConv = create(ConversationSchema, {
      id: "grp-esc",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-esc", "Escape Group"),
      ownRole: "owner",
      memberCount: 2,
    });
    const m1 = await vaultMsg("msg-esc-1", "grp-esc", "Menu message", {
      direction: MessageDirection.INCOMING,
      status: MessageStatus.RECEIVED,
      senderPeerId: "peer-bob",
      senderDisplayName: "Bob",
      senderBaseUrl: "https://bob.example.com",
      createdAtUnixMs: 1700000100000n,
    });

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, { conversations: [groupConv] }),
    );
    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            keyId: "k-alice",
            role: "owner",
            isSelf: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: "k-bob",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, { messages: [m1], hasMore: false }),
    );

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const e2ee = await createUnlockedTestE2EE(clients.client);

    render(
      <QueryClientProvider client={queryClient}>
        <ApiProvider clients={clients}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={["/chat/grp-esc"]}>
              <Routes>
                <Route path="/chat/:conversationId" element={<ChatPage />} />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </ApiProvider>
      </QueryClientProvider>,
    );

    const bubble = await screen.findByText("Menu message");
    await user.pointer({ keys: "[MouseRight]", target: bubble });
    expect(
      screen.getByRole("menu", { name: "Message actions" }),
    ).toBeInTheDocument();

    const preventEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
      }
    };
    document.addEventListener("keydown", preventEscape, { capture: true });
    try {
      await user.keyboard("{Escape}");
      expect(
        screen.getByRole("menu", { name: "Message actions" }),
      ).toBeInTheDocument();
    } finally {
      document.removeEventListener("keydown", preventEscape, { capture: true });
    }

    await user.keyboard("{Escape}");
    expect(
      screen.queryByRole("menu", { name: "Message actions" }),
    ).not.toBeInTheDocument();
  });
});
