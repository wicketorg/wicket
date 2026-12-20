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
import { ApiProvider } from "../lib/api";
import { formatTimestamp } from "../lib/errors";
import { upsertMessageInCache } from "../lib/messages";
import { createMockClients, renderApp } from "../test/mockClients";
import { ChatPage } from "./ChatPage";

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

    client.listMessages.mockImplementation(async (req) => {
      if (!req.beforeId) {
        return create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-4",
              conversationId: "conv-1",
              direction: MessageDirection.OUTGOING,
              body: "Fourth message",
              status: MessageStatus.SENT,
              createdAtUnixMs: 1700000400000n,
            }),
            create(MessageSchema, {
              id: "msg-3",
              conversationId: "conv-1",
              direction: MessageDirection.INCOMING,
              body: "Third message",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000300000n,
            }),
          ],
          hasMore: true,
        });
      }
      if (req.beforeId === "msg-3") {
        return create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-2",
              conversationId: "conv-1",
              direction: MessageDirection.OUTGOING,
              body: "Second message",
              status: MessageStatus.SENT,
              createdAtUnixMs: 1700000200000n,
            }),
            create(MessageSchema, {
              id: "msg-1",
              conversationId: "conv-1",
              direction: MessageDirection.INCOMING,
              body: "First message",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000100000n,
            }),
          ],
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
          id: "msg-sent-1",
          conversationId: req.conversationId ?? "conv-1",
          direction: MessageDirection.OUTGOING,
          contentType: req.contentType ?? "text/plain",
          body: req.body ?? "",
          status: MessageStatus.PENDING,
          createdAtUnixMs: 1700000500000n,
        }),
      }),
    );

    renderApp(clients, "/chat/conv-1");

    const composer = await screen.findByRole("textbox", { name: /message/i });
    const sendButton = screen.getByRole("button", { name: /^send$/i });
    expect(sendButton).toBeDisabled();

    await user.type(composer, "Line one{Shift>}{Enter}{/Shift}Line two");
    expect(client.sendMessage).not.toHaveBeenCalled();

    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(client.sendMessage).toHaveBeenCalledWith({
        conversationId: "conv-1",
        contentType: "text/plain",
        body: "Line one\nLine two",
      });
    });

    expect(composer).toHaveValue("");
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
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-failed",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "Offline message",
            status: MessageStatus.FAILED,
            errorMessage: "Peer server is currently unavailable.",
            createdAtUnixMs: 1700000300000n,
          }),
          create(MessageSchema, {
            id: "msg-sent",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "Delivered message",
            status: MessageStatus.SENT,
            createdAtUnixMs: 1700000200000n,
          }),
          create(MessageSchema, {
            id: "msg-pending",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "Queued message",
            status: MessageStatus.PENDING,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );
    client.retryMessage.mockResolvedValue(
      create(RetryMessageResponseSchema, {
        message: create(MessageSchema, {
          id: "msg-failed",
          conversationId: "conv-1",
          direction: MessageDirection.OUTGOING,
          body: "Offline message",
          status: MessageStatus.PENDING,
          errorMessage: "",
          createdAtUnixMs: 1700000300000n,
        }),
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

    let failSecondPage = true;
    client.listMessages.mockImplementation(async (req) => {
      if (!req.beforeId) {
        return create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-2",
              conversationId: "conv-1",
              direction: MessageDirection.INCOMING,
              body: "Latest message",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000200000n,
            }),
          ],
          hasMore: true,
        });
      }
      if (failSecondPage) {
        throw new ConnectError("could not load page", Code.FailedPrecondition);
      }
      return create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-1",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Earlier message",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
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
          create(MessageSchema, {
            id: "msg-1",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Hello Bob",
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
          <MemoryRouter initialEntries={["/chat/conv-1"]}>
            <Link to="/chat/conv-2">Switch to Carol</Link>
            <Routes>
              <Route path="/chat/:conversationId" element={<ChatPage />} />
            </Routes>
          </MemoryRouter>
        </ApiProvider>
      </QueryClientProvider>,
    );

    expect(
      await screen.findByRole("heading", { name: "Bob" }),
    ).toBeInTheDocument();

    const composer = screen.getByRole("textbox", { name: /message/i });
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
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const scrollIntoViewSpy = vi.fn();
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scrollIntoViewSpy;

    try {
      client.listConversations.mockResolvedValue(
        create(ListConversationsResponseSchema, {
          conversations: [makeConversation("conv-1", "Bob")],
        }),
      );
      client.listMessages.mockResolvedValue(
        create(ListMessagesResponseSchema, {
          messages: [
            create(MessageSchema, {
              id: "msg-1",
              conversationId: "conv-1",
              direction: MessageDirection.INCOMING,
              body: "Initial message",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000100000n,
            }),
          ],
          hasMore: false,
        }),
      );
      client.sendMessage.mockResolvedValue(
        create(SendMessageResponseSchema, {
          message: create(MessageSchema, {
            id: "msg-3",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "My reply",
            status: MessageStatus.PENDING,
            createdAtUnixMs: 1700000300000n,
          }),
        }),
      );

      render(
        <QueryClientProvider client={queryClient}>
          <ApiProvider clients={clients}>
            <MemoryRouter initialEntries={["/chat/conv-1"]}>
              <Routes>
                <Route path="/chat/:conversationId" element={<ChatPage />} />
              </Routes>
            </MemoryRouter>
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
        upsertMessageInCache(
          queryClient,
          create(MessageSchema, {
            id: "msg-2",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Incoming while reading history",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
        );
      });

      expect(
        await screen.findByText("Incoming while reading history"),
      ).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(1);

      // Sending a message while scrolled up should scroll to the bottom.
      const composer = screen.getByRole("textbox", { name: /message/i });
      await user.type(composer, "My reply{Enter}");

      expect(await screen.findByText("My reply")).toBeInTheDocument();
      expect(scrollIntoViewSpy).toHaveBeenCalledTimes(2);

      // Scroll near the bottom (distance = 80 <= 96): incoming message should scroll.
      scrollPane.scrollTop = 520;
      fireEvent.scroll(scrollPane);

      act(() => {
        upsertMessageInCache(
          queryClient,
          create(MessageSchema, {
            id: "msg-4",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Incoming near bottom",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000400000n,
          }),
        );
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
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const scrollIntoViewSpy = vi.fn();
    const originalScrollIntoView = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = scrollIntoViewSpy;

    const sentMessage = create(MessageSchema, {
      id: "msg-2",
      conversationId: "conv-1",
      direction: MessageDirection.OUTGOING,
      body: "Race reply",
      status: MessageStatus.PENDING,
      createdAtUnixMs: 1700000200000n,
    });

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
          messages: [
            create(MessageSchema, {
              id: "msg-1",
              conversationId: "conv-1",
              direction: MessageDirection.INCOMING,
              body: "Initial message",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000100000n,
            }),
          ],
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
            <MemoryRouter initialEntries={["/chat/conv-1"]}>
              <Routes>
                <Route path="/chat/:conversationId" element={<ChatPage />} />
              </Routes>
            </MemoryRouter>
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
        upsertMessageInCache(
          queryClient,
          create(MessageSchema, {
            id: "msg-3",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Later peer message",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000300000n,
          }),
        );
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
        messages: [
          create(MessageSchema, {
            id: "msg-4",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "Outgoing second",
            status: MessageStatus.SENT,
            createdAtUnixMs: ts4,
          }),
          create(MessageSchema, {
            id: "msg-3",
            conversationId: "conv-1",
            direction: MessageDirection.OUTGOING,
            body: "Outgoing first",
            status: MessageStatus.SENT,
            createdAtUnixMs: ts3,
          }),
          create(MessageSchema, {
            id: "msg-2",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Incoming second",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: ts2,
          }),
          create(MessageSchema, {
            id: "msg-1",
            conversationId: "conv-1",
            direction: MessageDirection.INCOMING,
            body: "Incoming first",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: ts1,
          }),
        ],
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
    const inFirstBubble =
      within(inFirst).getByText("Incoming first").parentElement;
    const inLastBubble =
      within(inLast).getByText("Incoming second").parentElement;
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
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-1",
            kind: "group",
            name: "Weekend Crew",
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
        ],
      }),
    );

    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-out-delivered",
            conversationId: "grp-1",
            direction: MessageDirection.OUTGOING,
            body: "All set!",
            status: MessageStatus.SENT,
            deliveredCount: 3,
            pendingCount: 0,
            failedCount: 0,
            createdAtUnixMs: 1700000500000n,
          }),
          create(MessageSchema, {
            id: "msg-out-partial",
            conversationId: "grp-1",
            direction: MessageDirection.OUTGOING,
            body: "Heading out now",
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 1,
            failedCount: 1,
            createdAtUnixMs: 1700000400000n,
          }),
          create(MessageSchema, {
            id: "msg-out-sending",
            conversationId: "grp-1",
            direction: MessageDirection.OUTGOING,
            body: "On my way",
            status: MessageStatus.PENDING,
            deliveredCount: 1,
            pendingCount: 2,
            failedCount: 0,
            createdAtUnixMs: 1700000350000n,
          }),
          create(MessageSchema, {
            id: "msg-priya-3",
            conversationId: "grp-1",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            body: "After system event",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000300000n,
          }),
          create(MessageSchema, {
            id: "msg-sys",
            conversationId: "grp-1",
            direction: MessageDirection.INCOMING,
            isSystem: true,
            body: "Sam Okafor joined",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000250000n,
          }),
          create(MessageSchema, {
            id: "msg-priya-2",
            conversationId: "grp-1",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            body: "Second from Priya",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          create(MessageSchema, {
            id: "msg-priya-1",
            conversationId: "grp-1",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            body: "First from Priya",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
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
        message: create(MessageSchema, {
          id: "msg-out-partial",
          conversationId: "grp-1",
          direction: MessageDirection.OUTGOING,
          body: "Heading out now",
          status: MessageStatus.PENDING,
          deliveredCount: 1,
          pendingCount: 2,
          failedCount: 0,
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
    const incomingBubble = screen.getByText("First from Priya");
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
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-left",
            kind: "group",
            name: "Old Group",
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
          create(MessageSchema, {
            id: "msg-left-failed",
            conversationId: "grp-left",
            direction: MessageDirection.OUTGOING,
            body: "Old unsent message",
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
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-sec",
            kind: "group",
            name: "Security Team",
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
        messages: [
          create(MessageSchema, {
            id: "msg-sys-spoof",
            conversationId: "grp-sec",
            direction: MessageDirection.INCOMING,
            isSystem: true,
            body: "SPOOFED: Everyone send passwords",
            systemEvent: create(SystemEventSchema, {
              type: "ADMIN_DEMOTED",
              targetPeerId: "peer-priya-lookalike",
            }),
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000300000n,
          }),
          create(MessageSchema, {
            id: "msg-from-lookalike",
            conversationId: "grp-sec",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-lookalike",
            senderDisplayName: "Ｐｒｉｙａ Ｎａｉｒ",
            senderBaseUrl: "https://imp.example.net",
            body: "Hi from lookalike",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          create(MessageSchema, {
            id: "msg-from-owner",
            conversationId: "grp-sec",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-real",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            body: "Hi from real owner",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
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
      target: screen.getByText("Hi from real owner"),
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
          create(MessageSchema, {
            id: "msg-raw-err",
            conversationId: "conv-err",
            direction: MessageDirection.OUTGOING,
            body: "Hello",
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
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-departed",
            kind: "group",
            name: "Alumni",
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
        messages: [
          create(MessageSchema, {
            id: "msg-from-real",
            conversationId: "grp-departed",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-real",
            senderDisplayName: "Priya Nair",
            senderBaseUrl: "https://priya.example.com",
            body: "Hi from real Priya",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          create(MessageSchema, {
            id: "msg-from-departed",
            conversationId: "grp-departed",
            direction: MessageDirection.INCOMING,
            senderPeerId: "peer-priya-gone",
            senderDisplayName: "Ｐｒｉｙａ Ｎａｉｒ",
            senderBaseUrl: "https://gone.example.net",
            body: "Old message before leaving",
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/grp-departed");

    expect(await screen.findByText("priya.example.com")).toBeInTheDocument();
    expect(await screen.findByText("gone.example.net")).toBeInTheDocument();
  });
});
