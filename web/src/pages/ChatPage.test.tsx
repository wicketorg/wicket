import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  ListConversationsResponseSchema,
  ListMessagesResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  RetryMessageResponseSchema,
  SendMessageResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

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
            errorMessage: "Peer unreachable",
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
    expect(screen.getByText("Peer unreachable")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^retry$/i }));

    await waitFor(() => {
      expect(client.retryMessage).toHaveBeenCalledWith({
        messageId: "msg-failed",
      });
    });

    await waitFor(() => {
      expect(screen.queryByText("Failed")).not.toBeInTheDocument();
      expect(screen.queryByText("Peer unreachable")).not.toBeInTheDocument();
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
});
