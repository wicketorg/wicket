import { create } from "@bufbuild/protobuf";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  ListConversationsResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

describe("ChatsPage", () => {
  it("announces loading state with role=status and a Unicode ellipsis", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/chats");

    expect(await screen.findByText("Loading conversations…")).toHaveAttribute(
      "role",
      "status",
    );
  });

  it("renders a clean empty state with a link to Contacts", async () => {
    const { clients } = createMockClients();

    renderApp(clients, "/chats");

    expect(
      await screen.findByText(/no conversations yet/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /go to contacts/i }),
    ).toHaveAttribute("href", "/contacts");
  });

  it("renders conversations with previews, status badges, and navigates to the thread", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-alice",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-alice",
              displayName: "Alice",
              baseUrl: "https://alice.example.com",
              conversationId: "conv-alice",
            }),
            lastMessage: create(MessageSchema, {
              id: "msg-1",
              conversationId: "conv-alice",
              direction: MessageDirection.OUTGOING,
              body: "See you soon!",
              status: MessageStatus.SENT,
              createdAtUnixMs: 1700000300000n,
            }),
            updatedAtUnixMs: 1700000300000n,
          }),
          create(ConversationSchema, {
            id: "conv-bob",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
              conversationId: "conv-bob",
            }),
            lastMessage: create(MessageSchema, {
              id: "msg-2",
              conversationId: "conv-bob",
              direction: MessageDirection.OUTGOING,
              body: "Trying to reach you",
              status: MessageStatus.FAILED,
              createdAtUnixMs: 1700000200000n,
            }),
            updatedAtUnixMs: 1700000200000n,
          }),
          create(ConversationSchema, {
            id: "conv-carol",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-carol",
              displayName: "Carol",
              baseUrl: "https://carol.example.com",
              conversationId: "conv-carol",
            }),
            lastMessage: create(MessageSchema, {
              id: "msg-3",
              conversationId: "conv-carol",
              direction: MessageDirection.OUTGOING,
              body: "Sending now",
              status: MessageStatus.PENDING,
              createdAtUnixMs: 1700000100000n,
            }),
            updatedAtUnixMs: 1700000100000n,
          }),
          create(ConversationSchema, {
            id: "conv-dave",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-dave",
              displayName: "Dave",
              baseUrl: "https://dave.example.com",
              conversationId: "conv-dave",
            }),
            updatedAtUnixMs: 1700000000000n,
          }),
        ],
      }),
    );

    renderApp(clients, "/chats");

    expect(await screen.findByText("Alice")).toBeInTheDocument();
    expect(screen.getByText("See you soon!")).toBeInTheDocument();
    expect(screen.getByText("Sent")).toBeInTheDocument();

    expect(screen.getByText("Bob")).toBeInTheDocument();
    expect(screen.getByText("Trying to reach you")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();

    expect(screen.getByText("Carol")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();

    expect(screen.getByText("Dave")).toBeInTheDocument();
    expect(screen.getByText("No messages yet")).toBeInTheDocument();

    await user.click(screen.getByRole("link", { name: /alice/i }));

    expect(
      await screen.findByRole("heading", { name: "Alice" }),
    ).toBeInTheDocument();
    expect(client.listMessages).toHaveBeenCalledWith(
      expect.objectContaining({ conversationId: "conv-alice", beforeId: "" }),
    );
  });
});
