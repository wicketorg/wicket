import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  GetProfileResponseSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  SystemEventSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider } from "../lib/api";
import {
  type EventStreamStatus,
  EventStreamStatusContext,
} from "../lib/events";
import { createMockClients, renderApp } from "../test/mockClients";
import { ChatsPage } from "./ChatsPage";

function mockDesktopViewport(matches: boolean): () => void {
  const original = window.matchMedia;
  Object.defineProperty(window, "matchMedia", {
    configurable: true,
    writable: true,
    value: vi.fn((query: string) => ({
      matches,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
  return () => {
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      writable: true,
      value: original,
    });
  };
}

describe("ChatsPage", () => {
  let restoreViewport: (() => void) | undefined;

  afterEach(() => {
    restoreViewport?.();
    restoreViewport = undefined;
  });

  it("announces loading state with role=status and a Unicode ellipsis", async () => {
    const { clients, client } = createMockClients();

    client.listConversations.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/chats");

    expect(await screen.findByText("Loading conversations…")).toHaveAttribute(
      "role",
      "status",
    );
  });

  it("renders an error alert and retries loading conversations", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations
      .mockRejectedValueOnce(
        new ConnectError("offline", Code.FailedPrecondition),
      )
      .mockResolvedValueOnce(
        create(ListConversationsResponseSchema, { conversations: [] }),
      );

    renderApp(clients, "/chats");

    expect(await screen.findByRole("alert")).toHaveTextContent(/offline/i);

    await user.click(screen.getByRole("button", { name: /try again/i }));

    expect(
      await screen.findByText(/no conversations yet/i),
    ).toBeInTheDocument();
  });

  it("renders mobile empty state, header actions, server footer, and visible main landmark", async () => {
    restoreViewport = mockDesktopViewport(false);
    const { clients, client } = createMockClients();

    client.getProfile.mockResolvedValue(
      create(GetProfileResponseSchema, {
        displayName: "Alice",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-1",
      }),
    );

    renderApp(clients, "/chats");

    const main = await screen.findByRole("main");
    expect(main).toHaveAttribute("id", "main-content");
    expect(main).not.toHaveClass("hidden");

    const heading = await within(main).findByRole("heading", {
      level: 1,
      name: "Chats",
    });
    const mobileHeader = heading.closest("header");
    expect(mobileHeader).not.toBeNull();
    if (mobileHeader) {
      expect(
        within(mobileHeader).getByRole("link", { name: "Contacts" }),
      ).toHaveAttribute("href", "/contacts");
      expect(
        within(mobileHeader).getByRole("link", { name: "Settings" }),
      ).toHaveAttribute("href", "/settings");
    }

    expect(
      await within(main).findByText(/no conversations yet/i),
    ).toBeInTheDocument();
    expect(
      within(main).getByRole("link", { name: /go to contacts/i }),
    ).toHaveAttribute("href", "/contacts");

    expect(await within(main).findByText(/connected to/i)).toHaveTextContent(
      "Connected to alice.example.com",
    );
    expect(
      screen.queryByRole("navigation", { name: /mobile navigation/i }),
    ).not.toBeInTheDocument();
  });

  it("renders desktop split-pane empty selection prompt with an h1 alongside the sidebar", async () => {
    restoreViewport = mockDesktopViewport(true);
    const { clients } = createMockClients();

    renderApp(clients, "/chats");

    const sidebar = await screen.findByRole("complementary");
    expect(
      await within(sidebar).findByText(/no conversations yet/i),
    ).toBeInTheDocument();

    const main = screen.getByRole("main");
    expect(
      within(main).getByRole("heading", {
        level: 1,
        name: "Chats",
      }),
    ).toBeInTheDocument();
    expect(
      within(main).getByText(/select a conversation from the sidebar/i),
    ).toBeInTheDocument();
    expect(
      within(main).getByRole("link", { name: /add a contact/i }),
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

    expect(
      await screen.findByRole("link", { name: /alice/i }),
    ).toBeInTheDocument();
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

  it("renders group conversations with rounded-square avatars and sender-prefixed previews", async () => {
    const { clients, client } = createMockClients();

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya",
            displayName: "Priya",
            baseUrl: "https://priya.example.com",
          }),
        ],
      }),
    );

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp/1",
            kind: "group",
            name: "Weekend Crew",
            memberCount: 3,
            ownRole: "admin",
            lastMessage: create(MessageSchema, {
              id: "msg-1",
              conversationId: "grp/1",
              direction: MessageDirection.INCOMING,
              senderDisplayName: "Priya",
              body: "Bringing snacks",
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000300000n,
            }),
            updatedAtUnixMs: 1700000300000n,
          }),
          create(ConversationSchema, {
            id: "grp-2",
            kind: "group",
            name: "Book Club",
            memberCount: 4,
            lastMessage: create(MessageSchema, {
              id: "msg-2",
              conversationId: "grp-2",
              direction: MessageDirection.OUTGOING,
              body: "See you Thursday",
              status: MessageStatus.PENDING,
              deliveredCount: 1,
              pendingCount: 1,
              failedCount: 1,
              createdAtUnixMs: 1700000200000n,
            }),
            updatedAtUnixMs: 1700000200000n,
          }),
          create(ConversationSchema, {
            id: "grp-3",
            kind: "group",
            name: "Running",
            memberCount: 2,
            lastMessage: create(MessageSchema, {
              id: "msg-3",
              conversationId: "grp-3",
              direction: MessageDirection.INCOMING,
              isSystem: true,
              body: "SPOOFED SYSTEM TEXT",
              systemEvent: create(SystemEventSchema, {
                type: "MEMBER_JOINED",
                targetPeerId: "peer-priya",
              }),
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000100000n,
            }),
            updatedAtUnixMs: 1700000100000n,
          }),
        ],
      }),
    );

    renderApp(clients, "/chats");

    const grp1Link = await screen.findByRole("link", { name: /weekend crew/i });
    expect(grp1Link).toHaveAttribute("href", "/chat/grp%2F1");
    expect(within(grp1Link).getByText("Group")).toBeInTheDocument();
    expect(within(grp1Link).getByText("3 members")).toBeInTheDocument();
    expect(
      within(grp1Link).getByText("Weekend Crew").closest("bdi"),
    ).not.toBeNull();
    expect(
      within(grp1Link).getByText("Priya: Bringing snacks"),
    ).toBeInTheDocument();
    expect(grp1Link.querySelector("[aria-hidden='true']")).toHaveClass(
      "rounded-[12px]",
    );

    const grp2Link = screen.getByRole("link", { name: /book club/i });
    expect(
      within(grp2Link).getByText("You: See you Thursday"),
    ).toBeInTheDocument();
    expect(within(grp2Link).getByText("Failed")).toBeInTheDocument();

    const grp3Link = screen.getByRole("link", { name: /running/i });
    expect(within(grp3Link).getByText("Priya joined")).toBeInTheDocument();
    expect(
      within(grp3Link).queryByText("SPOOFED SYSTEM TEXT"),
    ).not.toBeInTheDocument();
  });

  it("renders connecting, reconnecting, and offline statuses in the mobile footer", async () => {
    restoreViewport = mockDesktopViewport(false);
    const { clients, client } = createMockClients();

    client.getProfile.mockResolvedValue(
      create(GetProfileResponseSchema, {
        displayName: "Alice",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-1",
      }),
    );

    const cases: Array<{
      status: EventStreamStatus;
      query: RegExp | string;
      expected: string;
    }> = [
      {
        status: "connecting",
        query: /connecting to/i,
        expected: "Connecting to alice.example.com…",
      },
      {
        status: "reconnecting",
        query: /reconnecting to/i,
        expected: "Reconnecting to alice.example.com…",
      },
      { status: "offline", query: "Offline", expected: "Offline" },
    ];

    for (const { status, query, expected } of cases) {
      const queryClient = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });
      const { unmount } = render(
        <ApiProvider clients={clients}>
          <QueryClientProvider client={queryClient}>
            <EventStreamStatusContext value={status}>
              <MemoryRouter initialEntries={["/chats"]}>
                <ChatsPage />
              </MemoryRouter>
            </EventStreamStatusContext>
          </QueryClientProvider>
        </ApiProvider>,
      );

      if (status !== "offline") {
        expect(
          await screen.findByText("alice.example.com"),
        ).toBeInTheDocument();
      }
      expect(await screen.findByText(query)).toHaveTextContent(expected);
      unmount();
    }
  });
});
