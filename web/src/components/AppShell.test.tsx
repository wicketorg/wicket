import { create } from "@bufbuild/protobuf";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  GetProfileResponseSchema,
  ListConversationsResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider, type WicketClients } from "../lib/api";
import { createMemoryKeyCache } from "../lib/e2ee";
import { E2EEProvider } from "../lib/e2ee/context";
import {
  type EventStreamStatus,
  EventStreamStatusContext,
} from "../lib/events";
import {
  createMockClients,
  encryptTestVaultBody,
  renderApp,
  TEST_MASTER_KEY,
} from "../test/mockClients";
import { AppShell } from "./AppShell";

function renderShell(
  clients: WicketClients,
  initialEntry: string,
  children: ReactNode = <h1>Content</h1>,
  streamStatus: EventStreamStatus = "connected",
) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  return render(
    <ApiProvider clients={clients}>
      <QueryClientProvider client={queryClient}>
        <E2EEProvider
          options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
        >
          <EventStreamStatusContext value={streamStatus}>
            <MemoryRouter initialEntries={[initialEntry]}>
              <AppShell>{children}</AppShell>
            </MemoryRouter>
          </EventStreamStatusContext>
        </E2EEProvider>
      </QueryClientProvider>
    </ApiProvider>,
  );
}

describe("AppShell", () => {
  it("provides a skip-to-main link targeting the main landmark and no bottom tab bar", () => {
    const { clients } = createMockClients();
    renderShell(clients, "/chats", <h1>Chats</h1>);

    const skipLink = screen.getByRole("link", {
      name: /skip to main content/i,
    });
    const main = screen.getByRole("main");

    expect(skipLink).toHaveAttribute("href", "#main-content");
    expect(main).toHaveAttribute("id", "main-content");
    expect(main).not.toHaveClass("hidden");
    expect(
      screen.queryByRole("navigation", { name: /mobile navigation/i }),
    ).not.toBeInTheDocument();
  });

  it("renders the desktop sidebar with brand header, actions, live conversations, and profile footer", async () => {
    const { clients, client } = createMockClients();

    client.getProfile.mockResolvedValue(
      create(GetProfileResponseSchema, {
        displayName: "Alex Rivera",
        publicUrl: "https://rivera.place",
        keyId: "key-fp-1",
      }),
    );
    const vault = await encryptTestVaultBody(
      "conv-maya",
      "msg-1",
      "Here is the route file.",
    );
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-maya",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-maya",
              displayName: "Maya Chen",
              baseUrl: "https://maya.example.com",
              conversationId: "conv-maya",
            }),
            lastMessage: create(MessageSchema, {
              id: "msg-1",
              conversationId: "conv-maya",
              direction: MessageDirection.INCOMING,
              ...vault,
              status: MessageStatus.RECEIVED,
              createdAtUnixMs: 1700000300000n,
            }),
            updatedAtUnixMs: 1700000300000n,
          }),
          create(ConversationSchema, {
            id: "conv-sam",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-sam",
              displayName: "Sam Okafor",
              baseUrl: "https://sam.example.com",
              conversationId: "conv-sam",
            }),
            updatedAtUnixMs: 1700000200000n,
          }),
        ],
      }),
    );

    renderShell(clients, "/chat/conv-maya", <div>Thread</div>);

    const sidebar = screen.getByRole("complementary");

    const wordmark = within(sidebar).getByText("wicket");
    expect(wordmark).toHaveAttribute("translate", "no");
    expect(wordmark.closest("a")).toHaveAttribute("href", "/chats");

    const contactsLink = within(sidebar).getByRole("link", {
      name: "Contacts",
    });
    expect(contactsLink).toHaveAttribute("href", "/contacts");
    expect(contactsLink).toHaveAttribute("title", "Contacts");

    const settingsLink = within(sidebar).getByRole("link", {
      name: "Settings",
    });
    expect(settingsLink).toHaveAttribute("href", "/settings");
    expect(settingsLink).toHaveAttribute("title", "Settings");

    const activeChatLink = await within(sidebar).findByRole("link", {
      name: /maya chen/i,
    });
    expect(activeChatLink).toHaveAttribute("href", "/chat/conv-maya");
    expect(activeChatLink).toHaveAttribute("aria-current", "page");
    expect(activeChatLink).toHaveClass("bg-wk-raised");

    const inactiveChatLink = within(sidebar).getByRole("link", {
      name: /sam okafor/i,
    });
    expect(inactiveChatLink).toHaveAttribute("href", "/chat/conv-sam");
    expect(inactiveChatLink).not.toHaveAttribute("aria-current");

    expect(await within(sidebar).findByText("Alex Rivera")).toBeInTheDocument();
    expect(within(sidebar).getByText(/connected to/i)).toHaveTextContent(
      "Connected to rivera.place",
    );
  });

  it("renders a working mobile Back to chats link on /contacts and /settings", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const { unmount } = render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider
            options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
          >
            <MemoryRouter initialEntries={["/contacts"]}>
              <AppShell>
                <Routes>
                  <Route path="/chats" element={<h1>Chats home</h1>} />
                  <Route path="/contacts" element={<h1>Contacts view</h1>} />
                  <Route path="/settings" element={<h1>Settings view</h1>} />
                </Routes>
              </AppShell>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    const contactsBackLink = screen.getByRole("link", {
      name: /back to chats/i,
    });
    expect(contactsBackLink).toHaveAttribute("href", "/chats");
    await user.click(contactsBackLink);
    expect(
      await screen.findByRole("heading", { name: "Chats home" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: /back to chats/i }),
    ).not.toBeInTheDocument();

    unmount();

    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider
            options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
          >
            <MemoryRouter initialEntries={["/settings"]}>
              <AppShell>
                <Routes>
                  <Route path="/chats" element={<h1>Chats home</h1>} />
                  <Route path="/settings" element={<h1>Settings view</h1>} />
                </Routes>
              </AppShell>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    const settingsBackLink = screen.getByRole("link", {
      name: /back to chats/i,
    });
    expect(settingsBackLink).toHaveAttribute("href", "/chats");
    await user.click(settingsBackLink);
    expect(
      await screen.findByRole("heading", { name: "Chats home" }),
    ).toBeInTheDocument();
  });

  it("navigates back to /chats from /chat/:conversationId", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-1",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-1",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
              conversationId: "conv-1",
            }),
            updatedAtUnixMs: 1700000000000n,
          }),
        ],
      }),
    );

    renderApp(clients, "/chat/conv-1");

    const main = await screen.findByRole("main");
    const backLink = await within(main).findByRole("link", { name: /back/i });
    expect(backLink).toHaveAttribute("href", "/chats");

    await user.click(backLink);
    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();
  });

  it("applies viewport-locked flex layout only on chat thread routes", () => {
    const { clients } = createMockClients();

    const { container: chatsContainer, unmount } = renderShell(
      clients,
      "/chats",
      <h1>Chats</h1>,
    );

    const chatsRoot = chatsContainer.firstElementChild;
    expect(chatsRoot).toHaveClass("min-h-dvh");
    expect(chatsRoot).not.toHaveClass("h-dvh", "overflow-hidden");

    unmount();

    const { container: chatContainer } = renderShell(
      clients,
      "/chat/conv-1",
      <div>Thread</div>,
    );

    const chatRoot = chatContainer.firstElementChild;
    const chatMain = screen.getByRole("main");
    expect(chatRoot).toHaveClass("h-dvh", "overflow-hidden");
    expect(chatRoot).not.toHaveClass("min-h-dvh");
    expect(chatMain).toHaveClass("flex", "min-h-0", "flex-col");
  });

  it("renders connecting, reconnecting, and offline statuses in the sidebar footer", async () => {
    const { clients, client } = createMockClients();
    client.getProfile.mockResolvedValue(
      create(GetProfileResponseSchema, {
        displayName: "Alex Rivera",
        publicUrl: "https://rivera.place",
        keyId: "key-fp-1",
      }),
    );

    const { unmount } = renderShell(
      clients,
      "/chat/conv-1",
      <div>Thread</div>,
      "connecting",
    );
    const sidebar1 = screen.getByRole("complementary");
    expect(
      await within(sidebar1).findByText("Alex Rivera"),
    ).toBeInTheDocument();
    expect(
      await within(sidebar1).findByText(/connecting to/i),
    ).toHaveTextContent("Connecting to rivera.place…");
    unmount();

    const { unmount: unmount2 } = renderShell(
      clients,
      "/chat/conv-1",
      <div>Thread</div>,
      "reconnecting",
    );
    const sidebar2 = screen.getByRole("complementary");
    expect(
      await within(sidebar2).findByText("Alex Rivera"),
    ).toBeInTheDocument();
    expect(
      await within(sidebar2).findByText(/reconnecting to/i),
    ).toHaveTextContent("Reconnecting to rivera.place…");
    unmount2();

    const { unmount: unmount3 } = renderShell(
      clients,
      "/chat/conv-1",
      <div>Thread</div>,
      "offline",
    );
    const sidebar3 = screen.getByRole("complementary");
    expect(await within(sidebar3).findByText("Offline")).toBeInTheDocument();
    unmount3();

    const { unmount: unmount4 } = renderShell(
      clients,
      "/chat/conv-1",
      <div>Thread</div>,
      "disabled",
    );
    const sidebar4 = screen.getByRole("complementary");
    expect(
      await within(sidebar4).findByText("Disconnected"),
    ).toBeInTheDocument();
    unmount4();

    renderShell(clients, "/chat/conv-1", <div>Thread</div>, "unauthenticated");
    const sidebar5 = screen.getByRole("complementary");
    expect(
      await within(sidebar5).findByText("Session expired"),
    ).toBeInTheDocument();
  });
});
