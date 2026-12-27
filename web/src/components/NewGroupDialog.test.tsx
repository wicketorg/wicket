import { create } from "@bufbuild/protobuf";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  CreateGroupResponseSchema,
  ListContactsResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider } from "../lib/api";
import { createMemoryKeyCache } from "../lib/e2ee";
import { E2EEProvider } from "../lib/e2ee/context";
import {
  createMockClients,
  createTestPeerPreKeyBundle,
  createUnlockedTestE2EE,
  encryptTestContactNickname,
  encryptTestGroupName,
  renderApp,
  TEST_MASTER_KEY,
} from "../test/mockClients";
import { NewGroupDialog } from "./NewGroupDialog";

function RerenderHarness({
  onMount,
}: {
  onMount: (trigger: () => void) => void;
}) {
  const [count, setCount] = useState(0);
  onMount(() => setCount((c) => c + 1));
  return (
    <div data-render={count}>
      <NewGroupDialog open={true} onClose={() => {}} />
    </div>
  );
}

describe("NewGroupDialog", () => {
  it("opens from the header button, validates name and contacts, and creates a group", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const bobBundle = await createTestPeerPreKeyBundle("key-bob");
    client.fetchPeerPreKeyBundle.mockResolvedValue(bobBundle.response);

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "c-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: bobBundle.serverKey.keyId,
            publicKey: bobBundle.serverKey.publicKey,
            suiteId: bobBundle.serverKey.suiteId,
          }),
          create(ContactSchema, {
            id: "c-carol",
            displayName: "Carol",
            baseUrl: "https://carol.example.com",
            keyId: "key-carol",
          }),
        ],
      }),
    );

    client.createGroup.mockResolvedValue(
      create(CreateGroupResponseSchema, {
        conversation: create(ConversationSchema, {
          id: "grp-new",
          kind: "group",
          encryptedName: await encryptTestGroupName("grp-new", "Road Trip"),
          memberCount: 2,
          ownRole: "admin",
        }),
      }),
    );

    const e2ee = await createUnlockedTestE2EE(clients.client);
    renderApp(clients, "/chats", undefined, e2ee.options);

    await user.click(await screen.findByRole("button", { name: "New group" }));
    const dialog = await screen.findByRole("dialog", { name: "New group" });
    expect(dialog).toHaveAttribute("aria-modal", "true");

    // Empty name validation
    await user.click(
      within(dialog).getByRole("button", { name: "Create group" }),
    );
    expect(within(dialog).getByRole("alert")).toHaveTextContent(
      /enter a group name/i,
    );

    // No contact selected validation
    const nameInput = within(dialog).getByLabelText("Group name");
    await user.type(nameInput, "Road Trip");
    await user.click(
      within(dialog).getByRole("button", { name: "Create group" }),
    );
    expect(within(dialog).getByRole("alert")).toHaveTextContent(
      /select at least one contact/i,
    );

    // Over 120 UTF-8 bytes validation
    await user.clear(nameInput);
    await user.type(nameInput, "a".repeat(121));
    expect(within(dialog).getByText(/120 bytes or less/i)).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", { name: "Create group" }),
    ).toBeDisabled();

    // Non-blocking collision warning against contact display name
    await user.clear(nameInput);
    await user.type(nameInput, "Ｂｏｂ");
    expect(
      within(dialog).getByText("Matches an existing contact name."),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", { name: "Create group" }),
    ).toBeEnabled();

    // Valid submit
    await user.clear(nameInput);
    await user.type(nameInput, "Road Trip");
    await user.click(within(dialog).getByLabelText(/bob/i));
    await user.click(
      within(dialog).getByRole("button", { name: "Create group" }),
    );

    await waitFor(() => {
      expect(client.createGroup).toHaveBeenCalledTimes(1);
    });
    const createReq = client.createGroup.mock.calls[0]?.[0];
    expect(createReq?.contactIds).toEqual(["c-bob"]);
    expect(createReq?.encryptedName?.byteLength).toBeGreaterThan(0);
    expect(createReq?.encryptedMetadataKeys).toHaveLength(1);
    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "New group" }),
      ).not.toBeInTheDocument();
    });
  });

  it("closes on Escape, restores focus, and ignores close while submitting", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const bobBundle = await createTestPeerPreKeyBundle("key-bob");
    client.fetchPeerPreKeyBundle.mockResolvedValue(bobBundle.response);

    const e2ee = await createUnlockedTestE2EE(clients.client);
    renderApp(clients, "/chats", undefined, e2ee.options);

    const trigger = await screen.findByRole("button", { name: "New group" });
    await user.click(trigger);
    const dialog = await screen.findByRole("dialog", { name: "New group" });
    expect(
      await within(dialog).findByText(/you have no contacts yet/i),
    ).toBeInTheDocument();

    await user.keyboard("{Escape}");
    expect(
      screen.queryByRole("dialog", { name: "New group" }),
    ).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();

    // Pending submit blocks Escape, backdrop click, and Close button
    let resolveCreate: (() => void) | undefined;
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "c-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            keyId: bobBundle.serverKey.keyId,
            publicKey: bobBundle.serverKey.publicKey,
            suiteId: bobBundle.serverKey.suiteId,
          }),
        ],
      }),
    );
    const pendingEncName = await encryptTestGroupName(
      "grp-pending",
      "Pending Group",
    );
    client.createGroup.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveCreate = () =>
            resolve(
              create(CreateGroupResponseSchema, {
                conversation: create(ConversationSchema, {
                  id: "grp-pending",
                  kind: "group",
                  encryptedName: pendingEncName,
                }),
              }),
            );
        }),
    );

    await user.click(trigger);
    const pendingDialog = await screen.findByRole("dialog", {
      name: "New group",
    });
    await user.type(
      within(pendingDialog).getByLabelText("Group name"),
      "Pending Group",
    );
    await user.click(await within(pendingDialog).findByLabelText(/bob/i));
    await user.click(
      within(pendingDialog).getByRole("button", { name: "Create group" }),
    );

    await waitFor(() => {
      expect(client.createGroup).toHaveBeenCalledTimes(1);
    });
    expect(
      within(pendingDialog).getByRole("button", { name: "Close" }),
    ).toBeDisabled();
    await user.keyboard("{Escape}");
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(
      screen.getByRole("dialog", { name: "New group" }),
    ).toBeInTheDocument();

    resolveCreate?.();
    await screen.findByRole("heading", { name: "Conversation" });
    expect(
      screen.queryByRole("dialog", { name: "New group" }),
    ).not.toBeInTheDocument();
  });

  it("N1: displays decrypted contact nicknames, traps Tab focus, and keeps focus across parent re-renders", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "c-bob",
            displayName: "Robert",
            encryptedNickname: await encryptTestContactNickname(
              "c-bob",
              "Bobby Nickname",
            ),
            baseUrl: "https://bob.example.com",
          }),
        ],
      }),
    );

    let triggerRerender: (() => void) | undefined;
    const handleMount = (trigger: () => void) => {
      triggerRerender = trigger;
    };

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider
            options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
          >
            <MemoryRouter>
              <RerenderHarness onMount={handleMount} />
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    const dialog = await screen.findByRole("dialog", { name: "New group" });
    expect(
      await within(dialog).findByText("Bobby Nickname"),
    ).toBeInTheDocument();

    // Collision warning checks against decrypted nickname.
    const nameInput = within(dialog).getByLabelText("Group name");
    await user.type(nameInput, "Bobby Nickname");
    expect(
      within(dialog).getByText("Matches an existing contact name."),
    ).toBeInTheDocument();

    // Move focus to checkbox and force parent re-render with inline onClose -> focus MUST stay on checkbox.
    const checkbox = within(dialog).getByRole("checkbox");
    await user.click(checkbox);
    expect(checkbox).toHaveFocus();
    act(() => {
      triggerRerender?.();
    });
    expect(checkbox).toHaveFocus();
    // Tabbing from last focusable element (Create group button) wraps inside dialog.
    const createBtn = within(dialog).getByRole("button", {
      name: "Create group",
    });
    const closeBtn = within(dialog).getByRole("button", { name: "Close" });
    createBtn.focus();
    await user.tab();
    expect(closeBtn).toHaveFocus();
    await user.tab({ shift: true });
    expect(createBtn).toHaveFocus();
  });
});
