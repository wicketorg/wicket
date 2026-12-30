import { create } from "@bufbuild/protobuf";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  type Conversation,
  ConversationSchema,
  DMRequestSchema,
  GroupInviteSchema,
  GroupMemberSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListDMRequestsResponseSchema,
  ListGroupInvitesResponseSchema,
  ListGroupMembersResponseSchema,
  MessageSchema,
  SendDMRequestResponseSchema,
  SystemEventSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider, type WicketClients } from "../lib/api";
import { createMemoryKeyCache } from "../lib/e2ee";
import { E2EEProvider } from "../lib/e2ee/context";
import {
  createMockClients,
  createTestPeerPreKeyBundle,
  createUnlockedTestE2EE,
  encryptTestContactNickname,
  encryptTestGroupName,
  seedTestGroupMetaState,
  TEST_MASTER_KEY,
} from "../test/mockClients";
import { GroupMembersPanel } from "./GroupMembersPanel";

async function clickWhenEnabled(
  user: ReturnType<typeof userEvent.setup>,
  getElement: () => HTMLElement,
) {
  await waitFor(() => {
    expect(getElement()).toBeEnabled();
  });
  await user.click(getElement());
}

async function renderPanel(
  clients: WicketClients,
  conversation: Conversation,
  onClose = () => {},
) {
  const e2ee = await createUnlockedTestE2EE(clients.client);
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ApiProvider clients={clients}>
      <QueryClientProvider client={queryClient}>
        <E2EEProvider options={e2ee.options}>
          <MemoryRouter initialEntries={[`/chat/${conversation.id}`]}>
            <Routes>
              <Route
                path="/chat/:conversationId"
                element={
                  <GroupMembersPanel
                    conversation={conversation}
                    open={true}
                    onClose={onClose}
                  />
                }
              />
            </Routes>
          </MemoryRouter>
        </E2EEProvider>
      </QueryClientProvider>
    </ApiProvider>,
  );
}

describe("GroupMembersPanel", () => {
  it("lists local owner first with badges, unreachable hint, DM request states, and admin actions", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
            role: "admin",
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
            isContact: false,
            consecutiveFailures: 3,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-maya",
            displayName: "Maya Chen",
            baseUrl: "https://maya.example.com",
            keyId: "k-maya",
            role: "member",
            isSelf: false,
            isContact: false,
          }),
          create(GroupMemberSchema, {
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            keyId: "k-alice",
            role: "admin",
            isSelf: true,
            isContact: false,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
          }),
          create(ContactSchema, {
            id: "peer-dan",
            displayName: "Dan",
            baseUrl: "https://dan.example.com",
            keyId: danBundle.serverKey.keyId,
            publicKey: danBundle.serverKey.publicKey,
            suiteId: danBundle.serverKey.suiteId,
          }),
        ],
      }),
    );

    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "dm-maya",
            peerId: "peer-maya",
            direction: "outgoing",
            status: "pending",
          }),
        ],
      }),
    );

    client.sendDMRequest.mockResolvedValue(
      create(SendDMRequestResponseSchema, {}),
    );

    const conv = create(ConversationSchema, {
      id: "grp-1",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-1", "Weekend Crew"),
      ownRole: "admin",
      memberCount: 4,
    });

    await renderPanel(clients, conv);

    const list = await screen.findByRole("list", { name: "Group members" });
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(4);

    // Local owner listed first with Your server + You + Admin
    expect(items[0]).toHaveTextContent("Alice");
    expect(items[0]).toHaveTextContent("Your server");
    expect(items[0]).toHaveTextContent("alice.example.com");
    expect(items[0]).toHaveTextContent("You");
    expect(items[0]).toHaveTextContent("Admin");

    // Admin peer never has Remove or Promote buttons
    expect(
      within(items[1] as HTMLElement).queryByRole("button", { name: "Remove" }),
    ).not.toBeInTheDocument();
    expect(
      within(items[1] as HTMLElement).queryByRole("button", {
        name: "Promote",
      }),
    ).not.toBeInTheDocument();

    // Unreachable hint + Message directly for group-only peer
    const samRow = items[2] as HTMLElement;
    expect(within(samRow).getByText("Unreachable")).toBeInTheDocument();
    await user.click(
      within(samRow).getByRole("button", { name: "Message directly" }),
    );
    expect(client.sendDMRequest).toHaveBeenCalledWith({
      peerId: "peer-sam",
      sharedGroupId: "grp-1",
    });

    // Pending outgoing DM request shows "Request sent" and Cancel request
    expect(
      within(items[3] as HTMLElement).getByText("Request sent"),
    ).toBeInTheDocument();
    await clickWhenEnabled(user, () =>
      within(items[3] as HTMLElement).getByRole("button", {
        name: "Cancel request",
      }),
    );
    expect(client.cancelDMRequest).toHaveBeenCalledWith({
      requestId: "dm-maya",
    });

    // Rename group
    const renameInput = screen.getByLabelText("Group name");
    await waitFor(() => {
      expect(renameInput).toBeEnabled();
    });
    await user.clear(renameInput);
    await user.type(renameInput, "Cabin Crew");
    await clickWhenEnabled(user, () =>
      screen.getByRole("button", { name: "Save" }),
    );
    await vi.waitFor(() => {
      expect(client.renameGroup).toHaveBeenCalledTimes(1);
    });
    expect(client.renameGroup.mock.calls[0]?.[0]?.conversationId).toBe("grp-1");
    expect(
      client.renameGroup.mock.calls[0]?.[0]?.encryptedName?.byteLength,
    ).toBeGreaterThan(0);

    // Invite contact (only non-member Dan appears)
    const inviteSelect = screen.getByLabelText("Invite contact");
    expect(
      within(inviteSelect).queryByRole("option", { name: /priya/i }),
    ).not.toBeInTheDocument();
    await waitFor(() => {
      expect(inviteSelect).toBeEnabled();
    });
    await user.selectOptions(inviteSelect, "peer-dan");
    await clickWhenEnabled(user, () =>
      screen.getByRole("button", { name: "Invite" }),
    );
    await vi.waitFor(() => {
      expect(client.inviteToGroup).toHaveBeenCalledTimes(1);
    });
    expect(client.inviteToGroup.mock.calls[0]?.[0]?.conversationId).toBe(
      "grp-1",
    );
    expect(client.inviteToGroup.mock.calls[0]?.[0]?.contactId).toBe("peer-dan");
    expect(
      client.inviteToGroup.mock.calls[0]?.[0]?.encryptedMetadataKey,
    ).toBeDefined();

    // Promote requires inline confirmation
    await clickWhenEnabled(user, () =>
      within(samRow).getByRole("button", { name: "Promote" }),
    );
    expect(client.promoteGroupMember).not.toHaveBeenCalled();
    await clickWhenEnabled(user, () =>
      within(samRow).getByRole("button", { name: "Confirm promote" }),
    );
    expect(client.promoteGroupMember).toHaveBeenCalledWith({
      conversationId: "grp-1",
      peerId: "peer-sam",
    });

    // Inline-confirm Remove
    await clickWhenEnabled(user, () =>
      within(samRow).getByRole("button", { name: "Remove" }),
    );
    await clickWhenEnabled(user, () =>
      within(samRow).getByRole("button", { name: "Confirm remove" }),
    );
    expect(client.removeGroupMember).toHaveBeenCalledWith({
      conversationId: "grp-1",
      peerId: "peer-sam",
    });

    // Step down shown because >= 2 admins exist
    const stepDownBtn = await screen.findByRole("button", {
      name: "Step down from admin",
    });
    await clickWhenEnabled(user, () => stepDownBtn);
    await clickWhenEnabled(user, () =>
      screen.getByRole("button", { name: "Confirm step down" }),
    );
    expect(client.stepDownGroupAdmin).toHaveBeenCalledWith({
      conversationId: "grp-1",
    });
  });

  it("requires a successor before the last admin can leave with remaining members", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            role: "admin",
            isSelf: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-solo-admin",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-solo-admin", "Project"),
      ownRole: "admin",
      memberCount: 2,
    });

    await renderPanel(clients, conv);

    await screen.findByText("Bob");

    // Step down is hidden when sole admin
    expect(
      screen.queryByRole("button", { name: "Step down from admin" }),
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Leave group" }));
    const confirmLeave = screen.getByRole("button", { name: "Confirm leave" });
    expect(confirmLeave).toBeDisabled();

    await user.selectOptions(
      screen.getByLabelText("Choose new admin"),
      "peer-bob",
    );
    expect(confirmLeave).toBeEnabled();
    await user.click(confirmLeave);

    expect(client.leaveGroup).toHaveBeenCalledWith({
      conversationId: "grp-solo-admin",
      successorPeerId: "peer-bob",
    });
  });

  it("disables Leave group while members are loading and ignores Escape when defaultPrevented by a modal", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);
    const onClose = vi.fn();

    client.listGroupMembers.mockImplementation(() => new Promise(() => {}));

    const conv = create(ConversationSchema, {
      id: "grp-loading",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-loading", "Loading Group"),
      ownRole: "admin",
      memberCount: 2,
    });

    await renderPanel(clients, conv, onClose);
    expect(screen.getByRole("button", { name: "Leave group" })).toBeDisabled();

    // A modal using capture-phase Escape handling calls preventDefault().
    const preventEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
      }
    };
    document.addEventListener("keydown", preventEscape, { capture: true });
    try {
      await user.keyboard("{Escape}");
      expect(onClose).not.toHaveBeenCalled();
    } finally {
      document.removeEventListener("keydown", preventEscape, { capture: true });
    }

    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("supports owner demote/remove admin, hides step down for owner, and shows invite revocation and block toggle", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);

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
            peerId: "peer-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
            role: "admin",
            isSelf: false,
            isContact: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-imp",
            displayName: "Ｐｒｉｙａ Ｎａｉｒ",
            baseUrl: "https://imp.example.net",
            keyId: "k-imp",
            role: "member",
            isSelf: false,
            isContact: false,
            isBlocked: false,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-blocked",
            displayName: "Blocked User",
            baseUrl: "https://blocked.example.org",
            keyId: "k-blocked",
            role: "member",
            isSelf: false,
            isContact: false,
            isBlocked: true,
          }),
        ],
      }),
    );

    client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-pending-1",
            groupId: "grp-owner",
            direction: "outgoing",
            status: "pending",
            inviteeDisplayName: "Dan",
            inviteeBaseUrl: "https://dan.example.com",
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
          }),
        ],
      }),
    );

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-other",
            kind: "group",
            encryptedName: await encryptTestGroupName(
              "grp-other",
              "Hiking Club",
            ),
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-owner",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-owner", "Core Team"),
      ownRole: "owner",
      memberCount: 4,
    });

    await renderPanel(clients, conv);

    const list = await screen.findByRole("list", { name: "Group members" });
    const items = within(list).getAllByRole("listitem");
    expect(
      within(items[0] as HTMLElement).getByText("Owner"),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Step down from admin" }),
    ).not.toBeInTheDocument();

    // Display name wrapped in <bdi> and colliding contact shows inline host
    const priyaRow = items[1] as HTMLElement;
    expect(priyaRow.querySelector("bdi")?.textContent).toBe("Priya Nair");
    expect(
      within(priyaRow).getAllByText("priya.example.com").length,
    ).toBeGreaterThanOrEqual(1);

    // Owner can demote and remove an admin
    expect(
      within(priyaRow).getByRole("button", { name: "Remove" }),
    ).toBeInTheDocument();
    await clickWhenEnabled(user, () =>
      within(priyaRow).getByRole("button", { name: "Demote" }),
    );
    expect(client.demoteGroupAdmin).toHaveBeenCalledWith({
      conversationId: "grp-owner",
      peerId: "peer-priya",
    });

    // Block / Unblock group-only peers
    const impRow = items[2] as HTMLElement;
    await clickWhenEnabled(user, () =>
      within(impRow).getByRole("button", { name: "Block" }),
    );
    expect(client.setPeerBlocked).toHaveBeenCalledWith({
      peerId: "peer-imp",
      blocked: true,
    });

    const blockedRow = items[3] as HTMLElement;
    expect(within(blockedRow).getByText("Blocked")).toBeInTheDocument();
    await clickWhenEnabled(user, () =>
      within(blockedRow).getByRole("button", { name: "Unblock" }),
    );
    expect(client.setPeerBlocked).toHaveBeenCalledWith({
      peerId: "peer-blocked",
      blocked: false,
    });

    // Revoke outgoing group invite
    const invitesList = screen.getByRole("list", {
      name: "Pending group invites",
    });
    await clickWhenEnabled(user, () =>
      within(invitesList).getByRole("button", { name: "Revoke" }),
    );
    expect(client.revokeGroupInvite).toHaveBeenCalledWith({
      inviteId: "inv-pending-1",
    });

    // Non-blocking rename collision warning (contact and group)
    const renameInput = screen.getByLabelText("Group name");
    await waitFor(() => {
      expect(renameInput).toBeEnabled();
    });
    await user.clear(renameInput);
    await user.type(renameInput, "Ｈｉｋｉｎｇ Ｃｌｕｂ");
    expect(
      await screen.findByText("Matches an existing group name."),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeEnabled();

    await user.clear(renameInput);
    await user.type(renameInput, "priya nair");
    expect(
      screen.getByText("Matches an existing contact name."),
    ).toBeInTheDocument();

    // Owner leaving with remaining members always prompts for successor
    await user.click(screen.getByRole("button", { name: "Leave group" }));
    expect(screen.getByLabelText("Choose new owner")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Confirm leave" }),
    ).toBeDisabled();
  });

  it("prevents admin from removing or demoting owner and allows step down when owner exists", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
            role: "admin",
            isSelf: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-owner",
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            role: "owner",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-admin-view",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-admin-view", "Core Team"),
      ownRole: "admin",
      memberCount: 2,
    });

    await renderPanel(clients, conv);

    const list = await screen.findByRole("list", { name: "Group members" });
    const items = within(list).getAllByRole("listitem");
    const ownerRow = items[1] as HTMLElement;
    expect(within(ownerRow).getByText("Owner")).toBeInTheDocument();
    expect(
      within(ownerRow).queryByRole("button", { name: "Remove" }),
    ).not.toBeInTheDocument();
    expect(
      within(ownerRow).queryByRole("button", { name: "Demote" }),
    ).not.toBeInTheDocument();

    // Step down allowed because owner + admin = 2
    expect(
      screen.getByRole("button", { name: "Step down from admin" }),
    ).toBeInTheDocument();

    // Admin leaving with remaining members always prompts for a successor, even when owner exists
    await user.click(screen.getByRole("button", { name: "Leave group" }));
    expect(screen.getByLabelText("Choose new admin")).toBeInTheDocument();
  });

  it("invalidates groupMembersRoot when blocking a peer so other groups update", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-other");
    const danBundle = await createTestPeerPreKeyBundle("k-dan");
    client.fetchPeerPreKeyBundle.mockResolvedValue(danBundle.response);
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const invalidateSpy = vi.spyOn(queryClient, "invalidateQueries");

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            peerId: "peer-other",
            displayName: "Sam",
            baseUrl: "https://sam.example.com",
            role: "member",
            isSelf: false,
            isContact: false,
            isBlocked: false,
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-block-invalidation",
      kind: "group",
      encryptedName: await encryptTestGroupName(
        "grp-block-invalidation",
        "Shared Group",
      ),
      ownRole: "member",
      memberCount: 2,
    });

    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider
            options={{ keyCache: createMemoryKeyCache(TEST_MASTER_KEY) }}
          >
            <MemoryRouter initialEntries={[`/chat/${conv.id}`]}>
              <Routes>
                <Route
                  path="/chat/:conversationId"
                  element={
                    <GroupMembersPanel
                      conversation={conv}
                      open={true}
                      onClose={() => {}}
                    />
                  }
                />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    const blockButton = await screen.findByRole("button", { name: "Block" });
    await user.click(blockButton);

    expect(client.setPeerBlocked).toHaveBeenCalledWith({
      peerId: "peer-other",
      blocked: true,
    });
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["groupMembers"],
    });
  });

  it("N1: surfaces rotation failure with retry button, avoids double rotation, preserves renameDraft, and shows decrypted nicknames", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-n1");
    const e2ee = await createUnlockedTestE2EE(clients.client);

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
            displayName: "Robert",
            baseUrl: "https://bob.example.com",
            keyId: "k-bob",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-bob",
            displayName: "Robert",
            encryptedNickname: await encryptTestContactNickname(
              "peer-bob",
              "Bobby Nick",
            ),
            baseUrl: "https://bob.example.com",
            keyId: "k-bob",
          }),
          create(ContactSchema, {
            id: "peer-dan",
            displayName: "Daniel",
            encryptedNickname: await encryptTestContactNickname(
              "peer-dan",
              "Danny Nick",
            ),
            baseUrl: "https://dan.example.com",
            keyId: "k-dan",
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-n1",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-n1", "Initial Name"),
      ownRole: "owner",
      memberCount: 2,
    });

    const originalDecryptGroupName = e2ee.manager.decryptGroupNameBlob.bind(
      e2ee.manager,
    );
    let releaseDecryptGroupName!: () => void;
    const decryptGroupNameGate = new Promise<void>((resolve) => {
      releaseDecryptGroupName = resolve;
    });
    const decryptGroupNameSpy = vi
      .spyOn(e2ee.manager, "decryptGroupNameBlob")
      .mockImplementationOnce(async (groupId, blob) => {
        await decryptGroupNameGate;
        return originalDecryptGroupName(groupId, blob);
      });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={[`/chat/${conv.id}`]}>
              <Routes>
                <Route
                  path="/chat/:conversationId"
                  element={
                    <GroupMembersPanel
                      conversation={conv}
                      open={true}
                      onClose={() => {}}
                    />
                  }
                />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    // Shows decrypted contact nicknames in member list and invite select.
    const list = await screen.findByRole("list", { name: "Group members" });
    expect(await within(list).findByText("Bobby Nick")).toBeInTheDocument();
    const inviteSelect = await screen.findByLabelText("Invite contact");
    expect(
      within(inviteSelect).getByRole("option", { name: /Danny Nick/i }),
    ).toBeInTheDocument();

    // Successor select also shows decrypted nickname.
    await user.click(screen.getByRole("button", { name: "Leave group" }));
    const successorSelect = screen.getByLabelText("Choose new owner");
    expect(
      within(successorSelect).getByRole("option", { name: /Bobby Nick/i }),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cancel" }));

    // Typing into rename draft is not overwritten when decrypted name updates.
    await waitFor(() => {
      expect(decryptGroupNameSpy).toHaveBeenCalledTimes(1);
    });
    const renameInput = screen.getByLabelText("Group name");
    expect(renameInput).toHaveValue("");
    await user.type(renameInput, "My Draft Name");
    expect(renameInput).toHaveValue("My Draft Name");

    await act(async () => {
      releaseDecryptGroupName();
      await decryptGroupNameSpy.mock.results[0]?.value;
      await Promise.resolve();
    });
    expect(e2ee.manager.getCachedGroupName("grp-n1")).toBe("Initial Name");
    expect(renameInput).toHaveValue("My Draft Name");

    // Failed rotation on member removal surfaces warning + retry instead of "Member removed.".
    const rotateSpy = vi
      .spyOn(e2ee.manager, "rotateGroupKeys")
      .mockRejectedValueOnce(new Error("offline"));

    const bobRow = within(list).getAllByRole("listitem")[1] as HTMLElement;
    await user.click(within(bobRow).getByRole("button", { name: "Remove" }));
    await user.click(
      within(bobRow).getByRole("button", { name: "Confirm remove" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not be rotated/i,
    );
    expect(screen.queryByText("Member removed.")).not.toBeInTheDocument();

    // Matching self-removal SSE event MUST NOT trigger a second rotation.
    const rotated = await e2ee.manager.handleMembershipChangeMessage(
      create(MessageSchema, {
        id: "sys-self-remove-1",
        conversationId: "grp-n1",
        isSystem: true,
        systemEvent: create(SystemEventSchema, {
          type: "MEMBER_REMOVED",
          actorIsSelf: true,
          targetPeerId: "peer-bob",
          targetIsSelf: false,
        }),
      }),
    );
    expect(rotated).toBe(false);
    expect(rotateSpy).toHaveBeenCalledTimes(1);

    // Retry button succeeds and clears warning.
    rotateSpy.mockImplementationOnce(async () => {
      await e2ee.manager.setGroupRotationWarning("grp-n1", null);
    });
    await user.click(
      screen.getByRole("button", { name: "Retry key rotation" }),
    );
    expect(await screen.findByText("Group keys rotated.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(rotateSpy).toHaveBeenCalledTimes(2);
  });

  it("Tier 4 (#45): enforces mutual exclusion across promote, remove, step down, and leave confirmations and closes on error", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-excl");

    client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          create(GroupMemberSchema, {
            displayName: "Alice",
            baseUrl: "https://alice.example.com",
            keyId: "k-alice",
            role: "admin",
            isSelf: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-priya",
            displayName: "Priya",
            baseUrl: "https://priya.example.com",
            keyId: "k-priya",
            role: "owner",
            isSelf: false,
            isContact: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-sam",
            displayName: "Sam",
            baseUrl: "https://sam.example.com",
            keyId: "k-sam",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
          create(GroupMemberSchema, {
            peerId: "peer-maya",
            displayName: "Maya",
            baseUrl: "https://maya.example.com",
            keyId: "k-maya",
            role: "member",
            isSelf: false,
            isContact: true,
          }),
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-excl",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-excl", "Exclusive Group"),
      ownRole: "admin",
      memberCount: 4,
    });

    await renderPanel(clients, conv);

    const list = await screen.findByRole("list", { name: "Group members" });
    const rows = within(list).getAllByRole("listitem");
    const samRow = rows[2] as HTMLElement;
    const mayaRow = rows[3] as HTMLElement;

    // Open Promote on Sam.
    await user.click(within(samRow).getByRole("button", { name: "Promote" }));
    expect(
      within(samRow).getByRole("button", { name: "Confirm promote" }),
    ).toBeInTheDocument();

    // Open Remove on Maya -> closes Promote on Sam.
    await user.click(within(mayaRow).getByRole("button", { name: "Remove" }));
    expect(
      within(mayaRow).getByRole("button", { name: "Confirm remove" }),
    ).toBeInTheDocument();
    expect(
      within(samRow).queryByRole("button", { name: "Confirm promote" }),
    ).not.toBeInTheDocument();

    // Open Step down -> closes Remove on Maya.
    await user.click(
      screen.getByRole("button", { name: "Step down from admin" }),
    );
    expect(
      screen.getByRole("button", { name: "Confirm step down" }),
    ).toBeInTheDocument();
    expect(
      within(mayaRow).queryByRole("button", { name: "Confirm remove" }),
    ).not.toBeInTheDocument();

    // Open Leave group -> closes Step down.
    await user.click(screen.getByRole("button", { name: "Leave group" }));
    expect(
      screen.getByRole("button", { name: "Confirm leave" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Confirm step down" }),
    ).not.toBeInTheDocument();

    // Failed promote mutation closes its confirmation cleanly.
    client.promoteGroupMember.mockRejectedValueOnce(new Error("promote boom"));
    await user.click(within(samRow).getByRole("button", { name: "Promote" }));
    await user.click(
      within(samRow).getByRole("button", { name: "Confirm promote" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(/promote boom/i);
    expect(
      within(samRow).queryByRole("button", { name: "Confirm promote" }),
    ).not.toBeInTheDocument();
  });

  it("Tier 4 (#45): persists rotation warning across panel close/reopen and supports dismissing it", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-persist");
    const e2ee = await createUnlockedTestE2EE(clients.client);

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

    const conv = create(ConversationSchema, {
      id: "grp-persist",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-persist", "Persist Group"),
      ownRole: "owner",
      memberCount: 2,
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    const renderWithOpen = (open: boolean) => (
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={[`/chat/${conv.id}`]}>
              <Routes>
                <Route
                  path="/chat/:conversationId"
                  element={
                    <GroupMembersPanel
                      conversation={conv}
                      open={open}
                      onClose={() => {}}
                    />
                  }
                />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>
    );

    const view = render(renderWithOpen(true));
    const list = await screen.findByRole("list", { name: "Group members" });
    const bobRow = within(list).getAllByRole("listitem")[1] as HTMLElement;

    vi.spyOn(e2ee.manager, "rotateGroupKeys").mockRejectedValueOnce(
      new Error("peer unreachable"),
    );

    await user.click(within(bobRow).getByRole("button", { name: "Remove" }));
    await user.click(
      within(bobRow).getByRole("button", { name: "Confirm remove" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not be rotated/i,
    );

    // Close and reopen the panel (unmount + remount): persisted warning must remain visible!
    view.rerender(renderWithOpen(false));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    view.rerender(renderWithOpen(true));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not be rotated/i,
    );
    expect(
      screen.getByRole("button", { name: "Retry key rotation" }),
    ).toBeInTheDocument();

    // Dismiss clears the persisted warning in E2EEManager so reopening no longer shows it.
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    await waitFor(() => {
      expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    });
    expect(e2ee.manager.getGroupRotationWarning("grp-persist")).toBeNull();

    view.rerender(renderWithOpen(false));
    view.rerender(renderWithOpen(true));
    await screen.findByRole("list", { name: "Group members" });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("surfaces loadGroupRotationWarning errors instead of failing silently", async () => {
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-load-err");
    const e2ee = await createUnlockedTestE2EE(clients.client);

    vi.spyOn(e2ee.manager, "loadGroupRotationWarning").mockRejectedValueOnce(
      new Error("vault read failed"),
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
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-load-err",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-load-err", "Load Err"),
      ownRole: "owner",
      memberCount: 1,
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={[`/chat/${conv.id}`]}>
              <Routes>
                <Route
                  path="/chat/:conversationId"
                  element={
                    <GroupMembersPanel
                      conversation={conv}
                      open={true}
                      onClose={() => {}}
                    />
                  }
                />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /vault read failed/i,
    );
  });

  it("renders PARTIAL_ROTATION_WARNING directly without double-wrapping and keeps warning visible when Dismiss fails", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-partial");
    const e2ee = await createUnlockedTestE2EE(clients.client);

    const partialWarning =
      "Could not distribute rotated group keys to all members. Retry rotation to finish.";
    await e2ee.manager.setGroupRotationWarning("grp-partial", partialWarning);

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
        ],
      }),
    );

    const conv = create(ConversationSchema, {
      id: "grp-partial",
      kind: "group",
      encryptedName: await encryptTestGroupName("grp-partial", "Partial Group"),
      ownRole: "owner",
      memberCount: 1,
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <ApiProvider clients={clients}>
        <QueryClientProvider client={queryClient}>
          <E2EEProvider options={e2ee.options}>
            <MemoryRouter initialEntries={[`/chat/${conv.id}`]}>
              <Routes>
                <Route
                  path="/chat/:conversationId"
                  element={
                    <GroupMembersPanel
                      conversation={conv}
                      open={true}
                      onClose={() => {}}
                    />
                  }
                />
              </Routes>
            </MemoryRouter>
          </E2EEProvider>
        </QueryClientProvider>
      </ApiProvider>,
    );

    const warningAlert = await screen.findByRole("alert");
    expect(warningAlert).toHaveTextContent(partialWarning);
    expect(warningAlert).not.toHaveTextContent(
      /group keys could not be rotated/i,
    );

    // Failed Dismiss keeps the warning banner visible alongside the error alert.
    vi.spyOn(e2ee.manager, "setGroupRotationWarning").mockRejectedValueOnce(
      new Error("dismiss storage failed"),
    );

    await user.click(screen.getByRole("button", { name: "Dismiss" }));

    await waitFor(() => {
      const alerts = screen.getAllByRole("alert");
      expect(alerts).toHaveLength(2);
      expect(
        alerts.some((a) => /dismiss storage failed/i.test(a.textContent ?? "")),
      ).toBe(true);
      expect(
        alerts.some((a) => (a.textContent ?? "").includes(partialWarning)),
      ).toBe(true);
    });
  });
});
