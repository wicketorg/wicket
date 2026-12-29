import { create } from "@bufbuild/protobuf";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  DMRequestSchema,
  GroupInviteSchema,
  GroupMemberSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListDMRequestsResponseSchema,
  ListGroupInvitesResponseSchema,
  RespondDMRequestResponseSchema,
  RespondGroupInviteResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMemoryKeyCache } from "../lib/e2ee";
import {
  createMockClients,
  encryptTestGroupName,
  renderApp,
  seedTestGroupMetaState,
} from "../test/mockClients";

describe("PendingRequestsSection", () => {
  it("stays hidden when there are no pending incoming group invites or pending DM requests", async () => {
    const { clients, client } = createMockClients();

    client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-out",
            direction: "outgoing",
            status: "pending",
          }),
          create(GroupInviteSchema, {
            inviteId: "inv-dec",
            direction: "incoming",
            status: "declined",
          }),
        ],
      }),
    );
    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "req-cancelled",
            direction: "outgoing",
            status: "cancelled",
            peerDisplayName: "Bob",
          }),
        ],
      }),
    );

    renderApp(clients, "/chats");

    await screen.findByText(/no conversations yet/i);
    expect(
      screen.queryByRole("region", {
        name: /pending invites and message requests/i,
      }),
    ).not.toBeInTheDocument();
  });

  it("shows outgoing pending DM requests with expiry and Cancel action", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "req-out",
            peerId: "peer-bob",
            direction: "outgoing",
            status: "pending",
            peerDisplayName: "Bob",
            peerBaseUrl: "https://bob.example.com",
            expiresAtUnixMs: 1735689600000n,
          }),
        ],
      }),
    );

    renderApp(clients, "/chats");

    const toggle = await screen.findByRole("button", { name: /pending\s*1/i });
    await user.click(toggle);

    const outList = screen.getByRole("list", {
      name: "Outgoing direct message requests",
    });
    expect(within(outList).getByText("Bob")).toBeInTheDocument();
    expect(within(outList).getByText("bob.example.com")).toBeInTheDocument();
    expect(within(outList).getByText(/expires /i)).toBeInTheDocument();

    await user.click(within(outList).getByRole("button", { name: "Cancel" }));
    expect(client.cancelDMRequest).toHaveBeenCalledWith({
      requestId: "req-out",
    });
  });

  it("collapses by default, matches invite roster against contacts, and accepts or declines requests", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-1");
    await seedTestGroupMetaState(ratchetStates, "grp-2");
    const hikingEnc = await encryptTestGroupName("grp-1", "Hiking Club");
    const bookEnc = await encryptTestGroupName("grp-2", "Book Club");

    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-1",
            kind: "group",
            encryptedName: hikingEnc,
          }),
          create(ConversationSchema, {
            id: "grp-2",
            kind: "group",
            encryptedName: bookEnc,
          }),
        ],
      }),
    );

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya",
            keyId: "k-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
          }),
        ],
      }),
    );

    client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-1",
            groupId: "grp-1",
            encryptedName: hikingEnc,
            direction: "incoming",
            inviterDisplayName: "Priya Nair",
            inviterBaseUrl: "https://priya.example.com",
            status: "pending",
            memberCount: 3,
            roster: [
              create(GroupMemberSchema, {
                peerId: "peer-priya",
                keyId: "k-priya",
                displayName: "Priya Nair",
                baseUrl: "https://priya.example.com",
              }),
              create(GroupMemberSchema, {
                peerId: "peer-sam",
                keyId: "k-sam",
                displayName: "Sam Okafor",
                baseUrl: "https://sam.example.com",
              }),
            ],
          }),
        ],
      }),
    );

    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "dm-1",
            peerId: "peer-sam",
            peerDisplayName: "Sam Okafor",
            peerBaseUrl: "https://sam.example.com",
            sharedGroupId: "grp-1",
            sharedGroupIds: ["grp-1", "grp-2"],
            direction: "incoming",
            status: "pending",
            expiresAtUnixMs: 1735689600000n,
          }),
        ],
      }),
    );

    client.respondGroupInvite.mockResolvedValue(
      create(RespondGroupInviteResponseSchema, {
        conversation: create(ConversationSchema, {
          id: "conv-grp-1",
          kind: "group",
          encryptedName: await encryptTestGroupName(
            "conv-grp-1",
            "Hiking Club",
          ),
          memberCount: 3,
        }),
      }),
    );

    client.respondDMRequest.mockResolvedValue(
      create(RespondDMRequestResponseSchema, {
        conversationId: "conv-dm-sam",
      }),
    );

    renderApp(clients, "/chats");

    const toggle = await screen.findByRole("button", { name: /pending\s*2/i });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByText("Hiking Club")).not.toBeInTheDocument();

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");

    const invitesList = screen.getByRole("list", { name: "Group invites" });
    expect(
      await within(invitesList).findByText("Hiking Club"),
    ).toBeInTheDocument();
    expect(
      within(invitesList).getByText("Hiking Club").closest("bdi"),
    ).not.toBeNull();
    expect(within(invitesList).getByText("3 members")).toBeInTheDocument();

    const rosterList = within(invitesList).getByRole("list", {
      name: "Invite roster",
    });
    const rosterItems = within(rosterList).getAllByRole("listitem");
    expect(rosterItems).toHaveLength(2);
    // Matched contact gets Contact badge without needing host (no collision)
    expect(
      within(rosterItems[0] as HTMLElement).getByText("Priya Nair"),
    ).toBeInTheDocument();
    expect(
      within(rosterItems[0] as HTMLElement).getByText("Contact"),
    ).toBeInTheDocument();
    expect(
      within(rosterItems[0] as HTMLElement).queryByText("priya.example.com"),
    ).not.toBeInTheDocument();
    // Non-contact shows inline verified host
    expect(
      within(rosterItems[1] as HTMLElement).getByText("Sam Okafor"),
    ).toBeInTheDocument();
    expect(
      within(rosterItems[1] as HTMLElement).getByText("sam.example.com"),
    ).toBeInTheDocument();

    const dmList = screen.getByRole("list", {
      name: "Direct message requests",
    });
    expect(within(dmList).getByText("Sam Okafor")).toBeInTheDocument();
    expect(within(dmList).getByText("sam.example.com")).toBeInTheDocument();
    expect(within(dmList).getByText(/expires /i)).toBeInTheDocument();
    expect(
      await within(dmList).findByText(/shared groups:/i),
    ).toHaveTextContent("Shared groups: Hiking Club, Book Club");

    await user.click(within(dmList).getByRole("button", { name: "Decline" }));
    expect(client.respondDMRequest).toHaveBeenCalledWith({
      requestId: "dm-1",
      accept: false,
    });

    await user.click(
      within(invitesList).getByRole("button", { name: "Accept" }),
    );
    await waitFor(() => {
      expect(client.respondGroupInvite).toHaveBeenCalledWith({
        inviteId: "inv-1",
        accept: true,
      });
    });
  });

  it("navigates to the DM conversation when accepting a DM request", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-trip");
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "grp-trip",
            kind: "group",
            encryptedName: await encryptTestGroupName("grp-trip", "Trip"),
          }),
        ],
      }),
    );

    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "dm-2",
            peerId: "peer-priya",
            peerDisplayName: "Priya Nair",
            peerBaseUrl: "https://priya.example.com",
            sharedGroupIds: ["grp-trip"],
            direction: "incoming",
            status: "pending",
          }),
        ],
      }),
    );

    client.respondDMRequest.mockResolvedValue(
      create(RespondDMRequestResponseSchema, {
        conversationId: "conv-dm-priya",
      }),
    );

    renderApp(clients, "/chats");

    await user.click(
      await screen.findByRole("button", { name: /pending\s*1/i }),
    );
    expect(await screen.findByText(/shared group:/i)).toHaveTextContent(
      "Shared group: Trip",
    );
    await user.click(screen.getByRole("button", { name: "Accept" }));

    expect(client.respondDMRequest).toHaveBeenCalledWith({
      requestId: "dm-2",
      accept: true,
    });
    expect(
      await screen.findByRole("heading", { name: "Conversation" }),
    ).toBeInTheDocument();
  });

  it("disambiguates a known contact in an invite roster when their local name collides with a non-contact", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    await seedTestGroupMetaState(ratchetStates, "grp-collide");
    const collideEnc = await encryptTestGroupName("grp-collide", "Book Club");

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "peer-priya",
            keyId: "k-priya",
            displayName: "Priya Nair",
            baseUrl: "https://priya.example.com",
          }),
        ],
      }),
    );

    client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-collide",
            groupId: "grp-collide",
            encryptedName: collideEnc,
            direction: "incoming",
            inviterDisplayName: "Dan",
            inviterBaseUrl: "https://dan.example.com",
            status: "pending",
            memberCount: 2,
            roster: [
              create(GroupMemberSchema, {
                keyId: "k-priya",
                displayName: "Priya Remote Alias",
                baseUrl: "https://priya.example.com",
              }),
              create(GroupMemberSchema, {
                peerId: "peer-imp",
                keyId: "k-imp",
                displayName: "Ｐｒｉｙａ Ｎａｉｒ",
                baseUrl: "https://imp.example.net",
              }),
            ],
          }),
        ],
      }),
    );

    renderApp(clients, "/chats");

    await user.click(
      await screen.findByRole("button", { name: /pending\s*1/i }),
    );
    const rosterList = screen.getByRole("list", { name: "Invite roster" });
    const rosterItems = within(rosterList).getAllByRole("listitem");
    expect(rosterItems).toHaveLength(2);
    expect(
      within(rosterItems[0] as HTMLElement).getByText("Priya Nair"),
    ).toBeInTheDocument();
    expect(
      within(rosterItems[0] as HTMLElement).getByText("priya.example.com"),
    ).toBeInTheDocument();
    expect(
      within(rosterItems[1] as HTMLElement).getByText("imp.example.net"),
    ).toBeInTheDocument();
  });

  it("N1: disables accepting group invites while locked and blocks accept when metadata decryption fails", async () => {
    const user = userEvent.setup();
    const lockedMock = createMockClients();
    lockedMock.client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-locked",
            groupId: "grp-locked",
            direction: "incoming",
            inviterDisplayName: "Priya",
            inviterBaseUrl: "https://priya.example.com",
            status: "pending",
          }),
        ],
      }),
    );

    const lockedView = renderApp(lockedMock.clients, "/chats", undefined, {
      keyCache: createMemoryKeyCache(),
    });
    await user.click(
      await screen.findByRole("button", { name: /pending\s*1/i }),
    );
    const lockedList = screen.getByRole("list", { name: "Group invites" });
    expect(
      within(lockedList).getByRole("button", { name: "Accept" }),
    ).toBeDisabled();
    expect(
      within(lockedList).getByRole("button", { name: "Decline" }),
    ).toBeEnabled();
    lockedView.unmount();

    // Unlocked but invite metadata cannot be decrypted -> error alert & NO respondGroupInvite call.
    const badMetaMock = createMockClients();
    badMetaMock.client.listGroupInvites.mockResolvedValue(
      create(ListGroupInvitesResponseSchema, {
        invites: [
          create(GroupInviteSchema, {
            inviteId: "inv-bad-meta",
            groupId: "grp-bad-meta",
            direction: "incoming",
            inviterDisplayName: "Priya",
            inviterBaseUrl: "https://priya.example.com",
            status: "pending",
            encryptedName: new Uint8Array([1, 2, 3, 4]),
          }),
        ],
      }),
    );

    renderApp(badMetaMock.clients, "/chats");
    await user.click(
      await screen.findByRole("button", { name: /pending\s*1/i }),
    );
    const badList = screen.getByRole("list", { name: "Group invites" });
    const acceptBtn = within(badList).getByRole("button", { name: "Accept" });
    await waitFor(() => expect(acceptBtn).toBeEnabled());
    await user.click(acceptBtn);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not decrypt this group invite/i,
    );
    expect(badMetaMock.client.respondGroupInvite).not.toHaveBeenCalled();
  });
});
