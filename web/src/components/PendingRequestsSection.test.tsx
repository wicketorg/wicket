import { create } from "@bufbuild/protobuf";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  DMRequestSchema,
  GroupInviteSchema,
  GroupMemberSchema,
  ListContactsResponseSchema,
  ListDMRequestsResponseSchema,
  ListGroupInvitesResponseSchema,
  RespondDMRequestResponseSchema,
  RespondGroupInviteResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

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
            groupName: "Outgoing Group",
          }),
          create(GroupInviteSchema, {
            inviteId: "inv-dec",
            direction: "incoming",
            status: "declined",
            groupName: "Old Group",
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
    const { clients, client } = createMockClients();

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
            groupName: "Hiking Club",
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
            sharedGroupNames: ["Hiking Club", "Book Club"],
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
          name: "Hiking Club",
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
    expect(within(invitesList).getByText("Hiking Club")).toBeInTheDocument();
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
    expect(within(dmList).getByText(/shared groups:/i)).toHaveTextContent(
      "Shared groups: Hiking Club, Book Club",
    );

    await user.click(within(dmList).getByRole("button", { name: "Decline" }));
    expect(client.respondDMRequest).toHaveBeenCalledWith({
      requestId: "dm-1",
      accept: false,
    });

    await user.click(
      within(invitesList).getByRole("button", { name: "Accept" }),
    );
    expect(client.respondGroupInvite).toHaveBeenCalledWith({
      inviteId: "inv-1",
      accept: true,
    });
  });

  it("navigates to the DM conversation when accepting a DM request", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listDMRequests.mockResolvedValue(
      create(ListDMRequestsResponseSchema, {
        requests: [
          create(DMRequestSchema, {
            requestId: "dm-2",
            peerId: "peer-priya",
            peerDisplayName: "Priya Nair",
            peerBaseUrl: "https://priya.example.com",
            sharedGroupNames: ["Trip"],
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
    expect(screen.getByText(/shared group:/i)).toHaveTextContent(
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
    const { clients, client } = createMockClients();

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
            groupName: "Book Club",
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
});
