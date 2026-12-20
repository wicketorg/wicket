import { create } from "@bufbuild/protobuf";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ConversationSchema,
  DMRequestSchema,
  GroupInviteSchema,
  GroupMemberSchema,
  ListDMRequestsResponseSchema,
  ListGroupInvitesResponseSchema,
  RespondDMRequestResponseSchema,
  RespondGroupInviteResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

describe("PendingRequestsSection", () => {
  it("stays hidden when there are no incoming pending invites or DM requests", async () => {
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
            requestId: "req-out",
            direction: "outgoing",
            status: "pending",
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

  it("collapses by default and accepts or declines group invites and DM requests", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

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
              create(GroupMemberSchema, { displayName: "Priya Nair" }),
              create(GroupMemberSchema, { displayName: "Sam Okafor" }),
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
    expect(within(invitesList).getByText("Priya Nair")).toBeInTheDocument();
    expect(
      within(invitesList).getByText("priya.example.com"),
    ).toBeInTheDocument();
    expect(within(invitesList).getByText("3 members")).toBeInTheDocument();
    expect(
      within(invitesList).getByText("Members: Priya Nair, Sam Okafor"),
    ).toBeInTheDocument();

    const dmList = screen.getByRole("list", {
      name: "Direct message requests",
    });
    expect(within(dmList).getByText("Sam Okafor")).toBeInTheDocument();
    expect(within(dmList).getByText("sam.example.com")).toBeInTheDocument();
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
});
