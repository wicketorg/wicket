import { create } from "@bufbuild/protobuf";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  type Conversation,
  ConversationSchema,
  DMRequestSchema,
  GroupMemberSchema,
  ListContactsResponseSchema,
  ListDMRequestsResponseSchema,
  ListGroupMembersResponseSchema,
  SendDMRequestResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider, type WicketClients } from "../lib/api";
import { createMockClients } from "../test/mockClients";
import { GroupMembersPanel } from "./GroupMembersPanel";

function renderPanel(
  clients: WicketClients,
  conversation: Conversation,
  onClose = () => {},
) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ApiProvider clients={clients}>
      <QueryClientProvider client={queryClient}>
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
      </QueryClientProvider>
    </ApiProvider>,
  );
}

describe("GroupMembersPanel", () => {
  it("lists local owner first with badges, unreachable hint, DM request states, and admin actions", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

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
            keyId: "k-dan",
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
      name: "Weekend Crew",
      ownRole: "admin",
      memberCount: 4,
    });

    renderPanel(clients, conv);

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

    // Pending outgoing DM request shows "Request sent"
    expect(
      within(items[3] as HTMLElement).getByText("Request sent"),
    ).toBeInTheDocument();

    // Rename group
    const renameInput = screen.getByLabelText("Group name");
    await user.clear(renameInput);
    await user.type(renameInput, "Cabin Crew");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(client.renameGroup).toHaveBeenCalledWith({
      conversationId: "grp-1",
      name: "Cabin Crew",
    });

    // Invite contact (only non-member Dan appears)
    const inviteSelect = screen.getByLabelText("Invite contact");
    expect(
      within(inviteSelect).queryByRole("option", { name: /priya/i }),
    ).not.toBeInTheDocument();
    await user.selectOptions(inviteSelect, "peer-dan");
    await user.click(screen.getByRole("button", { name: "Invite" }));
    expect(client.inviteToGroup).toHaveBeenCalledWith({
      conversationId: "grp-1",
      contactId: "peer-dan",
    });

    // Promote and inline-confirm Remove
    await user.click(within(samRow).getByRole("button", { name: "Promote" }));
    expect(client.promoteGroupMember).toHaveBeenCalledWith({
      conversationId: "grp-1",
      peerId: "peer-sam",
    });

    await user.click(within(samRow).getByRole("button", { name: "Remove" }));
    await user.click(
      within(samRow).getByRole("button", { name: "Confirm remove" }),
    );
    expect(client.removeGroupMember).toHaveBeenCalledWith({
      conversationId: "grp-1",
      peerId: "peer-sam",
    });

    // Step down shown because >= 2 admins exist
    await user.click(
      screen.getByRole("button", { name: "Step down from admin" }),
    );
    await user.click(screen.getByRole("button", { name: "Confirm step down" }));
    expect(client.stepDownGroupAdmin).toHaveBeenCalledWith({
      conversationId: "grp-1",
    });
  });

  it("requires a successor before the last admin can leave with remaining members", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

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
      name: "Project",
      ownRole: "admin",
      memberCount: 2,
    });

    renderPanel(clients, conv);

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

  it("disables Leave group while members are loading and ignores Escape during a modal dialog", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const onClose = vi.fn();

    client.listGroupMembers.mockImplementation(() => new Promise(() => {}));

    const conv = create(ConversationSchema, {
      id: "grp-loading",
      kind: "group",
      name: "Loading Group",
      ownRole: "admin",
      memberCount: 2,
    });

    const { container } = renderPanel(clients, conv, onClose);
    expect(screen.getByRole("button", { name: "Leave group" })).toBeDisabled();

    const modal = document.createElement("div");
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    container.appendChild(modal);

    await user.keyboard("{Escape}");
    expect(onClose).not.toHaveBeenCalled();

    modal.remove();
    await user.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
