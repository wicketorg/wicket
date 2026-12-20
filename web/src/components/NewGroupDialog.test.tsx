import { create } from "@bufbuild/protobuf";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  ContactSchema,
  ConversationSchema,
  CreateGroupResponseSchema,
  ListContactsResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

describe("NewGroupDialog", () => {
  it("opens from the header button, validates name and contacts, and creates a group", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "c-bob",
            displayName: "Bob",
            baseUrl: "https://bob.example.com",
          }),
          create(ContactSchema, {
            id: "c-carol",
            displayName: "Carol",
            baseUrl: "https://carol.example.com",
          }),
        ],
      }),
    );

    client.createGroup.mockResolvedValue(
      create(CreateGroupResponseSchema, {
        conversation: create(ConversationSchema, {
          id: "grp-new",
          kind: "group",
          name: "Road Trip",
          memberCount: 2,
          ownRole: "admin",
        }),
      }),
    );

    renderApp(clients, "/chats");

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

    expect(client.createGroup).toHaveBeenCalledWith({
      name: "Road Trip",
      contactIds: ["c-bob"],
    });
    expect(
      screen.queryByRole("dialog", { name: "New group" }),
    ).not.toBeInTheDocument();
  });

  it("closes on Escape, restores focus, and ignores close while submitting", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    renderApp(clients, "/chats");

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
          }),
        ],
      }),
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
                  name: "Pending Group",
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
});
