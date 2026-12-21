import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ContactSchema,
  CreateInviteResponseSchema,
  InviteSchema,
  ListContactsResponseSchema,
  ListInvitesResponseSchema,
  RedeemInviteResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { createMockClients, renderApp } from "../test/mockClients";

describe("ContactsPage", () => {
  const originalShare = Object.getOwnPropertyDescriptor(navigator, "share");
  const originalClipboard = Object.getOwnPropertyDescriptor(
    navigator,
    "clipboard",
  );

  afterEach(() => {
    if (originalShare) {
      Object.defineProperty(navigator, "share", originalShare);
    } else {
      Reflect.deleteProperty(navigator, "share");
    }
    if (originalClipboard) {
      Object.defineProperty(navigator, "clipboard", originalClipboard);
    } else {
      Reflect.deleteProperty(navigator, "clipboard");
    }
    vi.restoreAllMocks();
  });

  it("creates an invite with Web Share and Copy, lists pending invites, and revokes", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    const shareMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "share", {
      value: shareMock,
      configurable: true,
    });
    const writeTextMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    let invites = [
      create(InviteSchema, {
        id: "inv-existing",
        label: "Existing friend",
        createdAtUnixMs: 1700000000000n,
        expiresAtUnixMs: 1700086400000n,
      }),
    ];

    client.listInvites.mockImplementation(async () =>
      create(ListInvitesResponseSchema, { invites }),
    );
    client.createInvite.mockImplementation(async (req) => {
      const created = create(InviteSchema, {
        id: "inv-new",
        label: req.label ?? "",
        createdAtUnixMs: 1700000100000n,
        expiresAtUnixMs: 1700086500000n,
      });
      invites = [created, ...invites];
      return create(CreateInviteResponseSchema, {
        invite: created,
        inviteUrl: "https://alice.example.com/invite#tok123:fp456",
        inviteCode: "alice.example.com#tok123:fp456",
      });
    });
    client.revokeInvite.mockImplementation(async (req) => {
      invites = invites.filter((i) => i.id !== req.id);
      return { $typeName: "wicket.v1.RevokeInviteResponse" };
    });

    renderApp(clients, "/contacts");

    expect(await screen.findByText("Existing friend")).toBeInTheDocument();

    await user.type(screen.getByLabelText(/label/i), "Bob");
    await user.click(screen.getByRole("button", { name: /create invite/i }));

    expect(
      await screen.findByText("https://alice.example.com/invite#tok123:fp456"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("alice.example.com#tok123:fp456"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /share invite/i }));
    expect(shareMock).toHaveBeenCalledWith(
      expect.objectContaining({
        url: "https://alice.example.com/invite#tok123:fp456",
      }),
    );

    await user.click(screen.getByRole("button", { name: /copy link/i }));
    expect(writeTextMock).toHaveBeenCalledWith(
      "https://alice.example.com/invite#tok123:fp456",
    );
    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent(/link copied to clipboard/i);

    const revokeButtons = screen.getAllByRole("button", { name: /^revoke$/i });
    const firstRevoke = revokeButtons[0];
    if (!firstRevoke) {
      throw new Error("expected revoke button");
    }
    await user.click(firstRevoke);

    expect(
      screen.getByRole("button", { name: /confirm revoke/i }),
    ).toBeInTheDocument();
    expect(client.revokeInvite).not.toHaveBeenCalled();

    // Canceling does not revoke
    await user.click(screen.getByRole("button", { name: /^cancel$/i }));
    expect(
      screen.queryByRole("button", { name: /confirm revoke/i }),
    ).not.toBeInTheDocument();
    expect(client.revokeInvite).not.toHaveBeenCalled();

    // Confirming revokes the invite
    const retryRevoke = screen.getAllByRole("button", { name: /^revoke$/i })[0];
    if (!retryRevoke) {
      throw new Error("expected revoke button after cancel");
    }
    await user.click(retryRevoke);
    await user.click(screen.getByRole("button", { name: /confirm revoke/i }));

    await waitFor(() => {
      expect(client.revokeInvite).toHaveBeenCalledWith({ id: "inv-new" });
      expect(
        screen.queryByText("Invite ready to share"),
      ).not.toBeInTheDocument();
    });
  });

  it("shows the contact identity refusal text to the owner", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    client.redeemInvite.mockRejectedValueOnce(
      new ConnectError(
        "contact key changed; remove the contact and link again",
        Code.FailedPrecondition,
      ),
    );

    renderApp(clients, "/contacts");

    await user.type(
      await screen.findByLabelText(/invite link or code/i),
      "https://alice.example.com/invite#tok:fp",
    );
    await user.click(screen.getByRole("button", { name: /^add contact$/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Contact key changed; remove the contact and link again",
    );
  });

  it("shows Connecting to <host>…, displays plain-English errors, and navigates straight into chat on success", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    type RedeemResp = ReturnType<
      typeof create<typeof RedeemInviteResponseSchema>
    >;
    const deferred: { resolve?: (val: RedeemResp) => void } = {};

    client.redeemInvite
      .mockRejectedValueOnce(
        new ConnectError(
          "you cannot redeem your own invite",
          Code.InvalidArgument,
        ),
      )
      .mockImplementationOnce(
        () =>
          new Promise<RedeemResp>((resolve) => {
            deferred.resolve = resolve;
          }),
      );

    renderApp(clients, "/contacts");

    const input = await screen.findByLabelText(/invite link or code/i);

    // First attempt fails with plain-English error
    await user.type(input, "https://self.example.com/invite#tok:fp");
    await user.click(screen.getByRole("button", { name: /^add contact$/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /you cannot redeem your own invite/i,
    );

    // Second attempt uses raw code and stays pending so we can observe Connecting state
    await user.clear(input);
    await user.type(input, "bob.example.com:8443#tok999:fp999");
    await user.click(screen.getByRole("button", { name: /^add contact$/i }));

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent("Connecting to bob.example.com:8443…");

    const contact = create(ContactSchema, {
      id: "peer-bob",
      displayName: "Bob",
      baseUrl: "https://bob.example.com:8443",
      keyId: "fp999",
      conversationId: "conv-bob-1",
      createdAtUnixMs: 1700000000000n,
    });
    client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, { contacts: [contact] }),
    );

    deferred.resolve?.(
      create(RedeemInviteResponseSchema, {
        contact,
        conversationId: "conv-bob-1",
      }),
    );

    expect(
      await screen.findByRole("heading", { name: "Bob" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("textbox", { name: /message/i }),
    ).toBeInTheDocument();
    expect(client.listMessages).toHaveBeenCalledWith(
      expect.objectContaining({ conversationId: "conv-bob-1" }),
    );
  });

  it("lists contacts with chat links and removes a contact after confirmation", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    let contacts = [
      create(ContactSchema, {
        id: "peer-carol",
        displayName: "Carol",
        baseUrl: "https://carol.example.com",
        keyId: "fp-carol",
        conversationId: "conv-carol",
        createdAtUnixMs: 1700000000000n,
      }),
    ];

    client.listContacts.mockImplementation(async () =>
      create(ListContactsResponseSchema, { contacts }),
    );
    client.removeContact.mockImplementation(async (req) => {
      contacts = contacts.filter((c) => c.id !== req.id);
      return { $typeName: "wicket.v1.RemoveContactResponse" };
    });

    renderApp(clients, "/contacts");

    expect(await screen.findByText("Carol")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /open chat/i })).toHaveAttribute(
      "href",
      "/chat/conv-carol",
    );

    await user.click(screen.getByRole("button", { name: /^remove$/i }));
    await user.click(screen.getByRole("button", { name: /confirm remove/i }));

    await waitFor(() => {
      expect(screen.queryByText("Carol")).not.toBeInTheDocument();
    });
    expect(client.removeContact).toHaveBeenCalledWith({ id: "peer-carol" });
  });
});
