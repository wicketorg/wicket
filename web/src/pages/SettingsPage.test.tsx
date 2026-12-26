import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import {
  FinishAddPasskeyResponseSchema,
  GetProfileResponseSchema,
  ListPasskeysResponseSchema,
  PasskeySchema,
} from "../gen/wicket/v1/client_pb";
import { THEME_STORAGE_KEY } from "../lib/theme";
import { createMockClients, renderApp } from "../test/mockClients";

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? (store.get(key) ?? null) : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

describe("SettingsPage", () => {
  let originalStorageDescriptor: PropertyDescriptor | undefined;
  let storage: Storage;

  beforeEach(() => {
    originalStorageDescriptor = Object.getOwnPropertyDescriptor(
      window,
      "localStorage",
    );
    storage = createMemoryStorage();
    Object.defineProperty(window, "localStorage", {
      value: storage,
      configurable: true,
      writable: true,
    });
    delete document.documentElement.dataset.theme;
  });

  afterEach(() => {
    delete document.documentElement.dataset.theme;
    if (originalStorageDescriptor) {
      Object.defineProperty(window, "localStorage", originalStorageDescriptor);
    }
  });
  it("updates display name and keeps the saved name without flashing stale data", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    type ProfileResp = ReturnType<
      typeof create<typeof GetProfileResponseSchema>
    >;
    const refetchDeferred: { resolve?: (val: ProfileResp) => void } = {};

    client.getProfile
      .mockResolvedValueOnce(
        create(GetProfileResponseSchema, {
          displayName: "Alice",
          publicUrl: "https://alice.example.com",
          keyId: "key-fp-123",
        }),
      )
      .mockImplementationOnce(
        () =>
          new Promise<ProfileResp>((resolve) => {
            refetchDeferred.resolve = resolve;
          }),
      );

    renderApp(clients, "/settings");

    const nameInput = await screen.findByLabelText(/display name/i);
    expect(nameInput).toHaveValue("Alice");

    await user.clear(nameInput);
    await user.type(nameInput, "Alice Smith");
    await user.click(screen.getByRole("button", { name: /^save$/i }));

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent("Display name updated.");
    expect(client.updateDisplayName).toHaveBeenCalledWith({
      displayName: "Alice Smith",
    });
    // Updated name stays shown immediately even while the invalidated profile query is still refetching.
    expect(nameInput).toHaveValue("Alice Smith");

    refetchDeferred.resolve?.(
      create(GetProfileResponseSchema, {
        displayName: "Alice Smith",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-123",
      }),
    );

    await waitFor(() => {
      expect(nameInput).toHaveValue("Alice Smith");
    });
  });

  it("guards deletion of the last passkey, allows adding and deleting passkeys, and handles FailedPrecondition", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    let passkeys = [
      create(PasskeySchema, {
        id: "pk-1",
        name: "Phone",
        createdAtUnixMs: 1700000000000n,
        lastUsedAtUnixMs: 1700000100000n,
      }),
    ];

    client.listPasskeys.mockImplementation(async () =>
      create(ListPasskeysResponseSchema, { passkeys }),
    );
    client.finishAddPasskey.mockImplementation(async (req) => {
      const added = create(PasskeySchema, {
        id: "pk-2",
        name: req.name || "Passkey",
        createdAtUnixMs: 1700000200000n,
        lastUsedAtUnixMs: 0n,
      });
      passkeys = [...passkeys, added];
      return create(FinishAddPasskeyResponseSchema, { passkey: added });
    });
    client.deletePasskey.mockImplementation(async (req) => {
      passkeys = passkeys.filter((p) => p.id !== req.id);
      return { $typeName: "wicket.v1.DeletePasskeyResponse" };
    });

    renderApp(clients, "/settings");

    expect(await screen.findByText("Phone")).toBeInTheDocument();
    const initialDeleteBtn = screen.getByRole("button", { name: /^delete$/i });
    expect(initialDeleteBtn).toBeDisabled();

    // Add a second passkey
    await user.type(screen.getByLabelText(/new passkey label/i), "Laptop");
    await user.click(screen.getByRole("button", { name: /add passkey/i }));

    expect(await screen.findByText("Laptop")).toBeInTheDocument();
    expect(client.finishAddPasskey).toHaveBeenCalledWith(
      expect.objectContaining({
        challengeId: "chal-add-1",
        name: "Laptop",
      }),
    );

    // Delete buttons are now enabled
    const deleteButtons = screen.getAllByRole("button", { name: /^delete$/i });
    expect(deleteButtons).toHaveLength(2);
    for (const btn of deleteButtons) {
      expect(btn).toBeEnabled();
    }

    // Trigger FailedPrecondition from server first to verify error handling
    client.deletePasskey.mockRejectedValueOnce(
      new ConnectError(
        "cannot delete the last remaining passkey",
        Code.FailedPrecondition,
      ),
    );
    const secondDelete = deleteButtons[1];
    if (!secondDelete) {
      throw new Error("expected second delete button");
    }
    await user.click(secondDelete);
    await user.click(screen.getByRole("button", { name: /confirm delete/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /cannot delete the last remaining passkey/i,
    );

    // Now delete succeeds
    const retryDeleteButtons = screen.getAllByRole("button", {
      name: /^delete$/i,
    });
    const retryBtn = retryDeleteButtons[1];
    if (!retryBtn) {
      throw new Error("expected retry delete button");
    }
    await user.click(retryBtn);
    await user.click(screen.getByRole("button", { name: /confirm delete/i }));

    await waitFor(() => {
      expect(screen.queryByText("Laptop")).not.toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /^delete$/i })).toBeDisabled();
  });

  it("signs out and redirects to login", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();

    let authed = true;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: authed,
      }),
    );
    auth.logout.mockImplementation(async () => {
      authed = false;
      return { $typeName: "wicket.v1.LogoutResponse" };
    });

    renderApp(clients, "/settings");

    await user.click(
      await screen.findByRole("button", { name: /^sign out$/i }),
    );

    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();
  });

  it("asks for a passkey step-up and retries the passkey delete", async () => {
    const user = userEvent.setup();
    const { clients, auth, client, webauthn } = createMockClients();

    client.listPasskeys.mockImplementation(async () =>
      create(ListPasskeysResponseSchema, {
        passkeys: [
          create(PasskeySchema, { id: "pk-1", name: "Phone" }),
          create(PasskeySchema, { id: "pk-2", name: "Laptop" }),
        ],
      }),
    );
    client.deletePasskey.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );

    renderApp(clients, "/settings");

    await screen.findByText("Laptop");
    const deleteBtn = screen.getAllByRole("button", { name: /^delete$/i })[1];
    if (!deleteBtn) {
      throw new Error("expected second delete button");
    }
    await user.click(deleteBtn);
    await user.click(screen.getByRole("button", { name: /confirm delete/i }));

    const confirmBtn = await screen.findByRole("button", {
      name: "Confirm with your passkey",
    });
    expect(confirmBtn).toHaveFocus();
    await user.click(confirmBtn);

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent("Passkey deleted.");
    expect(screen.getByRole("heading", { name: "Passkeys" })).toHaveFocus();
    expect(auth.beginLogin).toHaveBeenCalledTimes(1);
    expect(webauthn.startAuthentication).toHaveBeenCalledTimes(1);
    expect(auth.finishLogin).toHaveBeenCalledTimes(1);
    expect(client.deletePasskey).toHaveBeenCalledTimes(2);
    expect(client.deletePasskey).toHaveBeenLastCalledWith({ id: "pk-2" });
    expect(
      screen.queryByRole("button", { name: "Confirm with your passkey" }),
    ).not.toBeInTheDocument();
  });

  it("signs out everywhere, with a passkey step-up when required", async () => {
    const user = userEvent.setup();
    const { clients, auth, client } = createMockClients();

    client.signOutEverywhere.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );

    renderApp(clients, "/settings");

    await user.click(
      await screen.findByRole("button", { name: "Sign out everywhere" }),
    );
    await user.click(
      await screen.findByRole("button", { name: "Confirm with your passkey" }),
    );

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent("Signed out on all other devices.");
    expect(
      screen.getByRole("button", { name: "Sign out everywhere" }),
    ).toHaveFocus();
    expect(auth.finishLogin).toHaveBeenCalledTimes(1);
    expect(client.signOutEverywhere).toHaveBeenCalledTimes(2);
  });

  it("does not start registration again after an add-passkey step-up", async () => {
    const user = userEvent.setup();
    const { clients, client, webauthn } = createMockClients();

    client.beginAddPasskey.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );

    renderApp(clients, "/settings");

    await user.type(
      await screen.findByLabelText(/new passkey label/i),
      "Laptop",
    );
    await user.click(screen.getByRole("button", { name: /add passkey/i }));
    await user.click(
      await screen.findByRole("button", { name: "Confirm with your passkey" }),
    );

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent("Confirmed. Select Add passkey again.");
    expect(webauthn.startAuthentication).toHaveBeenCalledTimes(1);
    expect(webauthn.startRegistration).not.toHaveBeenCalled();
    expect(client.beginAddPasskey).toHaveBeenCalledTimes(1);
    expect(screen.getByLabelText(/new passkey label/i)).toHaveValue("Laptop");
    const addBtn = screen.getByRole("button", { name: /add passkey/i });
    expect(addBtn).toHaveFocus();

    await user.click(addBtn);
    await waitFor(() => {
      expect(client.finishAddPasskey).toHaveBeenCalledWith(
        expect.objectContaining({ name: "Laptop" }),
      );
    });
    expect(webauthn.startRegistration).toHaveBeenCalledTimes(1);
  });

  it("shows a failed step-up login in the prompt and keeps the user signed in", async () => {
    const user = userEvent.setup();
    const { clients, auth, client } = createMockClients();

    client.signOutEverywhere.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );
    auth.finishLogin.mockRejectedValueOnce(
      new ConnectError("verify login assertion", Code.Unauthenticated),
    );

    renderApp(clients, "/settings");

    const signOutEverywhereBtn = await screen.findByRole("button", {
      name: "Sign out everywhere",
    });
    await user.click(signOutEverywhereBtn);
    await user.click(
      await screen.findByRole("button", { name: "Confirm with your passkey" }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Verify login assertion",
    );
    expect(
      screen.getByRole("heading", { name: "Settings" }),
    ).toBeInTheDocument();
    expect(auth.getAuthStatus).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.queryByRole("button", { name: "Confirm with your passkey" }),
    ).not.toBeInTheDocument();
    expect(signOutEverywhereBtn).toHaveFocus();
    expect(client.signOutEverywhere).toHaveBeenCalledTimes(1);
  });

  it("initializes Appearance from saved preference and switches between System, Light, and Dark", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();

    storage.setItem(THEME_STORAGE_KEY, "dark");
    document.documentElement.dataset.theme = "dark";

    renderApp(clients, "/settings");

    const systemBtn = await screen.findByRole("button", { name: /^system$/i });
    const lightBtn = screen.getByRole("button", { name: /^light$/i });
    const darkBtn = screen.getByRole("button", { name: /^dark$/i });

    expect(darkBtn).toHaveAttribute("aria-pressed", "true");
    expect(lightBtn).toHaveAttribute("aria-pressed", "false");
    expect(systemBtn).toHaveAttribute("aria-pressed", "false");

    await user.click(lightBtn);
    expect(lightBtn).toHaveAttribute("aria-pressed", "true");
    expect(darkBtn).toHaveAttribute("aria-pressed", "false");
    expect(storage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");

    await user.click(systemBtn);
    expect(systemBtn).toHaveAttribute("aria-pressed", "true");
    expect(lightBtn).toHaveAttribute("aria-pressed", "false");
    expect(storage.getItem(THEME_STORAGE_KEY)).toBeNull();
    expect(document.documentElement.dataset.theme).toBeUndefined();

    await user.click(darkBtn);
    expect(darkBtn).toHaveAttribute("aria-pressed", "true");
    expect(systemBtn).toHaveAttribute("aria-pressed", "false");
    expect(storage.getItem(THEME_STORAGE_KEY)).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("displays the read-only server version from GetProfile", async () => {
    const { clients, client } = createMockClients();

    client.getProfile.mockResolvedValueOnce(
      create(GetProfileResponseSchema, {
        displayName: "Alice",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-123",
        serverVersion: "v0.1.0",
      }),
    );

    renderApp(clients, "/settings");

    const term = await screen.findByText("Server version");
    expect(term.nextElementSibling).toHaveTextContent("v0.1.0");
  });

  it("shows a dash when GetProfile returns an empty server version", async () => {
    const { clients, client } = createMockClients();

    client.getProfile.mockResolvedValueOnce(
      create(GetProfileResponseSchema, {
        displayName: "Alice",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-123",
        serverVersion: "",
      }),
    );

    renderApp(clients, "/settings");

    const term = await screen.findByText("Server version");
    expect(term.nextElementSibling).toHaveTextContent("-");
  });
});
