import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GetAuthStatusResponseSchema } from "../gen/wicket/v1/auth_pb";
import {
  FinishAddPasskeyResponseSchema,
  GetProfileResponseSchema,
  ListPasskeysResponseSchema,
  PasskeySchema,
  RotateServerKeyResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { THEME_STORAGE_KEY } from "../lib/theme";
import {
  createMockClients,
  createUnlockedTestE2EE,
  renderApp,
} from "../test/mockClients";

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

  it("rotates the server key with confirmation and passkey step-up retry", async () => {
    const user = userEvent.setup();
    const { clients, auth, client, webauthn } = createMockClients();

    client.getProfile
      .mockResolvedValueOnce(
        create(GetProfileResponseSchema, {
          displayName: "Alice",
          publicUrl: "https://alice.example.com",
          keyId: "key-fp-1",
        }),
      )
      .mockResolvedValue(
        create(GetProfileResponseSchema, {
          displayName: "Alice",
          publicUrl: "https://alice.example.com",
          keyId: "key-fp-2",
        }),
      );
    client.rotateServerKey
      .mockRejectedValueOnce(
        new ConnectError("step-up required", Code.PermissionDenied),
      )
      .mockResolvedValueOnce(
        create(RotateServerKeyResponseSchema, {
          keyId: "key-fp-2",
          rotatedAtUnixMs: 1700000500000n,
          notifiedPeerCount: 3,
        }),
      );

    renderApp(clients, "/settings");

    await screen.findByText("key-fp-1");

    // Cancel confirmation first: moves focus to Confirm rotation, returns it on Cancel, and must not invoke rotateServerKey.
    await user.click(screen.getByRole("button", { name: "Rotate server key" }));
    expect(
      screen.getByRole("button", { name: "Confirm rotation" }),
    ).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(client.rotateServerKey).not.toHaveBeenCalled();
    expect(
      screen.getByRole("button", { name: "Rotate server key" }),
    ).toHaveFocus();

    // Confirm rotation -> step-up required -> passkey re-auth -> retry succeeds.
    await user.click(screen.getByRole("button", { name: "Rotate server key" }));
    const confirmRotationBtn = screen.getByRole("button", {
      name: "Confirm rotation",
    });
    expect(confirmRotationBtn).toHaveFocus();
    await user.click(confirmRotationBtn);

    const confirmStepUpBtn = await screen.findByRole("button", {
      name: "Confirm with your passkey",
    });
    expect(confirmStepUpBtn).toHaveFocus();
    await user.click(confirmStepUpBtn);

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent(
      "Server key rotated. New key ID: key-fp-2. Notifying 3 peers.",
    );
    expect(await screen.findByText("key-fp-2")).toBeInTheDocument();
    expect(auth.beginLogin).toHaveBeenCalledTimes(1);
    expect(webauthn.startAuthentication).toHaveBeenCalledTimes(1);
    expect(auth.finishLogin).toHaveBeenCalledTimes(1);
    expect(client.rotateServerKey).toHaveBeenCalledTimes(2);
    expect(client.rotateServerKey).toHaveBeenLastCalledWith({});
    await waitFor(() => {
      const rotateBtn = screen.getByRole("button", {
        name: "Rotate server key",
      });
      expect(rotateBtn).toBeEnabled();
      expect(rotateBtn).toHaveFocus();
    });
  });

  it("clears a stale server key step-up prompt when reopening rotation confirmation", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.rotateServerKey
      .mockRejectedValueOnce(
        new ConnectError("step-up required", Code.PermissionDenied),
      )
      .mockRejectedValueOnce(
        new ConnectError("rotation failed", Code.Internal),
      );

    renderApp(clients, "/settings");

    await user.click(
      await screen.findByRole("button", { name: "Rotate server key" }),
    );
    await user.click(screen.getByRole("button", { name: "Confirm rotation" }));
    expect(
      await screen.findByRole("button", { name: "Confirm with your passkey" }),
    ).toBeInTheDocument();

    // Reopen confirmation without completing step-up: stale prompt must clear.
    await user.click(screen.getByRole("button", { name: "Rotate server key" }));
    expect(
      screen.queryByRole("button", { name: "Confirm with your passkey" }),
    ).not.toBeInTheDocument();
    const confirmRotationBtn = screen.getByRole("button", {
      name: "Confirm rotation",
    });
    expect(confirmRotationBtn).toHaveFocus();

    await user.click(confirmRotationBtn);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Rotation failed",
    );
    expect(
      screen.queryByRole("button", { name: "Confirm with your passkey" }),
    ).not.toBeInTheDocument();
    await waitFor(() => {
      const rotateBtn = screen.getByRole("button", {
        name: "Rotate server key",
      });
      expect(rotateBtn).toBeEnabled();
      expect(rotateBtn).toHaveFocus();
    });
  });

  it("shows singular peer wording and error states when rotating the server key", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.rotateServerKey
      .mockRejectedValueOnce(
        new ConnectError("rotation temporarily unavailable", Code.Internal),
      )
      .mockResolvedValueOnce(
        create(RotateServerKeyResponseSchema, {
          keyId: "key-fp-single",
          rotatedAtUnixMs: 1700000600000n,
          notifiedPeerCount: 1,
        }),
      );

    renderApp(clients, "/settings");

    await user.click(
      await screen.findByRole("button", { name: "Rotate server key" }),
    );
    await user.click(screen.getByRole("button", { name: "Confirm rotation" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Rotation temporarily unavailable",
    );
    await waitFor(() => {
      const rotateBtn = screen.getByRole("button", {
        name: "Rotate server key",
      });
      expect(rotateBtn).toBeEnabled();
      expect(rotateBtn).toHaveFocus();
    });

    await user.click(screen.getByRole("button", { name: "Rotate server key" }));
    await user.click(screen.getByRole("button", { name: "Confirm rotation" }));

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent(
      "Server key rotated. New key ID: key-fp-single. Notifying 1 peer.",
    );
    await waitFor(() => {
      const rotateBtn = screen.getByRole("button", {
        name: "Rotate server key",
      });
      expect(rotateBtn).toBeEnabled();
      expect(rotateBtn).toHaveFocus();
    });
  });

  it("refreshes e2ee localSigningKeyId and calls handleLocalServerKeyRotated on server key rotation", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);
    const spy = vi.spyOn(e2ee.manager, "handleLocalServerKeyRotated");
    client.rotateServerKey.mockResolvedValueOnce(
      create(RotateServerKeyResponseSchema, {
        keyId: "key-fp-rotated-9",
        rotatedAtUnixMs: 1700000700000n,
        notifiedPeerCount: 2,
      }),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Rotate server key" }),
    );
    await user.click(screen.getByRole("button", { name: "Confirm rotation" }));

    await waitFor(() => {
      expect(spy).toHaveBeenCalledWith("key-fp-rotated-9");
    });
    expect(e2ee.manager.getLocalSigningKeyId()).toBe("key-fp-rotated-9");
  });

  it("N1: still calls auth.logout when e2ee.signOut throws and warns the user", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);
    vi.spyOn(e2ee.manager, "signOut").mockRejectedValueOnce(
      new Error("IndexedDB wipe failed"),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    await waitFor(() => {
      expect(auth.logout).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not clear local encryption keys/i,
    );
  });

  it("asks for a passkey step-up and retries enabling PRF fast-unlock", async () => {
    const user = userEvent.setup();
    const { clients, client, auth, webauthn } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    webauthn.startAuthentication.mockImplementation(async () => ({
      id: "cred-prf-1",
      rawId: "AQIDBA",
      type: "public-key",
      response: {
        clientDataJSON: "BQ",
        authenticatorData: "Bg",
        signature: "Bw",
      },
      clientExtensionResults: {
        prf: {
          results: {
            first: new Uint8Array(32).fill(0x42).buffer,
          },
        },
      } as AuthenticationExtensionsClientOutputs,
    }));

    client.putKeyVault.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Enable passkey fast-unlock" }),
    );

    expect(
      await screen.findByText("This action needs a recent passkey sign-in."),
    ).toBeInTheDocument();

    await user.click(
      screen.getByRole("button", { name: "Confirm with your passkey" }),
    );

    expect(
      await screen.findByText("Passkey fast-unlock enabled for this device."),
    ).toBeInTheDocument();
    expect(auth.finishLogin).toHaveBeenCalledTimes(1);
    expect(client.putKeyVault).toHaveBeenCalledTimes(2);
  });

  it("stops late-resolving camera tracks when QR scan is cancelled or unmounted while getUserMedia is pending", async () => {
    const user = userEvent.setup();
    const stopTrack = vi.fn();
    let resolveStream!: (stream: {
      getTracks: () => Array<{ stop: () => void }>;
    }) => void;
    const origMediaDevices = navigator.mediaDevices;
    const origBarcodeDetector = (
      globalThis as unknown as { BarcodeDetector?: unknown }
    ).BarcodeDetector;

    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn(
          () =>
            new Promise((resolve) => {
              resolveStream = resolve;
            }),
        ),
      },
    });
    (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
      class {
        async detect() {
          return [];
        }
      };

    try {
      const { clients } = createMockClients();
      const e2ee = await createUnlockedTestE2EE(clients.client);
      const { unmount } = renderApp(
        clients,
        "/settings",
        undefined,
        e2ee.options,
      );

      await user.click(
        await screen.findByRole("button", { name: "Pair another device" }),
      );
      await user.click(await screen.findByRole("button", { name: "Scan QR" }));
      await user.click(
        await screen.findByRole("button", { name: "Stop camera" }),
      );

      resolveStream({ getTracks: () => [{ stop: stopTrack }] });
      await waitFor(() => {
        expect(stopTrack).toHaveBeenCalledTimes(1);
      });

      // Also verify unmount while getUserMedia is still pending stops late tracks.
      const stopTrackUnmount = vi.fn();
      await user.click(await screen.findByRole("button", { name: "Scan QR" }));
      unmount();
      resolveStream({ getTracks: () => [{ stop: stopTrackUnmount }] });
      await waitFor(() => {
        expect(stopTrackUnmount).toHaveBeenCalledTimes(1);
      });
    } finally {
      Object.defineProperty(navigator, "mediaDevices", {
        configurable: true,
        value: origMediaDevices,
      });
      (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
        origBarcodeDetector;
    }
  });

  it("closes pairing panel and stops camera stream when E2EE locks", async () => {
    const user = userEvent.setup();
    const stopTrackOnLock = vi.fn();
    const origMediaDevices = navigator.mediaDevices;
    const origBarcodeDetector = (
      globalThis as unknown as { BarcodeDetector?: unknown }
    ).BarcodeDetector;

    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn().mockResolvedValue({
          getTracks: () => [{ stop: stopTrackOnLock }],
        }),
      },
    });
    (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
      class {
        async detect() {
          return [];
        }
      };

    try {
      const { clients } = createMockClients();
      const e2ee = await createUnlockedTestE2EE(clients.client);
      renderApp(clients, "/settings", undefined, e2ee.options);

      await user.click(
        await screen.findByRole("button", { name: "Pair another device" }),
      );
      await user.click(await screen.findByRole("button", { name: "Scan QR" }));
      await waitFor(() => {
        expect(
          screen.getByRole("button", { name: "Stop camera" }),
        ).toBeInTheDocument();
      });

      // Locking the vault must close the pairing panel and stop camera tracks.
      act(() => {
        e2ee.manager.lock();
      });
      await waitFor(() => {
        expect(stopTrackOnLock).toHaveBeenCalledTimes(1);
      });
      expect(
        screen.queryByRole("heading", { name: "Pair another device" }),
      ).not.toBeInTheDocument();
    } finally {
      Object.defineProperty(navigator, "mediaDevices", {
        configurable: true,
        value: origMediaDevices,
      });
      (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
        origBarcodeDetector;
    }
  });

  it("cancels in-flight pairing code verification when Close is clicked", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);
    let rejectVerify!: (err: Error) => void;
    vi.spyOn(e2ee.manager, "preparePairingApproval").mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectVerify = reject;
        }),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Pair another device" }),
    );
    await user.type(
      screen.getByLabelText("Pairing code from new device"),
      "wicket-pair-v2:test",
    );
    await user.click(screen.getByRole("button", { name: "Verify code" }));
    expect(screen.getByRole("button", { name: "Checking…" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(
      screen.queryByRole("heading", { name: "Pair another device" }),
    ).not.toBeInTheDocument();

    // Late rejection must not re-open the panel or show a stale error alert.
    act(() => {
      rejectVerify(new Error("Stale verify failure"));
    });
    await Promise.resolve();
    expect(screen.queryByText("Stale verify failure")).not.toBeInTheDocument();
  });

  it("Tier 4 (#44): replacing an active step-up prompt moves focus to the new prompt and cleans up the prior prompt", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    client.beginAddPasskey.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );
    client.signOutEverywhere.mockRejectedValueOnce(
      new ConnectError("step-up required", Code.PermissionDenied),
    );

    renderApp(clients, "/settings");

    // Trigger step-up in Passkeys section first.
    await user.click(
      await screen.findByRole("button", { name: /add passkey/i }),
    );
    const firstConfirm = await screen.findByRole("button", {
      name: "Confirm with your passkey",
    });
    expect(firstConfirm).toHaveFocus();

    // Trigger a second step-up in Session section without dismissing the first.
    await user.click(
      screen.getByRole("button", { name: "Sign out everywhere" }),
    );

    // Only one step-up prompt exists, and it belongs to Session with focus on its confirm button.
    const confirmButtons = screen.getAllByRole("button", {
      name: "Confirm with your passkey",
    });
    expect(confirmButtons).toHaveLength(1);
    expect(confirmButtons[0]).toHaveFocus();

    // Cancelling the replacement restores focus to Sign out everywhere.
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.getByRole("button", { name: "Sign out everywhere" }),
    ).toHaveFocus();
  });

  it("Tier 4 (#44): keeps encryption sub-panels mutually exclusive and resets them when E2EE locks", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    renderApp(clients, "/settings", undefined, e2ee.options);

    // Open Pair another device panel.
    await user.click(
      await screen.findByRole("button", { name: "Pair another device" }),
    );
    expect(
      screen.getByRole("heading", { name: "Pair another device" }),
    ).toBeInTheDocument();

    // Opening Recovery Kit closes Pairing panel.
    await user.click(screen.getByRole("button", { name: "View Recovery Kit" }));
    expect(
      await screen.findByText(/save your recovery kit/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Pair another device" }),
    ).not.toBeInTheDocument();

    // Opening Reset local sync state closes Recovery Kit.
    await user.click(
      screen.getByRole("button", { name: "Reset local sync state" }),
    );
    expect(
      screen.getByRole("button", { name: "Confirm reset sync state" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/save your recovery kit/i),
    ).not.toBeInTheDocument();

    // Locking E2EE auto-resets any open encryption sub-panel.
    await act(async () => {
      await e2ee.manager.signOut();
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: "Confirm reset sync state" }),
      ).not.toBeInTheDocument();
    });
  });

  it("Tier 4 (#44): surfaces server logout failures cleanly through onError without clearing session state", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);
    auth.logout.mockRejectedValueOnce(
      new ConnectError("backend unavailable", Code.Unavailable),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /backend unavailable/i,
    );
  });

  it("clears an in-flight pairing verification when View Recovery Kit is clicked and getRecoveryKit rejects", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    let rejectVerify!: (err: Error) => void;
    vi.spyOn(e2ee.manager, "preparePairingApproval").mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectVerify = reject;
        }),
    );
    vi.spyOn(e2ee.manager, "getRecoveryKit").mockRejectedValueOnce(
      new Error("Recovery kit unavailable"),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Pair another device" }),
    );
    await user.type(
      screen.getByLabelText("Pairing code from new device"),
      "wicket-pair-v2:verify-race",
    );
    await user.click(screen.getByRole("button", { name: "Verify code" }));
    expect(screen.getByRole("button", { name: "Checking…" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "View Recovery Kit" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Recovery kit unavailable",
    );
    expect(
      screen.queryByRole("heading", { name: "Pair another device" }),
    ).not.toBeInTheDocument();

    // Late rejection from the cancelled pairing verification must be ignored.
    await act(async () => {
      rejectVerify(new Error("Stale verify error"));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Recovery kit unavailable",
    );
    expect(
      screen.queryByRole("heading", { name: "Pair another device" }),
    ).not.toBeInTheDocument();
  });

  it("clears an in-flight pairing approval when View Recovery Kit is clicked and getRecoveryKit rejects", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    const preview = {
      sessionId: "sess-approve-race",
      sas: "123 456",
      expiresAtMs: e2ee.manager.nowMs() + 60_000,
      ephemeralPub: new Uint8Array(32),
    };
    vi.spyOn(e2ee.manager, "preparePairingApproval").mockResolvedValueOnce(
      preview,
    );
    let resolveApprove!: () => void;
    vi.spyOn(e2ee.manager, "approvePairingRequest").mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          resolveApprove = resolve;
        }),
    );
    vi.spyOn(e2ee.manager, "getRecoveryKit").mockRejectedValueOnce(
      new Error("Recovery kit load failed"),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Pair another device" }),
    );
    await user.type(
      screen.getByLabelText("Pairing code from new device"),
      "wicket-pair-v2:approve-race",
    );
    await user.click(screen.getByRole("button", { name: "Verify code" }));
    await user.click(
      await screen.findByRole("button", { name: "Approve & send" }),
    );
    expect(screen.getByRole("button", { name: "Sending…" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "View Recovery Kit" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Recovery kit load failed",
    );
    expect(
      screen.queryByRole("heading", { name: "Pair another device" }),
    ).not.toBeInTheDocument();

    // Late completion from the cancelled pairing approval must not post a stale notice.
    await act(async () => {
      resolveApprove();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(
      screen.queryByText(/pairing approval sent/i),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Recovery kit load failed",
    );
  });

  it("ignores late resetLocalFreshnessMarks settlement after vault locks", async () => {
    const user = userEvent.setup();
    const { clients } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    let resolveReset!: () => void;
    vi.spyOn(e2ee.manager, "resetLocalFreshnessMarks").mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          resolveReset = resolve;
        }),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Reset local sync state" }),
    );
    await user.click(
      screen.getByRole("button", { name: "Confirm reset sync state" }),
    );
    expect(screen.getByRole("button", { name: "Resetting…" })).toBeDisabled();

    act(() => {
      e2ee.manager.lock();
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: "Resetting…" }),
      ).not.toBeInTheDocument();
    });

    await act(async () => {
      resolveReset();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(
      screen.queryByText(/local sync state reset/i),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("ignores late enablePrfUnlock step-up error after vault locks", async () => {
    const user = userEvent.setup();
    const { clients, webauthn } = createMockClients();
    const e2ee = await createUnlockedTestE2EE(clients.client);

    webauthn.startAuthentication.mockImplementationOnce(async () => ({
      id: "cred-prf-lock",
      rawId: "AQIDBA",
      type: "public-key",
      response: {
        clientDataJSON: "BQ",
        authenticatorData: "Bg",
        signature: "Bw",
      },
      clientExtensionResults: {
        prf: {
          results: {
            first: new Uint8Array(32).fill(0x55).buffer,
          },
        },
      } as AuthenticationExtensionsClientOutputs,
    }));

    let rejectEnable!: (err: unknown) => void;
    vi.spyOn(e2ee.manager, "enablePrfUnlock").mockImplementationOnce(
      () =>
        new Promise<void>((_resolve, reject) => {
          rejectEnable = reject;
        }),
    );

    renderApp(clients, "/settings", undefined, e2ee.options);

    await user.click(
      await screen.findByRole("button", { name: "Enable passkey fast-unlock" }),
    );
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Enabling…" })).toBeDisabled();
    });

    act(() => {
      e2ee.manager.lock();
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("button", { name: "Enabling…" }),
      ).not.toBeInTheDocument();
    });

    await act(async () => {
      rejectEnable(new ConnectError("step-up required", Code.PermissionDenied));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(
      screen.queryByText("This action needs a recent passkey sign-in."),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/passkey fast-unlock enabled/i),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("restores focus to Rotate server key only after an in-flight rotation settles", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();

    type RotateResp = ReturnType<
      typeof create<typeof RotateServerKeyResponseSchema>
    >;
    let resolveRotate!: (resp: RotateResp) => void;
    client.rotateServerKey.mockImplementationOnce(
      () =>
        new Promise<RotateResp>((resolve) => {
          resolveRotate = resolve;
        }),
    );

    renderApp(clients, "/settings");

    await user.click(
      await screen.findByRole("button", { name: "Rotate server key" }),
    );
    const confirmBtn = screen.getByRole("button", {
      name: "Confirm rotation",
    });
    expect(confirmBtn).toHaveFocus();

    await user.click(confirmBtn);
    expect(screen.getByRole("button", { name: "Rotating…" })).toBeDisabled();
    expect(
      screen.queryByRole("button", { name: "Rotate server key" }),
    ).not.toBeInTheDocument();

    act(() => {
      resolveRotate(
        create(RotateServerKeyResponseSchema, {
          keyId: "key-fp-async",
          rotatedAtUnixMs: 1700000800000n,
          notifiedPeerCount: 2,
        }),
      );
    });

    expect(
      await within(screen.getByRole("main")).findByRole("status"),
    ).toHaveTextContent(
      "Server key rotated. New key ID: key-fp-async. Notifying 2 peers.",
    );
    await waitFor(() => {
      const rotateBtn = screen.getByRole("button", {
        name: "Rotate server key",
      });
      expect(rotateBtn).toBeEnabled();
      expect(rotateBtn).toHaveFocus();
    });
  });
});
