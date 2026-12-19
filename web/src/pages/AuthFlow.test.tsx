import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import {
  BeginSetupResponseSchema,
  GetAuthStatusResponseSchema,
} from "../gen/wicket/v1/auth_pb";
import { createMockClients, encodeJSON, renderApp } from "../test/mockClients";

describe("Authentication and routing flows", () => {
  it("completes first-run setup and enters the authenticated app", async () => {
    const user = userEvent.setup();
    const { clients, auth, webauthn } = createMockClients();

    let initialized = false;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: !initialized,
        recoveryAvailable: false,
        authenticated: initialized,
      }),
    );
    auth.finishSetup.mockImplementation(async () => {
      initialized = true;
      return {
        $typeName: "wicket.v1.FinishSetupResponse",
        displayName: "Alice",
      };
    });

    renderApp(clients, "/");

    expect(
      await screen.findByRole("heading", { name: "Set up Wicket" }),
    ).toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/bootstrap token/i),
      "boot-token-123",
    );
    await user.type(screen.getByLabelText(/display name/i), "Alice");
    await user.type(screen.getByLabelText(/passkey label/i), "MacBook");
    await user.click(
      screen.getByRole("button", { name: /create passkey & finish setup/i }),
    );

    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();

    expect(auth.beginSetup).toHaveBeenCalledWith({
      token: "boot-token-123",
      displayName: "Alice",
    });
    expect(webauthn.startRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ challenge: "setup-challenge" }),
    );
    expect(auth.finishSetup).toHaveBeenCalledWith(
      expect.objectContaining({
        challengeId: "chal-setup-1",
        passkeyName: "MacBook",
      }),
    );
  });

  it("supports recovery token flow from login without changing display name", async () => {
    const user = userEvent.setup();
    const { clients, auth, webauthn } = createMockClients();

    let authed = false;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: !authed,
        authenticated: authed,
      }),
    );
    auth.beginSetup.mockResolvedValue(
      create(BeginSetupResponseSchema, {
        challengeId: "chal-recover-1",
        creationOptionsJson: encodeJSON({
          publicKey: {
            challenge: "recover-challenge",
            rp: { name: "Wicket", id: "localhost" },
            user: { id: "owner", name: "owner", displayName: "Alice" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
        isRecovery: true,
      }),
    );
    auth.finishSetup.mockImplementation(async () => {
      authed = true;
      return {
        $typeName: "wicket.v1.FinishSetupResponse",
        displayName: "Alice",
      };
    });

    renderApp(clients, "/");

    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("link", { name: /recover with token/i }));

    expect(
      await screen.findByRole("heading", { name: "Recover Wicket access" }),
    ).toBeInTheDocument();
    expect(screen.queryByLabelText(/display name/i)).not.toBeInTheDocument();

    await user.type(
      screen.getByLabelText(/recovery token/i),
      "recover-token-999",
    );
    await user.click(
      screen.getByRole("button", { name: /register new passkey/i }),
    );

    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();

    expect(auth.beginSetup).toHaveBeenCalledWith({
      token: "recover-token-999",
      displayName: "",
    });
    expect(webauthn.startRegistration).toHaveBeenCalledWith(
      expect.objectContaining({ challenge: "recover-challenge" }),
    );
  });

  it("handles passkey login cancellation and succeeds on retry", async () => {
    const user = userEvent.setup();
    const { clients, auth, webauthn } = createMockClients();

    let authed = false;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: authed,
      }),
    );

    const cancelError = new Error("User cancelled");
    cancelError.name = "NotAllowedError";
    webauthn.startAuthentication.mockRejectedValueOnce(cancelError);
    auth.finishLogin.mockImplementation(async () => {
      authed = true;
      return {
        $typeName: "wicket.v1.FinishLoginResponse",
        displayName: "Alice",
      };
    });

    renderApp(clients, "/");

    const signInBtn = await screen.findByRole("button", {
      name: /sign in with passkey/i,
    });
    await user.click(signInBtn);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /passkey prompt was cancelled or timed out/i,
    );

    await user.click(signInBtn);

    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();
    expect(auth.finishLogin).toHaveBeenCalledWith(
      expect.objectContaining({ challengeId: "chal-login-1" }),
    );
  });

  it("redirects automatically to login when a client RPC returns Unauthenticated", async () => {
    const { clients, auth, client } = createMockClients();

    let authed = true;
    auth.getAuthStatus.mockImplementation(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: authed,
      }),
    );
    client.getProfile.mockImplementation(async () => {
      authed = false;
      throw new ConnectError("session expired", Code.Unauthenticated);
    });
    client.listPasskeys.mockRejectedValue(
      new ConnectError("session expired", Code.Unauthenticated),
    );

    renderApp(clients, "/settings");

    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Sign in to Wicket" }),
      ).toBeInTheDocument();
    });
  });

  it("shows inline validation errors and focuses the first invalid field on setup submit", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();

    auth.getAuthStatus.mockResolvedValue(
      create(GetAuthStatusResponseSchema, {
        needsSetup: true,
        recoveryAvailable: false,
        authenticated: false,
      }),
    );

    renderApp(clients, "/");

    expect(
      await screen.findByRole("heading", { name: "Set up Wicket" }),
    ).toBeInTheDocument();

    const tokenInput = screen.getByLabelText(/bootstrap token/i);
    const displayNameInput = screen.getByLabelText(/display name/i);
    const submitBtn = screen.getByRole("button", {
      name: /create passkey & finish setup/i,
    });

    await user.click(submitBtn);

    expect(tokenInput).toHaveAttribute("aria-invalid", "true");
    expect(tokenInput).toHaveAccessibleDescription(
      "Enter your bootstrap setup token.",
    );
    expect(displayNameInput).toHaveAttribute("aria-invalid", "true");
    expect(displayNameInput).toHaveAccessibleDescription(
      "Enter a display name.",
    );
    expect(tokenInput).toHaveFocus();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(auth.beginSetup).not.toHaveBeenCalled();

    await user.type(tokenInput, "boot-token-123");
    expect(tokenInput).not.toHaveAttribute("aria-invalid", "true");

    await user.click(submitBtn);
    expect(displayNameInput).toHaveFocus();
    expect(displayNameInput).toHaveAttribute("aria-invalid", "true");
    expect(auth.beginSetup).not.toHaveBeenCalled();
  });

  it("keeps form-level alert for server errors during setup", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();

    auth.getAuthStatus.mockResolvedValue(
      create(GetAuthStatusResponseSchema, {
        needsSetup: true,
        recoveryAvailable: false,
        authenticated: false,
      }),
    );
    auth.beginSetup.mockRejectedValue(
      new ConnectError("invalid bootstrap token", Code.PermissionDenied),
    );

    renderApp(clients, "/");

    expect(
      await screen.findByRole("heading", { name: "Set up Wicket" }),
    ).toBeInTheDocument();

    await user.type(screen.getByLabelText(/bootstrap token/i), "bad-token");
    await user.type(screen.getByLabelText(/display name/i), "Alice");
    await user.click(
      screen.getByRole("button", { name: /create passkey & finish setup/i }),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /invalid bootstrap token/i,
    );
  });

  it("clears a previous server error alert when client-side validation blocks resubmission", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();

    auth.getAuthStatus.mockResolvedValue(
      create(GetAuthStatusResponseSchema, {
        needsSetup: true,
        recoveryAvailable: false,
        authenticated: false,
      }),
    );
    auth.beginSetup.mockRejectedValue(
      new ConnectError("invalid bootstrap token", Code.PermissionDenied),
    );

    renderApp(clients, "/");

    expect(
      await screen.findByRole("heading", { name: "Set up Wicket" }),
    ).toBeInTheDocument();

    const tokenInput = screen.getByLabelText(/bootstrap token/i);
    const displayNameInput = screen.getByLabelText(/display name/i);
    const submitBtn = screen.getByRole("button", {
      name: /create passkey & finish setup/i,
    });

    await user.type(tokenInput, "bad-token");
    await user.type(displayNameInput, "Alice");
    await user.click(submitBtn);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /invalid bootstrap token/i,
    );

    await user.clear(tokenInput);
    await user.click(submitBtn);

    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(tokenInput).toHaveAttribute("aria-invalid", "true");
    expect(tokenInput).toHaveAccessibleDescription(
      "Enter your bootstrap setup token.",
    );
    expect(tokenInput).toHaveFocus();
    expect(auth.beginSetup).toHaveBeenCalledTimes(1);
  });

  it("uses Unicode ellipsis in passkey loading states", async () => {
    const user = userEvent.setup();
    const { clients, auth } = createMockClients();

    auth.getAuthStatus.mockResolvedValue(
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: false,
      }),
    );
    auth.beginLogin.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/");

    const signInBtn = await screen.findByRole("button", {
      name: /sign in with passkey/i,
    });
    await user.click(signInBtn);

    expect(
      await screen.findByRole("button", { name: "Waiting for passkey…" }),
    ).toBeDisabled();
  });
});
