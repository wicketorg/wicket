import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { RouteErrorBoundary } from "./App";
import { GetAuthStatusResponseSchema } from "./gen/wicket/v1/auth_pb";
import {
  ContactSchema,
  ConversationSchema,
  GetKeyVaultResponseSchema,
  ListConversationsResponseSchema,
  type SubscribeEventsResponse,
} from "./gen/wicket/v1/client_pb";
import { createMemoryKeyCache } from "./lib/e2ee/storage";
import { createMockClients, renderApp } from "./test/mockClients";

function BrokenRoute(): never {
  throw new Error("Failed to fetch dynamically imported module");
}

describe("RouteErrorBoundary", () => {
  it("renders children when no error is thrown", () => {
    render(
      <RouteErrorBoundary>
        <div>Healthy route</div>
      </RouteErrorBoundary>,
    );

    expect(screen.getByText("Healthy route")).toBeInTheDocument();
  });

  it("catches render and chunk-load errors and reloads on button click", async () => {
    const user = userEvent.setup();
    const onReload = vi.fn();
    const consoleErrorSpy = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});

    try {
      render(
        <RouteErrorBoundary onReload={onReload}>
          <BrokenRoute />
        </RouteErrorBoundary>,
      );

      expect(screen.getByRole("alert")).toHaveTextContent(
        /unable to load page/i,
      );

      const reloadButton = screen.getByRole("button", { name: "Reload app" });
      await user.click(reloadButton);

      expect(onReload).toHaveBeenCalledTimes(1);
    } finally {
      consoleErrorSpy.mockRestore();
    }
  });
});

describe("WicketApp loading status", () => {
  it("renders an accessible loading status with a Unicode ellipsis", () => {
    const { clients, auth } = createMockClients();
    auth.getAuthStatus.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/");

    expect(screen.getByRole("status")).toHaveTextContent("Loading Wicket…");
  });
});

describe("WicketApp handleUnauthenticated", () => {
  function setupControlledStreams() {
    const mock = createMockClients();
    const failStream: Array<(err: unknown) => void> = [];
    let streamCount = 0;

    mock.client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-1",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
              conversationId: "conv-1",
            }),
            updatedAtUnixMs: 1700000000000n,
          }),
        ],
      }),
    );

    mock.client.subscribeEvents.mockImplementation(
      (_req, opts): AsyncIterable<SubscribeEventsResponse> => {
        streamCount += 1;
        let rejectNext: ((err: unknown) => void) | null = null;
        failStream.push((err) => rejectNext?.(err));
        return {
          async *[Symbol.asyncIterator]() {
            await new Promise<void>((_resolve, reject) => {
              rejectNext = reject;
              opts?.signal?.addEventListener(
                "abort",
                () => reject(new Error("aborted")),
                {
                  once: true,
                },
              );
            });
          },
        };
      },
    );

    return {
      ...mock,
      failStream,
      getStreamCount: () => streamCount,
    };
  }

  it("preserves AuthenticatedApp and cached queries on transient network errors", async () => {
    const { clients, auth, failStream, getStreamCount } =
      setupControlledStreams();

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: async () => undefined,
    });

    expect(await screen.findByText("Bob")).toBeInTheDocument();
    await waitFor(() => {
      expect(getStreamCount()).toBe(1);
    });

    auth.getAuthStatus.mockRejectedValueOnce(
      new ConnectError("network down", Code.Unavailable),
    );

    act(() => {
      failStream[0]?.(new ConnectError("stream reset", Code.Unauthenticated));
    });

    await waitFor(() => {
      expect(getStreamCount()).toBe(2);
    });
    expect(screen.getByText("Bob")).toBeInTheDocument();
    expect(
      screen.queryByText(/could not reach wicket/i),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Sign in to Wicket" }),
    ).not.toBeInTheDocument();

    // Generic network TypeError should also preserve AuthenticatedApp
    auth.getAuthStatus.mockRejectedValueOnce(new TypeError("Failed to fetch"));

    act(() => {
      failStream[1]?.(new ConnectError("stream reset", Code.Unauthenticated));
    });

    await waitFor(() => {
      expect(getStreamCount()).toBe(3);
    });
    expect(screen.getByText("Bob")).toBeInTheDocument();
    expect(
      screen.queryByText(/could not reach wicket/i),
    ).not.toBeInTheDocument();
  });

  it("logs out and clears cached queries when getAuthStatus returns Code.Unauthenticated", async () => {
    const { clients, auth, failStream, getStreamCount } =
      setupControlledStreams();

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: async () => undefined,
    });

    expect(await screen.findByText("Bob")).toBeInTheDocument();
    await waitFor(() => {
      expect(getStreamCount()).toBe(1);
    });

    auth.getAuthStatus.mockRejectedValueOnce(
      new ConnectError("session revoked", Code.Unauthenticated),
    );

    act(() => {
      failStream[0]?.(new ConnectError("stream revoked", Code.Unauthenticated));
    });

    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Bob")).not.toBeInTheDocument();
    expect(getStreamCount()).toBe(1);
  });

  it("logs out and clears cached queries when getAuthStatus returns authenticated: false", async () => {
    const { clients, auth, failStream, getStreamCount } =
      setupControlledStreams();

    renderApp(clients, "/chats", {
      initialRetryDelayMs: 0,
      wait: async () => undefined,
    });

    expect(await screen.findByText("Bob")).toBeInTheDocument();
    await waitFor(() => {
      expect(getStreamCount()).toBe(1);
    });

    auth.getAuthStatus.mockResolvedValueOnce(
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: false,
      }),
    );

    act(() => {
      failStream[0]?.(new ConnectError("stream revoked", Code.Unauthenticated));
    });

    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("Bob")).not.toBeInTheDocument();
    expect(getStreamCount()).toBe(1);
  });

  it("shows a Sign out button on the E2EE setup error screen and signs out", async () => {
    const user = userEvent.setup();
    const { clients, client, auth } = createMockClients();
    client.getKeyVault.mockResolvedValue(
      create(GetKeyVaultResponseSchema, { exists: false }),
    );
    client.putKeyVault.mockRejectedValue(
      new ConnectError("vault write failed", Code.Internal),
    );
    auth.getAuthStatus
      .mockResolvedValueOnce(
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: true,
        }),
      )
      .mockResolvedValue(
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: false,
        }),
      );

    renderApp(clients, "/chats", undefined, {
      keyCache: createMemoryKeyCache(),
    });

    expect(await screen.findByText(/vault write failed/i)).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Try again" }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => {
      expect(auth.logout).toHaveBeenCalledTimes(1);
    });
    expect(
      await screen.findByRole("heading", { name: "Sign in to Wicket" }),
    ).toBeInTheDocument();
  });

  it("shows Connecting instead of Disconnected while vaultState is checking on cold load", async () => {
    const { clients, client } = createMockClients();
    client.getKeyVault.mockImplementation(() => new Promise(() => {}));

    renderApp(clients, "/chats", undefined, {
      keyCache: createMemoryKeyCache(),
    });

    expect(await screen.findByText("alice.example.com")).toBeInTheDocument();
    expect(screen.getByText(/connecting to/i)).toHaveTextContent(
      "Connecting to alice.example.com…",
    );
    expect(screen.queryByText("Disconnected")).not.toBeInTheDocument();
    expect(client.subscribeEvents).not.toHaveBeenCalled();
  });

  it("gates useEventStream while vaultState is needs_setup and connects once Recovery Kit is confirmed", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    client.getKeyVault.mockResolvedValueOnce(
      create(GetKeyVaultResponseSchema, { exists: false }),
    );

    renderApp(clients, "/chats", undefined, {
      keyCache: createMemoryKeyCache(),
    });

    expect(
      await screen.findByRole("heading", { name: "Save your Recovery Kit" }),
    ).toBeInTheDocument();
    expect(client.subscribeEvents).not.toHaveBeenCalled();

    await user.click(
      screen.getByRole("checkbox", { name: "I have saved my Recovery Kit" }),
    );
    await user.click(
      screen.getByRole("button", { name: "Continue to Wicket" }),
    );

    await waitFor(() => {
      expect(client.subscribeEvents).toHaveBeenCalledTimes(1);
    });
  });
});
