import { create } from "@bufbuild/protobuf";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ClaimPairingSessionResponseSchema,
  CreatePairingSessionResponseSchema,
} from "../gen/wicket/v1/client_pb";
import { ApiProvider, type ClientApiClient } from "../lib/api";
import { E2EEProvider } from "../lib/e2ee/context";
import { E2EEManager } from "../lib/e2ee/manager";
import { createMemoryKeyCache } from "../lib/e2ee/storage";
import { createMockClients, TEST_MASTER_KEY } from "../test/mockClients";
import { UnlockBanner } from "./UnlockBanner";

function renderLockedUnlockBanner(options?: { clock?: () => number }) {
  const mock = createMockClients();
  const manager = new E2EEManager({
    client: mock.client as unknown as ClientApiClient,
    keyCache: createMemoryKeyCache(),
    clock: options?.clock,
  });
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const result = render(
    <QueryClientProvider client={qc}>
      <ApiProvider clients={mock.clients}>
        <E2EEProvider
          options={{
            manager,
            initialStatus: "locked",
            skipAutoInit: true,
          }}
        >
          <UnlockBanner />
        </E2EEProvider>
      </ApiProvider>
    </QueryClientProvider>,
  );
  return { ...result, ...mock, manager };
}

const FIXED_NOW_MS = 1_700_000_000_000;

describe("UnlockBanner", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("cancels an active pairing session on unmount", async () => {
    const { client, manager, unmount } = renderLockedUnlockBanner({
      clock: () => FIXED_NOW_MS,
    });
    const cancelSpy = vi.spyOn(manager, "cancelPairingSession");

    fireEvent.click(screen.getByRole("button", { name: "Pair device" }));
    expect(await screen.findByText("Confirmation code")).toBeInTheDocument();
    expect(manager.getActivePairingSession()).not.toBeNull();

    cancelSpy.mockClear();
    unmount();

    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(manager.getActivePairingSession()).toBeNull();
    expect(client.cancelPairingSession).toHaveBeenCalled();
  });

  it("stops the countdown interval and cancels pairing when the session expires", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    let nowMs = FIXED_NOW_MS;
    const { client, manager } = renderLockedUnlockBanner({
      clock: () => nowMs,
    });
    client.createPairingSession.mockResolvedValueOnce(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pairing-expiry-test",
        expiresAtUnixMs: BigInt(nowMs + 2000),
      }),
    );
    const cancelSpy = vi.spyOn(manager, "cancelPairingSession");

    fireEvent.click(screen.getByRole("button", { name: "Pair device" }));
    expect(await screen.findByText("Confirmation code")).toBeInTheDocument();
    cancelSpy.mockClear();
    client.cancelPairingSession.mockClear();

    await act(async () => {
      nowMs += 2000;
      await vi.advanceTimersByTimeAsync(1000);
    });

    expect(
      screen.getByText("This pairing code has expired."),
    ).toBeInTheDocument();
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(manager.getActivePairingSession()).toBeNull();
    expect(client.cancelPairingSession).toHaveBeenCalledWith({
      sessionId: "pairing-expiry-test",
    });

    // Interval must be cleared after expiry: advancing time does not re-cancel.
    await act(async () => {
      nowMs += 5000;
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(cancelSpy).toHaveBeenCalledTimes(1);
  });

  it("cancels pairing immediately when cancelled while startPairingSession is pending", async () => {
    let resolveCreate!: (
      value: ReturnType<
        typeof create<typeof CreatePairingSessionResponseSchema>
      >,
    ) => void;
    const { client, manager } = renderLockedUnlockBanner({
      clock: () => FIXED_NOW_MS,
    });
    client.createPairingSession.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveCreate = resolve;
        }),
    );
    const cancelSpy = vi.spyOn(manager, "cancelPairingSession");

    fireEvent.click(screen.getByRole("button", { name: "Pair device" }));
    expect(
      await screen.findByText("Starting pairing session…"),
    ).toBeInTheDocument();

    cancelSpy.mockClear();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: "Pair device" })).toBeEnabled();

    await act(async () => {
      resolveCreate(
        create(CreatePairingSessionResponseSchema, {
          sessionId: "pairing-late-resolve",
          expiresAtUnixMs: BigInt(FIXED_NOW_MS + 120_000),
        }),
      );
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(client.cancelPairingSession).toHaveBeenCalledWith({
        sessionId: "pairing-late-resolve",
      });
    });
    expect(manager.getActivePairingSession()).toBeNull();
    expect(screen.queryByText("Confirmation code")).not.toBeInTheDocument();
  });

  it("cancels pairing immediately when unmounted while startPairingSession is pending", async () => {
    let resolveCreate!: (
      value: ReturnType<
        typeof create<typeof CreatePairingSessionResponseSchema>
      >,
    ) => void;
    const { client, manager, unmount } = renderLockedUnlockBanner({
      clock: () => FIXED_NOW_MS,
    });
    client.createPairingSession.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveCreate = resolve;
        }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Pair device" }));
    expect(
      await screen.findByText("Starting pairing session…"),
    ).toBeInTheDocument();

    unmount();

    await act(async () => {
      resolveCreate(
        create(CreatePairingSessionResponseSchema, {
          sessionId: "pairing-unmount-late",
          expiresAtUnixMs: BigInt(FIXED_NOW_MS + 120_000),
        }),
      );
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(client.cancelPairingSession).toHaveBeenCalledWith({
        sessionId: "pairing-unmount-late",
      });
    });
    expect(manager.getActivePairingSession()).toBeNull();
  });

  it("shows a checking status bar while E2EE status is checking", () => {
    const mock = createMockClients();
    const manager = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
    });
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ApiProvider clients={mock.clients}>
          <E2EEProvider
            options={{
              manager,
              initialStatus: "checking",
              skipAutoInit: true,
            }}
          >
            <UnlockBanner />
          </E2EEProvider>
        </ApiProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByRole("status")).toHaveTextContent(
      "Checking encryption keys…",
    );
  });

  it("ignores late Check now completion after cancelling pairing", async () => {
    let resolveClaim!: (
      value: ReturnType<
        typeof create<typeof ClaimPairingSessionResponseSchema>
      >,
    ) => void;
    const { client } = renderLockedUnlockBanner({
      clock: () => FIXED_NOW_MS,
    });
    client.claimPairingSession.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveClaim = resolve;
        }),
    );

    fireEvent.click(screen.getByRole("button", { name: "Pair device" }));
    expect(await screen.findByText("Confirmation code")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Check now" }));
    expect(
      await screen.findByRole("button", { name: "Checking…" }),
    ).toBeDisabled();

    // Cancel while claimPairingSession is in flight.
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.getByRole("button", { name: "Pair device" }),
    ).toBeInTheDocument();

    await act(async () => {
      resolveClaim(
        create(ClaimPairingSessionResponseSchema, {
          sealedMkPayload: new Uint8Array(0),
        }),
      );
      await Promise.resolve();
    });

    expect(screen.queryByText(/waiting for approval/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Pair device" }),
    ).toBeInTheDocument();
  });

  it("resets Recovery Kit input when vault transitions away from locked", async () => {
    const { client, manager } = renderLockedUnlockBanner({
      clock: () => FIXED_NOW_MS,
    });
    const vault = await client.getKeyVault();

    fireEvent.click(screen.getByRole("button", { name: "Use Recovery Kit" }));
    const input = screen.getByLabelText("Recovery Kit key or QR URI");
    fireEvent.change(input, { target: { value: "SECRET-PARTIAL-KEY" } });
    expect(input).toHaveValue("SECRET-PARTIAL-KEY");

    // Unlock and then lock via manager (single source of truth).
    await act(async () => {
      await manager.unlockWithMasterKey(TEST_MASTER_KEY, vault.identityBinding);
    });
    expect(
      screen.queryByText("Messages are locked on this browser"),
    ).not.toBeInTheDocument();

    act(() => {
      manager.lock();
    });

    // Banner is back in choose mode; re-opening Recovery Kit must have empty input.
    fireEvent.click(
      await screen.findByRole("button", { name: "Use Recovery Kit" }),
    );
    expect(screen.getByLabelText("Recovery Kit key or QR URI")).toHaveValue("");
  });
});
