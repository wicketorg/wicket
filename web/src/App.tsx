import { create } from "@bufbuild/protobuf";
import {
  type QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  Component,
  lazy,
  type ReactNode,
  Suspense,
  useCallback,
  useState,
} from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AppShell } from "./components/AppShell";
import { RecoveryKitView } from "./components/RecoveryKitView";
import { UnlockBanner } from "./components/UnlockBanner";
import { WicketMark } from "./components/WicketMark";
import {
  type GetAuthStatusResponse,
  GetAuthStatusResponseSchema,
} from "./gen/wicket/v1/auth_pb";
import {
  ApiProvider,
  type AuthClient,
  createAppQueryClient,
  createWicketClients,
  queryKeys,
  useWicketClients,
  type WicketClients,
} from "./lib/api";
import {
  E2EEProvider,
  type E2EEProviderOptions,
  useE2EE,
} from "./lib/e2ee/context";
import { formatConnectError, isUnauthenticatedError } from "./lib/errors";
import {
  type EventStreamOptions,
  EventStreamStatusContext,
  useEventStream,
} from "./lib/events";

const ChatPage = lazy(() =>
  import("./pages/ChatPage").then((m) => ({ default: m.ChatPage })),
);
const ChatsPage = lazy(() =>
  import("./pages/ChatsPage").then((m) => ({ default: m.ChatsPage })),
);
const ContactsPage = lazy(() =>
  import("./pages/ContactsPage").then((m) => ({ default: m.ContactsPage })),
);
const LoginPage = lazy(() =>
  import("./pages/LoginPage").then((m) => ({ default: m.LoginPage })),
);
const SettingsPage = lazy(() =>
  import("./pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const SetupPage = lazy(() =>
  import("./pages/SetupPage").then((m) => ({ default: m.SetupPage })),
);

export interface RouteErrorBoundaryProps {
  children: ReactNode;
  onReload?: () => void;
}

interface RouteErrorBoundaryState {
  hasError: boolean;
}

export class RouteErrorBoundary extends Component<
  RouteErrorBoundaryProps,
  RouteErrorBoundaryState
> {
  state: RouteErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): RouteErrorBoundaryState {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      const handleReload =
        this.props.onReload ?? (() => window.location.reload());
      return (
        <div className="flex min-h-dvh items-center justify-center bg-wk-side px-4 pt-[calc(2rem+env(safe-area-inset-top))] pb-[calc(2rem+env(safe-area-inset-bottom))]">
          <main className="w-full max-w-sm rounded-2xl border border-wk-line bg-wk-bg p-6 text-center shadow-sm">
            <div className="mb-4 flex justify-center">
              <WicketMark size={32} className="text-wk-text" />
            </div>
            <div role="alert">
              <h1 className="text-lg font-semibold text-wk-text">
                Unable to load page
              </h1>
              <p className="mt-2 text-sm text-wk-muted">
                Wicket may have been updated since this tab was opened. Reload
                to get the latest version.
              </p>
            </div>
            <button
              type="button"
              onClick={handleReload}
              className="mt-5 inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
            >
              Reload app
            </button>
          </main>
        </div>
      );
    }

    return this.props.children;
  }
}

function LoadingScreen() {
  return (
    <div
      role="status"
      className="flex min-h-dvh flex-col items-center justify-center gap-3 bg-wk-bg px-4 text-sm text-wk-muted"
    >
      <WicketMark size={32} className="text-wk-muted/80" />
      <span>Loading Wicket…</span>
    </div>
  );
}

type AppEventStreamOptions = Pick<
  EventStreamOptions,
  "initialRetryDelayMs" | "maxRetryDelayMs" | "wait" | "random"
>;

// Returns true when the session may still be valid (server returned
// authenticated: true, or the check failed with a transient network error).
async function handleUnauthenticated(
  qc: QueryClient,
  auth: AuthClient,
): Promise<boolean> {
  const prev = qc.getQueryData<GetAuthStatusResponse>(queryKeys.authStatus);
  if (!prev?.authenticated) {
    return false;
  }
  try {
    const status = await auth.getAuthStatus({});
    qc.setQueryData(queryKeys.authStatus, status);
    if (status.authenticated) {
      return true;
    }
  } catch (err) {
    if (!isUnauthenticatedError(err)) {
      return true;
    }
    qc.setQueryData(
      queryKeys.authStatus,
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: prev.recoveryAvailable,
        authenticated: false,
      }),
    );
  }
  qc.removeQueries({
    predicate: (query) => query.queryKey[0] !== queryKeys.authStatus[0],
  });
  return false;
}

function AuthenticatedAppInner({
  eventStreamOptions,
}: {
  eventStreamOptions?: AppEventStreamOptions;
}) {
  const queryClient = useQueryClient();
  const { auth, client } = useWicketClients();
  const e2ee = useE2EE();
  const [signingOut, setSigningOut] = useState(false);
  const handleSetupSignOut = useCallback(async () => {
    setSigningOut(true);
    try {
      try {
        await e2ee.signOut();
      } catch {
        // Proceed with server sign-out even if local key cache clear fails.
      }
      try {
        await auth.logout({});
      } catch {
        // Clear local auth state even if the server session is already gone.
      }
      queryClient.setQueryData(
        queryKeys.authStatus,
        create(GetAuthStatusResponseSchema, {
          needsSetup: false,
          recoveryAvailable: false,
          authenticated: false,
        }),
      );
      queryClient.removeQueries({
        predicate: (query) => query.queryKey[0] !== queryKeys.authStatus[0],
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.authStatus });
    } finally {
      setSigningOut(false);
    }
  }, [auth, e2ee, queryClient]);
  const onUnauthenticated = useCallback(
    () => handleUnauthenticated(queryClient, auth),
    [queryClient, auth],
  );
  const onSenderKeyDistribution = useCallback(
    (dist: Parameters<typeof e2ee.handleSenderKeyDistribution>[0]) => {
      void e2ee.handleSenderKeyDistribution(dist);
    },
    [e2ee],
  );
  const onPairingPayloadSubmitted = useCallback(
    (payload: Parameters<typeof e2ee.handlePairingPayloadSubmitted>[0]) => {
      void e2ee.handlePairingPayloadSubmitted(payload);
    },
    [e2ee],
  );
  const onGroupMembershipChange = useCallback(
    (msg: Parameters<typeof e2ee.manager.handleMembershipChangeMessage>[0]) => {
      void e2ee.manager.handleMembershipChangeMessage(msg);
    },
    [e2ee.manager],
  );
  const onPeerKeyRotated = useCallback(
    (actorIsSelf: boolean, actorPeerId: string) => {
      if (actorIsSelf) {
        void client
          .getProfile({})
          .then((profile) =>
            e2ee.manager.handleLocalServerKeyRotated(profile.keyId),
          )
          .catch(() => {});
      } else if (actorPeerId) {
        e2ee.manager.handlePeerServerKeyRotated(actorPeerId);
      }
    },
    [client, e2ee.manager],
  );

  const onReconnect = useCallback(() => {
    void e2ee.manager.retryPendingRotations().catch(() => {});
    void e2ee.manager.flushPendingVaultSaves().catch(() => {});
    if (e2ee.manager.getActivePairingSession()) {
      void e2ee.claimPairingSession().catch(() => {});
    }
  }, [e2ee]);

  const { vaultState } = e2ee;

  const eventStreamStatus = useEventStream({
    enabled: vaultState.phase === "locked" || vaultState.phase === "unlocked",
    onUnauthenticated,
    onSenderKeyDistribution,
    onPairingPayloadSubmitted,
    onGroupMembershipChange,
    onPeerKeyRotated,
    onReconnect,
    ...eventStreamOptions,
  });

  if (vaultState.phase === "needs_setup") {
    let setupContent: ReactNode;
    switch (vaultState.substate) {
      case "awaiting_kit_confirm":
        setupContent = (
          <RecoveryKitView
            recoveryText={vaultState.kit.recoveryText}
            recoveryUri={vaultState.kit.recoveryUri}
            requireConfirmation
            onContinue={e2ee.confirmRecoveryKit}
          />
        );
        break;
      case "error":
        setupContent = (
          <div role="alert" className="space-y-3 text-sm">
            <p className="text-red-700 dark:text-red-400">
              {vaultState.error.message}
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={e2ee.retrySetup}
                disabled={signingOut}
                className="inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text disabled:opacity-60"
              >
                Try again
              </button>
              <button
                type="button"
                onClick={() => void handleSetupSignOut()}
                disabled={signingOut}
                className="inline-flex min-h-11 items-center justify-center rounded-xl border border-wk-line bg-wk-bg px-4 py-2 text-sm font-semibold text-wk-text transition-colors hover:bg-wk-raised disabled:opacity-60"
              >
                {signingOut ? "Signing out…" : "Sign out"}
              </button>
            </div>
          </div>
        );
        break;
      case "generating":
        setupContent = (
          <p role="status" className="text-sm text-wk-muted">
            Generating encryption keys…
          </p>
        );
        break;
    }

    return (
      <div className="flex min-h-dvh items-center justify-center bg-wk-side px-4 pt-[calc(2rem+env(safe-area-inset-top))] pb-[calc(2rem+env(safe-area-inset-bottom))]">
        <main className="w-full max-w-lg rounded-2xl border border-wk-line bg-wk-bg p-6 shadow-sm sm:p-8">
          <div className="mb-4 flex items-center gap-2.5">
            <WicketMark size={28} className="text-wk-text" />
            <span
              translate="no"
              className="font-mono text-xl font-semibold tracking-[-0.04em] text-wk-text"
            >
              wicket
            </span>
          </div>
          {setupContent}
        </main>
      </div>
    );
  }

  const displayedEventStreamStatus =
    eventStreamStatus === "disabled" && vaultState.phase === "checking"
      ? "connecting"
      : eventStreamStatus;

  return (
    <EventStreamStatusContext value={displayedEventStreamStatus}>
      <div className="flex min-h-dvh flex-col">
        <UnlockBanner />
        <div className="flex min-h-0 flex-1 flex-col">
          <AppShell>
            <Routes>
              <Route path="/chats" element={<ChatsPage />} />
              <Route path="/chat/:conversationId" element={<ChatPage />} />
              <Route path="/contacts" element={<ContactsPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/chats" replace />} />
            </Routes>
          </AppShell>
        </div>
      </div>
    </EventStreamStatusContext>
  );
}

function AuthenticatedApp({
  eventStreamOptions,
  e2eeOptions,
}: {
  eventStreamOptions?: AppEventStreamOptions;
  e2eeOptions?: E2EEProviderOptions;
}) {
  return (
    <E2EEProvider options={e2eeOptions}>
      <AuthenticatedAppInner eventStreamOptions={eventStreamOptions} />
    </E2EEProvider>
  );
}

function AuthGate({
  eventStreamOptions,
  e2eeOptions,
}: {
  eventStreamOptions?: AppEventStreamOptions;
  e2eeOptions?: E2EEProviderOptions;
}) {
  const { auth } = useWicketClients();

  const authStatusQuery = useQuery({
    queryKey: queryKeys.authStatus,
    queryFn: () => auth.getAuthStatus({}),
  });

  if (authStatusQuery.isLoading) {
    return <LoadingScreen />;
  }

  if (authStatusQuery.isError || !authStatusQuery.data) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-wk-side px-4 pt-[calc(2rem+env(safe-area-inset-top))] pb-[calc(2rem+env(safe-area-inset-bottom))]">
        <main className="w-full max-w-sm rounded-2xl border border-wk-line bg-wk-bg p-6 text-center shadow-sm">
          <div className="mb-4 flex justify-center">
            <WicketMark size={32} className="text-wk-text" />
          </div>
          <h1 className="text-lg font-semibold text-wk-text">
            Could not reach Wicket
          </h1>
          <p className="mt-2 text-sm text-wk-muted">
            {formatConnectError(
              authStatusQuery.error,
              "Unable to check server status.",
            )}
          </p>
          <button
            type="button"
            onClick={() => void authStatusQuery.refetch()}
            className="mt-5 inline-flex min-h-11 items-center justify-center rounded-xl bg-wk-own px-4 py-2 text-sm font-semibold text-wk-own-text transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-wk-accent focus-visible:ring-offset-2 focus-visible:ring-offset-wk-bg"
          >
            Try again
          </button>
        </main>
      </div>
    );
  }

  const status = authStatusQuery.data;

  if (status.needsSetup) {
    return (
      <Routes>
        <Route path="/setup" element={<SetupPage mode="setup" />} />
        <Route path="*" element={<Navigate to="/setup" replace />} />
      </Routes>
    );
  }

  if (!status.authenticated) {
    return (
      <Routes>
        <Route
          path="/login"
          element={<LoginPage recoveryAvailable={status.recoveryAvailable} />}
        />
        {status.recoveryAvailable ? (
          <Route path="/recover" element={<SetupPage mode="recovery" />} />
        ) : null}
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <AuthenticatedApp
      eventStreamOptions={eventStreamOptions}
      e2eeOptions={e2eeOptions}
    />
  );
}

export interface WicketAppProps {
  clients?: WicketClients;
  queryClient?: QueryClient;
  eventStreamOptions?: AppEventStreamOptions;
  e2eeOptions?: E2EEProviderOptions;
}

export function WicketApp({
  clients: providedClients,
  queryClient: providedQueryClient,
  eventStreamOptions,
  e2eeOptions,
}: WicketAppProps) {
  const [clients] = useState<WicketClients>(
    () => providedClients ?? createWicketClients(),
  );
  const [queryClient] = useState<QueryClient>(() => {
    if (providedQueryClient) {
      return providedQueryClient;
    }
    const qc: QueryClient = createAppQueryClient(() => {
      void handleUnauthenticated(qc, clients.auth);
    });
    return qc;
  });

  return (
    <ApiProvider clients={clients}>
      <QueryClientProvider client={queryClient}>
        <RouteErrorBoundary>
          <Suspense fallback={<LoadingScreen />}>
            <AuthGate
              eventStreamOptions={eventStreamOptions}
              e2eeOptions={e2eeOptions}
            />
          </Suspense>
        </RouteErrorBoundary>
      </QueryClientProvider>
    </ApiProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <WicketApp />
    </BrowserRouter>
  );
}
