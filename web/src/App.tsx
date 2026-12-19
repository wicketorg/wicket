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
import {
  type GetAuthStatusResponse,
  GetAuthStatusResponseSchema,
} from "./gen/wicket/v1/auth_pb";
import {
  ApiProvider,
  createAppQueryClient,
  createWicketClients,
  queryKeys,
  useWicketClients,
  type WicketClients,
} from "./lib/api";
import { formatConnectError } from "./lib/errors";
import { type EventStreamOptions, useEventStream } from "./lib/events";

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
        <div className="flex min-h-dvh items-center justify-center bg-slate-50 px-4 dark:bg-slate-950">
          <main className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-6 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
            <div role="alert">
              <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Unable to load page
              </h1>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                Wicket may have been updated since this tab was opened. Reload
                to get the latest version.
              </p>
            </div>
            <button
              type="button"
              onClick={handleReload}
              className="mt-4 rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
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
      className="flex min-h-dvh items-center justify-center bg-slate-50 px-4 text-sm text-slate-600 dark:bg-slate-950 dark:text-slate-400"
    >
      Loading Wicket…
    </div>
  );
}

type AppEventStreamOptions = Pick<
  EventStreamOptions,
  "initialRetryDelayMs" | "maxRetryDelayMs" | "wait"
>;

function handleUnauthenticated(qc: QueryClient): void {
  const prev = qc.getQueryData<GetAuthStatusResponse>(queryKeys.authStatus);
  if (prev?.authenticated) {
    qc.setQueryData(
      queryKeys.authStatus,
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: prev.recoveryAvailable,
        authenticated: false,
      }),
    );
    qc.removeQueries({
      predicate: (query) => query.queryKey[0] !== queryKeys.authStatus[0],
    });
    void qc.invalidateQueries({ queryKey: queryKeys.authStatus });
  }
}

function AuthenticatedApp({
  eventStreamOptions,
}: {
  eventStreamOptions?: AppEventStreamOptions;
}) {
  const queryClient = useQueryClient();
  const onUnauthenticated = useCallback(() => {
    handleUnauthenticated(queryClient);
  }, [queryClient]);

  useEventStream({
    enabled: true,
    onUnauthenticated,
    ...eventStreamOptions,
  });

  return (
    <AppShell>
      <Routes>
        <Route path="/chats" element={<ChatsPage />} />
        <Route path="/chat/:conversationId" element={<ChatPage />} />
        <Route path="/contacts" element={<ContactsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/chats" replace />} />
      </Routes>
    </AppShell>
  );
}

function AuthGate({
  eventStreamOptions,
}: {
  eventStreamOptions?: AppEventStreamOptions;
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
      <div className="flex min-h-dvh items-center justify-center bg-slate-50 px-4 dark:bg-slate-950">
        <main className="w-full max-w-sm rounded-2xl border border-slate-200 bg-white p-6 text-center shadow-sm dark:border-slate-800 dark:bg-slate-900">
          <h1 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Could not reach Wicket
          </h1>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            {formatConnectError(
              authStatusQuery.error,
              "Unable to check server status.",
            )}
          </p>
          <button
            type="button"
            onClick={() => void authStatusQuery.refetch()}
            className="mt-4 rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-teal-600 focus-visible:ring-offset-2 dark:focus-visible:ring-teal-400 dark:focus-visible:ring-offset-slate-900"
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

  return <AuthenticatedApp eventStreamOptions={eventStreamOptions} />;
}

export interface WicketAppProps {
  clients?: WicketClients;
  queryClient?: QueryClient;
  eventStreamOptions?: AppEventStreamOptions;
}

export function WicketApp({
  clients: providedClients,
  queryClient: providedQueryClient,
  eventStreamOptions,
}: WicketAppProps) {
  const [clients] = useState<WicketClients>(
    () => providedClients ?? createWicketClients(),
  );
  const [queryClient] = useState<QueryClient>(() => {
    if (providedQueryClient) {
      return providedQueryClient;
    }
    const qc: QueryClient = createAppQueryClient(() => {
      handleUnauthenticated(qc);
    });
    return qc;
  });

  return (
    <ApiProvider clients={clients}>
      <QueryClientProvider client={queryClient}>
        <RouteErrorBoundary>
          <Suspense fallback={<LoadingScreen />}>
            <AuthGate eventStreamOptions={eventStreamOptions} />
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
