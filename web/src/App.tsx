import { create } from "@bufbuild/protobuf";
import {
  type QueryClient,
  QueryClientProvider,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useCallback, useState } from "react";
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
import { ChatPage } from "./pages/ChatPage";
import { ChatsPage } from "./pages/ChatsPage";
import { ContactsPage } from "./pages/ContactsPage";
import { LoginPage } from "./pages/LoginPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SetupPage } from "./pages/SetupPage";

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
    return (
      <div className="flex min-h-dvh items-center justify-center bg-slate-50 px-4 text-sm text-slate-600 dark:bg-slate-950 dark:text-slate-400">
        Loading Wicket...
      </div>
    );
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
            className="mt-4 rounded-lg bg-teal-700 px-4 py-2 text-sm font-semibold text-white hover:bg-teal-800"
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
        <AuthGate eventStreamOptions={eventStreamOptions} />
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
