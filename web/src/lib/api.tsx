import {
  type Client,
  Code,
  ConnectError,
  createClient,
} from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { MutationCache, QueryCache, QueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, use } from "react";
import { AuthService } from "../gen/wicket/v1/auth_pb";
import { ClientService } from "../gen/wicket/v1/client_pb";
import { isUnauthenticatedError } from "./errors";
import { defaultWebAuthnRunner, type WebAuthnRunner } from "./webauthn";

export type AuthClient = Client<typeof AuthService>;
export type ClientApiClient = Client<typeof ClientService>;

export interface WicketClients {
  auth: AuthClient;
  client: ClientApiClient;
  webauthn: WebAuthnRunner;
}

export const queryKeys = {
  authStatus: ["authStatus"] as const,
  profile: ["profile"] as const,
  passkeys: ["passkeys"] as const,
  invites: ["invites"] as const,
  contacts: ["contacts"] as const,
  conversations: ["conversations"] as const,
  groupMembersRoot: ["groupMembers"] as const,
  groupMembers: (conversationId: string) =>
    ["groupMembers", conversationId] as const,
  groupInvites: ["groupInvites"] as const,
  dmRequests: ["dmRequests"] as const,
  messagesRoot: ["messages"] as const,
  messages: (conversationId: string) => ["messages", conversationId] as const,
  messageDeliveries: (messageId: string) =>
    ["messageDeliveries", messageId] as const,
};

export function createWicketClients(baseUrl = "/"): WicketClients {
  const transport = createConnectTransport({ baseUrl });
  return {
    auth: createClient(AuthService, transport),
    client: createClient(ClientService, transport),
    webauthn: defaultWebAuthnRunner,
  };
}

const NON_RETRYABLE_CODES = new Set<Code>([
  Code.Unauthenticated,
  Code.PermissionDenied,
  Code.InvalidArgument,
  Code.FailedPrecondition,
  Code.NotFound,
  Code.AlreadyExists,
]);

export function createAppQueryClient(
  onUnauthenticated: () => void,
): QueryClient {
  return new QueryClient({
    queryCache: new QueryCache({
      onError: (error) => {
        if (isUnauthenticatedError(error)) {
          onUnauthenticated();
        }
      },
    }),
    mutationCache: new MutationCache({
      onError: (error, _variables, _onMutateResult, mutation) => {
        if (isUnauthenticatedError(error) && !mutation.meta?.skipAuthRedirect) {
          onUnauthenticated();
        }
      },
    }),
    defaultOptions: {
      queries: {
        retry: (failureCount, error) => {
          if (
            error instanceof ConnectError &&
            NON_RETRYABLE_CODES.has(error.code)
          ) {
            return false;
          }
          return failureCount < 1;
        },
        refetchOnWindowFocus: false,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

const ApiContext = createContext<WicketClients | null>(null);

export function ApiProvider({
  clients,
  children,
}: {
  clients: WicketClients;
  children: ReactNode;
}) {
  return <ApiContext value={clients}>{children}</ApiContext>;
}

export function useWicketClients(): WicketClients {
  const ctx = use(ApiContext);
  if (!ctx) {
    throw new Error("useWicketClients must be used inside ApiProvider");
  }
  return ctx;
}
