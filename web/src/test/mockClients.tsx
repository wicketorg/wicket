import { create } from "@bufbuild/protobuf";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/browser";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { vi } from "vitest";
import { WicketApp } from "../App";
import {
  BeginLoginResponseSchema,
  BeginSetupResponseSchema,
  FinishLoginResponseSchema,
  FinishSetupResponseSchema,
  GetAuthStatusResponseSchema,
  LogoutResponseSchema,
} from "../gen/wicket/v1/auth_pb";
import {
  BeginAddPasskeyResponseSchema,
  CancelDMRequestResponseSchema,
  CreateGroupResponseSchema,
  CreateInviteResponseSchema,
  DeletePasskeyResponseSchema,
  DemoteGroupAdminResponseSchema,
  FinishAddPasskeyResponseSchema,
  GetMessageDeliveriesResponseSchema,
  GetProfileResponseSchema,
  InviteToGroupResponseSchema,
  LeaveGroupResponseSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListDMRequestsResponseSchema,
  ListGroupInvitesResponseSchema,
  ListGroupMembersResponseSchema,
  ListInvitesResponseSchema,
  ListMessagesResponseSchema,
  ListPasskeysResponseSchema,
  PromoteGroupMemberResponseSchema,
  RedeemInviteResponseSchema,
  RemoveContactResponseSchema,
  RemoveGroupMemberResponseSchema,
  RenameGroupResponseSchema,
  RespondDMRequestResponseSchema,
  RespondGroupInviteResponseSchema,
  RetryMessageResponseSchema,
  RevokeGroupInviteResponseSchema,
  RevokeInviteResponseSchema,
  SendDMRequestResponseSchema,
  SendMessageResponseSchema,
  SetPeerBlockedResponseSchema,
  SignOutEverywhereResponseSchema,
  StepDownGroupAdminResponseSchema,
  StreamReadySchema,
  type SubscribeEventsResponse,
  SubscribeEventsResponseSchema,
  UpdateDisplayNameResponseSchema,
} from "../gen/wicket/v1/client_pb";
import type { AuthClient, ClientApiClient, WicketClients } from "../lib/api";
import type { EventStreamOptions } from "../lib/events";

const encoder = new TextEncoder();

export function encodeJSON(value: unknown): Uint8Array {
  return encoder.encode(JSON.stringify(value));
}

export const sampleRegistrationCredential = {
  id: "cred-1",
  rawId: "cred-1",
  type: "public-key",
  response: {
    clientDataJSON: "e30",
    attestationObject: "o2NmbXRkbm9uZQ",
  },
  clientExtensionResults: {},
} as unknown as RegistrationResponseJSON;

export const sampleAuthenticationCredential = {
  id: "cred-1",
  rawId: "cred-1",
  type: "public-key",
  response: {
    clientDataJSON: "e30",
    authenticatorData: "AAAA",
    signature: "AAAA",
  },
  clientExtensionResults: {},
} as unknown as AuthenticationResponseJSON;

export function createMockClients() {
  const auth = {
    getAuthStatus: vi.fn(async () =>
      create(GetAuthStatusResponseSchema, {
        needsSetup: false,
        recoveryAvailable: false,
        authenticated: true,
      }),
    ),
    beginSetup: vi.fn(async (_req: { token?: string; displayName?: string }) =>
      create(BeginSetupResponseSchema, {
        challengeId: "chal-setup-1",
        creationOptionsJson: encodeJSON({
          publicKey: {
            challenge: "setup-challenge",
            rp: { name: "Wicket", id: "localhost" },
            user: { id: "owner", name: "owner", displayName: "Alice" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
        isRecovery: false,
      }),
    ),
    finishSetup: vi.fn(
      async (_req: {
        challengeId?: string;
        passkeyName?: string;
        credentialJson?: Uint8Array;
      }) => create(FinishSetupResponseSchema, { displayName: "Alice" }),
    ),
    beginLogin: vi.fn(async () =>
      create(BeginLoginResponseSchema, {
        challengeId: "chal-login-1",
        requestOptionsJson: encodeJSON({
          publicKey: {
            challenge: "login-challenge",
            rpId: "localhost",
          },
        }),
      }),
    ),
    finishLogin: vi.fn(
      async (_req: { challengeId?: string; credentialJson?: Uint8Array }) =>
        create(FinishLoginResponseSchema, { displayName: "Alice" }),
    ),
    logout: vi.fn(async () => create(LogoutResponseSchema, {})),
  };

  const client = {
    getProfile: vi.fn(async () =>
      create(GetProfileResponseSchema, {
        displayName: "Alice",
        publicUrl: "https://alice.example.com",
        keyId: "key-fp-123",
      }),
    ),
    updateDisplayName: vi.fn(async (req: { displayName?: string }) =>
      create(UpdateDisplayNameResponseSchema, {
        displayName: req.displayName ?? "Alice",
      }),
    ),
    listPasskeys: vi.fn(async () =>
      create(ListPasskeysResponseSchema, { passkeys: [] }),
    ),
    beginAddPasskey: vi.fn(async () =>
      create(BeginAddPasskeyResponseSchema, {
        challengeId: "chal-add-1",
        creationOptionsJson: encodeJSON({
          publicKey: {
            challenge: "add-challenge",
            rp: { name: "Wicket", id: "localhost" },
            user: { id: "owner", name: "owner", displayName: "Alice" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
      }),
    ),
    finishAddPasskey: vi.fn(
      async (_req: {
        challengeId?: string;
        name?: string;
        credentialJson?: Uint8Array;
      }) => create(FinishAddPasskeyResponseSchema, {}),
    ),
    deletePasskey: vi.fn(async (_req: { id?: string }) =>
      create(DeletePasskeyResponseSchema, {}),
    ),
    signOutEverywhere: vi.fn(async () =>
      create(SignOutEverywhereResponseSchema, {}),
    ),
    createInvite: vi.fn(async (_req: { label?: string }) =>
      create(CreateInviteResponseSchema, {}),
    ),
    listInvites: vi.fn(async () =>
      create(ListInvitesResponseSchema, { invites: [] }),
    ),
    revokeInvite: vi.fn(async (_req: { id?: string }) =>
      create(RevokeInviteResponseSchema, {}),
    ),
    redeemInvite: vi.fn(async (_req: { invite?: string }) =>
      create(RedeemInviteResponseSchema, {}),
    ),
    listContacts: vi.fn(async () =>
      create(ListContactsResponseSchema, { contacts: [] }),
    ),
    removeContact: vi.fn(async (_req: { id?: string }) =>
      create(RemoveContactResponseSchema, {}),
    ),
    listConversations: vi.fn(async () =>
      create(ListConversationsResponseSchema, { conversations: [] }),
    ),
    listMessages: vi.fn(
      async (_req: {
        conversationId?: string;
        beforeId?: string;
        limit?: number;
      }) =>
        create(ListMessagesResponseSchema, {
          messages: [],
          hasMore: false,
        }),
    ),
    sendMessage: vi.fn(
      async (_req: {
        conversationId?: string;
        contentType?: string;
        body?: string;
      }) => create(SendMessageResponseSchema, {}),
    ),
    retryMessage: vi.fn(async (_req: { messageId?: string }) =>
      create(RetryMessageResponseSchema, {}),
    ),
    createGroup: vi.fn(async (_req: { name?: string; contactIds?: string[] }) =>
      create(CreateGroupResponseSchema, {}),
    ),
    listGroupMembers: vi.fn(async (_req: { conversationId?: string }) =>
      create(ListGroupMembersResponseSchema, { members: [] }),
    ),
    renameGroup: vi.fn(
      async (_req: { conversationId?: string; name?: string }) =>
        create(RenameGroupResponseSchema, {}),
    ),
    inviteToGroup: vi.fn(
      async (_req: { conversationId?: string; contactId?: string }) =>
        create(InviteToGroupResponseSchema, {}),
    ),
    listGroupInvites: vi.fn(async () =>
      create(ListGroupInvitesResponseSchema, { invites: [] }),
    ),
    revokeGroupInvite: vi.fn(async (_req: { inviteId?: string }) =>
      create(RevokeGroupInviteResponseSchema, {}),
    ),
    respondGroupInvite: vi.fn(
      async (_req: { inviteId?: string; accept?: boolean }) =>
        create(RespondGroupInviteResponseSchema, {}),
    ),
    promoteGroupMember: vi.fn(
      async (_req: { conversationId?: string; peerId?: string }) =>
        create(PromoteGroupMemberResponseSchema, {}),
    ),
    demoteGroupAdmin: vi.fn(
      async (_req: { conversationId?: string; peerId?: string }) =>
        create(DemoteGroupAdminResponseSchema, {}),
    ),
    stepDownGroupAdmin: vi.fn(async (_req: { conversationId?: string }) =>
      create(StepDownGroupAdminResponseSchema, {}),
    ),
    removeGroupMember: vi.fn(
      async (_req: { conversationId?: string; peerId?: string }) =>
        create(RemoveGroupMemberResponseSchema, {}),
    ),
    leaveGroup: vi.fn(
      async (_req: { conversationId?: string; successorPeerId?: string }) =>
        create(LeaveGroupResponseSchema, {}),
    ),
    getMessageDeliveries: vi.fn(async (_req: { messageId?: string }) =>
      create(GetMessageDeliveriesResponseSchema, { deliveries: [] }),
    ),
    sendDMRequest: vi.fn(
      async (_req: { peerId?: string; sharedGroupId?: string }) =>
        create(SendDMRequestResponseSchema, {}),
    ),
    listDMRequests: vi.fn(async () =>
      create(ListDMRequestsResponseSchema, { requests: [] }),
    ),
    respondDMRequest: vi.fn(
      async (_req: { requestId?: string; accept?: boolean }) =>
        create(RespondDMRequestResponseSchema, {}),
    ),
    cancelDMRequest: vi.fn(async (_req: { requestId?: string }) =>
      create(CancelDMRequestResponseSchema, {}),
    ),
    setPeerBlocked: vi.fn(
      async (_req: { peerId?: string; blocked?: boolean }) =>
        create(SetPeerBlockedResponseSchema, {}),
    ),
    subscribeEvents: vi.fn(
      (
        req: { afterEventId?: bigint },
        options?: { signal?: AbortSignal },
      ): AsyncIterable<SubscribeEventsResponse> => ({
        async *[Symbol.asyncIterator]() {
          const signal = options?.signal;
          if (!signal || signal.aborted) {
            return;
          }
          yield create(SubscribeEventsResponseSchema, {
            eventId: 0n,
            event: {
              case: "streamReady",
              value: create(StreamReadySchema, {
                cursor: req.afterEventId ?? 0n,
              }),
            },
          });
          await new Promise<void>((resolve) => {
            signal.addEventListener("abort", () => resolve(), { once: true });
          });
        },
      }),
    ),
  };

  const webauthn = {
    startRegistration: vi.fn(async () => sampleRegistrationCredential),
    startAuthentication: vi.fn(async () => sampleAuthenticationCredential),
  };

  const clients: WicketClients = {
    auth: auth as unknown as AuthClient,
    client: client as unknown as ClientApiClient,
    webauthn,
  };

  return { clients, auth, client, webauthn };
}

export function renderApp(
  clients: WicketClients,
  initialRoute = "/",
  eventStreamOptions?: Pick<
    EventStreamOptions,
    "initialRetryDelayMs" | "maxRetryDelayMs" | "wait" | "random"
  >,
) {
  return render(
    <MemoryRouter initialEntries={[initialRoute]}>
      <WicketApp clients={clients} eventStreamOptions={eventStreamOptions} />
    </MemoryRouter>,
  );
}
