import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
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
  AckSenderKeyDistributionResponseSchema,
  BeginAddPasskeyResponseSchema,
  CancelDMRequestResponseSchema,
  CancelPairingSessionResponseSchema,
  ClaimPairingSessionResponseSchema,
  CreateGroupResponseSchema,
  CreateInviteResponseSchema,
  CreatePairingSessionResponseSchema,
  DeletePasskeyResponseSchema,
  DemoteGroupAdminResponseSchema,
  FetchPeerPreKeyBundleResponseSchema,
  FinishAddPasskeyResponseSchema,
  GetKeyVaultResponseSchema,
  GetMessageDeliveriesResponseSchema,
  GetProfileResponseSchema,
  GetRatchetStateResponseSchema,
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
  ListPendingSenderKeyDistributionsResponseSchema,
  PromoteGroupMemberResponseSchema,
  PutKeyVaultResponseSchema,
  PutRatchetStateResponseSchema,
  RedeemInviteResponseSchema,
  RemoveContactResponseSchema,
  RemoveGroupMemberResponseSchema,
  RenameGroupResponseSchema,
  RespondDMRequestResponseSchema,
  RespondGroupInviteResponseSchema,
  RetryMessageResponseSchema,
  RevokeGroupInviteResponseSchema,
  RevokeInviteResponseSchema,
  RotateServerKeyResponseSchema,
  SaveMessageVaultCiphertextResponseSchema,
  SendDMRequestResponseSchema,
  SendMessageResponseSchema,
  SendSenderKeyDistributionResponseSchema,
  SetPeerBlockedResponseSchema,
  SignOutEverywhereResponseSchema,
  StepDownGroupAdminResponseSchema,
  StreamReadySchema,
  SubmitPairingPayloadResponseSchema,
  type SubscribeEventsResponse,
  SubscribeEventsResponseSchema,
  UpdateDisplayNameResponseSchema,
  UpdateEncryptedContactNameResponseSchema,
  UploadPreKeyBundleResponseSchema,
} from "../gen/wicket/v1/client_pb";
import {
  type EncryptedPayload,
  OwnerE2EEBindingSchema,
} from "../gen/wicket/v1/peer_pb";
import type { AuthClient, ClientApiClient, WicketClients } from "../lib/api";
import {
  base64Encode,
  createMemoryKeyCache,
  defaultRng,
  deriveOwnerIdentity,
  E2EEManager,
  encryptContactNickname,
  encryptGroupName,
  encryptRatchetState,
  encryptVaultMessage,
  generateX25519KeyPair,
  mlkem768KeyGen,
  signSignedPreKey,
  utf8Encode,
} from "../lib/e2ee";
import type { E2EEProviderOptions } from "../lib/e2ee/context";
import {
  makeSeededRng,
  makeTestServerKeyPair,
  type TestServerKeyPair,
} from "../lib/e2ee/test-helpers";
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

export function createMockClients(options?: { serverKeySeed?: number }) {
  let serverKeyPromise: Promise<TestServerKeyPair> | null = null;
  const getServerKey = (): Promise<TestServerKeyPair> => {
    if (!serverKeyPromise) {
      serverKeyPromise = makeTestServerKeyPair(
        makeSeededRng(options?.serverKeySeed ?? 9001),
      );
    }
    return serverKeyPromise;
  };
  const ratchetStates = new Map<
    string,
    { version: bigint; nonce: Uint8Array; ciphertext: Uint8Array }
  >();
  let storedVault: ReturnType<
    typeof create<typeof GetKeyVaultResponseSchema>
  > | null = null;
  const getDefaultVault = async () => {
    const id = await deriveOwnerIdentity(TEST_MASTER_KEY);
    return create(GetKeyVaultResponseSchema, {
      exists: true,
      identityBinding: create(OwnerE2EEBindingSchema, {
        identityX25519Pub: id.x25519.publicKey,
        identityMlkem768Pub: id.mlkem768.publicKey,
        identityEd25519Pub: id.ed25519.publicKey,
        signingKeyId: "key-fp-123",
      }),
    });
  };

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
        messageId?: string;
        transitPayload?: EncryptedPayload;
        vaultNonce?: Uint8Array;
        vaultCiphertext?: Uint8Array;
      }) => create(SendMessageResponseSchema, {}),
    ),
    retryMessage: vi.fn(async (_req: { messageId?: string }) =>
      create(RetryMessageResponseSchema, {}),
    ),
    createGroup: vi.fn(
      async (_req: {
        groupId?: string;
        contactIds?: string[];
        encryptedName?: Uint8Array;
        encryptedMetadataKeys?: unknown[];
      }) => create(CreateGroupResponseSchema, {}),
    ),
    listGroupMembers: vi.fn(async (_req: { conversationId?: string }) =>
      create(ListGroupMembersResponseSchema, { members: [] }),
    ),
    renameGroup: vi.fn(
      async (_req: { conversationId?: string; encryptedName?: Uint8Array }) =>
        create(RenameGroupResponseSchema, {}),
    ),
    inviteToGroup: vi.fn(
      async (_req: {
        conversationId?: string;
        contactId?: string;
        inviteId?: string;
        encryptedMetadataKey?: EncryptedPayload;
      }) => create(InviteToGroupResponseSchema, {}),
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
    rotateServerKey: vi.fn(async () =>
      create(RotateServerKeyResponseSchema, {
        keyId: "key-rotated-2",
        rotatedAtUnixMs: 1700000500000n,
        notifiedPeerCount: 2,
      }),
    ),
    putKeyVault: vi.fn(
      async (req: {
        identityX25519Pub?: Uint8Array;
        identityMlkem768Pub?: Uint8Array;
        identityEd25519Pub?: Uint8Array;
        prfWrappedMasterKey?: Uint8Array;
        prfSalt?: Uint8Array;
        prfCredentialId?: Uint8Array;
      }) => {
        const sk = await getServerKey();
        const { binding } = await sk.signBinding({
          x25519: req.identityX25519Pub ?? new Uint8Array(0),
          mlkem768: req.identityMlkem768Pub ?? new Uint8Array(0),
          ed25519: req.identityEd25519Pub ?? new Uint8Array(0),
        });
        storedVault = create(GetKeyVaultResponseSchema, {
          exists: true,
          identityBinding: binding,
          prfWrappedMasterKey: req.prfWrappedMasterKey ?? new Uint8Array(0),
          prfSalt: req.prfSalt ?? new Uint8Array(0),
          prfCredentialId: req.prfCredentialId ?? new Uint8Array(0),
          updatedAtUnixMs: 1700000000000n,
        });
        return create(PutKeyVaultResponseSchema, {
          identityBinding: binding,
          updatedAtUnixMs: 1700000000000n,
        });
      },
    ),
    getKeyVault: vi.fn(async () => storedVault ?? (await getDefaultVault())),
    uploadPreKeyBundle: vi.fn(
      async (req: {
        signedPrekeyX25519Pub?: Uint8Array;
        signedPrekeyMlkem768Pub?: Uint8Array;
        signedPrekeySig?: Uint8Array;
        onetimePrekeys?: Array<{
          prekeyId?: number;
          x25519Pub?: Uint8Array;
          mlkem768Pub?: Uint8Array;
          opkSig?: Uint8Array;
        }>;
      }) =>
        create(UploadPreKeyBundleResponseSchema, {
          availableOnetimePrekeys: req.onetimePrekeys?.length ?? 0,
        }),
    ),
    fetchPeerPreKeyBundle: vi.fn(async (_req?: { peerId?: string }) =>
      create(FetchPeerPreKeyBundleResponseSchema, {}),
    ),
    getRatchetState: vi.fn(async (req: { sessionId: string }) => {
      const entry = ratchetStates.get(req.sessionId);
      if (!entry) {
        return create(GetRatchetStateResponseSchema, { exists: false });
      }
      return create(GetRatchetStateResponseSchema, {
        exists: true,
        version: entry.version,
        nonce: entry.nonce,
        ciphertext: entry.ciphertext,
        updatedAtUnixMs: 1700000000000n,
      });
    }),
    putRatchetState: vi.fn(
      async (req: {
        sessionId: string;
        expectedVersion: bigint;
        nonce: Uint8Array;
        ciphertext: Uint8Array;
      }) => {
        const entry = ratchetStates.get(req.sessionId);
        if (!entry && req.expectedVersion > 0n) {
          throw new ConnectError("ratchet state not found", Code.NotFound);
        }
        const currentVersion = entry?.version ?? 0n;
        if (currentVersion !== req.expectedVersion) {
          throw new ConnectError(
            "ratchet state version conflict",
            Code.FailedPrecondition,
          );
        }
        const nextVersion = currentVersion + 1n;
        ratchetStates.set(req.sessionId, {
          version: nextVersion,
          nonce: req.nonce.slice(),
          ciphertext: req.ciphertext.slice(),
        });
        return create(PutRatchetStateResponseSchema, { version: nextVersion });
      },
    ),
    saveMessageVaultCiphertext: vi.fn(async () =>
      create(SaveMessageVaultCiphertextResponseSchema, {}),
    ),
    sendSenderKeyDistribution: vi.fn(
      async (req: {
        groupId?: string;
        peerId?: string;
        distributionId?: string;
        payload?: EncryptedPayload;
      }) =>
        create(SendSenderKeyDistributionResponseSchema, {
          distributionId: req.distributionId ?? "dist-1",
          sentAtUnixMs: 1700000000000n,
        }),
    ),
    listPendingSenderKeyDistributions: vi.fn(
      async (_req?: {
        afterCreatedAtUnixMs?: bigint;
        afterDistributionId?: string;
      }) =>
        create(ListPendingSenderKeyDistributionsResponseSchema, {
          distributions: [],
        }),
    ),
    ackSenderKeyDistribution: vi.fn(async (_req: { distributionId?: string }) =>
      create(AckSenderKeyDistributionResponseSchema, {}),
    ),
    updateEncryptedContactName: vi.fn(
      async (_req: { contactId?: string; encryptedNickname?: Uint8Array }) =>
        create(UpdateEncryptedContactNameResponseSchema, {}),
    ),
    createPairingSession: vi.fn(async () =>
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pairing-session-mock-1",
        expiresAtUnixMs: BigInt(Date.now() + 2 * 60 * 1000),
      }),
    ),
    submitPairingPayload: vi.fn(
      async (_req: { sessionId?: string; sealedMkPayload?: Uint8Array }) =>
        create(SubmitPairingPayloadResponseSchema, {}),
    ),
    claimPairingSession: vi.fn(async (_req: { sessionId?: string }) =>
      create(ClaimPairingSessionResponseSchema, {
        sealedMkPayload: new Uint8Array(0),
      }),
    ),
    cancelPairingSession: vi.fn(async (_req: { sessionId?: string }) =>
      create(CancelPairingSessionResponseSchema, {}),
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

  return { clients, auth, client, webauthn, ratchetStates, getServerKey };
}

export const TEST_MASTER_KEY = new Uint8Array(32).fill(0x42);
export const TEST_GROUP_META_KEY = new Uint8Array(32).fill(0x24);

export async function createUnlockedTestE2EE(
  client: ClientApiClient,
  masterKey: Uint8Array = TEST_MASTER_KEY,
) {
  const manager = new E2EEManager({
    client,
    keyCache: createMemoryKeyCache(masterKey),
    localSigningKeyId: "key-fp-123",
  });
  const identity = await deriveOwnerIdentity(masterKey);
  await manager.unlockWithMasterKey(
    masterKey,
    create(OwnerE2EEBindingSchema, {
      identityX25519Pub: identity.x25519.publicKey,
      identityMlkem768Pub: identity.mlkem768.publicKey,
      identityEd25519Pub: identity.ed25519.publicKey,
      signingKeyId: "key-fp-123",
    }),
  );
  return {
    masterKey,
    identity,
    manager,
    options: {
      manager,
      initialStatus: "unlocked" as const,
      skipAutoInit: true,
    } satisfies E2EEProviderOptions,
  };
}

export async function encryptTestVaultBody(
  conversationId: string,
  messageId: string,
  body: string,
  masterKey: Uint8Array = TEST_MASTER_KEY,
) {
  const sealed = await encryptVaultMessage(
    masterKey,
    conversationId,
    messageId,
    {
      contentType: "text/plain",
      body: utf8Encode(body),
    },
  );
  return {
    vaultNonce: sealed.nonce,
    vaultCiphertext: sealed.ciphertext,
  };
}

export async function encryptTestGroupName(
  groupId: string,
  name: string,
  metaKey: Uint8Array = TEST_GROUP_META_KEY,
) {
  return encryptGroupName({ version: 1, key: metaKey }, groupId, name);
}

export async function seedTestGroupMetaState(
  ratchetStates: Map<
    string,
    { version: bigint; nonce: Uint8Array; ciphertext: Uint8Array }
  >,
  groupId: string,
  metaKey: Uint8Array = TEST_GROUP_META_KEY,
  masterKey: Uint8Array = TEST_MASTER_KEY,
) {
  const sessionId = `group-meta:${groupId}`;
  const state = JSON.stringify({
    version: 1,
    currentVersion: 1,
    keys: { "1": base64Encode(metaKey) },
  });
  const sealed = await encryptRatchetState(
    masterKey,
    sessionId,
    1n,
    utf8Encode(state),
  );
  ratchetStates.set(sessionId, {
    version: 1n,
    nonce: sealed.nonce,
    ciphertext: sealed.ciphertext,
  });
}

export async function createTestPeerPreKeyBundle(
  _peerSigningKeyId = "peer-key-1",
  peerMasterKey: Uint8Array = new Uint8Array(32).fill(0x55),
  serverKeySeed = 9101,
) {
  const serverKey = await makeTestServerKeyPair(makeSeededRng(serverKeySeed));
  const peerIdentity = await deriveOwnerIdentity(peerMasterKey);
  const { binding } = await serverKey.signBinding({
    x25519: peerIdentity.x25519.publicKey,
    mlkem768: peerIdentity.mlkem768.publicKey,
    ed25519: peerIdentity.ed25519.publicKey,
  });
  const spkX = await generateX25519KeyPair(defaultRng);
  const spkKem = mlkem768KeyGen(defaultRng(64));
  const spkSig = await signSignedPreKey(
    peerIdentity.ed25519.privateKey,
    spkX.publicKey,
    spkKem.publicKey,
  );
  return {
    serverKey,
    peerIdentity,
    spkX,
    spkKem,
    response: create(FetchPeerPreKeyBundleResponseSchema, {
      bundle: {
        identityBinding: binding,
        signedPrekeyX25519Pub: spkX.publicKey,
        signedPrekeyMlkem768Pub: spkKem.publicKey,
        signedPrekeySig: spkSig,
        onetimePrekeyId: 0,
      },
    }),
  };
}

export async function encryptTestContactNickname(
  contactId: string,
  nickname: string,
  masterKey: Uint8Array = TEST_MASTER_KEY,
) {
  return encryptContactNickname(masterKey, contactId, nickname);
}

export function renderApp(
  clients: WicketClients,
  initialRoute = "/",
  eventStreamOptions?: Pick<
    EventStreamOptions,
    "initialRetryDelayMs" | "maxRetryDelayMs" | "wait" | "random"
  >,
  e2eeOptions?: E2EEProviderOptions,
) {
  const effectiveE2EEOptions: E2EEProviderOptions = e2eeOptions ?? {
    keyCache: createMemoryKeyCache(TEST_MASTER_KEY),
  };
  return render(
    <MemoryRouter initialEntries={[initialRoute]}>
      <WicketApp
        clients={clients}
        eventStreamOptions={eventStreamOptions}
        e2eeOptions={effectiveE2EEOptions}
      />
    </MemoryRouter>,
  );
}
