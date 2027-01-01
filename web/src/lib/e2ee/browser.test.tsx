import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";
import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode } from "react";
import { MemoryRouter } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { WicketApp } from "../../App";
import {
  ClaimPairingSessionResponseSchema,
  ContactSchema,
  ConversationSchema,
  CreatePairingSessionResponseSchema,
  FetchPeerPreKeyBundleResponseSchema,
  GetKeyVaultResponseSchema,
  GroupInviteSchema,
  ListContactsResponseSchema,
  ListConversationsResponseSchema,
  ListGroupMembersResponseSchema,
  ListMessagesResponseSchema,
  ListPendingSenderKeyDistributionsResponseSchema,
  MessageDirection,
  MessageSchema,
  MessageStatus,
  PairingPayloadSubmittedSchema,
  PendingSenderKeyDistributionSchema,
  PutKeyVaultResponseSchema,
  SendMessageResponseSchema,
  StreamReadySchema,
  type SubscribeEventsResponse,
  SubscribeEventsResponseSchema,
  SystemEventSchema,
} from "../../gen/wicket/v1/client_pb";
import { EncryptedPayloadSchema } from "../../gen/wicket/v1/peer_pb";
import {
  createMockClients,
  encryptTestVaultBody,
  renderApp,
  TEST_MASTER_KEY,
} from "../../test/mockClients";
import { ApiProvider, type ClientApiClient } from "../api";
import { E2EEProvider, useE2EE } from "./context";
import { useDecryptedContactNames } from "./hooks";
import {
  base64UrlEncode,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SK_DIST,
  CONTENT_TYPE_GROUP_META,
  concat,
  decryptRatchetState,
  encodeGroupMetaKeyBody,
  encodeRecoveryKitText,
  encodeRecoveryKitUri,
  encryptGroupName,
  generateGroupMetaKey,
  OWNER_PREKEYS_SESSION_ID,
  PAIRING_TOKEN_TTL_MS,
  PREKEY_BATCH_SIZE,
  PREKEY_REPLENISH_THRESHOLD,
  sha256,
  UNDECRYPTABLE_TEXT,
  utf8Decode,
  utf8Encode,
} from "./index";
import { E2EEManager } from "./manager";
import {
  decodePairingV2Uri,
  derivePairingSas,
  encodePairingV2Uri,
  generatePairingEphemeralKeyPair,
  sealPairingMasterKey,
} from "./pairing";
import { createMemoryKeyCache, type KeyCache } from "./storage";
import { makeSeededRng } from "./test-helpers";
import { encryptVaultMessage } from "./vault";

function ContactNamesProbe({
  contacts,
}: {
  contacts: readonly {
    id: string;
    displayName: string;
    encryptedNickname: Uint8Array;
  }[];
}) {
  const names = useDecryptedContactNames(contacts);
  return (
    <div>
      <span data-testid="bad">{names.get("c-bad") ?? ""}</span>
      <span data-testid="good">{names.get("c-good") ?? ""}</span>
    </div>
  );
}

function createDeterministicRng(seed = 1): (length: number) => Uint8Array {
  let state = seed >>> 0;
  return (length: number) => {
    const out = new Uint8Array(length);
    for (let i = 0; i < length; i++) {
      state = (state * 1664525 + 1013904223) >>> 0;
      out[i] = (state >>> 24) & 0xff;
    }
    return out;
  };
}

function createIdGenerator(prefix: string): () => string {
  let n = 0;
  return () => `${prefix}-${++n}`;
}

function StatusProbe({ label }: { label: string }) {
  const e2ee = useE2EE();
  const hasKit =
    e2ee.vaultState.phase === "needs_setup" &&
    e2ee.vaultState.substate === "awaiting_kit_confirm";
  return (
    <div data-testid={`status-${label}`}>
      {e2ee.status}:{e2ee.vault?.exists ? "exists" : "none"}:
      {hasKit ? "kit" : "nokit"}
    </div>
  );
}

function makePrfCredential(
  id: string,
  prfOutput: Uint8Array,
): AuthenticationResponseJSON {
  return {
    id,
    rawId: id,
    type: "public-key",
    response: {
      clientDataJSON: "e30",
      authenticatorData: "AAAA",
      signature: "AAAA",
    },
    clientExtensionResults: {
      prf: {
        enabled: true,
        results: {
          first: base64UrlEncode(prfOutput),
        },
      },
    },
  } as unknown as AuthenticationResponseJSON;
}

describe("Browser E2EE Recovery Kit, PRF, and QR pairing UI", () => {
  it("runs first-setup Recovery Kit generation with confirmation gate and prekey upload", async () => {
    const user = userEvent.setup();
    const { clients, client, ratchetStates } = createMockClients();
    client.getKeyVault.mockResolvedValue(
      create(GetKeyVaultResponseSchema, { exists: false }),
    );
    const cache = createMemoryKeyCache();

    renderApp(clients, "/chats", undefined, { keyCache: cache });

    expect(
      await screen.findByRole("heading", { name: "Save your Recovery Kit" }),
    ).toBeInTheDocument();

    const kitText = await screen.findByTestId("recovery-kit-text");
    expect(kitText.textContent).toMatch(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){13}$/);
    expect(
      screen.getByRole("img", { name: "Recovery Kit QR code" }),
    ).toBeInTheDocument();

    expect(client.putKeyVault).toHaveBeenCalledTimes(1);
    expect(client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);
    const uploadReq = client.uploadPreKeyBundle.mock.calls[0]?.[0];
    expect(uploadReq?.onetimePrekeys).toHaveLength(PREKEY_BATCH_SIZE);
    expect(ratchetStates.has(OWNER_PREKEYS_SESSION_ID)).toBe(true);
    expect(await cache.load()).not.toBeNull();

    const continueBtn = screen.getByRole("button", {
      name: "Continue to Wicket",
    });
    expect(continueBtn).toBeDisabled();

    await user.click(
      screen.getByRole("checkbox", { name: "I have saved my Recovery Kit" }),
    );
    expect(continueBtn).toBeEnabled();
    await user.click(continueBtn);

    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();
  });

  it("supports WebAuthn PRF enable and fast-unlock on a locked browser", async () => {
    const user = userEvent.setup();
    const { clients, client, webauthn } = createMockClients();
    const prfSecret = new Uint8Array(32).fill(0xab);
    const seenSalts: Uint8Array[] = [];
    webauthn.startAuthentication.mockImplementation((async (optionsJSON?: {
      extensions?: { prf?: { eval?: { first?: ArrayBuffer | Uint8Array } } };
    }) => {
      const rawSalt = optionsJSON?.extensions?.prf?.eval?.first;
      const salt =
        rawSalt instanceof Uint8Array
          ? rawSalt.slice()
          : rawSalt instanceof ArrayBuffer
            ? new Uint8Array(rawSalt)
            : new Uint8Array(0);
      seenSalts.push(salt);
      const prfOutput = await sha256(concat(prfSecret, salt));
      return makePrfCredential("cred-prf-1", prfOutput);
    }) as unknown as () => Promise<AuthenticationResponseJSON>);

    const unlockedCache = createMemoryKeyCache(TEST_MASTER_KEY);
    const { unmount } = renderApp(clients, "/settings", undefined, {
      keyCache: unlockedCache,
    });

    const enableBtn = await screen.findByRole("button", {
      name: "Enable passkey fast-unlock",
    });
    await user.click(enableBtn);

    expect(
      await screen.findByText("Passkey fast-unlock enabled for this device."),
    ).toBeInTheDocument();
    expect(client.putKeyVault).toHaveBeenCalledTimes(1);
    const savedVault = await client.getKeyVault();
    expect(savedVault.prfSalt).toEqual(seenSalts[0]);
    unmount();

    // Now render on a locked device (empty cache) and unlock with PRF.
    const emptyCache = createMemoryKeyCache();
    renderApp(clients, "/chats", undefined, { keyCache: emptyCache });

    const unlockPrfBtn = await screen.findByRole("button", {
      name: "Unlock with passkey",
    });
    await user.click(unlockPrfBtn);

    await waitFor(async () => {
      expect(await emptyCache.load()).toEqual(TEST_MASTER_KEY);
      expect(
        screen.queryByText("Messages are locked on this browser"),
      ).not.toBeInTheDocument();
    });
    expect(seenSalts).toHaveLength(2);
    expect(seenSalts[1]).toEqual(seenSalts[0]);
  });

  it("gracefully reports unsupported WebAuthn PRF and unlocks via Recovery Kit text or QR URI", async () => {
    const user = userEvent.setup();
    const { clients, client, webauthn } = createMockClients();
    const seedMgr = new E2EEManager({
      client: client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(7),
      localSigningKeyId: "key-fp-123",
    });
    const kit = await seedMgr.initializeNewVault();

    // Simulate authenticator without PRF output
    webauthn.startAuthentication.mockResolvedValue(
      makePrfCredential("cred-no-prf", new Uint8Array(0)),
    );
    const unlockedCache = createMemoryKeyCache(
      (await createMemoryKeyCache().load()) ?? undefined,
    );
    expect(await unlockedCache.load()).toBeNull();

    const emptyCache = createMemoryKeyCache();
    renderApp(clients, "/chats", undefined, { keyCache: emptyCache });

    expect(
      await screen.findByText("Messages are locked on this browser"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Use Recovery Kit" }));
    const input = screen.getByLabelText("Recovery Kit key or QR URI");
    await user.type(input, "INVALID-KEY");
    await user.click(screen.getByRole("button", { name: "Unlock" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      /invalid recovery kit/i,
    );

    // Valid Recovery Kit URI unlocks
    await user.clear(input);
    await user.type(input, kit.recoveryUri);
    await user.click(screen.getByRole("button", { name: "Unlock" }));

    await waitFor(() => {
      expect(
        screen.queryByText("Messages are locked on this browser"),
      ).not.toBeInTheDocument();
    });
    expect(await emptyCache.load()).not.toBeNull();

    // Also verify text encoding round-trips cleanly
    const savedKey = await emptyCache.load();
    expect(savedKey).not.toBeNull();
    if (savedKey) {
      expect(await encodeRecoveryKitText(savedKey)).toBe(kit.recoveryText);
      expect(await encodeRecoveryKitUri(savedKey)).toBe(kit.recoveryUri);
    }
  });

  it("B12: pairs a locked device via one-time QR, copyable code, pre-send SAS confirmation, and SSE unlock", async () => {
    const user = userEvent.setup();
    const now = 1_700_000_000_000;
    const clock = () => now;

    // 1. New (locked) device starts a pairing session.
    const eventQueue: SubscribeEventsResponse[] = [];
    let notifyEvent: (() => void) | undefined;
    const pushEvent = (ev: SubscribeEventsResponse) => {
      eventQueue.push(ev);
      notifyEvent?.();
      notifyEvent = undefined;
    };
    const newDeviceMock = createMockClients();
    newDeviceMock.client.createPairingSession.mockResolvedValue(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pair-sess-e2e-1",
        expiresAtUnixMs: BigInt(now + PAIRING_TOKEN_TTL_MS),
      }),
    );
    newDeviceMock.client.subscribeEvents.mockImplementation(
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
          while (!signal.aborted) {
            if (eventQueue.length === 0) {
              await new Promise<void>((resolve) => {
                notifyEvent = resolve;
                signal.addEventListener("abort", () => resolve(), {
                  once: true,
                });
              });
            }
            const next = eventQueue.shift();
            if (next) {
              yield next;
            }
          }
        },
      }),
    );

    const newDeviceView = renderApp(
      newDeviceMock.clients,
      "/chats",
      undefined,
      {
        keyCache: createMemoryKeyCache(),
        clock,
      },
    );

    await user.click(
      await screen.findByRole("button", { name: "Pair device" }),
    );
    expect(
      await screen.findByRole("img", { name: "Device pairing QR code" }),
    ).toBeInTheDocument();
    expect(newDeviceMock.client.createPairingSession).toHaveBeenCalledWith({});

    const pairUri = (screen.getByLabelText("Pairing code") as HTMLInputElement)
      .value;
    expect(pairUri).toMatch(/^wicket-pair-v2:/);
    expect(
      screen.getByRole("button", { name: "Copy pairing code" }),
    ).toBeInTheDocument();
    const newDeviceSas = screen.getByLabelText("Confirmation code").textContent;
    expect(newDeviceSas).toMatch(
      /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$/,
    );

    // Verify URI decodes without containing any Master Key bytes.
    const decoded = await decodePairingV2Uri(pairUri, now);
    expect(decoded.sessionId).toBe("pair-sess-e2e-1");
    expect(decoded.ephemeralPub.byteLength).toBe(32);

    newDeviceView.unmount();

    // 2. Existing (unlocked) device pastes the pairing code in Settings.
    const oldDeviceMock = createMockClients();
    const oldDeviceView = renderApp(
      oldDeviceMock.clients,
      "/settings",
      undefined,
      {
        keyCache: createMemoryKeyCache(TEST_MASTER_KEY),
        clock,
      },
    );

    await user.click(
      await screen.findByRole("button", { name: "Pair another device" }),
    );
    const pasteInput = await screen.findByLabelText(
      "Pairing code from new device",
    );
    await user.type(pasteInput, pairUri);
    await user.click(screen.getByRole("button", { name: "Verify code" }));

    // Must display matching SAS code and MUST NOT submit payload before confirmation!
    const oldDeviceSas = await screen.findByLabelText("Confirmation code");
    expect(oldDeviceSas).toHaveTextContent(newDeviceSas ?? "");
    expect(oldDeviceMock.client.submitPairingPayload).not.toHaveBeenCalled();

    // User explicitly confirms SAS matches and approves sending.
    await user.click(screen.getByRole("button", { name: "Approve & send" }));
    await waitFor(() => {
      expect(oldDeviceMock.client.submitPairingPayload).toHaveBeenCalledTimes(
        1,
      );
    });
    const submitCall =
      oldDeviceMock.client.submitPairingPayload.mock.calls[0]?.[0];
    expect(submitCall?.sessionId).toBe("pair-sess-e2e-1");
    expect(submitCall?.sealedMkPayload?.byteLength).toBeGreaterThan(0);
    oldDeviceView.unmount();

    // 3. Complete unlock on a fresh locked device session via SSE event,
    // first rejecting a tampered payload.
    const unlockedView = renderApp(newDeviceMock.clients, "/chats", undefined, {
      keyCache: createMemoryKeyCache(),
      clock,
    });
    await user.click(
      (
        await screen.findAllByRole("button", { name: "Pair device" })
      )[0] as HTMLElement,
    );
    const freshUri = (
      (await screen.findAllByLabelText("Pairing code"))[0] as HTMLInputElement
    ).value;
    const freshReq = await decodePairingV2Uri(freshUri, now);

    const freshSealed = await sealPairingMasterKey(
      freshReq.ephemeralPub,
      freshReq.sessionId,
      TEST_MASTER_KEY,
    );
    const tampered = freshSealed.slice();
    tampered[tampered.byteLength - 1] =
      (tampered[tampered.byteLength - 1] ?? 0) ^ 0xff;

    await act(async () => {
      pushEvent?.(
        create(SubscribeEventsResponseSchema, {
          eventId: 0n,
          event: {
            case: "pairingPayloadSubmitted",
            value: create(PairingPayloadSubmittedSchema, {
              sessionId: freshReq.sessionId,
              sealedMkPayload: tampered,
            }),
          },
        }),
      );
    });

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /decrypt|seal|tamper|aead|failed/i,
    );
    expect(
      screen.getByText("Messages are locked on this browser"),
    ).toBeInTheDocument();

    // Now deliver the authentic sealed payload via SSE -> unlocks automatically.
    await act(async () => {
      pushEvent?.(
        create(SubscribeEventsResponseSchema, {
          eventId: 0n,
          event: {
            case: "pairingPayloadSubmitted",
            value: create(PairingPayloadSubmittedSchema, {
              sessionId: freshReq.sessionId,
              sealedMkPayload: freshSealed,
            }),
          },
        }),
      );
    });

    await waitFor(() => {
      expect(
        screen.queryByText("Messages are locked on this browser"),
      ).not.toBeInTheDocument();
    });
    unlockedView.unmount();
  });

  it("B12: supports manual Check now claim fallback and enforces 2-minute expiry countdown", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      const user = userEvent.setup();
      let now = 1_700_000_000_000;
      const clock = () => now;
      const { clients, client } = createMockClients();

      client.createPairingSession.mockResolvedValue(
        create(CreatePairingSessionResponseSchema, {
          sessionId: "pair-sess-claim-1",
          expiresAtUnixMs: BigInt(now + PAIRING_TOKEN_TTL_MS),
        }),
      );

      renderApp(clients, "/chats", undefined, {
        keyCache: createMemoryKeyCache(),
        clock,
      });

      await user.click(
        await screen.findByRole("button", { name: "Pair device" }),
      );
      const pairUri = (
        (await screen.findByLabelText("Pairing code")) as HTMLInputElement
      ).value;
      const decoded = await decodePairingV2Uri(pairUri, now);
      const sealed = await sealPairingMasterKey(
        decoded.ephemeralPub,
        decoded.sessionId,
        TEST_MASTER_KEY,
      );

      client.claimPairingSession.mockResolvedValueOnce(
        create(ClaimPairingSessionResponseSchema, {
          sealedMkPayload: sealed,
        }),
      );

      expect(screen.getByText(/expires in/i)).toHaveTextContent("2:00");
      await user.click(screen.getByRole("button", { name: "Check now" }));

      await waitFor(() => {
        expect(client.claimPairingSession).toHaveBeenCalledWith({
          sessionId: "pair-sess-claim-1",
        });
      });
      await waitFor(() => {
        expect(
          screen.queryByText("Messages are locked on this browser"),
        ).not.toBeInTheDocument();
      });

      // Verify Settings rejects an expired code and disables Approve & send when expiry elapses.
      const kp = await generatePairingEphemeralKeyPair();
      const expiredUri = await encodePairingV2Uri({
        sessionId: "pair-sess-expired",
        ephemeralPub: kp.publicKey,
        expiresAtMs: now - 1000,
      });
      const validShortUri = await encodePairingV2Uri({
        sessionId: "pair-sess-short",
        ephemeralPub: kp.publicKey,
        expiresAtMs: now + 5000,
      });
      const shortSas = await derivePairingSas("pair-sess-short", kp.publicKey);

      const oldMock = createMockClients();
      renderApp(oldMock.clients, "/settings", undefined, {
        keyCache: createMemoryKeyCache(TEST_MASTER_KEY),
        clock,
      });
      await user.click(
        await screen.findByRole("button", { name: "Pair another device" }),
      );
      const input = await screen.findByLabelText(
        "Pairing code from new device",
      );
      await user.type(input, expiredUri);
      await user.click(screen.getByRole("button", { name: "Verify code" }));
      expect(await screen.findByRole("alert")).toHaveTextContent(/expired/i);
      expect(oldMock.client.submitPairingPayload).not.toHaveBeenCalled();

      await user.clear(input);
      await user.type(input, validShortUri);
      await user.click(screen.getByRole("button", { name: "Verify code" }));
      expect(
        await screen.findByLabelText("Confirmation code"),
      ).toHaveTextContent(shortSas);
      expect(
        screen.getByRole("button", { name: "Approve & send" }),
      ).toBeEnabled();

      // Advance injected clock past expiry and tick interval.
      now += 6000;
      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      expect(
        screen.getByRole("button", { name: "Approve & send" }),
      ).toBeDisabled();
      expect(oldMock.client.submitPairingPayload).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("renders inline undecryptable fallback and lock icon without crashing ChatPage", async () => {
    const { clients, client } = createMockClients();
    const goodVault = await encryptTestVaultBody(
      "conv-mix",
      "msg-good",
      "Readable secret",
    );
    client.listConversations.mockResolvedValue(
      create(ListConversationsResponseSchema, {
        conversations: [
          create(ConversationSchema, {
            id: "conv-mix",
            kind: "dm",
            peer: create(ContactSchema, {
              id: "peer-bob",
              displayName: "Bob",
              baseUrl: "https://bob.example.com",
            }),
          }),
        ],
      }),
    );
    client.listMessages.mockResolvedValue(
      create(ListMessagesResponseSchema, {
        messages: [
          create(MessageSchema, {
            id: "msg-bad",
            conversationId: "conv-mix",
            direction: MessageDirection.INCOMING,
            vaultNonce: new Uint8Array(12).fill(1),
            vaultCiphertext: new Uint8Array(32).fill(2),
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000200000n,
          }),
          create(MessageSchema, {
            id: "msg-good",
            conversationId: "conv-mix",
            direction: MessageDirection.INCOMING,
            ...goodVault,
            status: MessageStatus.RECEIVED,
            createdAtUnixMs: 1700000100000n,
          }),
        ],
        hasMore: false,
      }),
    );

    renderApp(clients, "/chat/conv-mix");

    expect(await screen.findByText("Readable secret")).toBeInTheDocument();
    expect(await screen.findByText(UNDECRYPTABLE_TEXT)).toBeInTheDocument();
    expect(screen.getByText("End-to-end encrypted")).toBeInTheDocument();
  });
});

describe("E2EEManager protocol integration", () => {
  async function wirePeerBundle(
    senderMock: ReturnType<typeof createMockClients>,
    peerMock: ReturnType<typeof createMockClients>,
    peerId: string,
    options?: { opkIndex?: number; signingKeyIdOverride?: string },
  ) {
    const peerKey = await peerMock.getServerKey();
    const upload = peerMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    const vault = await peerMock.client.getKeyVault();
    const binding = vault.identityBinding;
    if (!binding) {
      throw new Error(`missing identityBinding for ${peerId}`);
    }
    const opk =
      options?.opkIndex !== undefined
        ? upload?.onetimePrekeys?.[options.opkIndex]
        : undefined;
    senderMock.client.fetchPeerPreKeyBundle.mockResolvedValue(
      create(FetchPeerPreKeyBundleResponseSchema, {
        bundle: {
          identityBinding: {
            identityX25519Pub: binding.identityX25519Pub,
            identityMlkem768Pub: binding.identityMlkem768Pub,
            identityEd25519Pub: binding.identityEd25519Pub,
            signingKeyId: options?.signingKeyIdOverride ?? binding.signingKeyId,
            serverSignature: binding.serverSignature,
          },
          signedPrekeyX25519Pub:
            upload?.signedPrekeyX25519Pub ?? new Uint8Array(0),
          signedPrekeyMlkem768Pub:
            upload?.signedPrekeyMlkem768Pub ?? new Uint8Array(0),
          signedPrekeySig: upload?.signedPrekeySig ?? new Uint8Array(0),
          onetimePrekeyId: opk?.prekeyId ?? 0,
          onetimePrekeyX25519Pub: opk?.x25519Pub ?? new Uint8Array(0),
          onetimePrekeyMlkem768Pub: opk?.mlkem768Pub ?? new Uint8Array(0),
          onetimePrekeySig: opk?.opkSig ?? new Uint8Array(0),
        },
      }),
    );
    senderMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: peerId,
            keyId: peerKey.keyId,
            publicKey: peerKey.publicKey,
            suiteId: peerKey.suiteId,
          }),
        ],
      }),
    );
    return peerKey;
  }

  it("encrypts and decrypts DM messages, retries CAS conflicts, and clears key cache on signOut", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1001 });
    const bobMock = createMockClients({ serverKeySeed: 1002 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    let nowMs = 1_700_000_000_000;

    const aliceCache = createMemoryKeyCache();
    const bobCache = createMemoryKeyCache();

    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: createDeterministicRng(11),
      clock: () => nowMs,
      generateId: createIdGenerator("a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: createDeterministicRng(22),
      clock: () => nowMs,
      generateId: createIdGenerator("b"),
      localSigningKeyId: bobKey.keyId,
    });

    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(aliceMock, bobMock, "bob-peer", { opkIndex: 0 });
    bobMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "alice-peer",
            keyId: aliceKey.keyId,
            publicKey: aliceKey.publicKey,
            suiteId: aliceKey.suiteId,
          }),
        ],
      }),
    );

    // Inject one CAS FailedPrecondition conflict on Alice's first DM ratchet write
    const origPut = aliceMock.client.putRatchetState.getMockImplementation();
    let injectedConflict = false;
    aliceMock.client.putRatchetState.mockImplementation(async (req) => {
      if (!injectedConflict && req.sessionId === "dm:bob-peer") {
        injectedConflict = true;
        throw new ConnectError("conflict", Code.FailedPrecondition);
      }
      if (!origPut) {
        throw new Error("missing original putRatchetState");
      }
      return origPut(req);
    });

    aliceMock.client.sendMessage.mockImplementation(async (req) =>
      create(SendMessageResponseSchema, {
        message: create(MessageSchema, {
          id: req.messageId ?? "a-1",
          conversationId: req.conversationId ?? "conv-alice",
          direction: MessageDirection.OUTGOING,
          transitPayload: req.transitPayload,
          vaultNonce: req.vaultNonce ?? new Uint8Array(0),
          vaultCiphertext: req.vaultCiphertext ?? new Uint8Array(0),
          status: MessageStatus.PENDING,
        }),
      }),
    );

    const aliceConv = create(ConversationSchema, {
      id: "conv-alice",
      kind: "dm",
      peer: create(ContactSchema, {
        id: "bob-peer",
        keyId: bobKey.keyId,
        displayName: "Bob",
      }),
    });
    const sent = await alice.encryptAndSendMessage(aliceConv, "Secret DM!");
    expect(injectedConflict).toBe(true);
    expect(sent?.transitPayload?.cipherSuite).toBe("pqxdh-dr-v1");

    // Bob receives message on his local conversation ID and decrypts from transit payload
    const bobIncoming = create(MessageSchema, {
      id: sent?.id ?? "",
      conversationId: "conv-bob",
      direction: MessageDirection.INCOMING,
      senderPeerId: "alice-peer",
      senderKeyId: aliceKey.keyId,
      transitPayload: sent?.transitPayload,
      signedEnvelope: sent?.transitPayload
        ? await aliceKey.signDeliverMessage({
            messageId: sent.id,
            payload: sent.transitPayload,
          })
        : undefined,
      status: MessageStatus.RECEIVED,
    });
    const bobDecrypted = await bob.decryptMessage(bobIncoming);
    expect(bobDecrypted).toEqual({
      ok: true,
      text: "Secret DM!",
      contentType: "text/plain",
    });
    expect(bobMock.client.saveMessageVaultCiphertext).toHaveBeenCalledTimes(1);

    // Contact nickname encrypt/decrypt round-trip
    await alice.updateContactNickname("bob-peer", "Bobby");
    const nickReq =
      aliceMock.client.updateEncryptedContactName.mock.calls[0]?.[0];
    expect(nickReq?.encryptedNickname?.byteLength).toBeGreaterThan(0);
    alice.lock();
    const aliceVault = await aliceMock.client.getKeyVault();
    await alice.unlockWithMasterKey(
      (await aliceCache.load()) as Uint8Array,
      aliceVault.identityBinding,
    );
    expect(
      await alice.decryptNickname({
        id: "bob-peer",
        displayName: "Bob",
        encryptedNickname: nickReq?.encryptedNickname ?? new Uint8Array(0),
      }),
    ).toBe("Bobby");

    // Sign out deletes cached Master Key
    nowMs += 1000;
    await alice.signOut();
    expect(alice.isUnlocked()).toBe(false);
    expect(await aliceCache.load()).toBeNull();
  });

  it("handles group creation, Sender Key distribution, message decryption, rename, and rotation", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1003 });
    const bobMock = createMockClients({ serverKeySeed: 1004 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(33),
      generateId: createIdGenerator("ag"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(44),
      generateId: createIdGenerator("bg"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    bobMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "alice-peer",
            keyId: aliceKey.keyId,
            publicKey: aliceKey.publicKey,
            suiteId: aliceKey.suiteId,
          }),
        ],
      }),
    );

    const bobContact = create(ContactSchema, {
      id: "bob-peer",
      keyId: bobKey.keyId,
      publicKey: bobKey.publicKey,
      suiteId: bobKey.suiteId,
      displayName: "Bob",
      baseUrl: "https://bob.example.com",
    });

    const createdGroup = await alice.createGroupEncrypted(
      "Secret Club",
      ["bob-peer"],
      [bobContact],
    );
    const groupId =
      aliceMock.client.createGroup.mock.calls[0]?.[0]?.groupId ?? "";
    expect(groupId).toBeTruthy();
    expect(createdGroup).toBeUndefined();

    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "bob-peer",
            keyId: bobKey.keyId,
            publicKey: bobKey.publicKey,
            suiteId: bobKey.suiteId,
            isSelf: false,
          },
          { peerId: "", keyId: aliceKey.keyId, isSelf: true },
        ],
      }),
    );
    aliceMock.client.sendMessage.mockImplementation(async (req) =>
      create(SendMessageResponseSchema, {
        message: create(MessageSchema, {
          id: req.messageId ?? "gm-1",
          conversationId: groupId,
          direction: MessageDirection.OUTGOING,
          senderKeyId: aliceKey.keyId,
          transitPayload: req.transitPayload,
          vaultNonce: req.vaultNonce ?? new Uint8Array(0),
          vaultCiphertext: req.vaultCiphertext ?? new Uint8Array(0),
        }),
      }),
    );

    const groupConv = create(ConversationSchema, {
      id: groupId,
      kind: "group",
    });
    const sentGroupMsg = await alice.encryptAndSendMessage(
      groupConv,
      "Hello group!",
    );
    const distReq =
      aliceMock.client.sendSenderKeyDistribution.mock.calls[0]?.[0];
    expect(distReq?.payload?.cipherSuite).toBe("sk-dist-v1");

    // Bob receives Alice's Sender Key distribution and acks it
    const ok = await bob.handleIncomingSenderKeyDistribution(
      create(PendingSenderKeyDistributionSchema, {
        distributionId: distReq?.distributionId ?? "",
        groupId,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        payload: distReq?.payload,
      }),
    );
    expect(ok).toBe(true);
    expect(bobMock.client.ackSenderKeyDistribution).toHaveBeenCalledWith({
      distributionId: distReq?.distributionId,
    });

    // Bob decrypts Alice's group message
    const decGroupMsg = await bob.decryptMessage(
      create(MessageSchema, {
        id: sentGroupMsg?.id ?? "",
        conversationId: groupId,
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: sentGroupMsg?.transitPayload,
      }),
    );
    expect(decGroupMsg.text).toBe("Hello group!");

    // Alice renames group and Bob decrypts the encrypted name
    await alice.renameGroupEncrypted(groupId, "Renamed Club");
    const renameReq = aliceMock.client.renameGroup.mock.calls[0]?.[0];
    expect(
      await bob.decryptGroupNameBlob(
        groupId,
        renameReq?.encryptedName ?? new Uint8Array(0),
      ),
    ).toBe("Renamed Club");

    // Key rotation sends a fresh sk-dist-v1 distribution
    await alice.rotateGroupKeys(groupId);
    expect(aliceMock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(2);
  });

  it("decrypts history in chunks, tracks decrypt errors, and returns safe fallback", async () => {
    const { client } = createMockClients();
    let yields = 0;
    const manager = new E2EEManager({
      client: client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      yieldFn: async () => {
        yields += 1;
      },
      localSigningKeyId: "alice-key-1",
    });
    const testVault = await client.getKeyVault();
    await manager.unlockWithMasterKey(
      TEST_MASTER_KEY,
      testVault.identityBinding,
    );

    const msgs = [];
    for (let i = 0; i < 45; i++) {
      const id = `m-${i}`;
      const sealed = await encryptVaultMessage(TEST_MASTER_KEY, "conv-h", id, {
        contentType: "text/plain",
        body: utf8Encode(`msg ${i}`),
      });
      msgs.push(
        create(MessageSchema, {
          id,
          conversationId: "conv-h",
          direction: MessageDirection.INCOMING,
          vaultNonce: sealed.nonce,
          vaultCiphertext:
            i === 10 ? new Uint8Array(32).fill(0xff) : sealed.ciphertext,
        }),
      );
    }

    const chunkSizes: number[] = [];
    const results = await manager.decryptMessagesChunked(
      msgs,
      20,
      (partial) => {
        chunkSizes.push(partial.size);
      },
    );

    expect(yields).toBe(2);
    expect(chunkSizes).toEqual([20, 40, 45]);
    expect(results.get("m-0")).toBe("msg 0");
    expect(results.get("m-10")).toBe(UNDECRYPTABLE_TEXT);
    expect(results.get("m-44")).toBe("msg 44");
    expect(manager.getDecryptErrorCount()).toBe(1);
  });

  it("rejects mismatched signing_key_id in peer prekey bundles", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1005 });
    const bobMock = createMockClients({ serverKeySeed: 1006 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(101),
      generateId: createIdGenerator("mm-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(102),
      generateId: createIdGenerator("mm-b"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(aliceMock, bobMock, "bob-peer", {
      signingKeyIdOverride: "bob-key-spoofed",
    });

    const conv = create(ConversationSchema, {
      id: "conv-alice",
      kind: "dm",
      peer: create(ContactSchema, {
        id: "bob-peer",
        keyId: "bob-key-expected",
        displayName: "Bob",
      }),
    });
    await expect(alice.encryptAndSendMessage(conv, "blocked")).rejects.toThrow(
      /signing key does not match/i,
    );
  });

  it("skips re-decrypting group invite metadata after reload and checks content type", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1007 });
    const bobMock = createMockClients({ serverKeySeed: 1008 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(121),
      generateId: createIdGenerator("gi-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bobCache = createMemoryKeyCache();
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: createDeterministicRng(122),
      generateId: createIdGenerator("gi-b"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    bobMock.client.listContacts.mockResolvedValue(
      create(ListContactsResponseSchema, {
        contacts: [
          create(ContactSchema, {
            id: "alice-peer",
            keyId: aliceKey.keyId,
            publicKey: aliceKey.publicKey,
            suiteId: aliceKey.suiteId,
          }),
        ],
      }),
    );

    const aliceContactForBob = create(ContactSchema, {
      id: "alice-peer",
      keyId: aliceKey.keyId,
      publicKey: aliceKey.publicKey,
      suiteId: aliceKey.suiteId,
      displayName: "Alice",
      baseUrl: "https://alice.example.com",
    });
    const bobContactForAlice = create(ContactSchema, {
      id: "bob-peer",
      keyId: bobKey.keyId,
      publicKey: bobKey.publicKey,
      suiteId: bobKey.suiteId,
      displayName: "Bob",
      baseUrl: "https://bob.example.com",
    });

    await alice.createGroupEncrypted(
      "Meta Club",
      ["bob-peer"],
      [bobContactForAlice],
    );
    const createReq = aliceMock.client.createGroup.mock.calls[0]?.[0];
    const firstMetaKey = createReq?.encryptedMetadataKeys?.[0] as
      | {
          inviteId?: string;
          encryptedMetadataKey?: ReturnType<
            typeof create<typeof GroupInviteSchema>
          >["encryptedMetadataKey"];
        }
      | undefined;
    const invite = create(GroupInviteSchema, {
      inviteId: firstMetaKey?.inviteId ?? "inv-1",
      groupId: createReq?.groupId ?? "grp-1",
      inviterBaseUrl: "https://alice.example.com",
      encryptedName: createReq?.encryptedName ?? new Uint8Array(0),
      encryptedMetadataKey: firstMetaKey?.encryptedMetadataKey,
    });

    expect(
      await bob.decryptGroupInviteMetadata(invite, [aliceContactForBob]),
    ).toBe("Meta Club");

    // Simulate reload: fresh manager instance reads stored group-meta key and skips pairwise decrypt.
    const bobReloaded = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: createDeterministicRng(123),
      localSigningKeyId: bobKey.keyId,
    });
    const bobVault = await bobMock.client.getKeyVault();
    await bobReloaded.unlockWithMasterKey(
      (await bobCache.load()) as Uint8Array,
      bobVault.identityBinding,
    );
    const errorsBefore = bobReloaded.getDecryptErrorCount();
    expect(
      await bobReloaded.decryptGroupInviteMetadata(invite, [
        aliceContactForBob,
      ]),
    ).toBe("Meta Club");
    expect(bobReloaded.getDecryptErrorCount()).toBe(errorsBefore);

    // Rejects encryptedMetadataKey with unexpected content type.
    const badMetaKey = generateGroupMetaKey(1, createDeterministicRng(124));
    const badEncryptedName = await encryptGroupName(
      badMetaKey,
      "grp-bad-ct",
      "Bad Club",
      createDeterministicRng(125)(12),
    );
    const badPayload = await (
      alice as unknown as {
        encryptPairwisePayload: (
          peerId: string,
          peerKeyId: string,
          suite: typeof CIPHER_SUITE_SK_DIST,
          convId: string,
          msgId: string,
          pt: { contentType: string; body: Uint8Array },
        ) => Promise<typeof invite.encryptedMetadataKey>;
      }
    ).encryptPairwisePayload(
      "bob-peer",
      bobKey.keyId,
      CIPHER_SUITE_SK_DIST,
      "grp-bad-ct",
      "inv-bad-ct",
      {
        contentType: "text/plain",
        body: encodeGroupMetaKeyBody({
          metaKeyVersion: 1,
          metaKey: badMetaKey.key,
        }),
      },
    );
    const badInvite = create(GroupInviteSchema, {
      inviteId: "inv-bad-ct",
      groupId: "grp-bad-ct",
      inviterBaseUrl: "https://alice.example.com",
      encryptedName: badEncryptedName,
      encryptedMetadataKey: badPayload,
    });
    expect(
      await bobReloaded.decryptGroupInviteMetadata(badInvite, [
        aliceContactForBob,
      ]),
    ).toBeNull();
    expect(bobReloaded.getDecryptErrorCount()).toBe(errorsBefore + 1);
  });

  it("deletes consumed OPK private keys and replenishes pool below threshold", async () => {
    const bobMock = createMockClients({ serverKeySeed: 1009 });
    const bobKey = await bobMock.getServerKey();
    const bobCache = createMemoryKeyCache();
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: bobCache,
      rng: createDeterministicRng(131),
      localSigningKeyId: bobKey.keyId,
    });
    await bob.initializeNewVault();

    const initialUpload = bobMock.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    const initialOpks = initialUpload?.onetimePrekeys ?? [];
    expect(initialOpks).toHaveLength(PREKEY_BATCH_SIZE);
    const senderContacts: ReturnType<typeof create<typeof ContactSchema>>[] =
      [];
    bobMock.client.listContacts.mockImplementation(async () =>
      create(ListContactsResponseSchema, { contacts: senderContacts }),
    );

    const readPreKeys = async () => {
      const entry = bobMock.ratchetStates.get(OWNER_PREKEYS_SESSION_ID);
      expect(entry).toBeDefined();
      const mk = (await bobCache.load()) as Uint8Array;
      const pt = await decryptRatchetState(
        mk,
        OWNER_PREKEYS_SESSION_ID,
        entry?.version ?? 0n,
        {
          nonce: entry?.nonce ?? new Uint8Array(0),
          ciphertext: entry?.ciphertext ?? new Uint8Array(0),
        },
      );
      return JSON.parse(utf8Decode(pt)) as {
        nextOneTimePreKeyId?: number;
        oneTimePreKeys: Array<{ id: number }>;
      };
    };

    const consumeCount = PREKEY_BATCH_SIZE - PREKEY_REPLENISH_THRESHOLD + 1;
    for (let i = 0; i < consumeCount; i++) {
      const senderMock = createMockClients({ serverKeySeed: 2000 + i });
      const senderKey = await senderMock.getServerKey();
      const sender = new E2EEManager({
        client: senderMock.client as unknown as ClientApiClient,
        keyCache: createMemoryKeyCache(),
        rng: createDeterministicRng(200 + i),
        generateId: createIdGenerator(`opk-s-${i}`),
        localSigningKeyId: senderKey.keyId,
      });
      await sender.initializeNewVault();
      senderContacts.push(
        create(ContactSchema, {
          id: `sender-peer-${i}`,
          keyId: senderKey.keyId,
          publicKey: senderKey.publicKey,
          suiteId: senderKey.suiteId,
        }),
      );

      const opk = initialOpks[i];
      await wirePeerBundle(senderMock, bobMock, "bob-peer", { opkIndex: i });
      senderMock.client.sendMessage.mockImplementation(async (req) =>
        create(SendMessageResponseSchema, {
          message: create(MessageSchema, {
            id: req.messageId ?? `m-${i}`,
            conversationId: req.conversationId ?? "c",
            transitPayload: req.transitPayload,
          }),
        }),
      );
      const sent = await sender.encryptAndSendMessage(
        create(ConversationSchema, {
          id: "c",
          kind: "dm",
          peer: create(ContactSchema, {
            id: "bob-peer",
            keyId: bobKey.keyId,
          }),
        }),
        `hello ${i}`,
      );
      const dec = await bob.decryptMessage(
        create(MessageSchema, {
          id: sent?.id ?? "",
          conversationId: "cb",
          direction: MessageDirection.INCOMING,
          senderPeerId: `sender-peer-${i}`,
          senderKeyId: senderKey.keyId,
          transitPayload: sent?.transitPayload,
          signedEnvelope: sent?.transitPayload
            ? await senderKey.signDeliverMessage({
                messageId: sent.id,
                payload: sent.transitPayload,
              })
            : undefined,
        }),
      );
      expect(dec.ok).toBe(true);

      const storedAfter = await readPreKeys();
      expect(
        storedAfter.oneTimePreKeys.some((k) => k.id === opk?.prekeyId),
      ).toBe(false);
    }

    // Pool dropped below 10 and automatically replenished with fresh non-overlapping IDs.
    expect(bobMock.client.uploadPreKeyBundle).toHaveBeenCalledTimes(2);
    const secondUpload = bobMock.client.uploadPreKeyBundle.mock.calls[1]?.[0];
    expect(secondUpload?.onetimePrekeys).toHaveLength(PREKEY_BATCH_SIZE);
    expect(secondUpload?.onetimePrekeys?.[0]?.prekeyId).toBe(
      PREKEY_BATCH_SIZE + 1,
    );
    const finalStored = await readPreKeys();
    expect(finalStored.oneTimePreKeys).toHaveLength(
      PREKEY_REPLENISH_THRESHOLD - 1 + PREKEY_BATCH_SIZE,
    );
  });

  it("resolves simultaneous PQXDH initiation using signing_key_id tie-break", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1010 });
    const bobMock = createMockClients({ serverKeySeed: 1011 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(301),
      generateId: createIdGenerator("tb-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(302),
      generateId: createIdGenerator("tb-b"),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    await wirePeerBundle(bobMock, aliceMock, "alice-peer");

    const mockSend = (mock: ReturnType<typeof createMockClients>) => {
      mock.client.sendMessage.mockImplementation(async (req) =>
        create(SendMessageResponseSchema, {
          message: create(MessageSchema, {
            id: req.messageId ?? "",
            conversationId: req.conversationId ?? "",
            transitPayload: req.transitPayload,
          }),
        }),
      );
    };
    mockSend(aliceMock);
    mockSend(bobMock);

    const aliceConv = create(ConversationSchema, {
      id: "conv-a",
      kind: "dm",
      peer: create(ContactSchema, { id: "bob-peer", keyId: bobKey.keyId }),
    });
    const bobConv = create(ConversationSchema, {
      id: "conv-b",
      kind: "dm",
      peer: create(ContactSchema, { id: "alice-peer", keyId: aliceKey.keyId }),
    });

    // Both initiate before receiving each other's first message.
    const fromAlice = await alice.encryptAndSendMessage(
      aliceConv,
      "hi from alice",
    );
    const fromBob = await bob.encryptAndSendMessage(bobConv, "hi from bob");
    expect(fromAlice?.transitPayload?.cipherSuite).toBe(CIPHER_SUITE_PQXDH_DR);
    expect(fromBob?.transitPayload?.cipherSuite).toBe(CIPHER_SUITE_PQXDH_DR);

    // Both initial messages decrypt cleanly.
    const aliceGotBob = await alice.decryptMessage(
      create(MessageSchema, {
        id: fromBob?.id ?? "",
        conversationId: "conv-a",
        direction: MessageDirection.INCOMING,
        senderPeerId: "bob-peer",
        senderKeyId: bobKey.keyId,
        transitPayload: fromBob?.transitPayload,
        signedEnvelope: fromBob?.transitPayload
          ? await bobKey.signDeliverMessage({
              messageId: fromBob.id,
              payload: fromBob.transitPayload,
            })
          : undefined,
      }),
    );
    const bobGotAlice = await bob.decryptMessage(
      create(MessageSchema, {
        id: fromAlice?.id ?? "",
        conversationId: "conv-b",
        direction: MessageDirection.INCOMING,
        senderPeerId: "alice-peer",
        senderKeyId: aliceKey.keyId,
        transitPayload: fromAlice?.transitPayload,
        signedEnvelope: fromAlice?.transitPayload
          ? await aliceKey.signDeliverMessage({
              messageId: fromAlice.id,
              payload: fromAlice.transitPayload,
            })
          : undefined,
      }),
    );
    expect(aliceGotBob.text).toBe("hi from bob");
    expect(bobGotAlice.text).toBe("hi from alice");

    // The lexicographically smaller signing_key_id wins: the loser adopted
    // the winner's session and can reply on it.
    const aliceWins = aliceKey.keyId < bobKey.keyId;
    const loser = aliceWins ? bob : alice;
    const loserConv = aliceWins ? bobConv : aliceConv;
    const winner = aliceWins ? alice : bob;
    const winnerConvId = aliceWins ? "conv-a" : "conv-b";
    const loserPeerId = aliceWins ? "bob-peer" : "alice-peer";
    const loserKeyId = aliceWins ? bobKey.keyId : aliceKey.keyId;
    const loserServerKey = aliceWins ? bobKey : aliceKey;
    const reply = await loser.encryptAndSendMessage(
      loserConv,
      "reply on winner",
    );
    const winnerGotReply = await winner.decryptMessage(
      create(MessageSchema, {
        id: reply?.id ?? "",
        conversationId: winnerConvId,
        direction: MessageDirection.INCOMING,
        senderPeerId: loserPeerId,
        senderKeyId: loserKeyId,
        transitPayload: reply?.transitPayload,
        signedEnvelope: reply?.transitPayload
          ? await loserServerKey.signDeliverMessage({
              messageId: reply.id,
              payload: reply.transitPayload,
            })
          : undefined,
      }),
    );
    expect(winnerGotReply).toEqual({
      ok: true,
      text: "reply on winner",
      contentType: "text/plain",
    });
  });

  it("rotates Sender Keys on remote MEMBER_REMOVED/MEMBER_LEFT but not for self", async () => {
    const mock = createMockClients({ serverKeySeed: 1012 });
    const bobMock = createMockClients({ serverKeySeed: 1013 });
    const aliceKey = await mock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const alice = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(401),
      generateId: createIdGenerator("rot-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(402),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();

    await wirePeerBundle(mock, bobMock, "bob-peer");
    mock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "bob-peer",
            keyId: bobKey.keyId,
            publicKey: bobKey.publicKey,
            suiteId: bobKey.suiteId,
            isSelf: false,
          },
          { peerId: "", keyId: aliceKey.keyId, isSelf: true },
        ],
      }),
    );

    // Self removed or self left MUST NOT rotate.
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-self-left",
          conversationId: "grp-1",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_LEFT",
            actorIsSelf: true,
          }),
        }),
      ),
    ).toBe(false);
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-self-removed",
          conversationId: "grp-1",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_REMOVED",
            targetIsSelf: true,
          }),
        }),
      ),
    ).toBe(false);
    expect(mock.client.sendSenderKeyDistribution).not.toHaveBeenCalled();

    // Remote MEMBER_REMOVED rotates and distributes a fresh key.
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-rem-1",
          conversationId: "grp-1",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_REMOVED",
            targetPeerId: "charlie-peer",
            targetIsSelf: false,
          }),
        }),
      ),
    ).toBe(true);
    expect(mock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(1);

    // Duplicate event ID is ignored.
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-rem-1",
          conversationId: "grp-1",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_REMOVED",
            targetPeerId: "charlie-peer",
            targetIsSelf: false,
          }),
        }),
      ),
    ).toBe(false);
    expect(mock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(1);

    // Remote MEMBER_LEFT also rotates.
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-left-1",
          conversationId: "grp-1",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_LEFT",
            actorPeerId: "dave-peer",
            actorIsSelf: false,
          }),
        }),
      ),
    ).toBe(true);
    expect(mock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(2);
    expect(CONTENT_TYPE_GROUP_META).toBe("application/x-wicket-group-meta");
  });

  it("rotates both sender key and group metadata key when sending with pendingSenderKeyRotation", async () => {
    const aliceMock = createMockClients({ serverKeySeed: 1014 });
    const bobMock = createMockClients({ serverKeySeed: 1015 });
    const aliceKey = await aliceMock.getServerKey();
    const bobKey = await bobMock.getServerKey();
    const aliceCache = createMemoryKeyCache();
    const alice = new E2EEManager({
      client: aliceMock.client as unknown as ClientApiClient,
      keyCache: aliceCache,
      rng: createDeterministicRng(501),
      generateId: createIdGenerator("pend-a"),
      localSigningKeyId: aliceKey.keyId,
    });
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(502),
      localSigningKeyId: bobKey.keyId,
    });
    await alice.initializeNewVault();
    await bob.initializeNewVault();
    const kit = await alice.getRecoveryKit();
    const masterKey = await aliceCache.load();
    if (!masterKey) {
      throw new Error("expected cached master key");
    }

    await wirePeerBundle(aliceMock, bobMock, "bob-peer");
    aliceMock.client.listGroupMembers.mockResolvedValue(
      create(ListGroupMembersResponseSchema, {
        members: [
          {
            peerId: "bob-peer",
            keyId: bobKey.keyId,
            publicKey: bobKey.publicKey,
            suiteId: bobKey.suiteId,
            isSelf: false,
          },
          { peerId: "", keyId: aliceKey.keyId, isSelf: true },
        ],
      }),
    );

    const groupConv = create(ConversationSchema, {
      id: "grp-pend",
      kind: "group",
      memberCount: 2,
    });
    await alice.encryptAndSendMessage(groupConv, "before removal");

    const metaBeforeRec = aliceMock.ratchetStates.get("group-meta:grp-pend");
    const skBeforeRec = aliceMock.ratchetStates.get("group-sk-self:grp-pend");
    if (!metaBeforeRec || !skBeforeRec) {
      throw new Error("expected initial group keys");
    }
    const metaBefore = JSON.parse(
      utf8Decode(
        await decryptRatchetState(
          masterKey,
          "group-meta:grp-pend",
          metaBeforeRec.version,
          { nonce: metaBeforeRec.nonce, ciphertext: metaBeforeRec.ciphertext },
        ),
      ),
    ) as { currentVersion: number; keys: Record<string, string> };
    const skBefore = JSON.parse(
      utf8Decode(
        await decryptRatchetState(
          masterKey,
          "group-sk-self:grp-pend",
          skBeforeRec.version,
          { nonce: skBeforeRec.nonce, ciphertext: skBeforeRec.ciphertext },
        ),
      ),
    ) as { senderKey: { wasmStateB64: string } };
    expect(metaBefore.currentVersion).toBe(1);
    expect(aliceMock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(1);

    // Queue pending rotation while locked, then unlock and send.
    alice.lock();
    expect(
      await alice.handleMembershipChangeMessage(
        create(MessageSchema, {
          id: "sys-rem-locked",
          conversationId: "grp-pend",
          isSystem: true,
          systemEvent: create(SystemEventSchema, {
            type: "MEMBER_REMOVED",
            actorIsSelf: true,
            targetPeerId: "charlie-peer",
            targetIsSelf: false,
          }),
        }),
      ),
    ).toBe(true);
    expect(aliceMock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(1);

    const aliceVault = await aliceMock.client.getKeyVault();
    await alice.unlockFromRecoveryInput(
      kit.recoveryText,
      aliceVault.identityBinding,
    );
    await alice.encryptAndSendMessage(groupConv, "after removal");

    expect(aliceMock.client.sendSenderKeyDistribution).toHaveBeenCalledTimes(2);
    const metaAfterRec = aliceMock.ratchetStates.get("group-meta:grp-pend");
    const skAfterRec = aliceMock.ratchetStates.get("group-sk-self:grp-pend");
    if (!metaAfterRec || !skAfterRec) {
      throw new Error("expected rotated group keys");
    }
    const metaAfter = JSON.parse(
      utf8Decode(
        await decryptRatchetState(
          masterKey,
          "group-meta:grp-pend",
          metaAfterRec.version,
          { nonce: metaAfterRec.nonce, ciphertext: metaAfterRec.ciphertext },
        ),
      ),
    ) as { currentVersion: number; keys: Record<string, string> };
    const skAfter = JSON.parse(
      utf8Decode(
        await decryptRatchetState(
          masterKey,
          "group-sk-self:grp-pend",
          skAfterRec.version,
          { nonce: skAfterRec.nonce, ciphertext: skAfterRec.ciphertext },
        ),
      ),
    ) as { senderKey: { wasmStateB64: string } };
    expect(metaAfter.currentVersion).toBe(2);
    expect(metaAfter.keys["2"]).toBeDefined();
    expect(metaAfter.keys["2"]).not.toBe(metaBefore.keys["1"]);
    expect(skAfter.senderKey.wasmStateB64).not.toBe(
      skBefore.senderKey.wasmStateB64,
    );
  });

  it("recovers from invalid scanned QR code in SettingsPage and stops camera tracks on unmount", async () => {
    const user = userEvent.setup();
    const stopTrack = vi.fn();
    const origMediaDevices = navigator.mediaDevices;
    const origBarcodeDetector = (
      globalThis as unknown as { BarcodeDetector?: unknown }
    ).BarcodeDetector;
    const origPlay = HTMLMediaElement.prototype.play;

    Object.defineProperty(HTMLMediaElement.prototype, "play", {
      configurable: true,
      value: vi.fn(async () => {}),
    });
    Object.defineProperty(navigator, "mediaDevices", {
      configurable: true,
      value: {
        getUserMedia: vi.fn(async () => ({
          getTracks: () => [{ stop: stopTrack }],
        })),
      },
    });
    (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
      class {
        async detect() {
          return [{ rawValue: "wicket-pair-v2:INVALID" }];
        }
      };

    try {
      const { clients, client } = createMockClients();
      const { unmount } = renderApp(clients, "/settings", undefined, {
        keyCache: createMemoryKeyCache(TEST_MASTER_KEY),
      });

      await user.click(
        await screen.findByRole("button", { name: "Pair another device" }),
      );
      await user.click(await screen.findByRole("button", { name: "Scan QR" }));

      expect(await screen.findByRole("alert")).toHaveTextContent(
        /invalid pairing/i,
      );
      expect(client.submitPairingPayload).not.toHaveBeenCalled();
      expect(stopTrack).toHaveBeenCalled();

      unmount();

      // Active live camera scan must stop its tracks on unmount.
      const activeStopTrack = vi.fn();
      Object.defineProperty(navigator, "mediaDevices", {
        configurable: true,
        value: {
          getUserMedia: vi.fn(async () => ({
            getTracks: () => [{ stop: activeStopTrack }],
          })),
        },
      });
      (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
        class {
          async detect() {
            return [];
          }
        };
      const second = renderApp(clients, "/settings", undefined, {
        keyCache: createMemoryKeyCache(TEST_MASTER_KEY),
      });
      await user.click(
        await screen.findByRole("button", { name: "Pair another device" }),
      );
      await user.click(await screen.findByRole("button", { name: "Scan QR" }));
      expect(
        await screen.findByRole("button", { name: "Stop camera" }),
      ).toBeInTheDocument();
      await waitFor(() => {
        expect(navigator.mediaDevices.getUserMedia).toHaveBeenCalledTimes(1);
      });
      second.unmount();
      await waitFor(() => {
        expect(activeStopTrack).toHaveBeenCalledTimes(1);
      });
    } finally {
      Object.defineProperty(HTMLMediaElement.prototype, "play", {
        configurable: true,
        value: origPlay,
      });
      Object.defineProperty(navigator, "mediaDevices", {
        configurable: true,
        value: origMediaDevices,
      });
      (globalThis as unknown as { BarcodeDetector?: unknown }).BarcodeDetector =
        origBarcodeDetector;
    }
  });

  it("drains pending sender key distributions across multiple pages and stops on zero progress", async () => {
    const bobMock = createMockClients();
    const bob = new E2EEManager({
      client: bobMock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: createDeterministicRng(501),
      clock: () => 5000,
      yieldFn: async () => {},
      localSigningKeyId: "bob-key-1",
    });
    await bob.initializeNewVault();

    const makeDist = (id: string, createdAtUnixMs: bigint) =>
      create(PendingSenderKeyDistributionSchema, {
        distributionId: id,
        groupId: "grp-drain",
        senderPeerId: "alice-peer",
        senderKeyId: "alice-key-1",
        createdAtUnixMs,
      });

    // 1. Multi-page drain: 66 pending items returned in pages of 64 + 2 via cursor.
    const queue = Array.from({ length: 66 }, (_, i) =>
      makeDist(`dist-${i}`, BigInt(1000 + i)),
    );
    const acked: string[] = [];
    const listCalls: number[] = [];
    bobMock.client.listPendingSenderKeyDistributions.mockImplementation(
      async (req) => {
        const afterTs = req?.afterCreatedAtUnixMs ?? 0n;
        const afterId = req?.afterDistributionId ?? "";
        const filtered = queue.filter(
          (d) =>
            d.createdAtUnixMs > afterTs ||
            (d.createdAtUnixMs === afterTs && d.distributionId > afterId),
        );
        const page = filtered.slice(0, 64);
        listCalls.push(page.length);
        return create(ListPendingSenderKeyDistributionsResponseSchema, {
          distributions: page,
          hasMore: filtered.length > 64,
        });
      },
    );
    const spy = vi
      .spyOn(
        bob as unknown as {
          processOneSenderKeyDistribution: (
            dist: ReturnType<typeof makeDist>,
          ) => Promise<"applied" | "discarded" | "retry">;
        },
        "processOneSenderKeyDistribution",
      )
      .mockImplementation(async (dist) => {
        const idx = queue.findIndex(
          (d) => d.distributionId === dist.distributionId,
        );
        if (idx >= 0) {
          queue.splice(idx, 1);
          acked.push(dist.distributionId);
          return "applied";
        }
        return "retry";
      });

    const drained = await bob.processPendingSenderKeyDistributions();
    expect(drained).toBe(66);
    expect(acked).toHaveLength(66);
    expect(listCalls).toEqual([64, 2]);
    expect(queue).toHaveLength(0);

    // 2. Cursor pagination past 64 rows returning "retry" reaches newer rows on page 2.
    const stuckPlusNew = [
      ...Array.from({ length: 64 }, (_, i) =>
        makeDist(`stuck-${String(i).padStart(2, "0")}`, BigInt(2000 + i)),
      ),
      makeDist("newer-1", 3000n),
      makeDist("newer-2", 3001n),
    ];
    const appliedNewer: string[] = [];
    bobMock.client.listPendingSenderKeyDistributions.mockClear();
    bobMock.client.listPendingSenderKeyDistributions.mockImplementation(
      async (req) => {
        const afterTs = req?.afterCreatedAtUnixMs ?? 0n;
        const afterId = req?.afterDistributionId ?? "";
        const filtered = stuckPlusNew.filter(
          (d) =>
            d.createdAtUnixMs > afterTs ||
            (d.createdAtUnixMs === afterTs && d.distributionId > afterId),
        );
        const page = filtered.slice(0, 64);
        return create(ListPendingSenderKeyDistributionsResponseSchema, {
          distributions: page,
          hasMore: filtered.length > 64,
        });
      },
    );
    spy.mockImplementation(async (dist) => {
      if (dist.distributionId.startsWith("newer-")) {
        appliedNewer.push(dist.distributionId);
        return "applied";
      }
      return "retry";
    });

    const cursorResult = await bob.processPendingSenderKeyDistributions();
    expect(cursorResult).toBe(2);
    expect(appliedNewer).toEqual(["newer-1", "newer-2"]);
    expect(
      bobMock.client.listPendingSenderKeyDistributions,
    ).toHaveBeenCalledTimes(2);
    expect(
      bobMock.client.listPendingSenderKeyDistributions,
    ).toHaveBeenNthCalledWith(2, {
      afterCreatedAtUnixMs: 2063n,
      afterDistributionId: "stuck-63",
    });

    // 3. Guard against a broken server that ignores cursor with hasMore=true.
    const repeating = Array.from({ length: 2 }, (_, i) =>
      makeDist(`repeat-${i}`, BigInt(4000 + i)),
    );
    bobMock.client.listPendingSenderKeyDistributions.mockClear();
    bobMock.client.listPendingSenderKeyDistributions.mockResolvedValue(
      create(ListPendingSenderKeyDistributionsResponseSchema, {
        distributions: repeating,
        hasMore: true,
      }),
    );
    spy.mockResolvedValue("retry");

    const stuckResult = await bob.processPendingSenderKeyDistributions();
    expect(stuckResult).toBe(0);
    expect(
      bobMock.client.listPendingSenderKeyDistributions,
    ).toHaveBeenCalledTimes(2);
    spy.mockRestore();
  });

  it("B10: recovers from failed prekey upload on retry, shows Recovery Kit, and unlocks on reload", async () => {
    const user = userEvent.setup();
    const { clients, client } = createMockClients();
    client.getKeyVault.mockResolvedValueOnce(
      create(GetKeyVaultResponseSchema, { exists: false }),
    );
    client.uploadPreKeyBundle.mockRejectedValueOnce(
      new ConnectError("transient network error", Code.Unavailable),
    );
    const cache = createMemoryKeyCache();

    const { unmount } = renderApp(clients, "/chats", undefined, {
      keyCache: cache,
    });

    expect(
      await screen.findByText(/transient network error/i),
    ).toBeInTheDocument();
    // MK must already be saved to keyCache before putKeyVault succeeds.
    expect(await cache.load()).not.toBeNull();
    expect(client.putKeyVault).toHaveBeenCalledTimes(1);
    expect(client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);

    // Clicking Try again must re-upload prekeys and still show the Recovery Kit.
    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(
      await screen.findByRole("heading", { name: "Save your Recovery Kit" }),
    ).toBeInTheDocument();
    expect(client.uploadPreKeyBundle).toHaveBeenCalledTimes(2);
    expect(client.putKeyVault).toHaveBeenCalledTimes(1);

    await user.click(
      screen.getByRole("checkbox", { name: "I have saved my Recovery Kit" }),
    );
    await user.click(
      screen.getByRole("button", { name: "Continue to Wicket" }),
    );
    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();
    unmount();

    // Reloading with the same cache unlocks cleanly against the stored vault.
    client.listPendingSenderKeyDistributions.mockClear();
    renderApp(clients, "/chats", undefined, { keyCache: cache });
    await waitFor(() => {
      expect(client.listPendingSenderKeyDistributions).toHaveBeenCalled();
    });
    expect(
      screen.queryByText("Messages are locked on this browser"),
    ).not.toBeInTheDocument();
    expect(
      await screen.findByRole("heading", { name: "Chats" }),
    ).toBeInTheDocument();
  });

  it("B11: StrictMode double-mount creates only one Master Key vault", async () => {
    const { clients, client } = createMockClients();
    client.getKeyVault.mockResolvedValueOnce(
      create(GetKeyVaultResponseSchema, { exists: false }),
    );
    const cache = createMemoryKeyCache();

    render(
      <StrictMode>
        <MemoryRouter initialEntries={["/chats"]}>
          <WicketApp clients={clients} e2eeOptions={{ keyCache: cache }} />
        </MemoryRouter>
      </StrictMode>,
    );

    expect(
      await screen.findByRole("heading", { name: "Save your Recovery Kit" }),
    ).toBeInTheDocument();
    expect(client.putKeyVault).toHaveBeenCalledTimes(1);
    expect(client.uploadPreKeyBundle).toHaveBeenCalledTimes(1);
  });

  it("B11: concurrent first boots let one identity win and leave the losing tab locked", async () => {
    let storedVault = create(GetKeyVaultResponseSchema, { exists: false });
    let serverVaultWrites = 0;

    let releaseFirstGet!: () => void;
    const bothReadEmpty = new Promise<void>((resolve) => {
      let count = 0;
      releaseFirstGet = () => {
        count += 1;
        if (count === 2) {
          resolve();
        }
      };
    });

    const baseA = createMockClients();
    const baseB = createMockClients();

    const makeSharedGetKeyVault = () =>
      vi.fn(async () => {
        if (!storedVault.exists) {
          releaseFirstGet();
          await bothReadEmpty;
        }
        return storedVault;
      });

    const skA = await baseA.getServerKey();
    const skB = await baseB.getServerKey();
    let putSeq = 0;
    let fpA = "";
    let fpB = "";
    const toHexPrefix = (bytes: Uint8Array): string =>
      Array.from(bytes.slice(0, 8), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join("");
    const makeSharedPutKeyVault = (
      sk: typeof skA,
      onFp: (fp: string) => void,
    ) =>
      vi.fn(
        async (req: {
          identityX25519Pub?: Uint8Array;
          identityMlkem768Pub?: Uint8Array;
          identityEd25519Pub?: Uint8Array;
          prfWrappedMasterKey?: Uint8Array;
          prfSalt?: Uint8Array;
          prfCredentialId?: Uint8Array;
        }) => {
          putSeq += 1;
          if (req.identityEd25519Pub && req.identityEd25519Pub.byteLength > 0) {
            onFp(toHexPrefix(req.identityEd25519Pub));
          }
          if (storedVault.exists) {
            throw new ConnectError(
              "owner key vault already exists with different identity keys",
              Code.FailedPrecondition,
            );
          }
          const { binding } = await sk.signBinding({
            x25519: req.identityX25519Pub ?? new Uint8Array(0),
            mlkem768: req.identityMlkem768Pub ?? new Uint8Array(0),
            ed25519: req.identityEd25519Pub ?? new Uint8Array(0),
          });
          // Re-check after async signing to model an atomic server CAS check.
          if (storedVault.exists) {
            throw new ConnectError(
              "owner key vault already exists with different identity keys",
              Code.FailedPrecondition,
            );
          }
          storedVault = create(GetKeyVaultResponseSchema, {
            exists: true,
            identityBinding: binding,
            prfWrappedMasterKey: req.prfWrappedMasterKey ?? new Uint8Array(0),
            prfSalt: req.prfSalt ?? new Uint8Array(0),
            prfCredentialId: req.prfCredentialId ?? new Uint8Array(0),
            updatedAtUnixMs: 1700000000000n,
          });
          serverVaultWrites += 1;
          return create(PutKeyVaultResponseSchema, {
            identityBinding: binding,
            updatedAtUnixMs: 1700000000000n,
          });
        },
      );

    baseA.client.getKeyVault.mockImplementation(makeSharedGetKeyVault());
    baseB.client.getKeyVault.mockImplementation(makeSharedGetKeyVault());
    baseA.client.putKeyVault.mockImplementation(
      makeSharedPutKeyVault(skA, (fp) => {
        fpA = fp;
      }),
    );
    baseB.client.putKeyVault.mockImplementation(
      makeSharedPutKeyVault(skB, (fp) => {
        fpB = fp;
      }),
    );

    const cacheA = createMemoryKeyCache();
    const cacheB = createMemoryKeyCache();

    const qcA = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const qcB = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <>
        <QueryClientProvider client={qcA}>
          <ApiProvider clients={baseA.clients}>
            <E2EEProvider
              options={{ keyCache: cacheA, rng: createDeterministicRng(11) }}
            >
              <StatusProbe label="a" />
            </E2EEProvider>
          </ApiProvider>
        </QueryClientProvider>
        <QueryClientProvider client={qcB}>
          <ApiProvider clients={baseB.clients}>
            <E2EEProvider
              options={{ keyCache: cacheB, rng: createDeterministicRng(22) }}
            >
              <StatusProbe label="b" />
            </E2EEProvider>
          </ApiProvider>
        </QueryClientProvider>
      </>,
    );

    await waitFor(() => {
      const a = screen.getByTestId("status-a").textContent ?? "";
      const b = screen.getByTestId("status-b").textContent ?? "";
      expect([a, b].sort()).toEqual([
        "locked:exists:nokit",
        "needs_setup:exists:kit",
      ]);
    });

    expect(putSeq).toBe(2);
    expect(serverVaultWrites).toBe(1);
    const aWon =
      screen.getByTestId("status-a").textContent === "needs_setup:exists:kit";
    const winnerCache = aWon ? cacheA : cacheB;
    const loserCache = aWon ? cacheB : cacheA;
    expect(await winnerCache.load()).not.toBeNull();
    // Losing tab must clear its losing MK from keyCache.
    expect(await loserCache.load()).toBeNull();
    const winnerFp = aWon ? fpA : fpB;
    const loserFp = aWon ? fpB : fpA;
    expect(winnerFp).not.toBe("");
    expect(loserFp).not.toBe("");
    expect(winnerFp).not.toBe(loserFp);
  });

  it("N1: catches manager rejections in useDecryptedContactNames and decryptNickname", async () => {
    const mock = createMockClients();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
    });
    const vault = await mock.client.getKeyVault();
    await mgr.unlockWithMasterKey(TEST_MASTER_KEY, vault.identityBinding);

    // Force decryptNickname to throw unexpectedly; hook must fall back without unhandled rejection.
    vi.spyOn(mgr, "decryptNickname")
      .mockRejectedValueOnce(new Error("boom"))
      .mockResolvedValueOnce("Good Nick");

    const contacts = [
      create(ContactSchema, {
        id: "c-bad",
        displayName: "Bad Display",
        encryptedNickname: new Uint8Array([1, 2, 3]),
      }),
      create(ContactSchema, {
        id: "c-good",
        displayName: "Good Display",
        encryptedNickname: new Uint8Array([4, 5, 6]),
      }),
    ];

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ApiProvider clients={mock.clients}>
          <E2EEProvider
            options={{
              manager: mgr,
              initialStatus: "unlocked",
              skipAutoInit: true,
            }}
          >
            <ContactNamesProbe contacts={contacts} />
          </E2EEProvider>
        </ApiProvider>
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("bad")).toHaveTextContent("Bad Display");
      expect(screen.getByTestId("good")).toHaveTextContent("Good Nick");
    });

    // decryptNickname returns displayName cleanly when requireKeys throws inside try.
    mgr.lock();
    vi.spyOn(mgr, "decryptNickname").mockRestore();
    vi.spyOn(mgr, "isUnlocked").mockReturnValue(true);
    await expect(
      mgr.decryptNickname({
        id: "c-locked",
        displayName: "Fallback Name",
        encryptedNickname: new Uint8Array([1, 2, 3]),
      }),
    ).resolves.toBe("Fallback Name");
  });

  it("claimActivePairingSession returns false when server reports payload not yet submitted", async () => {
    const mock = createMockClients();
    mock.client.createPairingSession.mockResolvedValueOnce(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pairing-pending-1",
        expiresAtUnixMs: BigInt(10_000 + PAIRING_TOKEN_TTL_MS),
      }),
    );
    mock.client.claimPairingSession.mockRejectedValueOnce(
      new ConnectError(
        "pairing payload not yet submitted",
        Code.FailedPrecondition,
      ),
    );
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      clock: () => 10_000,
    });
    await mgr.startPairingSession();

    await expect(mgr.claimActivePairingSession()).resolves.toBe(false);
    expect(mgr.isUnlocked()).toBe(false);
    expect(mgr.getActivePairingSession()?.sessionId).toBe("pairing-pending-1");
  });

  it("ignores stale out-of-order startPairingSession RPC responses after cancel and restart", async () => {
    const mock = createMockClients();
    type CreateResp = ReturnType<
      typeof create<typeof CreatePairingSessionResponseSchema>
    >;
    let resolveFirst!: (resp: CreateResp) => void;
    let resolveSecond!: (resp: CreateResp) => void;
    mock.client.createPairingSession
      .mockImplementationOnce(
        () =>
          new Promise<CreateResp>((resolve) => {
            resolveFirst = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise<CreateResp>((resolve) => {
            resolveSecond = resolve;
          }),
      );

    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      clock: () => 10_000,
    });

    const firstStart = mgr.startPairingSession();
    mgr.cancelPairingSession();
    const secondStart = mgr.startPairingSession();

    resolveSecond(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pairing-second",
        expiresAtUnixMs: BigInt(10_000 + PAIRING_TOKEN_TTL_MS),
      }),
    );
    const secondInfo = await secondStart;
    expect(secondInfo.sessionId).toBe("pairing-second");
    expect(mgr.getActivePairingSession()?.sessionId).toBe("pairing-second");

    resolveFirst(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pairing-first-stale",
        expiresAtUnixMs: BigInt(10_000 + PAIRING_TOKEN_TTL_MS),
      }),
    );
    await expect(firstStart).rejects.toThrow(/superseded or cancelled/i);
    expect(mock.client.cancelPairingSession).toHaveBeenCalledWith({
      sessionId: "pairing-first-stale",
    });
    expect(mock.client.cancelPairingSession).not.toHaveBeenCalledWith({
      sessionId: "pairing-second",
    });
    expect(mgr.getActivePairingSession()?.sessionId).toBe("pairing-second");
  });

  it("rejects non-pin ratchet_states rollback and allows recovery after resetLocalFreshnessMarks", async () => {
    const mock = createMockClients();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      generateId: () => "grp-rollback",
    });
    await mgr.initializeNewVault();

    await mgr.createGroupEncrypted("Alpha", [], []);
    const sessionId = "group-meta:grp-rollback";
    const v1 = mock.ratchetStates.get(sessionId);
    expect(v1?.version).toBe(1n);

    // Advance the row to version 2.
    await mgr.rotateGroupKeys("grp-rollback", { rotateMetaKey: true });
    const v2 = mock.ratchetStates.get(sessionId);
    expect(v2?.version).toBe(2n);

    // Simulate a compromised server (or backup restore) rolling back to version 1.
    if (v1) {
      mock.ratchetStates.set(sessionId, v1);
    }
    await expect(
      mgr.renameGroupEncrypted("grp-rollback", "Beta"),
    ).rejects.toThrow(/rollback detected/i);

    // Resetting local freshness marks allows accepting the restored server version.
    await mgr.resetLocalFreshnessMarks();
    await expect(
      mgr.renameGroupEncrypted("grp-rollback", "Beta"),
    ).resolves.toBeUndefined();
  });

  it("lazily rotates group Metadata Key before rename after a member leaves", async () => {
    const mock = createMockClients();
    const bob = createMockClients();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      generateId: () => "grp-lazy-meta",
    });
    const bobMgr = new E2EEManager({
      client: bob.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
    });
    await mgr.initializeNewVault();
    await bobMgr.initializeNewVault();
    const bobBundle = await bob.client.getKeyVault();
    const bobSpk = bob.client.uploadPreKeyBundle.mock.calls[0]?.[0];
    const bobKey = await bob.getServerKey();
    mock.client.listContacts.mockResolvedValue({
      contacts: [
        {
          id: "peer-bob",
          keyId: bobKey.keyId,
          suiteId: bobKey.suiteId,
          publicKey: bobKey.publicKey,
          displayName: "Bob",
          baseUrl: "https://bob.example",
        },
      ],
    } as never);
    mock.client.fetchPeerPreKeyBundle.mockResolvedValue({
      bundle: {
        identityBinding: bobBundle.identityBinding,
        signedPrekeyX25519Pub: bobSpk?.signedPrekeyX25519Pub,
        signedPrekeyMlkem768Pub: bobSpk?.signedPrekeyMlkem768Pub,
        signedPrekeySig: bobSpk?.signedPrekeySig,
      },
    } as never);

    await mgr.createGroupEncrypted(
      "Initial",
      ["peer-bob"],
      [
        {
          id: "peer-bob",
          keyId: bobKey.keyId,
        } as never,
      ],
    );
    expect(mock.ratchetStates.get("group-meta:grp-lazy-meta")?.version).toBe(
      1n,
    );

    // Bob leaves voluntarily (no longer returned by listGroupMembers).
    mock.client.listGroupMembers.mockResolvedValue({ members: [] } as never);
    await mgr.renameGroupEncrypted("grp-lazy-meta", "After Leave");

    // Rename lazily rotated the Metadata Key to version 2 before encrypting.
    expect(mock.ratchetStates.get("group-meta:grp-lazy-meta")?.version).toBe(
      2n,
    );
    const renameCall = mock.client.renameGroup.mock.calls.at(-1)?.[0];
    expect(renameCall?.encryptedName?.[0]).toBe(0);
    expect(renameCall?.encryptedName?.[3]).toBe(2);
  });

  it("does not overwrite an existing cached Master Key when initializeNewVault hits FailedPrecondition", async () => {
    const mock = createMockClients();
    const existingKey = new Uint8Array(32).fill(0x5a);
    const cache = createMemoryKeyCache(existingKey);
    mock.client.putKeyVault.mockRejectedValueOnce(
      new ConnectError("vault already exists", Code.FailedPrecondition),
    );

    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
    });

    await expect(mgr.initializeNewVault()).rejects.toThrow(
      /vault already exists/i,
    );

    // The previously cached Master Key must still be intact.
    const after = await cache.load();
    expect(after).not.toBeNull();
    expect(after).toEqual(existingKey);
  });

  it("does not mark messages permanently undecryptable on transient network errors and coalesces concurrent History Vault re-checks", async () => {
    const mock = createMockClients();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
    });
    await mgr.initializeNewVault();

    const makeTransitMsg = (id: string) =>
      create(MessageSchema, {
        id,
        conversationId: "conv-coalesce",
        direction: MessageDirection.INCOMING,
        senderPeerId: "peer-1",
        senderKeyId: "peer-key-1",
        transitPayload: create(EncryptedPayloadSchema, {
          cipherSuite: CIPHER_SUITE_PQXDH_DR,
          header: new Uint8Array(41),
          nonce: new Uint8Array(12),
          ciphertext: new Uint8Array(32),
        }),
      });

    // Fail the transit decrypt path with a transient RPC error.
    mock.client.listContacts.mockRejectedValue(
      new ConnectError("network blip", Code.Unavailable),
    );

    let resolveListMessages!: (
      value: ReturnType<typeof create<typeof ListMessagesResponseSchema>>,
    ) => void;
    mock.client.listMessages.mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveListMessages = resolve;
        }),
    );

    // Fire 3 concurrent failing decryptMessage calls in the same conversation.
    const p1 = mgr.decryptMessage(makeTransitMsg("m-1"));
    const p2 = mgr.decryptMessage(makeTransitMsg("m-2"));
    const p3 = mgr.decryptMessage(makeTransitMsg("m-3"));

    await waitFor(() => {
      expect(mock.client.listMessages).toHaveBeenCalledTimes(1);
    });

    resolveListMessages(
      create(ListMessagesResponseSchema, {
        messages: [],
        hasMore: false,
      }),
    );

    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
    expect(r1.ok).toBe(false);
    expect(r2.ok).toBe(false);
    expect(r3.ok).toBe(false);
    // All 3 concurrent failing messages shared a single History Vault scan.
    expect(mock.client.listMessages).toHaveBeenCalledTimes(1);
    // Because the error was transient (ConnectError), none were marked permanently undecryptable.
    expect(mgr.isMessageUndecryptable("conv-coalesce", "m-1")).toBe(false);
    expect(mgr.isMessageUndecryptable("conv-coalesce", "m-2")).toBe(false);
    expect(mgr.isMessageUndecryptable("conv-coalesce", "m-3")).toBe(false);
  });

  it("#31: cleans up early keyCache masterKey if putKeyVault fails with a non-FailedPrecondition error", async () => {
    const mock = createMockClients();
    mock.client.putKeyVault.mockRejectedValueOnce(
      new ConnectError("disk full", Code.Internal),
    );
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      rng: makeSeededRng(5101),
    });

    await expect(mgr.initializeNewVault()).rejects.toThrow(/disk full/i);
    expect(await cache.load()).toBeNull();
    expect(mgr.isUnlocked()).toBe(false);
  });

  it("#31: fences in-flight boot() against signOut() so stale completion does not flip state to unlocked", async () => {
    const mock = createMockClients();
    const seedMgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      rng: makeSeededRng(5102),
    });
    await seedMgr.initializeNewVault();
    const savedVault = await mock.client.getKeyVault();
    const cachedMk = (await seedMgr.keyCache.load()) as Uint8Array;

    let resolveGetVault!: (value: typeof savedVault) => void;
    mock.client.getKeyVault.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveGetVault = resolve;
        }),
    );

    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(cachedMk),
      rng: makeSeededRng(5103),
    });

    const bootPromise = mgr.boot();
    await mgr.signOut();
    resolveGetVault(savedVault);
    await bootPromise;

    expect(mgr.isUnlocked()).toBe(false);
    expect(mgr.getVaultState().phase).toBe("locked");
  });

  it("#32: deduplicates concurrent claimActivePairingSession before RPC and expires pairing eagerly", async () => {
    let nowMs = 1_700_000_000_000;
    const mock = createMockClients();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      clock: () => nowMs,
      rng: makeSeededRng(5104),
    });
    mgr.setInitialStatus("locked");

    let resolveClaim!: (
      value: ReturnType<
        typeof create<typeof ClaimPairingSessionResponseSchema>
      >,
    ) => void;
    mock.client.createPairingSession.mockResolvedValueOnce(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pair-dedup-1",
        expiresAtUnixMs: BigInt(nowMs + 5000),
      }),
    );
    mock.client.claimPairingSession.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveClaim = resolve;
        }),
    );

    await mgr.startPairingSession();
    expect(mgr.getPairingState().phase).toBe("active");

    // Two concurrent claim calls must only issue a single claimPairingSession RPC.
    const c1 = mgr.claimActivePairingSession();
    const c2 = mgr.claimActivePairingSession();
    expect(mock.client.claimPairingSession).toHaveBeenCalledTimes(1);
    expect(mgr.getPairingState().phase).toBe("unlocking");

    // Resolve with invalid/empty payload -> both promises see the same rejection.
    resolveClaim(
      create(ClaimPairingSessionResponseSchema, {
        sealedMkPayload: new Uint8Array(0),
      }),
    );
    await expect(c1).rejects.toThrow();
    await expect(c2).rejects.toThrow();

    // Advancing clock past expiry causes getActivePairingSession() to expire eagerly.
    nowMs += 6000;
    expect(mgr.getActivePairingSession()).toBeNull();
    expect(mgr.getPairingState().phase).toBe("expired");
  });

  it("#32: completePairingWithPayload unlocks after racing claim returns FailedPrecondition, and ignores stale sessionId", async () => {
    const nowMs = 1_700_000_000_000;
    const mock = createMockClients();

    // Initialize a real vault with an approver manager so we can seal a valid pairing payload.
    const approver = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      clock: () => nowMs,
      rng: makeSeededRng(5201),
    });
    await approver.initializeNewVault();
    const savedVault = await mock.client.getKeyVault();

    const receiver = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: createMemoryKeyCache(),
      clock: () => nowMs,
      rng: makeSeededRng(5202),
    });
    receiver.setInitialStatus("locked");

    mock.client.createPairingSession.mockResolvedValueOnce(
      create(CreatePairingSessionResponseSchema, {
        sessionId: "pair-race-1",
        expiresAtUnixMs: BigInt(nowMs + 60_000),
      }),
    );
    const session = await receiver.startPairingSession();

    // Approver prepares and seals the master key payload for this session.
    const preview = await approver.preparePairingApproval(session.uri);
    await approver.approvePairingRequest(preview);
    const sealedPayload =
      mock.client.submitPairingPayload.mock.calls.at(-1)?.[0]
        ?.sealedMkPayload ?? new Uint8Array(0);
    expect(sealedPayload.byteLength).toBeGreaterThan(0);

    // Start claimActivePairingSession and hold it in flight.
    let rejectClaim!: (err: unknown) => void;
    mock.client.claimPairingSession.mockImplementationOnce(
      () =>
        new Promise((_resolve, reject) => {
          rejectClaim = reject;
        }),
    );
    const claimPromise = receiver.claimActivePairingSession(
      savedVault.identityBinding,
    );

    // A stale sessionId must return false immediately without attaching to the active claim.
    await expect(
      receiver.completePairingWithPayload(
        "stale-session-id",
        sealedPayload,
        savedVault.identityBinding,
      ),
    ).resolves.toBe(false);

    // Now SSE delivers the real payload for pair-race-1 while claim is still in flight.
    const ssePromise = receiver.completePairingWithPayload(
      "pair-race-1",
      sealedPayload,
      savedVault.identityBinding,
    );

    // The racing claim returns FailedPrecondition (not yet approved on the server poll).
    rejectClaim(new ConnectError("not ready", Code.FailedPrecondition));

    await expect(claimPromise).resolves.toBe(false);
    await expect(ssePromise).resolves.toBe(true);
    expect(receiver.isUnlocked()).toBe(true);
    expect(receiver.getVaultState().phase).toBe("unlocked");
  });

  it("does not clobber an active unlocked session when a cancelled initializeNewVault settles after signOut + unlockWithMasterKey", async () => {
    const mock = createMockClients();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      clock: () => 1_700_000_000_000,
      rng: makeSeededRng(5203),
    });

    let resolvePutVault!: (
      resp: Awaited<ReturnType<typeof mock.client.putKeyVault>>,
    ) => void;
    mock.client.putKeyVault.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolvePutVault = resolve;
        }),
    );

    const initPromise = mgr.initializeNewVault();
    await waitFor(() => {
      expect(mock.client.putKeyVault).toHaveBeenCalledTimes(1);
    });

    // Sign out and unlock with a known master key while putKeyVault is still in flight.
    const savedVault = await mock.client.getKeyVault();
    await mgr.signOut();
    await mgr.unlockWithMasterKey(TEST_MASTER_KEY, savedVault.identityBinding);
    expect(mgr.isUnlocked()).toBe(true);
    expect(mgr.getVaultState().phase).toBe("unlocked");

    // Now the stale putKeyVault settles, triggering cleanupEarlyKey().
    resolvePutVault({} as never);
    await expect(initPromise).rejects.toThrow(/cancelled/i);

    // Active unlocked session's keys and cache must remain intact.
    expect(mgr.isUnlocked()).toBe(true);
    expect(mgr.getVaultState().phase).toBe("unlocked");
    expect(await cache.load()).toEqual(TEST_MASTER_KEY);
    const kit = await mgr.getRecoveryKit();
    expect(kit.recoveryText).toBe(await encodeRecoveryKitText(TEST_MASTER_KEY));
  });

  it("fences inflightInit across lock() so a new initializeNewVault does not attach to a cancelled init", async () => {
    const mock = createMockClients();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      clock: () => 1_700_000_000_000,
      rng: makeSeededRng(5204),
    });

    let resolveFirstPut!: (
      resp: Awaited<ReturnType<typeof mock.client.putKeyVault>>,
    ) => void;
    mock.client.putKeyVault.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveFirstPut = resolve;
        }),
    );

    const firstInit = mgr.initializeNewVault();
    await waitFor(() => {
      expect(mock.client.putKeyVault).toHaveBeenCalledTimes(1);
    });

    // Lock while first initializeNewVault is still waiting on putKeyVault.
    mgr.lock();

    // Starting a new initializeNewVault must launch a fresh init rather than
    // reusing the cancelled promise from the previous epoch.
    const secondInit = mgr.initializeNewVault();
    await waitFor(() => {
      expect(mock.client.putKeyVault).toHaveBeenCalledTimes(2);
    });

    const secondKit = await secondInit;
    expect(secondKit.recoveryText.length).toBeGreaterThan(0);
    expect(mgr.isUnlocked()).toBe(true);

    // Settling the first cancelled init must reject it without clearing or
    // disturbing the active second session.
    resolveFirstPut({} as never);
    await expect(firstInit).rejects.toThrow(/cancelled/i);
    expect(mgr.isUnlocked()).toBe(true);
    expect(await mgr.getRecoveryKit()).toEqual(secondKit);
  });

  it("does not wipe keyCache when a cancelled unlockWithMasterKey finishes keyCache.save() after rapid lock + re-unlock", async () => {
    const mock = createMockClients();
    const baseCache = createMemoryKeyCache();
    let releaseFirstSave!: () => void;
    let saveCalls = 0;
    let clearCalls = 0;
    const controlledCache: KeyCache = {
      load: () => baseCache.load(),
      save: async (mk) => {
        saveCalls += 1;
        if (saveCalls === 1) {
          await new Promise<void>((resolve) => {
            releaseFirstSave = resolve;
          });
        }
        await baseCache.save(mk);
      },
      clear: async () => {
        clearCalls += 1;
        await baseCache.clear();
      },
    };

    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: controlledCache,
      clock: () => 1_700_000_000_000,
      rng: makeSeededRng(5205),
    });

    const savedVault = await mock.client.getKeyVault();

    // Start first unlock; it will pause inside keyCache.save().
    const firstUnlock = mgr.unlockWithMasterKey(
      TEST_MASTER_KEY,
      savedVault.identityBinding,
    );
    await waitFor(() => {
      expect(saveCalls).toBe(1);
    });

    // Rapidly lock and re-unlock with the valid master key.
    mgr.lock();
    await mgr.unlockWithMasterKey(TEST_MASTER_KEY, savedVault.identityBinding);
    expect(mgr.isUnlocked()).toBe(true);
    expect(await baseCache.load()).toEqual(TEST_MASTER_KEY);

    // Now release the first (cancelled) save; it must reject without calling keyCache.clear().
    releaseFirstSave();
    await expect(firstUnlock).rejects.toThrow(/cancelled/i);
    expect(clearCalls).toBe(0);
    expect(mgr.isUnlocked()).toBe(true);
    expect(await baseCache.load()).toEqual(TEST_MASTER_KEY);
  });

  it("derives getPairingState() from vaultState and does not leak pairing state outside locked phase", async () => {
    const mock = createMockClients();
    const cache = createMemoryKeyCache();
    const mgr = new E2EEManager({
      client: mock.client as unknown as ClientApiClient,
      keyCache: cache,
      clock: () => 1_700_000_000_000,
      rng: makeSeededRng(5206),
    });

    // Outside locked phase ("checking" / "unlocked"), pairingState is always idle.
    expect(mgr.getVaultState().phase).toBe("checking");
    expect(mgr.getPairingState()).toEqual({ phase: "idle" });

    // Triggering a failed startPairingSession while unlocked must not leak error state.
    const savedVault = await mock.client.getKeyVault();
    await mgr.unlockWithMasterKey(TEST_MASTER_KEY, savedVault.identityBinding);
    expect(mgr.getVaultState().phase).toBe("unlocked");
    expect(mgr.getPairingState()).toEqual({ phase: "idle" });

    mock.client.createPairingSession.mockRejectedValueOnce(
      new Error("network down"),
    );
    await expect(mgr.startPairingSession()).rejects.toThrow("network down");
    expect(mgr.getVaultState().phase).toBe("unlocked");
    expect(mgr.getPairingState()).toEqual({ phase: "idle" });

    // Transitioning to locked must start cleanly in idle pairing state.
    mgr.lock();
    expect(mgr.getVaultState()).toEqual({
      phase: "locked",
      pairing: { phase: "idle" },
    });
    expect(mgr.getPairingState()).toEqual({ phase: "idle" });

    // Failing startPairingSession while locked updates vaultState.pairing and getPairingState().
    mock.client.createPairingSession.mockRejectedValueOnce(
      new Error("locked error"),
    );
    await expect(mgr.startPairingSession()).rejects.toThrow("locked error");
    expect(mgr.getPairingState().phase).toBe("error");
    expect(mgr.getVaultState()).toEqual({
      phase: "locked",
      pairing: mgr.getPairingState(),
    });
  });
});
