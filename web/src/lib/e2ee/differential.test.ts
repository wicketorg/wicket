// @vitest-environment node
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  base64Decode,
  base64Encode,
  CIPHER_SUITE_PQXDH_DR,
  CIPHER_SUITE_SK_DIST,
  CONTENT_TYPE_SK_DIST,
  equalBytes,
  hexDecode,
  hexEncode,
  KEY_BYTES,
  MLKEM768_SEED_BYTES,
  NONCE_BYTES,
  type Rng,
  SUITE_MLDSA65_ED25519_V1,
  utf8Encode,
  X25519_KEY_BYTES,
} from "./bytes";
import {
  decodeRecoveryKitText,
  decodeRecoveryKitUri,
  deriveOwnerIdentity,
  encodeRecoveryKitText,
  encodeRecoveryKitUri,
  getOwnerIdentityPublicKeys,
  signOneTimePreKey,
  signSignedPreKey,
  unwrapMasterKeyWithPrf,
  verifyOneTimePreKey,
  verifyOwnerE2EEBinding,
  verifySignedPreKey,
  wrapMasterKeyWithPrf,
} from "./keys";
import { padInnerPlaintext, unpadInnerPlaintext } from "./padding";
import { pqxdhInitiate, pqxdhRespond } from "./pqxdh";
import { mlkem768KeyGen, x25519KeyPairFromSeed } from "./primitives";
import {
  initInitiatorSession,
  initResponderSession,
  parseRatchetHeader,
  type RatchetCipherSuite,
  type RatchetInitExt,
  type RatchetState,
  ratchetDecrypt,
  ratchetEncrypt,
  shouldInitiatorWin,
} from "./ratchet";
import {
  createReceiverSenderKeyState,
  createSenderKeyReceiverStore,
  decodeGroupMetaKeyBody,
  decodeSenderKeyDistributionBody,
  decryptGroupName,
  encodeGroupMetaKeyBody,
  encodeSenderKeyDistributionBody,
  encryptGroupName,
  type GroupMetaKey,
  installSenderKeyDistribution,
  type SenderKeyReceiverStoreState,
  type SenderKeyState,
  senderKeyDecrypt,
  senderKeyEncrypt,
} from "./sender-keys";
import { makeSeededRng, makeTestServerKeyPair } from "./test-helpers";
import {
  decryptContactNickname,
  decryptRatchetState,
  decryptVaultMessage,
  encryptContactNickname,
  encryptRatchetState,
  encryptVaultMessage,
} from "./vault";

interface DifferentialSuite {
  version: number;
  generated_by: string;
  transcripts: DifferentialTranscript[];
}

interface DifferentialTranscript {
  version: number;
  suite_id?: string;
  alice_signing_key_id: string;
  bob_signing_key_id: string;
  alice_server_pub_key_hex?: string;
  bob_server_pub_key_hex?: string;
  alice_binding_sig_hex?: string;
  bob_binding_sig_hex?: string;
  alice_binding_proto_hex?: string;
  alice_master_key: string;
  bob_master_key: string;
  alice_owner_identity_id?: string;
  bob_owner_identity_id?: string;
  bob_spk_x25519_seed: string;
  bob_spk_mlkem768_seed: string;
  bob_spk_sig_hex?: string;
  onetime_prekey_id: number;
  bob_opk_x25519_seed?: string;
  bob_opk_mlkem768_seed?: string;
  bob_opk_sig_hex?: string;
  alice_ephemeral_x25519_seed: string;
  alice_initial_dh_seed: string;
  expected_pqxdh_shared_secret: string;
  conversation_id: string;
  group_id: string;
  dm_steps: DifferentialDMStep[];
  group_steps: DifferentialGrpStep[];
  simultaneous_init?: DiffSimultaneousInit;
  vault_check?: DiffVaultCheck;
  ratchet_state_check?: DiffStateCheck;
  nickname_check?: DiffNicknameCheck;
  prf_wrap_check?: DiffPRFWrapCheck;
  recovery_kit_check?: DiffRecoveryKitCheck;
  group_meta_body_check?: DiffGroupMetaCheck;
  padding_checks?: DiffPaddingCheck[];
  tie_break_checks?: DiffTieBreakCheck[];
}

interface DiffSimultaneousInit {
  conversation_id: string;
  alice_spk_x25519_seed: string;
  alice_spk_mlkem768_seed: string;
  alice_spk_sig_hex: string;
  alice_binding_proto_hex: string;
  bob_binding_proto_hex: string;
  alice_ephemeral_x25519_seed: string;
  alice_initial_dh_seed: string;
  bob_ephemeral_x25519_seed: string;
  bob_initial_dh_seed: string;
  expected_alice_init_secret: string;
  expected_bob_init_secret: string;
  winner: "alice" | "bob";
  alice_init_msg: DifferentialDMStep;
  bob_init_msg: DifferentialDMStep;
  loser_reply_dh_seed: string;
  loser_reply_msg: DifferentialDMStep;
  winner_followup_dh_seed: string;
  winner_followup_msg: DifferentialDMStep;
}

interface DifferentialDMStep {
  id: string;
  op: "encrypt" | "decrypt" | "expect_fail";
  direction: "alice_to_bob" | "bob_to_alice";
  ref_id?: string;
  cipher_suite?: RatchetCipherSuite;
  message_id?: string;
  content_type?: string;
  body_b64?: string;
  header_hex?: string;
  nonce_hex?: string;
  cipher_hex?: string;
  next_dh_seed?: string;
  expected_error?: string;
}

interface DifferentialGrpStep {
  id: string;
  op:
    | "init_sender_key"
    | "encrypt"
    | "decrypt"
    | "rotate"
    | "rename_group"
    | "decrypt_group_name"
    | "expect_decrypt_fail"
    | "expect_group_name_fail"
    | "expect_meta_key_fail";
  sender?: string;
  receiver?: string;
  ref_id?: string;
  message_id?: string;
  content_type?: string;
  body_b64?: string;
  chain_id_hex?: string;
  chain_key_hex?: string;
  iteration?: number;
  meta_key_version?: number;
  meta_key_hex?: string;
  group_name?: string;
  header_hex?: string;
  nonce_hex?: string;
  cipher_hex?: string;
  enc_name_hex?: string;
  expected_error?: string;
}

interface NegativeVectorSuite {
  version: number;
  generated_by: string;
  forged_fresh_initiator?: {
    name: string;
    shared_secret_hex: string;
    bob_spk_x25519_pub_hex: string;
    alice_initial_dh_seed_hex: string;
    alice_master_key_hex: string;
    onetime_prekey_id: number;
    ephemeral_x25519_pub_hex: string;
    kem_ciphertext_hex: string;
    owner_e2ee_binding_proto_hex: string;
    cipher_suite: RatchetCipherSuite;
    sender_identity_id: string;
    recipient_identity_id: string;
    conversation_id: string;
    message_id: string;
    header_hex: string;
    nonce_hex: string;
    cipher_hex: string;
    expected_error: string;
  };
  recovery_kit_cases: Array<{
    name: string;
    input: string;
    is_uri: boolean;
    expected_error: string;
  }>;
  group_meta_key_cases: Array<{
    name: string;
    initial_keys: Array<{
      version: number;
      key_hex: string;
      chain_id_hex: string;
      chain_key_hex: string;
    }>;
    attempt: {
      version: number;
      key_hex: string;
      chain_id_hex: string;
      chain_key_hex: string;
    };
    expected_error: string;
  }>;
  dr_tampered_aad_cases: Array<{
    name: string;
    shared_secret_hex: string;
    bob_spk_x25519_seed_hex: string;
    cipher_suite: RatchetCipherSuite;
    sender_identity_id: string;
    recipient_identity_id: string;
    conversation_id: string;
    message_id: string;
    header_hex: string;
    nonce_hex: string;
    cipher_hex: string;
    expected_error: string;
  }>;
  sk_tampered_aad_cases: Array<{
    name: string;
    chain_id_hex: string;
    chain_key_hex: string;
    iteration: number;
    sender_ed25519_pub_hex: string;
    sender_identity_id: string;
    group_id: string;
    message_id: string;
    header_hex: string;
    nonce_hex: string;
    cipher_hex: string;
    expected_error: string;
  }>;
  pqxdh_invalid_mode_cases: Array<{
    name: string;
    op: "initiate" | "respond";
    suite_id: string;
    alice_signing_key_id: string;
    bob_signing_key_id: string;
    alice_server_pub_hex: string;
    bob_server_pub_hex: string;
    alice_binding_sig_hex: string;
    bob_binding_sig_hex: string;
    alice_master_key_hex: string;
    bob_master_key_hex: string;
    bob_spk_x25519_seed_hex: string;
    bob_spk_mlkem768_seed_hex: string;
    bob_spk_sig_hex: string;
    onetime_prekey_id: number;
    bob_opk_x25519_seed_hex?: string;
    bob_opk_mlkem768_seed_hex?: string;
    bob_opk_sig_hex?: string;
    ephemeral_x25519_pub_hex?: string;
    kem_ciphertext_hex?: string;
    expected_error: string;
  }>;
  responder_init_invalid_cases: Array<{
    name: string;
    shared_secret_hex: string;
    bob_spk_x25519_seed_hex: string;
    accepted_ek_a_pub_hex?: string;
    accepted_kem_ct_hex?: string;
    accepted_opk_id: number;
    expected_error: string;
  }>;
}

interface DiffVaultCheck {
  master_key_hex: string;
  conversation_id: string;
  message_id: string;
  content_type: string;
  body_b64: string;
  nonce_hex: string;
  cipher_hex: string;
}

interface DiffStateCheck {
  master_key_hex: string;
  session_id: string;
  version: number;
  plain_b64: string;
  nonce_hex: string;
  cipher_hex: string;
}

interface DiffNicknameCheck {
  master_key_hex: string;
  peer_public_id: string;
  nickname: string;
  nonce_hex: string;
  blob_hex: string;
}

interface DiffPRFWrapCheck {
  master_key_hex: string;
  prf_out_hex: string;
  prf_salt_hex: string;
  credential_id_hex: string;
  nonce_hex: string;
  wrapped_hex: string;
}

interface DiffRecoveryKitCheck {
  master_key_hex: string;
  text: string;
  uri: string;
}

interface DiffGroupMetaCheck {
  meta_key_version: number;
  meta_key_hex: string;
  body_hex: string;
}

interface DiffPaddingCheck {
  content_type: string;
  body_b64: string;
  padded_len: number;
  padded_hex: string;
}

interface DiffTieBreakCheck {
  local_id: string;
  remote_id: string;
  keep_initiator: boolean;
}

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const TESTDATA_DIR = resolve(TEST_DIR, "../../../../internal/e2ee/testdata");
const GO_FIXTURE_PATH = resolve(TESTDATA_DIR, "differential_go.json");
const TS_FIXTURE_PATH = resolve(TESTDATA_DIR, "differential_ts.json");
const NEGATIVE_VECTORS_PATH = resolve(TESTDATA_DIR, "negative_vectors.json");

const TS_SEEDS: ReadonlyArray<{
  seed: number;
  withOpk: boolean;
  withSimultaneousInit: boolean;
}> = [
  { seed: 24680, withOpk: false, withSimultaneousInit: false },
  { seed: 24680, withOpk: true, withSimultaneousInit: false },
  { seed: 13579, withOpk: false, withSimultaneousInit: false },
  { seed: 13579, withOpk: true, withSimultaneousInit: false },
  { seed: 88888, withOpk: false, withSimultaneousInit: true },
];

function expectedErrorPattern(kind: string | undefined): RegExp {
  switch (kind) {
    case "duplicate_or_stale_message":
      return /DuplicateOrStaleMessage/;
    case "sender_key_mismatch":
      return /SenderKeyMismatch/;
    case "missing_group_meta_key":
      return /Missing group metadata key/;
    case "stale_meta_key_version":
      return /StaleMetaKeyVersion/;
    case "meta_key_conflict":
      return /MetaKeyConflict/;
    case "decrypt_failed":
      return /AeadFailed/;
    case "invalid_signature":
      return /InvalidSignature/;
    case "no_receiving_chain":
    case "invalid_state":
      return /InvalidState/;
    case "invalid_recovery_kit":
      return /recovery kit/i;
    default:
      throw new Error(`Missing or unknown expected_error: ${String(kind)}`);
  }
}

async function expectRejectsWithKind(
  promise: Promise<unknown>,
  expectedError: string | undefined,
  label: string,
): Promise<void> {
  const pattern = expectedErrorPattern(expectedError);
  let thrown: unknown;
  let didThrow = false;
  try {
    await promise;
  } catch (err) {
    didThrow = true;
    thrown = err;
  }
  expect(didThrow, `${label}: expected rejection (${expectedError})`).toBe(
    true,
  );
  const msg = thrown instanceof Error ? thrown.message : String(thrown);
  expect(msg, `${label}: error message`).toMatch(pattern);
}

function fixedRng(...chunks: Uint8Array[]): Rng {
  let idx = 0;
  return (length: number): Uint8Array => {
    const next = chunks[idx];
    idx += 1;
    if (!next || next.byteLength !== length) {
      throw new Error(
        `Unexpected RNG request: index=${idx - 1} want=${length} got=${next?.byteLength}`,
      );
    }
    return next.slice();
  };
}

function required<T>(value: T | undefined, label: string): T {
  if (value === undefined) {
    throw new Error(`Missing required field: ${label}`);
  }
  return value;
}

async function verifyDifferentialTranscript(
  tx: DifferentialTranscript,
): Promise<void> {
  expect(tx.version).toBe(2);

  const aliceMK = hexDecode(tx.alice_master_key);
  const bobMK = hexDecode(tx.bob_master_key);
  const aliceId = await deriveOwnerIdentity(aliceMK);
  const bobId = await deriveOwnerIdentity(bobMK);
  if (tx.alice_owner_identity_id) {
    expect(aliceId.ownerIdentityId).toBe(tx.alice_owner_identity_id);
  }
  if (tx.bob_owner_identity_id) {
    expect(bobId.ownerIdentityId).toBe(tx.bob_owner_identity_id);
  }

  expect(
    await verifyOwnerE2EEBinding(
      tx.suite_id ?? SUITE_MLDSA65_ED25519_V1,
      hexDecode(
        required(tx.alice_server_pub_key_hex, "alice_server_pub_key_hex"),
      ),
      tx.alice_signing_key_id,
      hexDecode(required(tx.alice_binding_sig_hex, "alice_binding_sig_hex")),
      getOwnerIdentityPublicKeys(aliceId),
    ),
  ).toBe(true);
  expect(
    await verifyOwnerE2EEBinding(
      tx.suite_id ?? SUITE_MLDSA65_ED25519_V1,
      hexDecode(required(tx.bob_server_pub_key_hex, "bob_server_pub_key_hex")),
      tx.bob_signing_key_id,
      hexDecode(required(tx.bob_binding_sig_hex, "bob_binding_sig_hex")),
      getOwnerIdentityPublicKeys(bobId),
    ),
  ).toBe(true);

  const bobSpkX = await x25519KeyPairFromSeed(
    hexDecode(tx.bob_spk_x25519_seed),
  );
  const bobSpkKemSeed = hexDecode(tx.bob_spk_mlkem768_seed);
  const bobSpkKem = mlkem768KeyGen(bobSpkKemSeed);
  if (tx.bob_spk_sig_hex) {
    const spkSig = hexDecode(tx.bob_spk_sig_hex);
    expect(
      await verifySignedPreKey(
        bobId.ed25519.publicKey,
        bobSpkX.publicKey,
        bobSpkKem.publicKey,
        spkSig,
      ),
    ).toBe(true);
    const reSigned = await signSignedPreKey(
      bobId.ed25519.privateKey,
      bobSpkX.publicKey,
      bobSpkKem.publicKey,
    );
    expect(hexEncode(reSigned)).toBe(tx.bob_spk_sig_hex);
  }
  if (tx.onetime_prekey_id !== 0) {
    const opkX = await x25519KeyPairFromSeed(
      hexDecode(required(tx.bob_opk_x25519_seed, "bob_opk_x25519_seed")),
    );
    const opkKem = mlkem768KeyGen(
      hexDecode(required(tx.bob_opk_mlkem768_seed, "bob_opk_mlkem768_seed")),
    );
    expect(
      await verifyOneTimePreKey(
        bobId.ed25519.publicKey,
        tx.onetime_prekey_id,
        opkX.publicKey,
        opkKem.publicKey,
        hexDecode(required(tx.bob_opk_sig_hex, "bob_opk_sig_hex")),
      ),
    ).toBe(true);
  }

  await verifyDMSteps(tx, aliceId, bobId, bobSpkX, bobSpkKem, bobSpkKemSeed);
  await verifyGroupSteps(tx, aliceId, bobId);
  if (tx.simultaneous_init) {
    await verifySimultaneousInit(
      tx,
      aliceId,
      bobId,
      bobSpkX,
      bobSpkKem,
      bobSpkKemSeed,
    );
  }
  await verifyLocalChecks(tx);
}

async function verifySimultaneousInit(
  tx: DifferentialTranscript,
  aliceId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
  bobId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
  bobSpkX: Awaited<ReturnType<typeof x25519KeyPairFromSeed>>,
  bobSpkKem: ReturnType<typeof mlkem768KeyGen>,
  bobSpkKemSeed: Uint8Array,
): Promise<void> {
  const sim = required(tx.simultaneous_init, "simultaneous_init");
  const aliceSpkX = await x25519KeyPairFromSeed(
    hexDecode(sim.alice_spk_x25519_seed),
  );
  const aliceSpkKemSeed = hexDecode(sim.alice_spk_mlkem768_seed);
  const aliceSpkKem = mlkem768KeyGen(aliceSpkKemSeed);
  expect(
    await verifySignedPreKey(
      aliceId.ed25519.publicKey,
      aliceSpkX.publicKey,
      aliceSpkKem.publicKey,
      hexDecode(sim.alice_spk_sig_hex),
    ),
  ).toBe(true);

  const aHdr = parseRatchetHeader(
    hexDecode(required(sim.alice_init_msg.header_hex, "sim.alice_init_msg")),
  );
  const bHdr = parseRatchetHeader(
    hexDecode(required(sim.bob_init_msg.header_hex, "sim.bob_init_msg")),
  );
  const aInitExt = required(aHdr.initExt, "sim.alice_init_msg.initExt");
  const bInitExt = required(bHdr.initExt, "sim.bob_init_msg.initExt");
  expect(aHdr.flags).toBe(0x01);
  expect(bHdr.flags).toBe(0x01);

  const aliceInitSk = await pqxdhRespond({
    suiteId: tx.suite_id ?? SUITE_MLDSA65_ED25519_V1,
    aliceSigningKeyId: tx.alice_signing_key_id,
    bobSigningKeyId: tx.bob_signing_key_id,
    aliceServerPubKey: hexDecode(
      required(tx.alice_server_pub_key_hex, "alice_server_pub_key_hex"),
    ),
    aliceBindingSigningKeyId: tx.alice_signing_key_id,
    aliceBindingSignature: hexDecode(
      required(tx.alice_binding_sig_hex, "alice_binding_sig_hex"),
    ),
    aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
    bobIdentity: bobId,
    signedPreKeyX25519: bobSpkX,
    signedPreKeyMlkem768: bobSpkKem,
    signedPreKeyMlkem768Seed: bobSpkKemSeed,
    onetimePreKeyId: aInitExt.onetimePreKeyId,
    ephemeralX25519Pub: aInitExt.ephemeralX25519Pub,
    kemCiphertext: aInitExt.kemCiphertext,
  });
  expect(hexEncode(aliceInitSk)).toBe(sim.expected_alice_init_secret);

  const bobInitSk = await pqxdhRespond({
    suiteId: tx.suite_id ?? SUITE_MLDSA65_ED25519_V1,
    aliceSigningKeyId: tx.bob_signing_key_id,
    bobSigningKeyId: tx.alice_signing_key_id,
    aliceServerPubKey: hexDecode(
      required(tx.bob_server_pub_key_hex, "bob_server_pub_key_hex"),
    ),
    aliceBindingSigningKeyId: tx.bob_signing_key_id,
    aliceBindingSignature: hexDecode(
      required(tx.bob_binding_sig_hex, "bob_binding_sig_hex"),
    ),
    aliceIdentityPublic: getOwnerIdentityPublicKeys(bobId),
    bobIdentity: aliceId,
    signedPreKeyX25519: aliceSpkX,
    signedPreKeyMlkem768: aliceSpkKem,
    signedPreKeyMlkem768Seed: aliceSpkKemSeed,
    onetimePreKeyId: bInitExt.onetimePreKeyId,
    ephemeralX25519Pub: bInitExt.ephemeralX25519Pub,
    kemCiphertext: bInitExt.kemCiphertext,
  });
  expect(hexEncode(bobInitSk)).toBe(sim.expected_bob_init_secret);

  const aliceWins = shouldInitiatorWin(
    tx.alice_signing_key_id,
    tx.bob_signing_key_id,
  );
  expect(sim.winner).toBe(aliceWins ? "alice" : "bob");

  const aliceIdentityId = tx.alice_owner_identity_id ?? aliceId.ownerIdentityId;
  const bobIdentityId = tx.bob_owner_identity_id ?? bobId.ownerIdentityId;
  const winnerId = aliceWins ? aliceIdentityId : bobIdentityId;
  const loserId = aliceWins ? bobIdentityId : aliceIdentityId;
  const winnerInitMsg = aliceWins ? sim.alice_init_msg : sim.bob_init_msg;

  let winnerSess: RatchetState = aliceWins
    ? await initInitiatorSession(aliceInitSk, bobSpkX.publicKey, {
        dhs: await x25519KeyPairFromSeed(hexDecode(sim.alice_initial_dh_seed)),
        initExt: aInitExt,
      })
    : await initInitiatorSession(bobInitSk, aliceSpkX.publicKey, {
        dhs: await x25519KeyPairFromSeed(hexDecode(sim.bob_initial_dh_seed)),
        initExt: bInitExt,
      });
  let loserSess: RatchetState = aliceWins
    ? await initResponderSession(aliceInitSk, bobSpkX)
    : await initResponderSession(bobInitSk, aliceSpkX);

  const verifyEnc = async (
    sess: RatchetState,
    senderIdentityId: string,
    recipientIdentityId: string,
    st: DifferentialDMStep,
  ) => {
    const res = await ratchetEncrypt(
      sess,
      {
        cipherSuite: st.cipher_suite ?? CIPHER_SUITE_PQXDH_DR,
        senderIdentityId,
        recipientIdentityId,
        conversationId: sim.conversation_id,
        messageId: required(st.message_id, `${st.id}.message_id`),
      },
      {
        contentType: required(st.content_type, `${st.id}.content_type`),
        body: base64Decode(required(st.body_b64, `${st.id}.body_b64`)),
      },
      hexDecode(required(st.nonce_hex, `${st.id}.nonce_hex`)),
    );
    expect(hexEncode(res.envelope.header), `sim ${st.id} header`).toBe(
      st.header_hex,
    );
    expect(hexEncode(res.envelope.ciphertext), `sim ${st.id} cipher`).toBe(
      st.cipher_hex,
    );
    return res;
  };

  const winInitEnc = await verifyEnc(
    winnerSess,
    winnerId,
    loserId,
    winnerInitMsg,
  );
  winnerSess = winInitEnc.state;
  const loserDecInit = await ratchetDecrypt(
    loserSess,
    {
      cipherSuite: winInitEnc.envelope.cipherSuite,
      senderIdentityId: winnerId,
      recipientIdentityId: loserId,
      conversationId: sim.conversation_id,
      messageId: required(winnerInitMsg.message_id, "winnerInitMsg.message_id"),
    },
    winInitEnc.envelope,
    hexDecode(sim.loser_reply_dh_seed),
  );
  expect(hexEncode(loserDecInit.plaintext.body)).toBe(
    hexEncode(base64Decode(required(winnerInitMsg.body_b64, "body_b64"))),
  );
  loserSess = loserDecInit.state;

  const loserReplyEnc = await verifyEnc(
    loserSess,
    loserId,
    winnerId,
    sim.loser_reply_msg,
  );
  loserSess = loserReplyEnc.state;
  const winnerDecReply = await ratchetDecrypt(
    winnerSess,
    {
      cipherSuite: loserReplyEnc.envelope.cipherSuite,
      senderIdentityId: loserId,
      recipientIdentityId: winnerId,
      conversationId: sim.conversation_id,
      messageId: required(
        sim.loser_reply_msg.message_id,
        "loser_reply_msg.message_id",
      ),
    },
    loserReplyEnc.envelope,
    hexDecode(sim.winner_followup_dh_seed),
  );
  expect(hexEncode(winnerDecReply.plaintext.body)).toBe(
    hexEncode(
      base64Decode(required(sim.loser_reply_msg.body_b64, "reply.body_b64")),
    ),
  );
  winnerSess = winnerDecReply.state;

  const winFollowEnc = await verifyEnc(
    winnerSess,
    winnerId,
    loserId,
    sim.winner_followup_msg,
  );
  expect(winFollowEnc.envelope.header[0]).toBe(0x00);
  const loserDecFollow = await ratchetDecrypt(
    loserSess,
    {
      cipherSuite: winFollowEnc.envelope.cipherSuite,
      senderIdentityId: winnerId,
      recipientIdentityId: loserId,
      conversationId: sim.conversation_id,
      messageId: required(
        sim.winner_followup_msg.message_id,
        "winner_followup_msg.message_id",
      ),
    },
    winFollowEnc.envelope,
  );
  expect(hexEncode(loserDecFollow.plaintext.body)).toBe(
    hexEncode(
      base64Decode(
        required(sim.winner_followup_msg.body_b64, "followup.body_b64"),
      ),
    ),
  );
}

async function verifyDMSteps(
  tx: DifferentialTranscript,
  aliceId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
  bobId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
  bobSpkX: Awaited<ReturnType<typeof x25519KeyPairFromSeed>>,
  bobSpkKem: ReturnType<typeof mlkem768KeyGen>,
  bobSpkKemSeed: Uint8Array,
): Promise<void> {
  if (tx.dm_steps.length === 0) {
    return;
  }
  let firstInit: RatchetInitExt | undefined;
  for (const st of tx.dm_steps) {
    if (st.op === "encrypt" && st.direction === "alice_to_bob") {
      const hdr = parseRatchetHeader(
        hexDecode(required(st.header_hex, `${st.id}.header_hex`)),
      );
      firstInit = hdr.initExt;
      break;
    }
  }
  const initExt = required(firstInit, "initial init_ext");

  const hasOpk = tx.onetime_prekey_id !== 0;
  const bobOpkKemSeed = hasOpk
    ? hexDecode(required(tx.bob_opk_mlkem768_seed, "bob_opk_mlkem768_seed"))
    : undefined;
  const bobOpkX = hasOpk
    ? await x25519KeyPairFromSeed(
        hexDecode(required(tx.bob_opk_x25519_seed, "bob_opk_x25519_seed")),
      )
    : undefined;
  const bobOpkKem = bobOpkKemSeed ? mlkem768KeyGen(bobOpkKemSeed) : undefined;

  const sk = await pqxdhRespond({
    suiteId: tx.suite_id ?? SUITE_MLDSA65_ED25519_V1,
    aliceSigningKeyId: tx.alice_signing_key_id,
    bobSigningKeyId: tx.bob_signing_key_id,
    aliceServerPubKey: hexDecode(
      required(tx.alice_server_pub_key_hex, "alice_server_pub_key_hex"),
    ),
    aliceBindingSigningKeyId: tx.alice_signing_key_id,
    aliceBindingSignature: hexDecode(
      required(tx.alice_binding_sig_hex, "alice_binding_sig_hex"),
    ),
    aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
    bobIdentity: bobId,
    signedPreKeyX25519: bobSpkX,
    signedPreKeyMlkem768: bobSpkKem,
    signedPreKeyMlkem768Seed: bobSpkKemSeed,
    onetimePreKeyId: initExt.onetimePreKeyId,
    onetimePreKeyX25519: bobOpkX,
    onetimePreKeyMlkem768: bobOpkKem,
    onetimePreKeyMlkem768Seed: bobOpkKemSeed,
    ephemeralX25519Pub: initExt.ephemeralX25519Pub,
    kemCiphertext: initExt.kemCiphertext,
  });
  expect(hexEncode(sk)).toBe(tx.expected_pqxdh_shared_secret);

  const aliceInitDhs = await x25519KeyPairFromSeed(
    hexDecode(tx.alice_initial_dh_seed),
  );
  let aliceSession: RatchetState = await initInitiatorSession(
    sk,
    bobSpkX.publicKey,
    { dhs: aliceInitDhs, initExt },
  );
  let bobSession: RatchetState = await initResponderSession(sk, bobSpkX);

  const aliceIdentityId = tx.alice_owner_identity_id ?? aliceId.ownerIdentityId;
  const bobIdentityId = tx.bob_owner_identity_id ?? bobId.ownerIdentityId;

  const currentDhr: Record<"alice_to_bob" | "bob_to_alice", Uint8Array | null> =
    {
      alice_to_bob: bobSpkX.publicKey,
      bob_to_alice: null,
    };

  const pendingDHSeeds: Record<"alice_to_bob" | "bob_to_alice", Uint8Array[]> =
    {
      alice_to_bob: [],
      bob_to_alice: [],
    };
  for (const st of tx.dm_steps) {
    if (st.op === "encrypt" && st.next_dh_seed) {
      pendingDHSeeds[st.direction].push(hexDecode(st.next_dh_seed));
    }
  }
  const recorded = new Map<string, DifferentialDMStep>();

  for (const st of tx.dm_steps) {
    if (st.op === "encrypt") {
      recorded.set(st.id, st);
      const isAlice = st.direction === "alice_to_bob";
      const sess = isAlice ? aliceSession : bobSession;
      const senderIdentityId = isAlice ? aliceIdentityId : bobIdentityId;
      const recipientIdentityId = isAlice ? bobIdentityId : aliceIdentityId;
      const nonce = hexDecode(required(st.nonce_hex, `${st.id}.nonce_hex`));
      const body = base64Decode(required(st.body_b64, `${st.id}.body_b64`));
      const res = await ratchetEncrypt(
        sess,
        {
          cipherSuite: st.cipher_suite ?? CIPHER_SUITE_PQXDH_DR,
          senderIdentityId,
          recipientIdentityId,
          conversationId: tx.conversation_id,
          messageId: required(st.message_id, `${st.id}.message_id`),
        },
        {
          contentType: required(st.content_type, `${st.id}.content_type`),
          body,
        },
        nonce,
      );
      expect(hexEncode(res.envelope.header), `dm encrypt ${st.id} header`).toBe(
        st.header_hex,
      );
      expect(
        hexEncode(res.envelope.ciphertext),
        `dm encrypt ${st.id} ciphertext`,
      ).toBe(st.cipher_hex);
      if (isAlice) {
        aliceSession = res.state;
      } else {
        bobSession = res.state;
      }
      continue;
    }

    const ref = required(
      recorded.get(required(st.ref_id, `${st.id}.ref_id`)),
      `${st.id}.ref`,
    );
    const fromAlice = ref.direction === "alice_to_bob";
    const sess = fromAlice ? bobSession : aliceSession;
    const senderIdentityId = fromAlice ? aliceIdentityId : bobIdentityId;
    const recipientIdentityId = fromAlice ? bobIdentityId : aliceIdentityId;
    const receiverDir: "alice_to_bob" | "bob_to_alice" = fromAlice
      ? "bob_to_alice"
      : "alice_to_bob";

    const headerBytes = hexDecode(
      required(ref.header_hex, `${ref.id}.header_hex`),
    );
    const parsed = parseRatchetHeader(headerBytes);
    const dhr = currentDhr[receiverDir];
    const triggersDh = !dhr || !equalBytes(parsed.dhPub, dhr);
    const nextSeed =
      st.op === "decrypt" && triggersDh
        ? pendingDHSeeds[receiverDir].shift()
        : undefined;

    const envelope = {
      cipherSuite: ref.cipher_suite ?? CIPHER_SUITE_PQXDH_DR,
      header: headerBytes,
      nonce: hexDecode(required(ref.nonce_hex, `${ref.id}.nonce_hex`)),
      ciphertext: hexDecode(required(ref.cipher_hex, `${ref.id}.cipher_hex`)),
    };
    const ctx = {
      cipherSuite: envelope.cipherSuite,
      senderIdentityId,
      recipientIdentityId,
      conversationId: tx.conversation_id,
      messageId: required(ref.message_id, `${ref.id}.message_id`),
    };

    if (st.op === "expect_fail") {
      await expectRejectsWithKind(
        ratchetDecrypt(sess, ctx, envelope, nextSeed),
        st.expected_error,
        `dm ${st.id}`,
      );
      continue;
    }

    const res = await ratchetDecrypt(sess, ctx, envelope, nextSeed);
    if (triggersDh) {
      currentDhr[receiverDir] = parsed.dhPub;
    }
    const wantBody = base64Decode(required(ref.body_b64, `${ref.id}.body_b64`));
    expect(res.plaintext.contentType, `dm decrypt ${st.id} content_type`).toBe(
      ref.content_type,
    );
    expect(hexEncode(res.plaintext.body), `dm decrypt ${st.id} body`).toBe(
      hexEncode(wantBody),
    );
    if (
      ref.cipher_suite === CIPHER_SUITE_SK_DIST &&
      ref.content_type === CONTENT_TYPE_SK_DIST
    ) {
      expect(() =>
        decodeSenderKeyDistributionBody(res.plaintext.body),
      ).not.toThrow();
    }
    if (fromAlice) {
      bobSession = res.state;
    } else {
      aliceSession = res.state;
    }
  }
}

async function verifyGroupSteps(
  tx: DifferentialTranscript,
  aliceId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
  bobId: Awaited<ReturnType<typeof deriveOwnerIdentity>>,
): Promise<void> {
  if (tx.group_steps.length === 0) {
    return;
  }
  const senderStates = new Map<string, SenderKeyState>();
  const recvStates = new Map<string, SenderKeyState>();
  const metaKeys = new Map<string, Map<number, Uint8Array>>();
  const metaStores = new Map<string, SenderKeyReceiverStoreState>();
  const recorded = new Map<string, DifferentialGrpStep>();

  const identityIdFor = (name: string): string => {
    if (name === "alice") {
      return tx.alice_owner_identity_id ?? aliceId.ownerIdentityId;
    }
    if (name === "bob") {
      return tx.bob_owner_identity_id ?? bobId.ownerIdentityId;
    }
    return name;
  };
  const edSeedFor = (name: string): Uint8Array =>
    name === "bob" ? bobId.ed25519.privateKey : aliceId.ed25519.privateKey;
  const edPubFor = (name: string): Uint8Array =>
    name === "bob" ? bobId.ed25519.publicKey : aliceId.ed25519.publicKey;
  const recvKey = (receiver: string, sender: string): string =>
    `${receiver}\0${sender}`;

  for (const st of tx.group_steps) {
    if (st.op === "init_sender_key" || st.op === "rotate") {
      const chainId = hexDecode(
        required(st.chain_id_hex, `${st.id}.chain_id_hex`),
      );
      const chainKey = hexDecode(
        required(st.chain_key_hex, `${st.id}.chain_key_hex`),
      );
      const iteration = st.iteration ?? 0;
      const sender = required(st.sender, `${st.id}.sender`);
      const receiver = required(st.receiver, `${st.id}.receiver`);
      if (st.meta_key_hex && st.meta_key_version) {
        const metaKeyBytes = hexDecode(st.meta_key_hex);
        let store = metaStores.get(receiver);
        if (!store) {
          store = await createSenderKeyReceiverStore();
        }
        store = await installSenderKeyDistribution(
          store,
          {
            chainId,
            chainKey,
            iteration,
            metaKeyVersion: st.meta_key_version,
            metaKey: metaKeyBytes,
          },
          0,
        );
        metaStores.set(receiver, store);
        let m = metaKeys.get(receiver);
        if (!m) {
          m = new Map<number, Uint8Array>();
          metaKeys.set(receiver, m);
        }
        m.set(st.meta_key_version, metaKeyBytes);
      }
      recvStates.set(
        recvKey(receiver, sender),
        createReceiverSenderKeyState(chainId, chainKey, iteration, () => 0),
      );
      const existing = senderStates.get(sender);
      if (!existing || !equalBytes(existing.chainId, chainId)) {
        senderStates.set(
          sender,
          createReceiverSenderKeyState(chainId, chainKey, iteration, () => 0),
        );
      }
      continue;
    }

    if (st.op === "expect_meta_key_fail") {
      const receiver = required(st.receiver, `${st.id}.receiver`);
      const store = required(
        metaStores.get(receiver),
        `${st.id} receiver meta store for ${receiver}`,
      );
      const metaKeyBytes = hexDecode(
        required(st.meta_key_hex, `${st.id}.meta_key_hex`),
      );
      const metaKeyVersion = required(
        st.meta_key_version,
        `${st.id}.meta_key_version`,
      );
      await expectRejectsWithKind(
        installSenderKeyDistribution(
          store,
          {
            chainId: new Uint8Array(16).fill(0xaa),
            chainKey: new Uint8Array(KEY_BYTES).fill(0xbb),
            iteration: 0,
            metaKeyVersion,
            metaKey: metaKeyBytes,
          },
          0,
        ),
        st.expected_error,
        `group ${st.id}`,
      );
      continue;
    }

    if (st.op === "encrypt") {
      recorded.set(st.id, st);
      const sender = required(st.sender, `${st.id}.sender`);
      const ss = required(senderStates.get(sender), `${st.id} sender state`);
      const body = base64Decode(required(st.body_b64, `${st.id}.body_b64`));
      const nonce = hexDecode(required(st.nonce_hex, `${st.id}.nonce_hex`));
      const res = await senderKeyEncrypt(
        ss,
        {
          senderIdentityId: identityIdFor(sender),
          groupId: tx.group_id,
          messageId: required(st.message_id, `${st.id}.message_id`),
        },
        edSeedFor(sender),
        {
          contentType: required(st.content_type, `${st.id}.content_type`),
          body,
        },
        nonce,
      );
      expect(
        hexEncode(res.envelope.header),
        `group encrypt ${st.id} header`,
      ).toBe(st.header_hex);
      expect(
        hexEncode(res.envelope.ciphertext),
        `group encrypt ${st.id} ciphertext`,
      ).toBe(st.cipher_hex);
      senderStates.set(sender, res.state);
      continue;
    }

    if (st.op === "decrypt" || st.op === "expect_decrypt_fail") {
      const ref = required(
        recorded.get(required(st.ref_id, `${st.id}.ref_id`)),
        `${st.id}.ref`,
      );
      const sender = required(ref.sender, `${ref.id}.sender`);
      const receiver = required(st.receiver, `${st.id}.receiver`);
      const rk = recvKey(receiver, sender);
      const rs = recvStates.get(rk);
      if (!rs) {
        throw new Error(
          `group ${st.id}: missing receiver state for ${receiver}`,
        );
      }
      const envelope = {
        cipherSuite: "sender-key-v1" as const,
        header: hexDecode(required(ref.header_hex, `${ref.id}.header_hex`)),
        nonce: hexDecode(required(ref.nonce_hex, `${ref.id}.nonce_hex`)),
        ciphertext: hexDecode(required(ref.cipher_hex, `${ref.id}.cipher_hex`)),
      };
      const ctx = {
        senderIdentityId: identityIdFor(sender),
        groupId: tx.group_id,
        messageId: required(ref.message_id, `${ref.id}.message_id`),
      };
      if (st.op === "expect_decrypt_fail") {
        await expectRejectsWithKind(
          senderKeyDecrypt(rs, ctx, edPubFor(sender), envelope),
          st.expected_error,
          `group ${st.id}`,
        );
        continue;
      }
      const res = await senderKeyDecrypt(rs, ctx, edPubFor(sender), envelope);
      const wantBody = base64Decode(
        required(ref.body_b64, `${ref.id}.body_b64`),
      );
      expect(
        res.plaintext.contentType,
        `group decrypt ${st.id} content_type`,
      ).toBe(ref.content_type);
      expect(hexEncode(res.plaintext.body), `group decrypt ${st.id} body`).toBe(
        hexEncode(wantBody),
      );
      recvStates.set(rk, res.state);
      continue;
    }

    if (st.op === "rename_group") {
      recorded.set(st.id, st);
      const meta: GroupMetaKey = {
        version: required(st.meta_key_version, `${st.id}.meta_key_version`),
        key: hexDecode(required(st.meta_key_hex, `${st.id}.meta_key_hex`)),
      };
      const nonce = hexDecode(required(st.nonce_hex, `${st.id}.nonce_hex`));
      const enc = await encryptGroupName(
        meta,
        tx.group_id,
        required(st.group_name, `${st.id}.group_name`),
        nonce,
      );
      expect(hexEncode(enc), `group rename ${st.id}`).toBe(st.enc_name_hex);
      continue;
    }

    const ref = required(
      recorded.get(required(st.ref_id, `${st.id}.ref_id`)),
      `${st.id}.ref`,
    );
    const receiver = required(st.receiver, `${st.id}.receiver`);
    const keys = required(
      metaKeys.get(receiver),
      `group ${st.id}: missing metadata key store for ${receiver}`,
    );
    const blob = hexDecode(
      required(ref.enc_name_hex, `${ref.id}.enc_name_hex`),
    );
    if (st.op === "expect_group_name_fail") {
      await expectRejectsWithKind(
        decryptGroupName(keys, tx.group_id, blob),
        st.expected_error,
        `group ${st.id}`,
      );
      continue;
    }
    const got = await decryptGroupName(keys, tx.group_id, blob);
    expect(got.name, `group decrypt name ${st.id}`).toBe(ref.group_name);
  }
}

async function verifyLocalChecks(tx: DifferentialTranscript): Promise<void> {
  if (tx.vault_check) {
    const c = tx.vault_check;
    const mk = hexDecode(c.master_key_hex);
    const body = base64Decode(c.body_b64);
    const nonce = hexDecode(c.nonce_hex);
    const sealed = await encryptVaultMessage(
      mk,
      c.conversation_id,
      c.message_id,
      { contentType: c.content_type, body },
      fixedRng(nonce),
    );
    expect(hexEncode(sealed.ciphertext)).toBe(c.cipher_hex);
    const pt = await decryptVaultMessage(
      mk,
      c.conversation_id,
      c.message_id,
      sealed,
    );
    expect(pt.contentType).toBe(c.content_type);
    expect(hexEncode(pt.body)).toBe(hexEncode(body));
  }
  if (tx.ratchet_state_check) {
    const c = tx.ratchet_state_check;
    const mk = hexDecode(c.master_key_hex);
    const plain = base64Decode(c.plain_b64);
    const nonce = hexDecode(c.nonce_hex);
    const sealed = await encryptRatchetState(
      mk,
      c.session_id,
      c.version,
      plain,
      fixedRng(nonce),
    );
    expect(hexEncode(sealed.ciphertext)).toBe(c.cipher_hex);
    const got = await decryptRatchetState(mk, c.session_id, c.version, sealed);
    expect(hexEncode(got)).toBe(hexEncode(plain));
  }
  if (tx.nickname_check) {
    const c = tx.nickname_check;
    const mk = hexDecode(c.master_key_hex);
    const nonce = hexDecode(c.nonce_hex);
    const blob = await encryptContactNickname(
      mk,
      c.peer_public_id,
      c.nickname,
      fixedRng(nonce),
    );
    expect(hexEncode(blob)).toBe(c.blob_hex);
    const got = await decryptContactNickname(mk, c.peer_public_id, blob);
    expect(got).toBe(c.nickname);
  }
  if (tx.prf_wrap_check) {
    const c = tx.prf_wrap_check;
    const mk = hexDecode(c.master_key_hex);
    const prfOut = hexDecode(c.prf_out_hex);
    const prfSalt = hexDecode(c.prf_salt_hex);
    const credId = hexDecode(c.credential_id_hex);
    const nonce = hexDecode(c.nonce_hex);
    const wrapped = await wrapMasterKeyWithPrf(
      mk,
      prfOut,
      credId,
      fixedRng(prfSalt, nonce),
    );
    expect(hexEncode(wrapped.wrappedMasterKey)).toBe(c.wrapped_hex);
    const gotMK = await unwrapMasterKeyWithPrf(wrapped, prfOut, credId);
    expect(hexEncode(gotMK)).toBe(c.master_key_hex);
  }
  if (tx.recovery_kit_check) {
    const c = tx.recovery_kit_check;
    const mk = hexDecode(c.master_key_hex);
    expect(await encodeRecoveryKitText(mk)).toBe(c.text);
    expect(await encodeRecoveryKitUri(mk)).toBe(c.uri);
    expect(hexEncode(await decodeRecoveryKitText(c.text))).toBe(
      c.master_key_hex,
    );
    expect(hexEncode(await decodeRecoveryKitUri(c.uri))).toBe(c.master_key_hex);
  }
  if (tx.group_meta_body_check) {
    const c = tx.group_meta_body_check;
    const body = encodeGroupMetaKeyBody({
      metaKeyVersion: c.meta_key_version,
      metaKey: hexDecode(c.meta_key_hex),
    });
    expect(hexEncode(body)).toBe(c.body_hex);
    const decoded = decodeGroupMetaKeyBody(body);
    expect(decoded.metaKeyVersion).toBe(c.meta_key_version);
    expect(hexEncode(decoded.metaKey)).toBe(c.meta_key_hex);
  }
  for (const [i, c] of (tx.padding_checks ?? []).entries()) {
    const body = base64Decode(c.body_b64);
    const padded = padInnerPlaintext({ contentType: c.content_type, body });
    expect(padded.byteLength, `padding_checks[${i}] len`).toBe(c.padded_len);
    expect(hexEncode(padded), `padding_checks[${i}] hex`).toBe(c.padded_hex);
    const unpadded = unpadInnerPlaintext(padded);
    expect(unpadded.contentType, `padding_checks[${i}] content_type`).toBe(
      c.content_type,
    );
    expect(hexEncode(unpadded.body), `padding_checks[${i}] body`).toBe(
      hexEncode(body),
    );
  }
  for (const [i, c] of (tx.tie_break_checks ?? []).entries()) {
    expect(
      shouldInitiatorWin(c.local_id, c.remote_id),
      `tie_break_checks[${i}]`,
    ).toBe(c.keep_initiator);
  }
}

async function generateDifferentialTranscript(
  seed: number,
  withOpk: boolean,
  withSimultaneousInit = false,
): Promise<DifferentialTranscript> {
  const rng = makeSeededRng(seed);
  const aliceMK = rng(KEY_BYTES);
  const bobMK = rng(KEY_BYTES);
  const bobSpkXSeed = rng(X25519_KEY_BYTES);
  const bobSpkKemSeed = rng(MLKEM768_SEED_BYTES);
  const aliceEkSeed = rng(X25519_KEY_BYTES);
  const aliceInitDhSeed = rng(X25519_KEY_BYTES);

  const aliceServer = await makeTestServerKeyPair(rng);
  const bobServer = await makeTestServerKeyPair(rng);

  const aliceId = await deriveOwnerIdentity(aliceMK);
  const bobId = await deriveOwnerIdentity(bobMK);
  const aliceBind = await aliceServer.signBinding(
    getOwnerIdentityPublicKeys(aliceId),
  );
  const bobBind = await bobServer.signBinding(
    getOwnerIdentityPublicKeys(bobId),
  );
  const bobSpkX = await x25519KeyPairFromSeed(bobSpkXSeed);
  const bobSpkKem = mlkem768KeyGen(bobSpkKemSeed);
  const bobSpkSig = await signSignedPreKey(
    bobId.ed25519.privateKey,
    bobSpkX.publicKey,
    bobSpkKem.publicKey,
  );
  const aliceEk = await x25519KeyPairFromSeed(aliceEkSeed);
  const aliceInitDhs = await x25519KeyPairFromSeed(aliceInitDhSeed);

  const aliceSigningKeyId = aliceServer.keyId;
  const bobSigningKeyId = bobServer.keyId;
  const conversationId = `conv-ts-${seed}`;
  const groupId = `grp-ts-${seed}`;

  const opkId = withOpk ? 11 : 0;
  const bobOpkXSeed = withOpk ? rng(X25519_KEY_BYTES) : undefined;
  const bobOpkKemSeed = withOpk ? rng(MLKEM768_SEED_BYTES) : undefined;
  const bobOpkX = bobOpkXSeed
    ? await x25519KeyPairFromSeed(bobOpkXSeed)
    : undefined;
  const bobOpkKem = bobOpkKemSeed ? mlkem768KeyGen(bobOpkKemSeed) : undefined;
  const bobOpkSig =
    withOpk && bobOpkX && bobOpkKem
      ? await signOneTimePreKey(
          bobId.ed25519.privateKey,
          opkId,
          bobOpkX.publicKey,
          bobOpkKem.publicKey,
        )
      : undefined;

  const initRes = await pqxdhInitiate(
    aliceSigningKeyId,
    aliceId,
    {
      suiteId: SUITE_MLDSA65_ED25519_V1,
      bobSigningKeyId,
      bobServerPubKey: bobServer.publicKey,
      bobBindingSigningKeyId: bobServer.keyId,
      bobBindingSignature: bobBind.signature,
      bobIdentityPublic: getOwnerIdentityPublicKeys(bobId),
      signedPreKeyX25519Pub: bobSpkX.publicKey,
      signedPreKeyMlkem768Pub: bobSpkKem.publicKey,
      signedPreKeySig: bobSpkSig,
      onetimePreKeyId: opkId,
      onetimePreKeyX25519Pub: bobOpkX?.publicKey,
      onetimePreKeyMlkem768Pub: bobOpkKem?.publicKey,
      onetimePreKeySig: bobOpkSig,
    },
    { ephemeralKeyPair: aliceEk },
  );

  const initExt: RatchetInitExt = {
    onetimePreKeyId: initRes.onetimePreKeyId,
    ephemeralX25519Pub: initRes.ephemeralX25519Pub,
    kemCiphertext: initRes.kemCiphertext,
    aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
    ownerE2eeBindingProto: aliceBind.bindingProto,
  };

  let aliceSession = await initInitiatorSession(
    initRes.sharedSecret,
    bobSpkX.publicKey,
    { dhs: aliceInitDhs, initExt },
  );
  let bobSession = await initResponderSession(initRes.sharedSecret, bobSpkX);

  const dmSteps: DifferentialDMStep[] = [];
  const dmEncrypt = async (
    id: string,
    direction: "alice_to_bob" | "bob_to_alice",
    cipherSuite: RatchetCipherSuite,
    messageId: string,
    contentType: string,
    body: Uint8Array,
    nextDhSeed?: Uint8Array,
  ) => {
    const isAlice = direction === "alice_to_bob";
    const nonce = rng(NONCE_BYTES);
    const res = await ratchetEncrypt(
      isAlice ? aliceSession : bobSession,
      {
        cipherSuite,
        senderIdentityId: isAlice
          ? aliceId.ownerIdentityId
          : bobId.ownerIdentityId,
        recipientIdentityId: isAlice
          ? bobId.ownerIdentityId
          : aliceId.ownerIdentityId,
        conversationId,
        messageId,
      },
      { contentType, body },
      nonce,
    );
    if (isAlice) {
      aliceSession = res.state;
    } else {
      bobSession = res.state;
    }
    const step: DifferentialDMStep = {
      id,
      op: "encrypt",
      direction,
      cipher_suite: cipherSuite,
      message_id: messageId,
      content_type: contentType,
      body_b64: base64Encode(body),
      header_hex: hexEncode(res.envelope.header),
      nonce_hex: hexEncode(res.envelope.nonce),
      cipher_hex: hexEncode(res.envelope.ciphertext),
      ...(nextDhSeed ? { next_dh_seed: hexEncode(nextDhSeed) } : {}),
    };
    dmSteps.push(step);
    return { step, envelope: res.envelope };
  };

  const m0 = await dmEncrypt(
    "m0",
    "alice_to_bob",
    CIPHER_SUITE_PQXDH_DR,
    "dm-0",
    "text/plain",
    utf8Encode("hello from ts"),
  );
  const m1 = await dmEncrypt(
    "m1",
    "alice_to_bob",
    CIPHER_SUITE_PQXDH_DR,
    "dm-1",
    "text/plain",
    utf8Encode("out of order ts"),
  );
  const m2 = await dmEncrypt(
    "m2",
    "alice_to_bob",
    CIPHER_SUITE_PQXDH_DR,
    "dm-2",
    "text/plain",
    new Uint8Array(300).fill(0x42),
  );
  await dmEncrypt(
    "m3",
    "alice_to_bob",
    CIPHER_SUITE_PQXDH_DR,
    "dm-3",
    "text/plain",
    utf8Encode("dropped in ts"),
  );
  const m4 = await dmEncrypt(
    "m4",
    "alice_to_bob",
    CIPHER_SUITE_PQXDH_DR,
    "dm-4",
    "text/plain",
    utf8Encode("after drop ts"),
  );
  dmSteps.push(
    { id: "d-m0", op: "decrypt", direction: "alice_to_bob", ref_id: "m0" },
    { id: "d-m2", op: "decrypt", direction: "alice_to_bob", ref_id: "m2" },
    { id: "d-m1", op: "decrypt", direction: "alice_to_bob", ref_id: "m1" },
    { id: "d-m4", op: "decrypt", direction: "alice_to_bob", ref_id: "m4" },
    {
      id: "r-m0",
      op: "expect_fail",
      direction: "alice_to_bob",
      ref_id: "m0",
      expected_error: "duplicate_or_stale_message",
    },
  );

  const chainId1 = rng(16);
  const chainKey1 = rng(KEY_BYTES);
  const metaKey1: GroupMetaKey = { version: 1, key: rng(KEY_BYTES) };
  const skDist1Bytes = encodeSenderKeyDistributionBody({
    chainId: chainId1,
    chainKey: chainKey1,
    iteration: 0,
    metaKeyVersion: metaKey1.version,
    metaKey: metaKey1.key,
  });
  const groupMeta1Bytes = encodeGroupMetaKeyBody({
    metaKeyVersion: metaKey1.version,
    metaKey: metaKey1.key,
  });

  const bobDhSeed = rng(X25519_KEY_BYTES);
  const aliceReplyDhSeed = rng(X25519_KEY_BYTES);
  for (const m of [m0, m2, m1, m4]) {
    const dec = await ratchetDecrypt(
      bobSession,
      {
        cipherSuite: CIPHER_SUITE_PQXDH_DR,
        senderIdentityId: aliceId.ownerIdentityId,
        recipientIdentityId: bobId.ownerIdentityId,
        conversationId,
        messageId: required(m.step.message_id, "message_id"),
      },
      m.envelope,
      m.step.id === "m0" ? bobDhSeed : undefined,
    );
    bobSession = dec.state;
  }
  const b0 = await dmEncrypt(
    "b0",
    "bob_to_alice",
    CIPHER_SUITE_PQXDH_DR,
    "dm-b0",
    "text/plain",
    utf8Encode("hi alice from ts"),
    bobDhSeed,
  );
  dmSteps.push({
    id: "d-b0",
    op: "decrypt",
    direction: "bob_to_alice",
    ref_id: "b0",
  });
  const aliceDecB0 = await ratchetDecrypt(
    aliceSession,
    {
      cipherSuite: CIPHER_SUITE_PQXDH_DR,
      senderIdentityId: bobId.ownerIdentityId,
      recipientIdentityId: aliceId.ownerIdentityId,
      conversationId,
      messageId: "dm-b0",
    },
    b0.envelope,
    aliceReplyDhSeed,
  );
  aliceSession = aliceDecB0.state;
  await dmEncrypt(
    "a3",
    "alice_to_bob",
    CIPHER_SUITE_SK_DIST,
    "dist-1",
    CONTENT_TYPE_SK_DIST,
    skDist1Bytes,
    aliceReplyDhSeed,
  );
  dmSteps.push({
    id: "d-a3",
    op: "decrypt",
    direction: "alice_to_bob",
    ref_id: "a3",
  });

  // Group Sender Key + rename + eviction rotation.
  let skAlice1 = createReceiverSenderKeyState(chainId1, chainKey1, 0, () => 0);
  const g0Body = utf8Encode("welcome group ts");
  const g0Nonce = rng(NONCE_BYTES);
  const g0Res = await senderKeyEncrypt(
    skAlice1,
    { senderIdentityId: aliceId.ownerIdentityId, groupId, messageId: "grp-0" },
    aliceId.ed25519.privateKey,
    { contentType: "text/plain", body: g0Body },
    g0Nonce,
  );
  skAlice1 = g0Res.state;
  const gDropBody = utf8Encode("dropped group ts");
  const gDropNonce = rng(NONCE_BYTES);
  const gDropRes = await senderKeyEncrypt(
    skAlice1,
    {
      senderIdentityId: aliceId.ownerIdentityId,
      groupId,
      messageId: "grp-drop",
    },
    aliceId.ed25519.privateKey,
    { contentType: "text/plain", body: gDropBody },
    gDropNonce,
  );
  skAlice1 = gDropRes.state;
  const g1Body = utf8Encode("second group ts");
  const g1Nonce = rng(NONCE_BYTES);
  const g1Res = await senderKeyEncrypt(
    skAlice1,
    { senderIdentityId: aliceId.ownerIdentityId, groupId, messageId: "grp-1" },
    aliceId.ed25519.privateKey,
    { contentType: "text/plain", body: g1Body },
    g1Nonce,
  );
  skAlice1 = g1Res.state;

  const name1Nonce = rng(NONCE_BYTES);
  const name1Enc = await encryptGroupName(
    metaKey1,
    groupId,
    "Cafe\u0301",
    name1Nonce,
  );

  const chainId2 = rng(16);
  const chainKey2 = rng(KEY_BYTES);
  const metaKey2: GroupMetaKey = { version: 2, key: rng(KEY_BYTES) };
  const metaKey2Conflict = metaKey2.key.slice();
  metaKey2Conflict[0] = (metaKey2Conflict[0] ?? 0) ^ 0xff;
  const skAlice2 = createReceiverSenderKeyState(
    chainId2,
    chainKey2,
    0,
    () => 0,
  );
  const g2Body = utf8Encode("post eviction secret ts");
  const g2Nonce = rng(NONCE_BYTES);
  const g2Res = await senderKeyEncrypt(
    skAlice2,
    { senderIdentityId: aliceId.ownerIdentityId, groupId, messageId: "grp-2" },
    aliceId.ed25519.privateKey,
    { contentType: "text/plain", body: g2Body },
    g2Nonce,
  );
  const name2Nonce = rng(NONCE_BYTES);
  const name2Enc = await encryptGroupName(
    metaKey2,
    groupId,
    "Private Room TS",
    name2Nonce,
  );

  const groupSteps: DifferentialGrpStep[] = [
    {
      id: "init-bob-1",
      op: "init_sender_key",
      sender: "alice",
      receiver: "bob",
      chain_id_hex: hexEncode(chainId1),
      chain_key_hex: hexEncode(chainKey1),
      meta_key_version: 1,
      meta_key_hex: hexEncode(metaKey1.key),
    },
    {
      id: "init-carol-1",
      op: "init_sender_key",
      sender: "alice",
      receiver: "carol",
      chain_id_hex: hexEncode(chainId1),
      chain_key_hex: hexEncode(chainKey1),
      meta_key_version: 1,
      meta_key_hex: hexEncode(metaKey1.key),
    },
    {
      id: "g0",
      op: "encrypt",
      sender: "alice",
      message_id: "grp-0",
      content_type: "text/plain",
      body_b64: base64Encode(g0Body),
      header_hex: hexEncode(g0Res.envelope.header),
      nonce_hex: hexEncode(g0Res.envelope.nonce),
      cipher_hex: hexEncode(g0Res.envelope.ciphertext),
    },
    {
      id: "g_drop",
      op: "encrypt",
      sender: "alice",
      message_id: "grp-drop",
      content_type: "text/plain",
      body_b64: base64Encode(gDropBody),
      header_hex: hexEncode(gDropRes.envelope.header),
      nonce_hex: hexEncode(gDropRes.envelope.nonce),
      cipher_hex: hexEncode(gDropRes.envelope.ciphertext),
    },
    {
      id: "g1",
      op: "encrypt",
      sender: "alice",
      message_id: "grp-1",
      content_type: "text/plain",
      body_b64: base64Encode(g1Body),
      header_hex: hexEncode(g1Res.envelope.header),
      nonce_hex: hexEncode(g1Res.envelope.nonce),
      cipher_hex: hexEncode(g1Res.envelope.ciphertext),
    },
    {
      id: "dg1-bob",
      op: "decrypt",
      sender: "alice",
      receiver: "bob",
      ref_id: "g1",
    },
    {
      id: "dg0-bob",
      op: "decrypt",
      sender: "alice",
      receiver: "bob",
      ref_id: "g0",
    },
    {
      id: "rg0-bob",
      op: "expect_decrypt_fail",
      sender: "alice",
      receiver: "bob",
      ref_id: "g0",
      expected_error: "duplicate_or_stale_message",
    },
    {
      id: "dg0-carol",
      op: "decrypt",
      sender: "alice",
      receiver: "carol",
      ref_id: "g0",
    },
    {
      id: "n1",
      op: "rename_group",
      meta_key_version: 1,
      meta_key_hex: hexEncode(metaKey1.key),
      group_name: "Caf\u00e9",
      nonce_hex: hexEncode(name1Nonce),
      enc_name_hex: hexEncode(name1Enc),
    },
    {
      id: "dn1-carol",
      op: "decrypt_group_name",
      receiver: "carol",
      ref_id: "n1",
    },
    {
      id: "rot-bob-2",
      op: "rotate",
      sender: "alice",
      receiver: "bob",
      chain_id_hex: hexEncode(chainId2),
      chain_key_hex: hexEncode(chainKey2),
      meta_key_version: 2,
      meta_key_hex: hexEncode(metaKey2.key),
    },
    {
      id: "mk-downgrade-bob",
      op: "expect_meta_key_fail",
      receiver: "bob",
      meta_key_version: 1,
      meta_key_hex: hexEncode(metaKey1.key),
      expected_error: "stale_meta_key_version",
    },
    {
      id: "mk-conflict-bob",
      op: "expect_meta_key_fail",
      receiver: "bob",
      meta_key_version: 2,
      meta_key_hex: hexEncode(metaKey2Conflict),
      expected_error: "meta_key_conflict",
    },
    {
      id: "g2",
      op: "encrypt",
      sender: "alice",
      message_id: "grp-2",
      content_type: "text/plain",
      body_b64: base64Encode(g2Body),
      header_hex: hexEncode(g2Res.envelope.header),
      nonce_hex: hexEncode(g2Res.envelope.nonce),
      cipher_hex: hexEncode(g2Res.envelope.ciphertext),
    },
    {
      id: "dg2-bob",
      op: "decrypt",
      sender: "alice",
      receiver: "bob",
      ref_id: "g2",
    },
    {
      id: "dg2-carol-fail",
      op: "expect_decrypt_fail",
      sender: "alice",
      receiver: "carol",
      ref_id: "g2",
      expected_error: "sender_key_mismatch",
    },
    {
      id: "n2",
      op: "rename_group",
      meta_key_version: 2,
      meta_key_hex: hexEncode(metaKey2.key),
      group_name: "Private Room TS",
      nonce_hex: hexEncode(name2Nonce),
      enc_name_hex: hexEncode(name2Enc),
    },
    {
      id: "dn2-bob",
      op: "decrypt_group_name",
      receiver: "bob",
      ref_id: "n2",
    },
    {
      id: "dn2-carol-fail",
      op: "expect_group_name_fail",
      receiver: "carol",
      ref_id: "n2",
      expected_error: "missing_group_meta_key",
    },
  ];

  // Local checks.
  const vNonce = rng(NONCE_BYTES);
  const vBody = utf8Encode("history vault ts");
  const vSealed = await encryptVaultMessage(
    aliceMK,
    conversationId,
    "dm-0",
    { contentType: "text/plain", body: vBody },
    fixedRng(vNonce),
  );

  const stNonce = rng(NONCE_BYTES);
  const stPlain = utf8Encode('{"state":"ts-ok"}');
  const stSealed = await encryptRatchetState(
    aliceMK,
    conversationId,
    3,
    stPlain,
    fixedRng(stNonce),
  );

  const nickNonce = rng(NONCE_BYTES);
  const nickBlob = await encryptContactNickname(
    aliceMK,
    bobSigningKeyId,
    "Bob e\u0301",
    fixedRng(nickNonce),
  );

  const prfOut = rng(KEY_BYTES);
  const prfSalt = rng(KEY_BYTES);
  const credId = rng(24);
  const prfNonce = rng(NONCE_BYTES);
  const prfWrapped = await wrapMasterKeyWithPrf(
    aliceMK,
    prfOut,
    credId,
    fixedRng(prfSalt, prfNonce),
  );

  const padCases = [
    { contentType: "", body: new Uint8Array(0) },
    { contentType: "", body: new Uint8Array(244).fill(0x62) },
    { contentType: "", body: new Uint8Array(245).fill(0x63) },
    { contentType: "text/plain", body: new Uint8Array(300).fill(0x70) },
  ];
  const paddingChecks: DiffPaddingCheck[] = padCases.map((pc) => {
    const padded = padInnerPlaintext(pc);
    return {
      content_type: pc.contentType,
      body_b64: base64Encode(pc.body),
      padded_len: padded.byteLength,
      padded_hex: hexEncode(padded),
    };
  });

  let simultaneousInit: DiffSimultaneousInit | undefined;
  if (withSimultaneousInit) {
    const simConvId = `${conversationId}-sim`;
    const aliceSpkXSeed = rng(X25519_KEY_BYTES);
    const aliceSpkKemSeed = rng(MLKEM768_SEED_BYTES);
    const aliceSpkX = await x25519KeyPairFromSeed(aliceSpkXSeed);
    const aliceSpkKem = mlkem768KeyGen(aliceSpkKemSeed);
    const aliceSpkSig = await signSignedPreKey(
      aliceId.ed25519.privateKey,
      aliceSpkX.publicKey,
      aliceSpkKem.publicKey,
    );
    const simAliceEkSeed = rng(X25519_KEY_BYTES);
    const simAliceInitDhSeed = rng(X25519_KEY_BYTES);
    const simBobEkSeed = rng(X25519_KEY_BYTES);
    const simBobInitDhSeed = rng(X25519_KEY_BYTES);
    const loserReplyDhSeed = rng(X25519_KEY_BYTES);
    const winnerFollowupDhSeed = rng(X25519_KEY_BYTES);

    const simAliceInit = await pqxdhInitiate(
      aliceSigningKeyId,
      aliceId,
      {
        suiteId: SUITE_MLDSA65_ED25519_V1,
        bobSigningKeyId,
        bobServerPubKey: bobServer.publicKey,
        bobBindingSigningKeyId: bobServer.keyId,
        bobBindingSignature: bobBind.signature,
        bobIdentityPublic: getOwnerIdentityPublicKeys(bobId),
        signedPreKeyX25519Pub: bobSpkX.publicKey,
        signedPreKeyMlkem768Pub: bobSpkKem.publicKey,
        signedPreKeySig: bobSpkSig,
        onetimePreKeyId: 0,
      },
      { ephemeralKeyPair: await x25519KeyPairFromSeed(simAliceEkSeed) },
    );
    let simAliceSess = await initInitiatorSession(
      simAliceInit.sharedSecret,
      bobSpkX.publicKey,
      {
        dhs: await x25519KeyPairFromSeed(simAliceInitDhSeed),
        initExt: {
          onetimePreKeyId: 0,
          ephemeralX25519Pub: simAliceInit.ephemeralX25519Pub,
          kemCiphertext: simAliceInit.kemCiphertext,
          aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
          ownerE2eeBindingProto: aliceBind.bindingProto,
        },
      },
    );

    const simBobInit = await pqxdhInitiate(
      bobSigningKeyId,
      bobId,
      {
        suiteId: SUITE_MLDSA65_ED25519_V1,
        bobSigningKeyId: aliceSigningKeyId,
        bobServerPubKey: aliceServer.publicKey,
        bobBindingSigningKeyId: aliceServer.keyId,
        bobBindingSignature: aliceBind.signature,
        bobIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
        signedPreKeyX25519Pub: aliceSpkX.publicKey,
        signedPreKeyMlkem768Pub: aliceSpkKem.publicKey,
        signedPreKeySig: aliceSpkSig,
        onetimePreKeyId: 0,
      },
      { ephemeralKeyPair: await x25519KeyPairFromSeed(simBobEkSeed) },
    );
    let simBobSess = await initInitiatorSession(
      simBobInit.sharedSecret,
      aliceSpkX.publicKey,
      {
        dhs: await x25519KeyPairFromSeed(simBobInitDhSeed),
        initExt: {
          onetimePreKeyId: 0,
          ephemeralX25519Pub: simBobInit.ephemeralX25519Pub,
          kemCiphertext: simBobInit.kemCiphertext,
          aliceIdentityPublic: getOwnerIdentityPublicKeys(bobId),
          ownerE2eeBindingProto: bobBind.bindingProto,
        },
      },
    );

    const simEnc = async (
      sess: RatchetState,
      id: string,
      direction: "alice_to_bob" | "bob_to_alice",
      body: Uint8Array,
      nextDhSeed?: Uint8Array,
    ) => {
      const isAlice = direction === "alice_to_bob";
      const nonce = rng(NONCE_BYTES);
      const res = await ratchetEncrypt(
        sess,
        {
          cipherSuite: CIPHER_SUITE_PQXDH_DR,
          senderIdentityId: isAlice
            ? aliceId.ownerIdentityId
            : bobId.ownerIdentityId,
          recipientIdentityId: isAlice
            ? bobId.ownerIdentityId
            : aliceId.ownerIdentityId,
          conversationId: simConvId,
          messageId: id,
        },
        { contentType: "text/plain", body },
        nonce,
      );
      const step: DifferentialDMStep = {
        id,
        op: "encrypt",
        direction,
        cipher_suite: CIPHER_SUITE_PQXDH_DR,
        message_id: id,
        content_type: "text/plain",
        body_b64: base64Encode(body),
        header_hex: hexEncode(res.envelope.header),
        nonce_hex: hexEncode(res.envelope.nonce),
        cipher_hex: hexEncode(res.envelope.ciphertext),
        ...(nextDhSeed ? { next_dh_seed: hexEncode(nextDhSeed) } : {}),
      };
      return { step, envelope: res.envelope, state: res.state };
    };

    const a0 = await simEnc(
      simAliceSess,
      "sim-a0",
      "alice_to_bob",
      utf8Encode("alice simultaneous init ts"),
    );
    simAliceSess = a0.state;
    const b0 = await simEnc(
      simBobSess,
      "sim-b0",
      "bob_to_alice",
      utf8Encode("bob simultaneous init ts"),
    );
    simBobSess = b0.state;

    const aliceWins = shouldInitiatorWin(aliceSigningKeyId, bobSigningKeyId);
    const winner: "alice" | "bob" = aliceWins ? "alice" : "bob";
    let loserReplyMsg: DifferentialDMStep;
    let winnerFollowupMsg: DifferentialDMStep;
    if (aliceWins) {
      let bobResp = await initResponderSession(
        simAliceInit.sharedSecret,
        bobSpkX,
      );
      bobResp = (
        await ratchetDecrypt(
          bobResp,
          {
            cipherSuite: CIPHER_SUITE_PQXDH_DR,
            senderIdentityId: aliceId.ownerIdentityId,
            recipientIdentityId: bobId.ownerIdentityId,
            conversationId: simConvId,
            messageId: "sim-a0",
          },
          a0.envelope,
          loserReplyDhSeed,
        )
      ).state;
      const reply = await simEnc(
        bobResp,
        "sim-reply",
        "bob_to_alice",
        utf8Encode("converged reply ts"),
        loserReplyDhSeed,
      );
      bobResp = reply.state;
      loserReplyMsg = reply.step;
      simAliceSess = (
        await ratchetDecrypt(
          simAliceSess,
          {
            cipherSuite: CIPHER_SUITE_PQXDH_DR,
            senderIdentityId: bobId.ownerIdentityId,
            recipientIdentityId: aliceId.ownerIdentityId,
            conversationId: simConvId,
            messageId: "sim-reply",
          },
          reply.envelope,
          winnerFollowupDhSeed,
        )
      ).state;
      const follow = await simEnc(
        simAliceSess,
        "sim-followup",
        "alice_to_bob",
        utf8Encode("converged steady ts"),
        winnerFollowupDhSeed,
      );
      winnerFollowupMsg = follow.step;
      await ratchetDecrypt(
        bobResp,
        {
          cipherSuite: CIPHER_SUITE_PQXDH_DR,
          senderIdentityId: aliceId.ownerIdentityId,
          recipientIdentityId: bobId.ownerIdentityId,
          conversationId: simConvId,
          messageId: "sim-followup",
        },
        follow.envelope,
      );
    } else {
      let aliceResp = await initResponderSession(
        simBobInit.sharedSecret,
        aliceSpkX,
      );
      aliceResp = (
        await ratchetDecrypt(
          aliceResp,
          {
            cipherSuite: CIPHER_SUITE_PQXDH_DR,
            senderIdentityId: bobId.ownerIdentityId,
            recipientIdentityId: aliceId.ownerIdentityId,
            conversationId: simConvId,
            messageId: "sim-b0",
          },
          b0.envelope,
          loserReplyDhSeed,
        )
      ).state;
      const reply = await simEnc(
        aliceResp,
        "sim-reply",
        "alice_to_bob",
        utf8Encode("converged reply ts"),
        loserReplyDhSeed,
      );
      aliceResp = reply.state;
      loserReplyMsg = reply.step;
      simBobSess = (
        await ratchetDecrypt(
          simBobSess,
          {
            cipherSuite: CIPHER_SUITE_PQXDH_DR,
            senderIdentityId: aliceId.ownerIdentityId,
            recipientIdentityId: bobId.ownerIdentityId,
            conversationId: simConvId,
            messageId: "sim-reply",
          },
          reply.envelope,
          winnerFollowupDhSeed,
        )
      ).state;
      const follow = await simEnc(
        simBobSess,
        "sim-followup",
        "bob_to_alice",
        utf8Encode("converged steady ts"),
        winnerFollowupDhSeed,
      );
      winnerFollowupMsg = follow.step;
      await ratchetDecrypt(
        aliceResp,
        {
          cipherSuite: CIPHER_SUITE_PQXDH_DR,
          senderIdentityId: bobId.ownerIdentityId,
          recipientIdentityId: aliceId.ownerIdentityId,
          conversationId: simConvId,
          messageId: "sim-followup",
        },
        follow.envelope,
      );
    }

    simultaneousInit = {
      conversation_id: simConvId,
      alice_spk_x25519_seed: hexEncode(aliceSpkXSeed),
      alice_spk_mlkem768_seed: hexEncode(aliceSpkKemSeed),
      alice_spk_sig_hex: hexEncode(aliceSpkSig),
      alice_binding_proto_hex: hexEncode(aliceBind.bindingProto),
      bob_binding_proto_hex: hexEncode(bobBind.bindingProto),
      alice_ephemeral_x25519_seed: hexEncode(simAliceEkSeed),
      alice_initial_dh_seed: hexEncode(simAliceInitDhSeed),
      bob_ephemeral_x25519_seed: hexEncode(simBobEkSeed),
      bob_initial_dh_seed: hexEncode(simBobInitDhSeed),
      expected_alice_init_secret: hexEncode(simAliceInit.sharedSecret),
      expected_bob_init_secret: hexEncode(simBobInit.sharedSecret),
      winner,
      alice_init_msg: a0.step,
      bob_init_msg: b0.step,
      loser_reply_dh_seed: hexEncode(loserReplyDhSeed),
      loser_reply_msg: loserReplyMsg,
      winner_followup_dh_seed: hexEncode(winnerFollowupDhSeed),
      winner_followup_msg: winnerFollowupMsg,
    };
  }

  return {
    version: 2,
    suite_id: SUITE_MLDSA65_ED25519_V1,
    alice_signing_key_id: aliceSigningKeyId,
    bob_signing_key_id: bobSigningKeyId,
    alice_server_pub_key_hex: hexEncode(aliceServer.publicKey),
    bob_server_pub_key_hex: hexEncode(bobServer.publicKey),
    alice_binding_sig_hex: hexEncode(aliceBind.signature),
    bob_binding_sig_hex: hexEncode(bobBind.signature),
    alice_binding_proto_hex: hexEncode(aliceBind.bindingProto),
    alice_master_key: hexEncode(aliceMK),
    bob_master_key: hexEncode(bobMK),
    alice_owner_identity_id: aliceId.ownerIdentityId,
    bob_owner_identity_id: bobId.ownerIdentityId,
    bob_spk_x25519_seed: hexEncode(bobSpkXSeed),
    bob_spk_mlkem768_seed: hexEncode(bobSpkKemSeed),
    bob_spk_sig_hex: hexEncode(bobSpkSig),
    onetime_prekey_id: opkId,
    ...(bobOpkXSeed ? { bob_opk_x25519_seed: hexEncode(bobOpkXSeed) } : {}),
    ...(bobOpkKemSeed
      ? { bob_opk_mlkem768_seed: hexEncode(bobOpkKemSeed) }
      : {}),
    ...(bobOpkSig ? { bob_opk_sig_hex: hexEncode(bobOpkSig) } : {}),
    alice_ephemeral_x25519_seed: hexEncode(aliceEkSeed),
    alice_initial_dh_seed: hexEncode(aliceInitDhSeed),
    expected_pqxdh_shared_secret: hexEncode(initRes.sharedSecret),
    conversation_id: conversationId,
    group_id: groupId,
    dm_steps: dmSteps,
    group_steps: groupSteps,
    ...(simultaneousInit ? { simultaneous_init: simultaneousInit } : {}),
    vault_check: {
      master_key_hex: hexEncode(aliceMK),
      conversation_id: conversationId,
      message_id: "dm-0",
      content_type: "text/plain",
      body_b64: base64Encode(vBody),
      nonce_hex: hexEncode(vNonce),
      cipher_hex: hexEncode(vSealed.ciphertext),
    },
    ratchet_state_check: {
      master_key_hex: hexEncode(aliceMK),
      session_id: conversationId,
      version: 3,
      plain_b64: base64Encode(stPlain),
      nonce_hex: hexEncode(stNonce),
      cipher_hex: hexEncode(stSealed.ciphertext),
    },
    nickname_check: {
      master_key_hex: hexEncode(aliceMK),
      peer_public_id: bobSigningKeyId,
      nickname: "Bob \u00e9",
      nonce_hex: hexEncode(nickNonce),
      blob_hex: hexEncode(nickBlob),
    },
    prf_wrap_check: {
      master_key_hex: hexEncode(aliceMK),
      prf_out_hex: hexEncode(prfOut),
      prf_salt_hex: hexEncode(prfSalt),
      credential_id_hex: hexEncode(credId),
      nonce_hex: hexEncode(prfNonce),
      wrapped_hex: hexEncode(prfWrapped.wrappedMasterKey),
    },
    recovery_kit_check: {
      master_key_hex: hexEncode(aliceMK),
      text: await encodeRecoveryKitText(aliceMK),
      uri: await encodeRecoveryKitUri(aliceMK),
    },
    group_meta_body_check: {
      meta_key_version: metaKey1.version,
      meta_key_hex: hexEncode(metaKey1.key),
      body_hex: hexEncode(groupMeta1Bytes),
    },
    padding_checks: paddingChecks,
    tie_break_checks: [
      {
        local_id: "a-key",
        remote_id: "b-key",
        keep_initiator: shouldInitiatorWin("a-key", "b-key"),
      },
      {
        local_id: "b-key",
        remote_id: "a-key",
        keep_initiator: shouldInitiatorWin("b-key", "a-key"),
      },
      {
        local_id: "same-key",
        remote_id: "same-key",
        keep_initiator: shouldInitiatorWin("same-key", "same-key"),
      },
      {
        local_id: aliceSigningKeyId,
        remote_id: bobSigningKeyId,
        keep_initiator: shouldInitiatorWin(aliceSigningKeyId, bobSigningKeyId),
      },
    ],
  };
}

describe("Go-vs-TS differential verification", () => {
  it("verifies Go-generated transcripts byte-for-byte in TypeScript", async () => {
    const raw = readFileSync(GO_FIXTURE_PATH, "utf8");
    const suite = JSON.parse(raw) as DifferentialSuite;
    expect(suite.version).toBe(2);
    expect(suite.generated_by).toBe("go");
    expect(suite.transcripts.length).toBeGreaterThanOrEqual(5);

    let sawNoOpk = false;
    let sawOpk = false;
    let sawSimultaneousInit = false;
    for (const tx of suite.transcripts) {
      if (tx.onetime_prekey_id === 0) {
        sawNoOpk = true;
      } else {
        sawOpk = true;
      }
      if (tx.simultaneous_init) {
        sawSimultaneousInit = true;
      }
      await verifyDifferentialTranscript(tx);
    }
    expect(sawNoOpk).toBe(true);
    expect(sawOpk).toBe(true);
    expect(sawSimultaneousInit).toBe(true);
  });

  it("generates deterministic TS transcripts matching fixture for Go verification", async () => {
    const transcripts: DifferentialTranscript[] = [];
    for (const tc of TS_SEEDS) {
      const tx = await generateDifferentialTranscript(
        tc.seed,
        tc.withOpk,
        tc.withSimultaneousInit,
      );
      await verifyDifferentialTranscript(tx);
      transcripts.push(tx);
    }
    const suite: DifferentialSuite = {
      version: 2,
      generated_by: "ts",
      transcripts,
    };
    const serialized = `${JSON.stringify(suite, null, 2)}\n`;
    if (process.env.WICKET_UPDATE_DIFF_FIXTURES === "1") {
      writeFileSync(TS_FIXTURE_PATH, serialized, "utf8");
    }
    const disk = readFileSync(TS_FIXTURE_PATH, "utf8");
    const diskSuite = JSON.parse(disk) as DifferentialSuite;
    expect(diskSuite.version).toBe(2);
    expect(diskSuite.generated_by).toBe("ts");
    expect(diskSuite.transcripts.length).toBe(suite.transcripts.length);
  });

  it("rejects shared cross-language negative vectors with matching error kinds", async () => {
    const raw = readFileSync(NEGATIVE_VECTORS_PATH, "utf8");
    const suite = JSON.parse(raw) as NegativeVectorSuite;
    expect(suite.version).toBe(1);

    const forged = required(
      suite.forged_fresh_initiator,
      "forged_fresh_initiator",
    );
    const aliceId = await deriveOwnerIdentity(
      hexDecode(forged.alice_master_key_hex),
    );
    const aliceSess = await initInitiatorSession(
      hexDecode(forged.shared_secret_hex),
      hexDecode(forged.bob_spk_x25519_pub_hex),
      {
        dhs: await x25519KeyPairFromSeed(
          hexDecode(forged.alice_initial_dh_seed_hex),
        ),
        initExt: {
          onetimePreKeyId: forged.onetime_prekey_id,
          ephemeralX25519Pub: hexDecode(forged.ephemeral_x25519_pub_hex),
          kemCiphertext: hexDecode(forged.kem_ciphertext_hex),
          aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
          ownerE2eeBindingProto: hexDecode(forged.owner_e2ee_binding_proto_hex),
        },
      },
    );
    await expectRejectsWithKind(
      ratchetDecrypt(
        aliceSess,
        {
          cipherSuite: forged.cipher_suite,
          senderIdentityId: forged.sender_identity_id,
          recipientIdentityId: forged.recipient_identity_id,
          conversationId: forged.conversation_id,
          messageId: forged.message_id,
        },
        {
          cipherSuite: forged.cipher_suite,
          header: hexDecode(forged.header_hex),
          nonce: hexDecode(forged.nonce_hex),
          ciphertext: hexDecode(forged.cipher_hex),
        },
      ),
      forged.expected_error,
      forged.name,
    );

    expect(suite.recovery_kit_cases.length).toBeGreaterThan(0);
    for (const c of suite.recovery_kit_cases) {
      await expectRejectsWithKind(
        c.is_uri
          ? decodeRecoveryKitUri(c.input)
          : decodeRecoveryKitText(c.input),
        c.expected_error,
        c.name,
      );
    }

    expect(suite.group_meta_key_cases.length).toBeGreaterThan(0);
    for (const c of suite.group_meta_key_cases) {
      let store = await createSenderKeyReceiverStore();
      for (const initKey of c.initial_keys) {
        store = await installSenderKeyDistribution(
          store,
          {
            chainId: hexDecode(initKey.chain_id_hex),
            chainKey: hexDecode(initKey.chain_key_hex),
            iteration: 0,
            metaKeyVersion: initKey.version,
            metaKey: hexDecode(initKey.key_hex),
          },
          0,
        );
      }
      await expectRejectsWithKind(
        installSenderKeyDistribution(
          store,
          {
            chainId: hexDecode(c.attempt.chain_id_hex),
            chainKey: hexDecode(c.attempt.chain_key_hex),
            iteration: 0,
            metaKeyVersion: c.attempt.version,
            metaKey: hexDecode(c.attempt.key_hex),
          },
          0,
        ),
        c.expected_error,
        c.name,
      );
    }

    expect(suite.dr_tampered_aad_cases.length).toBeGreaterThan(0);
    for (const c of suite.dr_tampered_aad_cases) {
      const bobSpk = await x25519KeyPairFromSeed(
        hexDecode(c.bob_spk_x25519_seed_hex),
      );
      const bobSess = await initResponderSession(
        hexDecode(c.shared_secret_hex),
        bobSpk,
      );
      await expectRejectsWithKind(
        ratchetDecrypt(
          bobSess,
          {
            cipherSuite: c.cipher_suite,
            senderIdentityId: c.sender_identity_id,
            recipientIdentityId: c.recipient_identity_id,
            conversationId: c.conversation_id,
            messageId: c.message_id,
          },
          {
            cipherSuite: c.cipher_suite,
            header: hexDecode(c.header_hex),
            nonce: hexDecode(c.nonce_hex),
            ciphertext: hexDecode(c.cipher_hex),
          },
        ),
        c.expected_error,
        c.name,
      );
    }

    expect(suite.sk_tampered_aad_cases.length).toBeGreaterThan(0);
    for (const c of suite.sk_tampered_aad_cases) {
      const rs = createReceiverSenderKeyState(
        hexDecode(c.chain_id_hex),
        hexDecode(c.chain_key_hex),
        c.iteration,
        () => 0,
      );
      await expectRejectsWithKind(
        senderKeyDecrypt(
          rs,
          {
            senderIdentityId: c.sender_identity_id,
            groupId: c.group_id,
            messageId: c.message_id,
          },
          hexDecode(c.sender_ed25519_pub_hex),
          {
            cipherSuite: "sender-key-v1",
            header: hexDecode(c.header_hex),
            nonce: hexDecode(c.nonce_hex),
            ciphertext: hexDecode(c.cipher_hex),
          },
        ),
        c.expected_error,
        c.name,
      );
    }

    expect(suite.pqxdh_invalid_mode_cases.length).toBeGreaterThan(0);
    for (const c of suite.pqxdh_invalid_mode_cases) {
      const aliceId = await deriveOwnerIdentity(
        hexDecode(c.alice_master_key_hex),
      );
      const bobId = await deriveOwnerIdentity(hexDecode(c.bob_master_key_hex));
      const bobSpkX = await x25519KeyPairFromSeed(
        hexDecode(c.bob_spk_x25519_seed_hex),
      );
      const bobSpkKemSeed = hexDecode(c.bob_spk_mlkem768_seed_hex);
      const bobSpkKem = mlkem768KeyGen(bobSpkKemSeed);
      const bobOpkX = c.bob_opk_x25519_seed_hex
        ? await x25519KeyPairFromSeed(hexDecode(c.bob_opk_x25519_seed_hex))
        : undefined;
      const bobOpkKemSeed = c.bob_opk_mlkem768_seed_hex
        ? hexDecode(c.bob_opk_mlkem768_seed_hex)
        : undefined;
      const bobOpkKem = bobOpkKemSeed
        ? mlkem768KeyGen(bobOpkKemSeed)
        : undefined;
      const bobOpkSig = c.bob_opk_sig_hex
        ? hexDecode(c.bob_opk_sig_hex)
        : undefined;

      if (c.op === "initiate") {
        await expectRejectsWithKind(
          pqxdhInitiate(c.alice_signing_key_id, aliceId, {
            suiteId: c.suite_id,
            bobSigningKeyId: c.bob_signing_key_id,
            bobServerPubKey: hexDecode(c.bob_server_pub_hex),
            bobBindingSigningKeyId: c.bob_signing_key_id,
            bobBindingSignature: hexDecode(c.bob_binding_sig_hex),
            bobIdentityPublic: getOwnerIdentityPublicKeys(bobId),
            signedPreKeyX25519Pub: bobSpkX.publicKey,
            signedPreKeyMlkem768Pub: bobSpkKem.publicKey,
            signedPreKeySig: hexDecode(c.bob_spk_sig_hex),
            onetimePreKeyId: c.onetime_prekey_id,
            onetimePreKeyX25519Pub: bobOpkX?.publicKey,
            onetimePreKeyMlkem768Pub: bobOpkKem?.publicKey,
            onetimePreKeySig: bobOpkSig,
          }),
          c.expected_error,
          c.name,
        );
      } else {
        await expectRejectsWithKind(
          pqxdhRespond({
            suiteId: c.suite_id,
            aliceSigningKeyId: c.alice_signing_key_id,
            bobSigningKeyId: c.bob_signing_key_id,
            aliceServerPubKey: hexDecode(c.alice_server_pub_hex),
            aliceBindingSigningKeyId: c.alice_signing_key_id,
            aliceBindingSignature: hexDecode(c.alice_binding_sig_hex),
            aliceIdentityPublic: getOwnerIdentityPublicKeys(aliceId),
            bobIdentity: bobId,
            signedPreKeyX25519: bobSpkX,
            signedPreKeyMlkem768: bobSpkKem,
            signedPreKeyMlkem768Seed: bobSpkKemSeed,
            onetimePreKeyId: c.onetime_prekey_id,
            onetimePreKeyX25519: bobOpkX,
            onetimePreKeyMlkem768: bobOpkKem,
            onetimePreKeyMlkem768Seed: bobOpkKemSeed,
            ephemeralX25519Pub: hexDecode(
              required(c.ephemeral_x25519_pub_hex, "ephemeral_x25519_pub_hex"),
            ),
            kemCiphertext: hexDecode(
              required(c.kem_ciphertext_hex, "kem_ciphertext_hex"),
            ),
          }),
          c.expected_error,
          c.name,
        );
      }
    }

    expect(suite.responder_init_invalid_cases.length).toBeGreaterThan(0);
    for (const c of suite.responder_init_invalid_cases) {
      const bobSpk = await x25519KeyPairFromSeed(
        hexDecode(c.bob_spk_x25519_seed_hex),
      );
      await expectRejectsWithKind(
        initResponderSession(hexDecode(c.shared_secret_hex), bobSpk, {
          ephemeralX25519Pub: c.accepted_ek_a_pub_hex
            ? hexDecode(c.accepted_ek_a_pub_hex)
            : undefined,
          kemCiphertext: c.accepted_kem_ct_hex
            ? hexDecode(c.accepted_kem_ct_hex)
            : undefined,
          onetimePreKeyId: c.accepted_opk_id,
        }),
        c.expected_error,
        c.name,
      );
    }
  });
});
