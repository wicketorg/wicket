//go:build e2e

package e2e_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/e2ee"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

func TestE2E_B1CompromisedServerTamperedBindingAndOPKSigRejected(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.b1.test")
	bob := mesh.addNode(t, "bob.b1.test")

	alice.completeInitialSetup(t, "Alice-B1-Check", "Alice Key")
	bob.completeInitialSetup(t, "Bob-B1-Check", "Bob Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)

	linkContacts(t, alice, bob, aliceEvents, bobEvents)

	// Alice obtains Bob's pinned server public key and suite from Contact (no peeking at Bob's DB).
	contactsResp, err := alice.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("alice ListContacts: %v", err)
	}
	var bobContact *wicketv1.Contact
	for _, c := range contactsResp.GetContacts() {
		if c.GetBaseUrl() == bob.baseURL {
			bobContact = c
			break
		}
	}
	if bobContact == nil {
		t.Fatal("bob contact missing on alice")
	}
	if len(bobContact.GetPublicKey()) == 0 || bobContact.GetSuiteId() == "" || bobContact.GetKeyId() == "" {
		t.Fatalf("contact missing server key metadata: suite=%q key_id=%q pub_len=%d",
			bobContact.GetSuiteId(), bobContact.GetKeyId(), len(bobContact.GetPublicKey()))
	}

	bundleResp, err := alice.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{
		PeerId: bobContact.GetId(),
	})
	if err != nil {
		t.Fatalf("alice FetchPeerPreKeyBundle(bob): %v", err)
	}
	b := bundleResp.GetBundle()
	bind := b.GetIdentityBinding()
	if bind == nil || b.GetOnetimePrekeyId() == 0 || len(b.GetOnetimePrekeySig()) == 0 {
		t.Fatalf("expected full prekey bundle with binding and signed OPK, got opk_id=%d opk_sig_len=%d",
			b.GetOnetimePrekeyId(), len(b.GetOnetimePrekeySig()))
	}

	baseParams := func() e2ee.PQXDHInitParams {
		return e2ee.PQXDHInitParams{
			SuiteID:              bobContact.GetSuiteId(),
			AliceSigningKeyID:    activeServerKey(t, alice).KeyID,
			BobSigningKeyID:      bobContact.GetKeyId(),
			BobServerPubKey:      bobContact.GetPublicKey(),
			BobBindingSigningKey: bind.GetSigningKeyId(),
			BobBindingSignature:  bytes.Clone(bind.GetServerSignature()),
			AliceIdentity:        alice.e2ee.identity,
			BobIdentityPub: e2ee.OwnerIdentityPublic{
				X25519Pub:   bind.GetIdentityX25519Pub(),
				MLKEM768Pub: bind.GetIdentityMlkem768Pub(),
				Ed25519Pub:  bind.GetIdentityEd25519Pub(),
			},
			BobSPKX25519Pub:   b.GetSignedPrekeyX25519Pub(),
			BobSPKMLKEM768Pub: b.GetSignedPrekeyMlkem768Pub(),
			BobSPKSig:         bytes.Clone(b.GetSignedPrekeySig()),
			Mode: &e2ee.PQXDHInitWithOneTimePreKey{
				ID:          b.GetOnetimePrekeyId(),
				X25519Pub:   bytes.Clone(b.GetOnetimePrekeyX25519Pub()),
				MLKEM768Pub: bytes.Clone(b.GetOnetimePrekeyMlkem768Pub()),
				Sig:         bytes.Clone(b.GetOnetimePrekeySig()),
			},
		}
	}

	// Untampered bundle verifies cleanly against Contact's pinned server key.
	if _, err = e2ee.PQXDHInitiate(baseParams()); err != nil {
		t.Fatalf("PQXDHInitiate(valid bundle): %v", err)
	}

	// 1. Missing OwnerE2EEBinding must be rejected.
	missingBind := baseParams()
	missingBind.BobBindingSigningKey = ""
	missingBind.BobBindingSignature = nil
	if _, err = e2ee.PQXDHInitiate(missingBind); !errors.Is(err, e2ee.ErrMissingBinding) {
		t.Fatalf("missing binding err = %v, want ErrMissingBinding", err)
	}

	// 2. Tampered OwnerE2EEBinding server_signature must be rejected.
	badBindSig := baseParams()
	badBindSig.BobBindingSignature[len(badBindSig.BobBindingSignature)-1] ^= 0xFF
	if _, err = e2ee.PQXDHInitiate(badBindSig); !errors.Is(err, e2ee.ErrInvalidSignature) {
		t.Fatalf("tampered binding signature err = %v, want ErrInvalidSignature", err)
	}

	// 3. Mismatched OwnerE2EEBinding signing_key_id must be rejected.
	badBindKeyID := baseParams()
	badBindKeyID.BobBindingSigningKey = "wrong-key-id"
	if _, err = e2ee.PQXDHInitiate(badBindKeyID); !errors.Is(err, e2ee.ErrKeyIDMismatch) {
		t.Fatalf("mismatched binding key_id err = %v, want ErrKeyIDMismatch", err)
	}

	// 4. Tampered OPK signature must be rejected.
	badOPKSig := baseParams()
	badOPKSig.Mode.(*e2ee.PQXDHInitWithOneTimePreKey).Sig[0] ^= 0xFF
	if _, err = e2ee.PQXDHInitiate(badOPKSig); !errors.Is(err, e2ee.ErrInvalidSignature) {
		t.Fatalf("tampered opk_sig err = %v, want ErrInvalidSignature", err)
	}

	// 5. Simulate a compromised Bob server mutating owner_prekeys.opk_sig directly in SQLite.
	// Use a fresh contact (Charlie) so Bob's per-peer OPK fetch cooldown does not suppress the OPK.
	charlie := mesh.addNode(t, "charlie.b1.test")
	charlie.completeInitialSetup(t, "Charlie-B1-Check", "Charlie Key")
	charlieEvents := startEventCollector(t, charlie)
	linkContacts(t, charlie, bob, charlieEvents, bobEvents)

	charlieContacts, err := charlie.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("charlie ListContacts: %v", err)
	}
	var bobOnCharlie *wicketv1.Contact
	for _, c := range charlieContacts.GetContacts() {
		if c.GetBaseUrl() == bob.baseURL {
			bobOnCharlie = c
			break
		}
	}
	if bobOnCharlie == nil {
		t.Fatal("bob contact missing on charlie")
	}

	bobDBPath := filepath.Join(bob.dataDir, "wicket.db")
	bobDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(bobDBPath)+"?_busy_timeout=5000&_txlock=immediate")
	if err != nil {
		t.Fatalf("open bob db: %v", err)
	}
	t.Cleanup(func() { _ = bobDB.Close() })
	corruptSig := bytes.Repeat([]byte{0xAA}, e2ee.Ed25519SignatureSize)
	res, err := bobDB.ExecContext(t.Context(), `UPDATE owner_prekeys SET opk_sig = ? WHERE key_type = 'onetime'`, corruptSig)
	if err != nil {
		t.Fatalf("corrupt bob owner_prekeys.opk_sig: %v", err)
	}
	if affected, affErr := res.RowsAffected(); affErr != nil || affected == 0 {
		t.Fatalf("expected to corrupt >= 1 OPK row, affected=%d err=%v", affected, affErr)
	}
	if err = bobDB.Close(); err != nil {
		t.Fatalf("close bob db: %v", err)
	}

	// Charlie fetches the compromised bundle live over the peer RPC and her oracle rejects it.
	tamperedResp, err := charlie.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{
		PeerId: bobOnCharlie.GetId(),
	})
	if err != nil {
		t.Fatalf("charlie FetchPeerPreKeyBundle(compromised bob): %v", err)
	}
	tb := tamperedResp.GetBundle()
	if tb.GetOnetimePrekeyId() == 0 {
		t.Fatal("expected compromised bundle to include a one-time prekey")
	}
	tbind := tb.GetIdentityBinding()
	_, err = e2ee.PQXDHInitiate(e2ee.PQXDHInitParams{
		SuiteID:              bobOnCharlie.GetSuiteId(),
		AliceSigningKeyID:    activeServerKey(t, charlie).KeyID,
		BobSigningKeyID:      bobOnCharlie.GetKeyId(),
		BobServerPubKey:      bobOnCharlie.GetPublicKey(),
		BobBindingSigningKey: tbind.GetSigningKeyId(),
		BobBindingSignature:  tbind.GetServerSignature(),
		AliceIdentity:        charlie.e2ee.identity,
		BobIdentityPub: e2ee.OwnerIdentityPublic{
			X25519Pub:   tbind.GetIdentityX25519Pub(),
			MLKEM768Pub: tbind.GetIdentityMlkem768Pub(),
			Ed25519Pub:  tbind.GetIdentityEd25519Pub(),
		},
		BobSPKX25519Pub:   tb.GetSignedPrekeyX25519Pub(),
		BobSPKMLKEM768Pub: tb.GetSignedPrekeyMlkem768Pub(),
		BobSPKSig:         tb.GetSignedPrekeySig(),
		Mode: &e2ee.PQXDHInitWithOneTimePreKey{
			ID:          tb.GetOnetimePrekeyId(),
			X25519Pub:   tb.GetOnetimePrekeyX25519Pub(),
			MLKEM768Pub: tb.GetOnetimePrekeyMlkem768Pub(),
			Sig:         tb.GetOnetimePrekeySig(),
		},
	})
	if !errors.Is(err, e2ee.ErrInvalidSignature) {
		t.Fatalf("compromised server OPK bundle err = %v, want ErrInvalidSignature", err)
	}
}

func TestE2E_B6CrossRotationInFlightDMAndGroupDecrypt(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.b6.test")
	bob := mesh.addNode(t, "bob.b6.test")
	charlie := mesh.addNode(t, "charlie.b6.test")

	alice.completeInitialSetup(t, "Alice-B6-Check", "Alice Key")
	bob.completeInitialSetup(t, "Bob-B6-Check", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie-B6-Check", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	aliceDMID := findDMConversationID(t, alice, bob.baseURL)
	bobDMID := findDMConversationID(t, bob, alice.baseURL)
	groupID := e2eeCreateGroup(t, alice, "B6 Cross Rotation", []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "B6 Cross Rotation")
	e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, "B6 Cross Rotation")
	waitForGroupMembers(t, alice, groupID, 3, nil)
	waitForGroupMembers(t, bob, groupID, 3, nil)
	waitForGroupMembers(t, charlie, groupID, 3, nil)

	peers := e2eeNodeMap(alice, bob, charlie)

	// Establish DM Double Ratchet and group Sender Key under K1.
	const k1InitialDM = "k1 initial dm"
	e2eeSendDMTo(t, alice, bob, aliceDMID, k1InitialDM)
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, k1InitialDM)
	const k1InitialGrp = "k1 initial group"
	e2eeSendGroup(t, alice, groupID, k1InitialGrp, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, k1InitialGrp, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, k1InitialGrp, peers)

	aliceK1 := activeServerKey(t, alice)

	// Take Bob offline, then enqueue DM + group messages before rotating K1 -> K2.
	// Because the outbox signs each delivery attempt with the active server key,
	// these queued messages are delivered signed by K2 once Bob reconnects, proving
	// that the DM ratchet and group Sender Key sessions survive server key rotation.
	mesh.SetOffline(bob.host, true)
	const queuedDM = "queued-before-rotation-delivered-under-K2-dm"
	const queuedGrp = "queued-before-rotation-delivered-under-K2-group"
	e2eeSendDMTo(t, alice, bob, aliceDMID, queuedDM)
	e2eeSendGroup(t, alice, groupID, queuedGrp, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, queuedGrp, peers)

	// Rotate Alice's server signing key K1 -> K2 while Bob is still offline.
	rotResp, err := alice.clientCli.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{})
	if err != nil {
		t.Fatalf("alice RotateServerKey: %v", err)
	}
	aliceK2ID := rotResp.GetKeyId()
	if aliceK2ID == "" || aliceK2ID == aliceK1.KeyID {
		t.Fatalf("unexpected rotated key ID: %q (old %q)", aliceK2ID, aliceK1.KeyID)
	}

	// Bring Bob back online. Both queued DM and group messages (now signed by K2)
	// must decrypt cleanly on Bob without resetting sessions, and K2 must be pinned.
	mesh.SetOffline(bob.host, false)
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, queuedDM)
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, queuedGrp, peers)
	waitUntil(t, "bob pins alice K2", func() bool {
		pk, lookupErr := bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2ID)
		return lookupErr == nil && pk.KeyID == aliceK2ID
	})

	// Deliver a genuine hand-signed K1 grace-period DeliverMessage after K2 is pinned.
	const k1GraceDM = "signed-by-K1-during-grace-period-dm"
	graceMsgID := uuid.NewV7().String()
	graceTransit := e2eeEncryptPairwise(t, alice, bob, "", e2ee.CipherSuitePQXDHDR, "", graceMsgID, e2ee.InnerPlaintext{
		ContentType: "text/plain",
		Body:        []byte(k1GraceDM),
	})
	k1Coder := peercrypto.NewEnvelopeCoder(peercrypto.WithSenderBaseURL(alice.baseURL))
	k1GraceEnv, err := k1Coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    graceMsgID,
			SentAtUnixMs: time.Now().UnixMilli(),
			Payload:      graceTransit,
		},
	)
	if err != nil {
		t.Fatalf("sign grace-period DeliverMessage with K1: %v", err)
	}
	bobPeerCli := newMeshPeerClient(t, mesh, bob.baseURL)
	if _, err = bobPeerCli.DeliverMessage(t.Context(), k1GraceEnv); err != nil {
		t.Fatalf("bob rejected grace-period K1 DeliverMessage: %v", err)
	}
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, k1GraceDM)

	// Follow-up K2-signed DM and group message also decrypt using the exact same sessions.
	const k2DM = "encrypted-under-K2-same-session-dm"
	const k2Grp = "encrypted-under-K2-same-session-group"
	e2eeSendDMTo(t, alice, bob, aliceDMID, k2DM)
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, k2DM)
	e2eeSendGroup(t, alice, groupID, k2Grp, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, k2Grp, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, k2Grp, peers)
}

func TestE2E_B12EphemeralDevicePairing(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.b12.test")
	alice.completeInitialSetup(t, "Alice-B12-Check", "Alice Key")
	aliceEvents := startEventCollector(t, alice)

	const sealedPayloadSize = 93 // 1 (ver) + 32 (eph pub) + 12 (nonce) + 32 (MK) + 16 (GCM tag)

	// 1. Live SubscribeEvents delivery: CreatePairingSession -> SubmitPairingPayload -> PairingPayloadSubmitted.
	sess1, err := alice.clientCli.CreatePairingSession(t.Context(), &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession(1): %v", err)
	}
	if sess1.GetSessionId() == "" || sess1.GetExpiresAtUnixMs() <= time.Now().UnixMilli() {
		t.Fatalf("unexpected pairing session: id=%q exp=%d", sess1.GetSessionId(), sess1.GetExpiresAtUnixMs())
	}

	payload1 := make([]byte, sealedPayloadSize)
	if _, err = rand.Read(payload1); err != nil {
		t.Fatal(err)
	}
	if _, err = alice.clientCli.SubmitPairingPayload(t.Context(), &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       sess1.GetSessionId(),
		SealedMkPayload: payload1,
	}); err != nil {
		t.Fatalf("SubmitPairingPayload(1): %v", err)
	}

	pairEv := aliceEvents.waitFor(t, "PairingPayloadSubmitted", func(ev *wicketv1.SubscribeEventsResponse) bool {
		p := ev.GetPairingPayloadSubmitted()
		return p != nil && p.GetSessionId() == sess1.GetSessionId()
	})
	if !bytes.Equal(pairEv.GetPairingPayloadSubmitted().GetSealedMkPayload(), payload1) {
		t.Fatal("relayed pairing payload mismatch (SubscribeEvents path)")
	}

	// 2. Single-use fallback ClaimPairingSession.
	sess2, err := alice.clientCli.CreatePairingSession(t.Context(), &wicketv1.CreatePairingSessionRequest{})
	if err != nil {
		t.Fatalf("CreatePairingSession(2): %v", err)
	}
	payload2 := make([]byte, sealedPayloadSize)
	if _, err = rand.Read(payload2); err != nil {
		t.Fatal(err)
	}
	if _, err = alice.clientCli.SubmitPairingPayload(t.Context(), &wicketv1.SubmitPairingPayloadRequest{
		SessionId:       sess2.GetSessionId(),
		SealedMkPayload: payload2,
	}); err != nil {
		t.Fatalf("SubmitPairingPayload(2): %v", err)
	}
	claimed, err := alice.clientCli.ClaimPairingSession(t.Context(), &wicketv1.ClaimPairingSessionRequest{
		SessionId: sess2.GetSessionId(),
	})
	if err != nil {
		t.Fatalf("ClaimPairingSession(2 first): %v", err)
	}
	if !bytes.Equal(claimed.GetSealedMkPayload(), payload2) {
		t.Fatal("claimed pairing payload mismatch (ClaimPairingSession path)")
	}
	if _, err = alice.clientCli.ClaimPairingSession(t.Context(), &wicketv1.ClaimPairingSessionRequest{
		SessionId: sess2.GetSessionId(),
	}); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("second ClaimPairingSession code = %v, want NotFound", connect.CodeOf(err))
	}

	// 3. Pairing sessions and opaque payloads are ephemeral: never persisted in SQLite.
	ephemeralPayloads := []struct {
		label string
		val   []byte
	}{
		{"pairing payload 1", payload1},
		{"pairing payload 2", payload2},
		{"pairing session ID 1", []byte(sess1.GetSessionId())},
		{"pairing session ID 2", []byte(sess2.GetSessionId())},
	}
	liveFiles := readSQLiteFiles(t, alice.dataDir)
	assertBytesInFiles(t, alice.host, "live", liveFiles, "SQLite header", []byte("SQLite format 3"))
	for _, p := range ephemeralPayloads {
		assertNoBytesInFiles(t, alice.host, "live", liveFiles, p.label, p.val)
	}
	mesh.stopNode(t, alice)
	closedFiles := readSQLiteFiles(t, alice.dataDir)
	assertBytesInFiles(t, alice.host, "closed", closedFiles, "SQLite header", []byte("SQLite format 3"))
	for _, p := range ephemeralPayloads {
		assertNoBytesInFiles(t, alice.host, "closed", closedFiles, p.label, p.val)
	}
}
