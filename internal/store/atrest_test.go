package store

import (
	"bytes"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func testKEK() []byte {
	return bytes.Repeat([]byte{0x42}, atrest.KEKSize)
}

func TestOpenKEKErrorsAndLogs(t *testing.T) {
	t.Parallel()

	t.Run("missing KEK logs kek_startup_error", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		dbPath := filepath.Join(t.TempDir(), "wicket.db")

		_, err := Open(t.Context(), dbPath, WithLogger(logger))
		if !errors.Is(err, atrest.ErrMissingKEK) {
			t.Fatalf("expected ErrMissingKEK, got %v", err)
		}
		if !strings.Contains(buf.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", buf.String())
		}
	})

	t.Run("wrong KEK fails fast and logs kek_startup_error", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "wicket.db")
		kek1 := bytes.Repeat([]byte{0x11}, atrest.KEKSize)
		kek2 := bytes.Repeat([]byte{0x22}, atrest.KEKSize)

		st, err := Open(t.Context(), dbPath, WithKEK(kek1))
		if err != nil {
			t.Fatalf("Open with kek1: %v", err)
		}
		if err = st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		_, err = Open(t.Context(), dbPath, WithKEK(kek2), WithLogger(logger))
		if !errors.Is(err, atrest.ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed with wrong KEK, got %v", err)
		}
		if !strings.Contains(buf.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", buf.String())
		}
	})
}

func TestAtRestNoPlaintextAndRotateKEK(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x31}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x32}, atrest.KEKSize)

	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	now := time.Now().UnixMilli()
	secrets := []string{
		"SUPER_SECRET_SERVER_PRIVKEY_DATA_12345",
		"https://secret-peer-url.example.invalid",
		"SecretPeerDisplayNameXYZ",
		"https://secret-pending-peer.example.invalid",
		"https://secret-inviter.example.invalid",
		"https://secret-invitee.example.invalid",
		"SECRET_INVITE_PROOF_BYTES_ABCDE",
		"SECRET_INVITE_SNAPSHOT_BYTES_FGHIJ",
		"SECRET_CONV_BASE_SNAPSHOT_KLMNO",
		"https://secret-event-target.example.invalid",
		"SECRET_EVENT_INVITE_PROOF_PQRST",
		"SECRET_CONTROL_OUTBOX_PAYLOAD_UVWXY",
		"SECRET_EVENTS_TABLE_PAYLOAD_Z1234",
		"SECRET_PENDING_PEER_DISPLAY_NAME_999",
		"SECRET_GROUP_INVITE_INVITER_NAME_888",
		"SECRET_GROUP_INVITE_INVITEE_NAME_777",
		"SECRET_GROUP_EVENT_TARGET_NAME_666",
		"SECRET_CONTACT_INVITE_LABEL_555",
	}

	privCT, privNonce, err := st.EncryptServerPrivateKey("key-atrest-1", []byte(secrets[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
		SuiteID:              "mldsa65-ed25519-v1",
		KeyID:                "key-atrest-1",
		PublicKey:            []byte("pub-1"),
		PrivateKeyCiphertext: privCT,
		PrivateKeyNonce:      privNonce,
		IsActive:             1,
		CreatedAt:            now,
	}); err != nil {
		t.Fatalf("InsertServerKey: %v", err)
	}

	peerURLCT, peerURLNonce, peerURLIdx, err := st.EncryptPeerBaseURL(secrets[1])
	if err != nil {
		t.Fatal(err)
	}
	peerNameCT, peerNameNonce, err := st.EncryptPeerDisplayName(peerURLIdx, secrets[2])
	if err != nil {
		t.Fatal(err)
	}
	peerRow, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     peerURLCT,
		BaseUrlNonce:          peerURLNonce,
		BaseUrlBlindIndex:     peerURLIdx,
		DisplayNameCiphertext: peerNameCT,
		DisplayNameNonce:      peerNameNonce,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		t.Fatalf("UpsertPeer: %v", err)
	}

	convPubID := uuid.NewV7().String()
	convSnapCT, convSnapNonce, err := st.EncryptConversationBaseSnapshot(convPubID, []byte(secrets[8]))
	if err != nil {
		t.Fatal(err)
	}
	conv, err := st.Writer().InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
		PublicID:               convPubID,
		OwnRole:                "owner",
		BaseSnapshotCiphertext: convSnapCT,
		BaseSnapshotNonce:      convSnapNonce,
		BaseSnapshotHash:       "hash1",
		CreatedAt:              now,
		UpdatedAt:              now,
	})
	if err != nil {
		t.Fatalf("InsertGroupConversation: %v", err)
	}

	pendURLCT, pendURLNonce, pendURLIdx, err := st.EncryptPendingPeerBaseURL(conv.ID, "pending-key-1", secrets[3])
	if err != nil {
		t.Fatal(err)
	}
	pendNameCT, pendNameNonce, err := st.EncryptPendingPeerDisplayName(conv.ID, "pending-key-1", secrets[13])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        conv.ID,
		ExpectedKeyID:         "pending-key-1",
		BaseUrlCiphertext:     pendURLCT,
		BaseUrlNonce:          pendURLNonce,
		BaseUrlBlindIndex:     pendURLIdx,
		DisplayNameCiphertext: pendNameCT,
		DisplayNameNonce:      pendNameNonce,
		NextAttemptAt:         now,
		CreatedAt:             now,
	}); err != nil {
		t.Fatalf("UpsertGroupPendingPeer: %v", err)
	}

	invID := uuid.NewV7().String()
	inviterCT, inviterNonce, err := st.EncryptGroupInviteInviterBaseURL(invID, secrets[4])
	if err != nil {
		t.Fatal(err)
	}
	inviterNameCT, inviterNameNonce, err := st.EncryptGroupInviteInviterDisplayName(invID, secrets[14])
	if err != nil {
		t.Fatal(err)
	}
	inviteeCT, inviteeNonce, err := st.EncryptGroupInviteInviteeBaseURL(invID, secrets[5])
	if err != nil {
		t.Fatal(err)
	}
	inviteeNameCT, inviteeNameNonce, err := st.EncryptGroupInviteInviteeDisplayName(invID, secrets[15])
	if err != nil {
		t.Fatal(err)
	}
	proofCT, proofNonce, err := st.EncryptGroupInviteProof(invID, []byte(secrets[6]))
	if err != nil {
		t.Fatal(err)
	}
	snapCT, snapNonce, err := st.EncryptGroupInviteSnapshot(invID, []byte(secrets[7]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().InsertGroupInvite(ctx, sqlcgen.InsertGroupInviteParams{
		InviteID:                     invID,
		GroupID:                      conv.PublicID,
		Direction:                    "incoming",
		InviterBaseUrlCiphertext:     inviterCT,
		InviterBaseUrlNonce:          inviterNonce,
		InviterDisplayNameCiphertext: inviterNameCT,
		InviterDisplayNameNonce:      inviterNameNonce,
		InviterKeyID:                 "k1",
		InviteeBaseUrlCiphertext:     inviteeCT,
		InviteeBaseUrlNonce:          inviteeNonce,
		InviteeDisplayNameCiphertext: inviteeNameCT,
		InviteeDisplayNameNonce:      inviteeNameNonce,
		InviteeKeyID:                 "k2",
		ProofCiphertext:              proofCT,
		ProofNonce:                   proofNonce,
		SnapshotCiphertext:           snapCT,
		SnapshotNonce:                snapNonce,
		Status:                       "pending",
		ExpiresAt:                    now + 60000,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}); err != nil {
		t.Fatalf("InsertGroupInvite: %v", err)
	}

	evTargetCT, evTargetNonce, err := st.EncryptGroupEventTargetBaseURL("ev-atrest-1", secrets[9])
	if err != nil {
		t.Fatal(err)
	}
	evNameCT, evNameNonce, err := st.EncryptGroupEventTargetDisplayName("ev-atrest-1", secrets[16])
	if err != nil {
		t.Fatal(err)
	}
	evProofCT, evProofNonce, err := st.EncryptGroupEventInviteProof("ev-atrest-1", []byte(secrets[10]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().InsertGroupEvent(ctx, sqlcgen.InsertGroupEventParams{
		EventID:                     "ev-atrest-1",
		GroupID:                     conv.PublicID,
		EventType:                   "MEMBER_JOINED",
		ActorKeyID:                  "k1",
		TargetBaseUrlCiphertext:     evTargetCT,
		TargetBaseUrlNonce:          evTargetNonce,
		TargetDisplayNameCiphertext: evNameCT,
		TargetDisplayNameNonce:      evNameNonce,
		InviteProofCiphertext:       evProofCT,
		InviteProofNonce:            evProofNonce,
		EventSignature:              []byte{1},
		TimestampUnixMs:             now,
		ReceivedAt:                  now,
	}); err != nil {
		t.Fatalf("InsertGroupEvent: %v", err)
	}

	contactInvID := uuid.NewV7().String()
	labelCT, labelNonce, err := st.EncryptInviteLabel(contactInvID, secrets[17])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().InsertInvite(ctx, sqlcgen.InsertInviteParams{
		PublicID:        contactInvID,
		TokenHash:       []byte("tok-atrest-1"),
		LabelCiphertext: labelCT,
		LabelNonce:      labelNonce,
		CreatedAt:       now,
		ExpiresAt:       now + 60000,
	}); err != nil {
		t.Fatalf("InsertInvite: %v", err)
	}

	payloadCT, payloadNonce, err := st.EncryptControlOutboxPayload("deliver_group_event", peerRow.ID, "dedupe-atrest-1", []byte(secrets[11]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().UpsertControlOutbox(ctx, sqlcgen.UpsertControlOutboxParams{
		RpcType:           "deliver_group_event",
		PeerID:            peerRow.ID,
		DedupeKey:         "dedupe-atrest-1",
		PayloadCiphertext: payloadCT,
		PayloadNonce:      payloadNonce,
		NextAttemptAt:     now,
		MaxRetryUntil:     now + 60000,
		CreatedAt:         now,
		UpdatedAt:         now,
	}); err != nil {
		t.Fatalf("UpsertControlOutbox: %v", err)
	}

	if _, err = st.AppendEvent(ctx, "contact_added", []byte(secrets[12]), now); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}

	// Checkpoint WAL into main DB file and inspect raw bytes.
	if _, err = st.writer.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatalf("wal_checkpoint: %v", err)
	}
	if err = st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(dbPath): %v", err)
	}
	for _, secret := range secrets {
		if bytes.Contains(rawDB, []byte(secret)) {
			t.Fatalf("raw SQLite database contains plaintext secret %q", secret)
		}
	}

	// Rotate KEK: wrong old KEK must fail with expected fingerprint; correct old KEK rotates to kek2.
	kek3 := bytes.Repeat([]byte{0x33}, atrest.KEKSize)
	if err = RotateKEK(ctx, dbPath, kek3, kek2); !errors.Is(err, atrest.ErrDecryptFailed) || !strings.Contains(err.Error(), atrest.KEKFingerprint(kek1)) {
		t.Fatalf("expected ErrDecryptFailed with expected fingerprint %s when rotating with wrong old KEK, got %v", atrest.KEKFingerprint(kek1), err)
	}
	if err = RotateKEK(ctx, dbPath, kek1, kek2); err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}

	// Old KEK must now fail; new KEK must decrypt every existing row.
	if _, err = Open(ctx, dbPath, WithKEK(kek1)); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with old KEK after rotation, got %v", err)
	}

	st2, err := Open(ctx, dbPath, WithKEK(kek2))
	if err != nil {
		t.Fatalf("Open with kek2 after rotation: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	skRow, err := st2.Reader().GetActiveServerKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := st2.DecryptServerKey(skRow)
	if err != nil || string(sk.PrivateKey) != secrets[0] {
		t.Fatalf("server key decrypt mismatch: got %q err %v", sk.PrivateKey, err)
	}

	pRow, err := st2.Reader().GetPeerByBaseURLBlindIndex(ctx, st2.PeerBaseURLBlindIndex(secrets[1]))
	if err != nil {
		t.Fatal(err)
	}
	gotURL, err := st2.DecryptPeerBaseURL(pRow.BaseUrlBlindIndex, pRow.BaseUrlCiphertext, pRow.BaseUrlNonce)
	if err != nil || gotURL != secrets[1] {
		t.Fatalf("peer base_url decrypt mismatch: got %q err %v", gotURL, err)
	}
	gotName, err := st2.DecryptPeerDisplayName(pRow.BaseUrlBlindIndex, pRow.DisplayNameCiphertext, pRow.DisplayNameNonce)
	if err != nil || gotName != secrets[2] {
		t.Fatalf("peer display_name decrypt mismatch: got %q err %v", gotName, err)
	}

	pendRow, err := st2.Reader().GetGroupPendingPeerByKeyID(ctx, "pending-key-1")
	if err != nil {
		t.Fatal(err)
	}
	gotPendURL, err := st2.DecryptPendingPeerBaseURL(pendRow.ConversationID, pendRow.ExpectedKeyID, pendRow.BaseUrlCiphertext, pendRow.BaseUrlNonce)
	if err != nil || gotPendURL != secrets[3] {
		t.Fatalf("pending peer base_url decrypt mismatch: got %q err %v", gotPendURL, err)
	}
	gotPendName, err := st2.DecryptPendingPeerDisplayName(pendRow.ConversationID, pendRow.ExpectedKeyID, pendRow.DisplayNameCiphertext, pendRow.DisplayNameNonce)
	if err != nil || gotPendName != secrets[13] {
		t.Fatalf("pending peer display_name decrypt mismatch: got %q err %v", gotPendName, err)
	}

	invRow, err := st2.Reader().GetGroupInviteByInviteID(ctx, invID)
	if err != nil {
		t.Fatal(err)
	}
	if v, e := st2.DecryptGroupInviteInviterBaseURL(invRow.InviteID, invRow.InviterBaseUrlCiphertext, invRow.InviterBaseUrlNonce); e != nil || v != secrets[4] {
		t.Fatalf("invite inviter_base_url mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupInviteInviterDisplayName(invRow.InviteID, invRow.InviterDisplayNameCiphertext, invRow.InviterDisplayNameNonce); e != nil || v != secrets[14] {
		t.Fatalf("invite inviter_display_name mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupInviteInviteeBaseURL(invRow.InviteID, invRow.InviteeBaseUrlCiphertext, invRow.InviteeBaseUrlNonce); e != nil || v != secrets[5] {
		t.Fatalf("invite invitee_base_url mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupInviteInviteeDisplayName(invRow.InviteID, invRow.InviteeDisplayNameCiphertext, invRow.InviteeDisplayNameNonce); e != nil || v != secrets[15] {
		t.Fatalf("invite invitee_display_name mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupInviteProof(invRow.InviteID, invRow.ProofCiphertext, invRow.ProofNonce); e != nil || string(v) != secrets[6] {
		t.Fatalf("invite proof mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupInviteSnapshot(invRow.InviteID, invRow.SnapshotCiphertext, invRow.SnapshotNonce); e != nil || string(v) != secrets[7] {
		t.Fatalf("invite snapshot mismatch: %q %v", v, e)
	}

	cInvRow, err := st2.Reader().GetInviteByPublicID(ctx, contactInvID)
	if err != nil {
		t.Fatal(err)
	}
	if v, e := st2.DecryptInviteLabel(cInvRow.PublicID, cInvRow.LabelCiphertext, cInvRow.LabelNonce); e != nil || v != secrets[17] {
		t.Fatalf("invite label mismatch: %q %v", v, e)
	}

	cRow, err := st2.Reader().GetConversationByID(ctx, conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if v, e := st2.DecryptConversationBaseSnapshot(cRow.PublicID, cRow.BaseSnapshotCiphertext, cRow.BaseSnapshotNonce); e != nil || string(v) != secrets[8] {
		t.Fatalf("conversation base_snapshot mismatch: %q %v", v, e)
	}

	evRow, err := st2.Reader().GetGroupEventByEventID(ctx, "ev-atrest-1")
	if err != nil {
		t.Fatal(err)
	}
	if v, e := st2.DecryptGroupEventTargetBaseURL(evRow.EventID, evRow.TargetBaseUrlCiphertext, evRow.TargetBaseUrlNonce); e != nil || v != secrets[9] {
		t.Fatalf("group_event target_base_url mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupEventTargetDisplayName(evRow.EventID, evRow.TargetDisplayNameCiphertext, evRow.TargetDisplayNameNonce); e != nil || v != secrets[16] {
		t.Fatalf("group_event target_display_name mismatch: %q %v", v, e)
	}
	if v, e := st2.DecryptGroupEventInviteProof(evRow.EventID, evRow.InviteProofCiphertext, evRow.InviteProofNonce); e != nil || string(v) != secrets[10] {
		t.Fatalf("group_event invite_proof mismatch: %q %v", v, e)
	}

	coRows, err := st2.Reader().ListControlOutboxByPeerID(ctx, peerRow.ID)
	if err != nil || len(coRows) != 1 {
		t.Fatalf("ListControlOutboxByPeerID: len=%d err=%v", len(coRows), err)
	}
	if v, e := st2.DecryptControlOutboxPayload(coRows[0].RpcType, coRows[0].PeerID, coRows[0].DedupeKey, coRows[0].PayloadCiphertext, coRows[0].PayloadNonce); e != nil || string(v) != secrets[11] {
		t.Fatalf("control_outbox payload mismatch: %q %v", v, e)
	}

	evList, err := st2.Reader().ListEventsAfter(ctx, sqlcgen.ListEventsAfterParams{ID: 0, Limit: 10})
	if err != nil || len(evList) != 1 {
		t.Fatalf("ListEventsAfter: len=%d err=%v", len(evList), err)
	}
	if v, e := st2.DecryptEventPayload(evList[0].EventUid, evList[0].PayloadCiphertext, evList[0].PayloadNonce); e != nil || string(v) != secrets[12] {
		t.Fatalf("events payload mismatch: %q %v", v, e)
	}
}

func TestRowBoundAADRejectsCrossRowSwapAndConflictUpdatePreservesDecrypt(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "wicket.db"), WithKEK(testKEK()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	now := time.Now().UnixMilli()
	// UpsertPeer conflict update keeps base_url_blind_index immutable and decryptable.
	urlCT1, urlNonce1, idx1, err := st.EncryptPeerBaseURL("https://alice.example")
	if err != nil {
		t.Fatal(err)
	}
	nameCT1, nameNonce1, err := st.EncryptPeerDisplayName(idx1, "Alice v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              "peer-alice-1",
		BaseUrlCiphertext:     urlCT1,
		BaseUrlNonce:          urlNonce1,
		BaseUrlBlindIndex:     idx1,
		DisplayNameCiphertext: nameCT1,
		DisplayNameNonce:      nameNonce1,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             now,
		UpdatedAt:             now,
	}); err != nil {
		t.Fatal(err)
	}
	urlCT2, urlNonce2, idx2, err := st.EncryptPeerBaseURL("https://alice.example")
	if err != nil {
		t.Fatal(err)
	}
	nameCT2, nameNonce2, err := st.EncryptPeerDisplayName(idx2, "Alice v2")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := st.Writer().UpsertPeer(ctx, sqlcgen.UpsertPeerParams{
		PublicID:              "peer-alice-2",
		BaseUrlCiphertext:     urlCT2,
		BaseUrlNonce:          urlNonce2,
		BaseUrlBlindIndex:     idx2,
		DisplayNameCiphertext: nameCT2,
		DisplayNameNonce:      nameNonce2,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             now + 1,
		UpdatedAt:             now + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotURL, decErr := st.DecryptPeerBaseURL(updated.BaseUrlBlindIndex, updated.BaseUrlCiphertext, updated.BaseUrlNonce); decErr != nil || gotURL != "https://alice.example" {
		t.Fatalf("after conflict update base_url = %q err=%v", gotURL, decErr)
	}
	if gotName, decErr := st.DecryptPeerDisplayName(updated.BaseUrlBlindIndex, updated.DisplayNameCiphertext, updated.DisplayNameNonce); decErr != nil || gotName != "Alice v2" {
		t.Fatalf("after conflict update display_name = %q err=%v", gotName, decErr)
	}

	// UpsertGroupPendingPeer conflict update populates empty display_name and preserves non-empty one.
	pendConv, err := st.Writer().InsertGroupConversation(ctx, sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-pending-conflict",
		OwnRole:   "member",
		CreatedAt: now,
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	pendURLCT, pendURLNonce, pendURLIdx, err := st.EncryptPendingPeerBaseURL(pendConv.ID, "pending-key-conflict", "https://pending.example")
	if err != nil {
		t.Fatal(err)
	}
	emptyPendNameCT, emptyPendNameNonce, err := st.EncryptPendingPeerDisplayName(pendConv.ID, "pending-key-conflict", "")
	if err != nil {
		t.Fatalf("EncryptPendingPeerDisplayName empty: %v", err)
	}
	if emptyPendNameCT != nil || emptyPendNameNonce != nil {
		t.Fatalf("expected SQL NULL for empty pending display_name, got ct=%v nonce=%v", emptyPendNameCT, emptyPendNameNonce)
	}
	if _, err = st.Writer().UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        pendConv.ID,
		ExpectedKeyID:         "pending-key-conflict",
		BaseUrlCiphertext:     pendURLCT,
		BaseUrlNonce:          pendURLNonce,
		BaseUrlBlindIndex:     pendURLIdx,
		DisplayNameCiphertext: emptyPendNameCT,
		DisplayNameNonce:      emptyPendNameNonce,
		NextAttemptAt:         now,
		CreatedAt:             now,
	}); err != nil {
		t.Fatalf("UpsertGroupPendingPeer empty insert: %v", err)
	}
	pendNameCT1, pendNameNonce1, err := st.EncryptPendingPeerDisplayName(pendConv.ID, "pending-key-conflict", "Pending Alice")
	if err != nil {
		t.Fatal(err)
	}
	filledPend, err := st.Writer().UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        pendConv.ID,
		ExpectedKeyID:         "pending-key-conflict",
		BaseUrlCiphertext:     pendURLCT,
		BaseUrlNonce:          pendURLNonce,
		BaseUrlBlindIndex:     pendURLIdx,
		DisplayNameCiphertext: pendNameCT1,
		DisplayNameNonce:      pendNameNonce1,
		NextAttemptAt:         now + 1,
		CreatedAt:             now + 1,
	})
	if err != nil {
		t.Fatalf("UpsertGroupPendingPeer fill empty name: %v", err)
	}
	if got, decErr := st.DecryptPendingPeerDisplayName(filledPend.ConversationID, filledPend.ExpectedKeyID, filledPend.DisplayNameCiphertext, filledPend.DisplayNameNonce); decErr != nil || got != "Pending Alice" {
		t.Fatalf("after filling empty pending display_name = %q err=%v", got, decErr)
	}
	pendNameCT2, pendNameNonce2, err := st.EncryptPendingPeerDisplayName(pendConv.ID, "pending-key-conflict", "Overwrite Attempt")
	if err != nil {
		t.Fatal(err)
	}
	keptPend, err := st.Writer().UpsertGroupPendingPeer(ctx, sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        pendConv.ID,
		ExpectedKeyID:         "pending-key-conflict",
		BaseUrlCiphertext:     pendURLCT,
		BaseUrlNonce:          pendURLNonce,
		BaseUrlBlindIndex:     pendURLIdx,
		DisplayNameCiphertext: pendNameCT2,
		DisplayNameNonce:      pendNameNonce2,
		NextAttemptAt:         now + 2,
		CreatedAt:             now + 2,
	})
	if err != nil {
		t.Fatalf("UpsertGroupPendingPeer preserve existing name: %v", err)
	}
	if got, decErr := st.DecryptPendingPeerDisplayName(keptPend.ConversationID, keptPend.ExpectedKeyID, keptPend.DisplayNameCiphertext, keptPend.DisplayNameNonce); decErr != nil || got != "Pending Alice" {
		t.Fatalf("existing pending display_name overwritten: got %q err=%v", got, decErr)
	}

	// UpdateGroupPeerDisplayName fills a NULL display_name and preserves it on subsequent calls.
	grpURLCT, grpURLNonce, grpURLIdx, err := st.EncryptPeerBaseURL("https://carol.example")
	if err != nil {
		t.Fatal(err)
	}
	emptyPeerNameCT, emptyPeerNameNonce, err := st.EncryptPeerDisplayName(grpURLIdx, "")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName empty: %v", err)
	}
	if emptyPeerNameCT != nil || emptyPeerNameNonce != nil {
		t.Fatalf("expected SQL NULL for empty peer display_name, got ct=%v nonce=%v", emptyPeerNameCT, emptyPeerNameNonce)
	}
	grpPeer, err := st.Writer().InsertVerifiedGroupPeer(ctx, sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:                "peer-carol-group",
		BaseUrlCiphertext:       grpURLCT,
		BaseUrlNonce:            grpURLNonce,
		BaseUrlBlindIndex:       grpURLIdx,
		DisplayNameCiphertext:   emptyPeerNameCT,
		DisplayNameNonce:        emptyPeerNameNonce,
		SupportedSuites:         "mldsa65-ed25519-v1",
		DisplayNameSelfAsserted: 0,
		CreatedAt:               now,
		UpdatedAt:               now,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer empty name: %v", err)
	}
	if grpPeer.DisplayNameCiphertext != nil || grpPeer.DisplayNameNonce != nil {
		t.Fatalf("expected stored SQL NULL peer display_name, got ct=%v nonce=%v", grpPeer.DisplayNameCiphertext, grpPeer.DisplayNameNonce)
	}
	if got, decErr := st.DecryptPeerDisplayName(grpPeer.BaseUrlBlindIndex, grpPeer.DisplayNameCiphertext, grpPeer.DisplayNameNonce); decErr != nil || got != "" {
		t.Fatalf("initial NULL peer display_name = %q err=%v", got, decErr)
	}
	grpNameCT1, grpNameNonce1, err := st.EncryptPeerDisplayName(grpPeer.BaseUrlBlindIndex, "Group Carol")
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Writer().UpdateGroupPeerDisplayName(ctx, sqlcgen.UpdateGroupPeerDisplayNameParams{
		DisplayNameCiphertext: grpNameCT1,
		DisplayNameNonce:      grpNameNonce1,
		UpdatedAt:             now + 1,
		ID:                    grpPeer.ID,
	}); err != nil {
		t.Fatalf("UpdateGroupPeerDisplayName fill NULL: %v", err)
	}
	filledPeer, err := st.Reader().GetPeerByID(ctx, grpPeer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, decErr := st.DecryptPeerDisplayName(filledPeer.BaseUrlBlindIndex, filledPeer.DisplayNameCiphertext, filledPeer.DisplayNameNonce); decErr != nil || got != "Group Carol" {
		t.Fatalf("after filling NULL peer display_name = %q err=%v", got, decErr)
	}
	grpNameCT2, grpNameNonce2, err := st.EncryptPeerDisplayName(grpPeer.BaseUrlBlindIndex, "Overwrite Carol")
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Writer().UpdateGroupPeerDisplayName(ctx, sqlcgen.UpdateGroupPeerDisplayNameParams{
		DisplayNameCiphertext: grpNameCT2,
		DisplayNameNonce:      grpNameNonce2,
		UpdatedAt:             now + 2,
		ID:                    grpPeer.ID,
	}); err != nil {
		t.Fatalf("UpdateGroupPeerDisplayName preserve existing: %v", err)
	}
	keptPeer, err := st.Reader().GetPeerByID(ctx, grpPeer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, decErr := st.DecryptPeerDisplayName(keptPeer.BaseUrlBlindIndex, keptPeer.DisplayNameCiphertext, keptPeer.DisplayNameNonce); decErr != nil || got != "Group Carol" {
		t.Fatalf("existing peer display_name overwritten: got %q err=%v", got, decErr)
	}

	// Cross-row swap fails for peers, control_outbox, group_invites, group_events, group_pending_peers, invites, events.
	otherURLCT, otherURLNonce, otherIdx, err := st.EncryptPeerBaseURL("https://bob.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptPeerBaseURL(idx1, otherURLCT, otherURLNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected peer cross-row swap failure, got %v", err)
	}
	if _, err = st.DecryptPeerDisplayName(otherIdx, nameCT2, nameNonce2); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected peer display_name cross-row swap failure, got %v", err)
	}
	coCT, coNonce, err := st.EncryptControlOutboxPayload("deliver_group_event", 1, "d1", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptControlOutboxPayload("deliver_group_event", 2, "d1", coCT, coNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected control_outbox cross-row swap failure, got %v", err)
	}
	giCT, giNonce, err := st.EncryptGroupInviteProof("inv-1", []byte("proof"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptGroupInviteProof("inv-2", giCT, giNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected group_invites cross-row swap failure, got %v", err)
	}
	geCT, geNonce, err := st.EncryptGroupEventTargetDisplayName("ev-1", "Alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptGroupEventTargetDisplayName("ev-2", geCT, geNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected group_events cross-row swap failure, got %v", err)
	}
	gpCT, gpNonce, err := st.EncryptPendingPeerDisplayName(1, "k1", "Pending")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptPendingPeerDisplayName(2, "k1", gpCT, gpNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected group_pending_peers cross-row swap failure, got %v", err)
	}
	ilCT, ilNonce, err := st.EncryptInviteLabel("pub-1", "Family")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptInviteLabel("pub-2", ilCT, ilNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected invites cross-row swap failure, got %v", err)
	}
	evCT, evNonce, err := st.EncryptEventPayload("uid-1", []byte("event"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DecryptEventPayload("uid-2", evCT, evNonce); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected events cross-row swap failure, got %v", err)
	}
}

func TestRotateKEKDetectsBusyWALCheckpoint(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x61}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x62}, atrest.KEKSize)

	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	beforeDEK, err := st.Reader().GetServerDEK(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Hold an active read snapshot so PRAGMA wal_checkpoint(TRUNCATE) reports busy=1.
	tx, err := st.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM server_dek").Scan(&count); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	err = RotateKEK(ctx, dbPath, kek1, kek2)
	if err == nil || !strings.Contains(err.Error(), "WAL checkpoint busy") {
		_ = tx.Rollback()
		t.Fatalf("RotateKEK with active reader = %v, want WAL checkpoint busy error", err)
	}

	// server_dek must remain unchanged when pre-commit checkpoint is busy.
	afterBusyDEK, err := st.Reader().GetServerDEK(ctx)
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if !bytes.Equal(afterBusyDEK.WrappedDek, beforeDEK.WrappedDek) ||
		!bytes.Equal(afterBusyDEK.Nonce, beforeDEK.Nonce) ||
		afterBusyDEK.KekFingerprint != beforeDEK.KekFingerprint ||
		afterBusyDEK.UpdatedAt != beforeDEK.UpdatedAt {
		_ = tx.Rollback()
		t.Fatalf("server_dek mutated despite busy WAL checkpoint: before=%+v after=%+v", beforeDEK, afterBusyDEK)
	}

	// Stopping the reader allows retrying RotateKEK(kek1, kek2) to succeed.
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	if err = RotateKEK(ctx, dbPath, kek1, kek2); err != nil {
		t.Fatalf("retry RotateKEK after closing reader: %v", err)
	}
	st2, err := Open(ctx, dbPath, WithKEK(kek2))
	if err != nil {
		t.Fatalf("Open with rotated kek2: %v", err)
	}
	defer func() { _ = st2.Close() }()
	rotatedDEK, err := st2.Reader().GetServerDEK(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rotatedDEK.KekFingerprint != atrest.KEKFingerprint(kek2) {
		t.Fatalf("rotated kek fingerprint = %q, want %q", rotatedDEK.KekFingerprint, atrest.KEKFingerprint(kek2))
	}
}

func TestRotateKEKEnforcesSidecarPermissions(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x51}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x52}, atrest.KEKSize)

	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if _, statErr := os.Stat(sidecar); statErr != nil {
			t.Fatalf("Stat(%s): %v", sidecar, statErr)
		}
		if chmodErr := os.Chmod(sidecar, 0o644); chmodErr != nil {
			t.Fatalf("Chmod(%s): %v", sidecar, chmodErr)
		}
	}

	if err = RotateKEK(ctx, dbPath, kek1, kek2); err != nil {
		t.Fatalf("RotateKEK: %v", err)
	}

	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		fi, statErr := os.Stat(sidecar)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			t.Fatalf("Stat(%s): %v", sidecar, statErr)
		}
		if mode := fi.Mode().Perm(); mode != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", sidecar, mode)
		}
	}
}

func TestOpenWithPreviousKEKAutoRewraps(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x61}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x62}, atrest.KEKSize)

	st1, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open(kek1): %v", err)
	}
	if err = st1.Close(); err != nil {
		t.Fatal(err)
	}

	// Startup with new KEK + previous KEK re-wraps server_dek atomically.
	st2, err := Open(ctx, dbPath, WithKEK(kek2), WithPreviousKEK(kek1))
	if err != nil {
		t.Fatalf("Open(kek2, prev=kek1): %v", err)
	}
	if err = st2.Close(); err != nil {
		t.Fatal(err)
	}

	// Second startup with both keys still set is idempotent.
	st3, err := Open(ctx, dbPath, WithKEK(kek2), WithPreviousKEK(kek1))
	if err != nil {
		t.Fatalf("second Open(kek2, prev=kek1): %v", err)
	}
	if err = st3.Close(); err != nil {
		t.Fatal(err)
	}

	// Old KEK alone is rejected; new KEK alone succeeds.
	if _, err = Open(ctx, dbPath, WithKEK(kek1)); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("Open(kek1) after rotation err = %v, want ErrDecryptFailed", err)
	}
	st4, err := Open(ctx, dbPath, WithKEK(kek2))
	if err != nil {
		t.Fatalf("Open(kek2) after rotation: %v", err)
	}
	_ = st4.Close()
}

func TestRotateKEKPostCommitBusyCheckpointWarnsAndSucceeds(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x71}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x72}, atrest.KEKSize)

	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open(kek1): %v", err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	// Open a read snapshot right after tx.Commit() so the post-commit WAL
	// checkpoint reports busy=1.
	var readerDB *sql.DB
	var readTx *sql.Tx
	defer func() {
		if readTx != nil {
			_ = readTx.Rollback()
		}
		if readerDB != nil {
			_ = readerDB.Close()
		}
	}()

	err = RotateKEK(ctx, dbPath, kek1, kek2, WithLogger(logger), withAfterCommitHook(func() {
		var openErr error
		readerDB, openErr = sql.Open("sqlite", buildDSN(dbPath, false))
		if openErr != nil {
			t.Errorf("open post-commit reader: %v", openErr)
			return
		}
		readTx, openErr = readerDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if openErr != nil {
			t.Errorf("begin post-commit read tx: %v", openErr)
			return
		}
		var count int
		if scanErr := readTx.QueryRowContext(ctx, "SELECT COUNT(*) FROM server_dek").Scan(&count); scanErr != nil {
			t.Errorf("query post-commit read tx: %v", scanErr)
		}
	}))
	if err != nil {
		t.Fatalf("RotateKEK with post-commit busy checkpoint returned error: %v", err)
	}
	if !strings.Contains(logBuf.String(), "kek_rotate_post_commit_warning") || !strings.Contains(logBuf.String(), "new KEK is now in use") {
		t.Fatalf("expected post-commit warning stating new KEK is now in use, got logs:\n%s", logBuf.String())
	}

	if readTx != nil {
		_ = readTx.Rollback()
		readTx = nil
	}
	if readerDB != nil {
		_ = readerDB.Close()
		readerDB = nil
	}

	// Database must now open with kek2.
	st2, err := Open(ctx, dbPath, WithKEK(kek2))
	if err != nil {
		t.Fatalf("Open(kek2) after post-commit warning: %v", err)
	}
	_ = st2.Close()
}

func TestRotateKEKIdempotentDoubleRotation(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	kek1 := bytes.Repeat([]byte{0x81}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x82}, atrest.KEKSize)

	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open(kek1): %v", err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}

	if err = RotateKEK(ctx, dbPath, kek1, kek2); err != nil {
		t.Fatalf("first RotateKEK: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	if err = RotateKEK(ctx, dbPath, kek1, kek2, WithLogger(logger)); err != nil {
		t.Fatalf("second RotateKEK (idempotent retry): %v", err)
	}
	if !strings.Contains(logBuf.String(), "kek_already_rotated") {
		t.Fatalf("expected kek_already_rotated log, got:\n%s", logBuf.String())
	}

	st2, err := Open(ctx, dbPath, WithKEK(kek2))
	if err != nil {
		t.Fatalf("Open(kek2) after double rotation: %v", err)
	}
	_ = st2.Close()
}

func TestRotateKEKSchemaVersionErrors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	kek1 := bytes.Repeat([]byte{0x91}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x92}, atrest.KEKSize)

	t.Run("uninitialized empty database", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "empty.db")
		if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		err := RotateKEK(ctx, dbPath, kek1, kek2)
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("RotateKEK on empty db = %v, want uninitialized error", err)
		}
	})

	t.Run("v0.1.x database", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "v01.db")
		db, err := sql.Open("sqlite", buildDSN(dbPath, true))
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.ExecContext(ctx, `
			CREATE TABLE goose_db_version (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				version_id INTEGER NOT NULL,
				is_applied INTEGER NOT NULL,
				tstamp TIMESTAMP DEFAULT (datetime('now'))
			);
			INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1);
		`)
		_ = db.Close()
		if err != nil {
			t.Fatal(err)
		}
		err = RotateKEK(ctx, dbPath, kek1, kek2)
		if err == nil || !strings.Contains(err.Error(), "v0.1.x") {
			t.Fatalf("RotateKEK on v0.1.x db = %v, want v0.1.x error", err)
		}
	})
}

func TestDEKStartupAndOfflineRotationStateMachine(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "state-machine.db")
	kek1 := bytes.Repeat([]byte{0xA1}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0xA2}, atrest.KEKSize)
	kek3 := bytes.Repeat([]byte{0xA3}, atrest.KEKSize)

	var zeroState DEKState
	if zeroState != DEKStateUnknown {
		t.Fatalf("zero DEKState = %v, want %v", zeroState, DEKStateUnknown)
	}

	// Open once to apply schema migrations, then delete server_dek to test Uninitialized directly.
	st, err := Open(ctx, dbPath, WithKEK(kek1))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err = st.writer.ExecContext(ctx, `DELETE FROM server_dek`); err != nil {
		t.Fatalf("delete server_dek: %v", err)
	}

	// 1. Uninitialized (both single-key startup and two-key rotation).
	uninitRes, err := classifyServerDEK(ctx, st.Writer(), kek1, nil)
	if err != nil {
		t.Fatalf("classifyServerDEK(uninitialized, single-key): %v", err)
	}
	if uninitRes.state != DEKStateUninitialized {
		t.Fatalf("state = %v, want %v", uninitRes.state, DEKStateUninitialized)
	}

	uninitRotRes, err := classifyServerDEK(ctx, st.Writer(), kek2, kek1)
	if err != nil {
		t.Fatalf("classifyServerDEK(uninitialized, two-key): %v", err)
	}
	if uninitRotRes.state != DEKStateUninitialized {
		t.Fatalf("state = %v, want %v", uninitRotRes.state, DEKStateUninitialized)
	}

	// rewrapServerDEK rejects a missing server_dek row (updated != 1).
	if rewrapErr := rewrapServerDEK(ctx, st.writer, bytes.Repeat([]byte{0x55}, atrest.DEKSize), kek2); rewrapErr == nil || !strings.Contains(rewrapErr.Error(), "not found") {
		t.Fatalf("rewrapServerDEK(uninitialized) = %v, want row not found error", rewrapErr)
	}

	// Initialize DEK under kek1.
	if _, insertErr, initErr := initServerDEK(ctx, st.writer, kek1); initErr != nil || insertErr != nil {
		t.Fatalf("initServerDEK = (insertErr=%v, err=%v), want (nil, nil)", insertErr, initErr)
	}

	// 2. Active (target kek1 matches).
	activeRes, err := classifyServerDEK(ctx, st.Writer(), kek1, nil)
	if err != nil {
		t.Fatalf("classifyServerDEK(active): %v", err)
	}
	if activeRes.state != DEKStateActive || len(activeRes.dek) != atrest.DEKSize || activeRes.row.KekFingerprint != atrest.KEKFingerprint(kek1) {
		t.Fatalf("activeRes = (state=%v, dekLen=%d, fp=%q), want Active with kek1 fingerprint", activeRes.state, len(activeRes.dek), activeRes.row.KekFingerprint)
	}

	// 3. NeedsRotation (target=kek2, source=kek1).
	needsRotRes, err := classifyServerDEK(ctx, st.Writer(), kek2, kek1)
	if err != nil {
		t.Fatalf("classifyServerDEK(needs_rotation): %v", err)
	}
	if needsRotRes.state != DEKStateNeedsRotation || len(needsRotRes.dek) != atrest.DEKSize || !bytes.Equal(needsRotRes.dek, activeRes.dek) {
		t.Fatalf("needsRotRes = (state=%v, dekLen=%d), want NeedsRotation with matching DEK", needsRotRes.state, len(needsRotRes.dek))
	}

	// 4. Mismatch (target=kek3, source=kek2; neither matches kek1).
	mismatchRes, err := classifyServerDEK(ctx, st.Writer(), kek3, kek2)
	if err != nil {
		t.Fatalf("classifyServerDEK(mismatch): %v", err)
	}
	if mismatchRes.state != DEKStateMismatch || !errors.Is(mismatchRes.err, atrest.ErrDecryptFailed) {
		t.Fatalf("mismatchRes = (state=%v, err=%v), want Mismatch with ErrDecryptFailed", mismatchRes.state, mismatchRes.err)
	}

	// 5. Re-wrap kek1 -> kek2 using the DEK unwrapped in step 3.
	if err = rewrapServerDEK(ctx, st.writer, needsRotRes.dek, kek2); err != nil {
		t.Fatalf("rewrapServerDEK(kek1 -> kek2): %v", err)
	}

	// After re-wrap, (target=kek2, source=kek1) classifies as Active (already rotated).
	afterRotRes, err := classifyServerDEK(ctx, st.Writer(), kek2, kek1)
	if err != nil {
		t.Fatalf("classifyServerDEK(after rewrap): %v", err)
	}
	if afterRotRes.state != DEKStateActive || afterRotRes.row.KekFingerprint != atrest.KEKFingerprint(kek2) || !bytes.Equal(afterRotRes.dek, activeRes.dek) {
		t.Fatalf("afterRotRes = (state=%v, fp=%q), want Active with kek2 fingerprint and unchanged DEK", afterRotRes.state, afterRotRes.row.KekFingerprint)
	}

	// Unrelated keys (target=kek3, source=kek1) now classify as Mismatch.
	afterMismatchRes, err := classifyServerDEK(ctx, st.Writer(), kek3, kek1)
	if err != nil {
		t.Fatalf("classifyServerDEK(after rewrap mismatch): %v", err)
	}
	if afterMismatchRes.state != DEKStateMismatch || !errors.Is(afterMismatchRes.err, atrest.ErrDecryptFailed) {
		t.Fatalf("afterMismatchRes = (state=%v, err=%v), want Mismatch with ErrDecryptFailed", afterMismatchRes.state, afterMismatchRes.err)
	}

	if err = st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
