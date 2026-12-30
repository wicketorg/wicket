package messaging

import (
	"bytes"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestOutboxPermanentFailureLogsCounter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x62}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var buf bytes.Buffer
	w := &OutboxWorker{
		store:  st,
		logger: slog.New(slog.NewJSONHandler(&buf, nil)),
		now:    func() time.Time { return now },
	}

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://bob.example")
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	peerRow, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := st.Writer().InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := st.Writer().InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
		PublicID:          uuid.NewV7().String(),
		ConversationID:    conv.ID,
		Direction:         "outgoing",
		CipherSuite:       "pqxdh-dr-v1",
		TransitHeader:     []byte{1},
		TransitNonce:      []byte{2},
		TransitCiphertext: []byte{3},
		VaultNonce:        []byte{4},
		VaultCiphertext:   []byte{5},
		Status:            statusPending,
		CreatedAt:         nowMs,
		UpdatedAt:         nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	outRow, err := st.Writer().InsertOutbox(t.Context(), sqlcgen.InsertOutboxParams{
		MessageID:     msg.ID,
		PeerID:        peerRow.ID,
		NextAttemptAt: nowMs,
		CreatedAt:     nowMs,
		UpdatedAt:     nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}

	if outcome := w.markFailed(t.Context(), outRow, msg, conv, "permanent test error"); outcome != peertransport.DeliveryPermanentFailure {
		t.Fatalf("markFailed = %v, want %v", outcome, peertransport.DeliveryPermanentFailure)
	}
	if !strings.Contains(buf.String(), "outbox_permanent_failure_total") {
		t.Fatalf("expected outbox_permanent_failure_total in logs, got %s", buf.String())
	}
}

func TestOutboxServerKeyDecryptBackoffEnforcesMaxRetryWindow(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x63}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var buf bytes.Buffer
	w, err := NewOutboxWorker(st, OutboxConfig{
		IsOwnAudience:  func(string) bool { return true },
		MaxRetryWindow: time.Hour,
		Now:            func() time.Time { return now },
		Backoff:        func(int64) time.Duration { return 5 * time.Minute },
		Logger:         slog.New(slog.NewJSONHandler(&buf, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://bob.example")
	if err != nil {
		t.Fatal(err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Bob")
	if err != nil {
		t.Fatal(err)
	}
	peerRow, err := st.Writer().UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       "mldsa65-ed25519-v1",
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := st.Writer().InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
		PublicID:  uuid.NewV7().String(),
		Kind:      "dm",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := st.Writer().InsertMessage(t.Context(), sqlcgen.InsertMessageParams{
		PublicID:          uuid.NewV7().String(),
		ConversationID:    conv.ID,
		Direction:         "outgoing",
		CipherSuite:       "pqxdh-dr-v1",
		TransitHeader:     []byte{1},
		TransitNonce:      []byte{2},
		TransitCiphertext: []byte{3},
		Status:            statusPending,
		CreatedAt:         nowMs,
		UpdatedAt:         nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	outRow, err := st.Writer().InsertOutbox(t.Context(), sqlcgen.InsertOutboxParams{
		MessageID:     msg.ID,
		PeerID:        peerRow.ID,
		NextAttemptAt: nowMs,
		CreatedAt:     nowMs,
		UpdatedAt:     nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Within retry window: reschedules instead of failing.
	if outcome := w.backoffServerKeyDecrypt(t.Context(), outRow, msg, conv, "decrypt active server key failed"); outcome != peertransport.DeliveryServerKeyBackoff {
		t.Fatalf("backoffServerKeyDecrypt within window = %v, want %v", outcome, peertransport.DeliveryServerKeyBackoff)
	}
	reloadedRow, err := st.Reader().GetOutboxByID(t.Context(), outRow.ID)
	if err != nil {
		t.Fatalf("expected outbox row to remain scheduled within retry window: %v", err)
	}
	if reloadedRow.Attempts != 1 {
		t.Fatalf("attempts = %d, want 1", reloadedRow.Attempts)
	}

	// Past retry window: must permanently fail the message and delete the outbox row.
	now = now.Add(time.Hour)
	if outcome := w.backoffServerKeyDecrypt(t.Context(), reloadedRow, msg, conv, "decrypt active server key failed"); outcome != peertransport.DeliveryPermanentFailure {
		t.Fatalf("backoffServerKeyDecrypt past window = %v, want %v", outcome, peertransport.DeliveryPermanentFailure)
	}
	if _, err = st.Reader().GetOutboxByID(t.Context(), outRow.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected outbox row to be deleted after window exhaustion, got err=%v", err)
	}
	finalMsg, err := st.Reader().GetMessageByID(t.Context(), msg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalMsg.Status != statusFailed {
		t.Fatalf("message status = %q, want %q", finalMsg.Status, statusFailed)
	}
	finalPeer, err := st.Reader().GetPeerByID(t.Context(), peerRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalPeer.ConsecutiveFailures != 0 {
		t.Fatalf("peer consecutive_failures = %d, want 0 (local server-key decrypt exhaustion must not penalize peer)", finalPeer.ConsecutiveFailures)
	}
	if !strings.Contains(buf.String(), "server key decrypt retry window exhausted") {
		t.Fatalf("expected retry window exhausted warning log, got %s", buf.String())
	}
}

func TestComputeAggregateGroupStatus(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		counts    sqlcgen.CountMessageDeliveriesByStatusRow
		fallbacks []string
		wantDB    string
		wantProto wicketv1.MessageStatus
		wantErr   string
	}{
		{
			name:      "any pending keeps pending",
			counts:    sqlcgen.CountMessageDeliveriesByStatusRow{DeliveredCount: 1, PendingCount: 1, FailedCount: 1},
			fallbacks: []string{"err"},
			wantDB:    statusPending,
			wantProto: wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
			wantErr:   "",
		},
		{
			name:      "all delivered marks sent",
			counts:    sqlcgen.CountMessageDeliveriesByStatusRow{DeliveredCount: 2, PendingCount: 0, FailedCount: 0},
			wantDB:    statusSent,
			wantProto: wicketv1.MessageStatus_MESSAGE_STATUS_SENT,
			wantErr:   "",
		},
		{
			name:      "no pending with failed marks failed with first non-empty error",
			counts:    sqlcgen.CountMessageDeliveriesByStatusRow{DeliveredCount: 1, PendingCount: 0, FailedCount: 1},
			fallbacks: []string{"", "recipient offline", "fallback"},
			wantDB:    statusFailed,
			wantProto: wicketv1.MessageStatus_MESSAGE_STATUS_FAILED,
			wantErr:   "recipient offline",
		},
		{
			name:      "zero deliveries marks failed with default error",
			counts:    sqlcgen.CountMessageDeliveriesByStatusRow{},
			wantDB:    statusFailed,
			wantProto: wicketv1.MessageStatus_MESSAGE_STATUS_FAILED,
			wantErr:   "Delivery failed.",
		},
	}

	for _, tc := range cases {
		got := ComputeAggregateGroupStatus(tc.counts, tc.fallbacks...)
		if got.DBStatus != tc.wantDB || got.ProtoStatus != tc.wantProto || got.ErrorMessage != tc.wantErr {
			t.Fatalf("%s: got %+v, want (%q, %v, %q)", tc.name, got, tc.wantDB, tc.wantProto, tc.wantErr)
		}
	}
}
