package messaging

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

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

	if ok := w.markFailed(t.Context(), outRow, msg, conv, "permanent test error"); !ok {
		t.Fatal("markFailed returned false")
	}
	if !strings.Contains(buf.String(), "outbox_permanent_failure_total") {
		t.Fatalf("expected outbox_permanent_failure_total in logs, got %s", buf.String())
	}
}
