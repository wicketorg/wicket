package controloutbox

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestControlOutboxPermanentFailureLogsCounter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x61}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	w, err := NewWorker(st, Config{
		IsOwnAudience: func(string) bool { return true },
		Now:           func() time.Time { return now },
		Logger:        logger,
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
	row, err := EnqueueTx(t.Context(), st, st.Writer(), RPCTypeDeliverGroupEvent, peerRow.ID, "d1", []byte("x"), nowMs, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if outcome := w.failPermanent(t.Context(), row, nil, "permanent test error"); outcome != peertransport.DeliveryPermanentFailure {
		t.Fatalf("failPermanent = %v, want %v", outcome, peertransport.DeliveryPermanentFailure)
	}
	if !strings.Contains(buf.String(), "control_outbox_permanent_failure_total") {
		t.Fatalf("expected control_outbox_permanent_failure_total in logs, got %s", buf.String())
	}
}
