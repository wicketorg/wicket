package e2eeserver

import (
	"bytes"
	"database/sql"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type failIfCalledTransport struct {
	calls int
}

func (f *failIfCalledTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls++
	return nil, http.ErrServerClosed
}

func TestDeliverSenderKeyDistributionSkipsRemovedMember(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x55}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	tr := &failIfCalledTransport{}
	pc := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		Transport:         tr,
	})
	co, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		IsOwnAudience: func(string) bool { return true },
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	svc := &Service{
		store:         st,
		controlOutbox: co,
		now:           func() time.Time { return now },
		logger:        slog.New(slog.NewJSONHandler(&logBuf, nil)),
	}

	// Seed a peer and a group where the peer is NOT a member (removed).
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
		SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	groupID := uuid.NewV7().String()
	conv, err := st.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  groupID,
		OwnRole:   "owner",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}

	payload, err := proto.Marshal(&wicketv1.DeliverSenderKeyDistributionRequest{
		GroupId:        groupID,
		DistributionId: uuid.NewV7().String(),
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuiteSKDist,
			Header:      bytes.Repeat([]byte{0x01}, peercrypto.SenderKeyHeaderBytes),
			Nonce:       bytes.Repeat([]byte{0x02}, 12),
			Ciphertext:  bytes.Repeat([]byte{0x03}, 272),
		},
		SentAtUnixMs: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	dc := controloutbox.DeliveryContext{
		Peer:    peerRow,
		Payload: payload,
	}

	// Case 1: peer is not a member -> returns nil without dialing.
	if err = svc.deliverSenderKeyDistributionTask(t.Context(), dc); err != nil {
		t.Fatalf("removed member: got err %v, want nil", err)
	}
	if tr.calls != 0 {
		t.Fatalf("removed member: transport called %d times, want 0", tr.calls)
	}

	// Case 2: peer is a member, but local server left the group -> returns nil without dialing.
	if err = st.Writer().UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
		ConversationID: conv.ID,
		PeerID:         peerRow.ID,
		Role:           "member",
		CreatedAt:      nowMs,
	}); err != nil {
		t.Fatal(err)
	}
	if err = st.Writer().MarkConversationLeft(t.Context(), sqlcgen.MarkConversationLeftParams{
		LeftAt:    sql.NullInt64{Int64: nowMs, Valid: true},
		UpdatedAt: nowMs,
		ID:        conv.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if err = svc.deliverSenderKeyDistributionTask(t.Context(), dc); err != nil {
		t.Fatalf("left group: got err %v, want nil", err)
	}
	if tr.calls != 0 {
		t.Fatalf("left group: transport called %d times, want 0", tr.calls)
	}

	// Case 3: group does not exist -> returns nil without dialing.
	missingPayload, err := proto.Marshal(&wicketv1.DeliverSenderKeyDistributionRequest{
		GroupId:        uuid.NewV7().String(),
		DistributionId: uuid.NewV7().String(),
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuiteSKDist,
			Header:      bytes.Repeat([]byte{0x01}, peercrypto.SenderKeyHeaderBytes),
			Nonce:       bytes.Repeat([]byte{0x02}, 12),
			Ciphertext:  bytes.Repeat([]byte{0x03}, 272),
		},
		SentAtUnixMs: nowMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.deliverSenderKeyDistributionTask(t.Context(), controloutbox.DeliveryContext{
		Peer:    peerRow,
		Payload: missingPayload,
	}); err != nil {
		t.Fatalf("missing group: got err %v, want nil", err)
	}
	if tr.calls != 0 {
		t.Fatalf("missing group: transport called %d times, want 0", tr.calls)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"sender_key_distribution_dropped_total",
		`"reason":"target_not_member"`,
		`"reason":"left_group"`,
		`"reason":"group_missing"`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %s in drop logs, got:\n%s", want, logs)
		}
	}
}

func TestSenderKeyDistributionPermanentFailureLogsCounter(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	svc := &Service{
		logger: slog.New(slog.NewJSONHandler(&buf, nil)),
	}
	svc.logSKDistPermanentFailure(t.Context(), sqlcgen.ControlOutbox{
		ID:        42,
		PeerID:    7,
		DedupeKey: "dist-42",
	}, "permanent delivery error")
	out := buf.String()
	for _, want := range []string{"sender_key_distribution_permanent_failure_total", "dist-42", "permanent delivery error"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in log output, got %s", want, out)
		}
	}
}
