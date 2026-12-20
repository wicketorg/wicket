package messaging

import (
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/edge"
	"github.com/wicketchat/wicket/internal/peer"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

func TestDeliverMessageAndGroupMessageBlockedAndRateLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), t.TempDir()+"/wicket.db")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = peer.EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), func() time.Time { return now }); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	limiter := edge.NewLimiter(30, 2)
	svc, err := NewService(st, Config{
		PeerKeyLimiter: limiter,
		IsOwnAudience:  func(aud string) bool { return aud == "https://host.example.com" },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	var peerRow sqlcgen.Peer
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrl:                 "https://sender.example.com",
			DisplayName:             "Sender",
			SupportedSuites:         suite.ID(),
			DisplayNameSelfAsserted: 0,
			CreatedAt:               nowMs,
			UpdatedAt:               nowMs,
		})
		if pErr != nil {
			return pErr
		}
		if _, kErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   suite.ID(),
			KeyID:     keyID,
			PublicKey: pub,
			CreatedAt: nowMs,
		}); kErr != nil {
			return kErr
		}
		return q.SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
			IsBlocked: 1,
			UpdatedAt: nowMs,
			ID:        peerRow.ID,
		})
	}); txErr != nil {
		t.Fatalf("seed blocked sender: %v", txErr)
	}

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	dmEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		"https://host.example.com",
		nil,
		&wicketv1.DeliverMessageRequest{MessageId: uuid.NewV7().String(), ContentType: ContentTypeTextPlain, Body: "hi"},
	)
	if err != nil {
		t.Fatalf("SignMessage DM: %v", err)
	}
	if _, err = svc.DeliverMessage(t.Context(), connect.NewRequest(dmEnv)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked DeliverMessage code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	grpEnv, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		"https://host.example.com",
		nil,
		&wicketv1.DeliverGroupMessageRequest{GroupId: uuid.NewV7().String(), MessageId: uuid.NewV7().String(), ContentType: ContentTypeTextPlain, Body: "hi"},
	)
	if err != nil {
		t.Fatalf("SignMessage group: %v", err)
	}
	if _, err := svc.DeliverGroupMessage(t.Context(), connect.NewRequest(grpEnv)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked DeliverGroupMessage code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	// Unblock and verify spoofed envelope does not consume quota, while valid envelopes hit burst=2.
	if err := st.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 0,
		UpdatedAt: nowMs + 1,
		ID:        peerRow.ID,
	}); err != nil {
		t.Fatalf("unblock sender: %v", err)
	}
	badEnv := &wicketv1.SignedEnvelope{
		SuiteId:       suite.ID(),
		KeyId:         keyID,
		TimestampUnix: now.Unix(),
		Audience:      "https://host.example.com",
		Payload:       []byte("x"),
		Signature:     []byte("bad"),
	}
	if _, err := svc.DeliverMessage(t.Context(), connect.NewRequest(badEnv)); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("spoofed DeliverMessage code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	for range 2 {
		if _, err := svc.DeliverGroupMessage(t.Context(), connect.NewRequest(grpEnv)); connect.CodeOf(err) == connect.CodeResourceExhausted {
			t.Fatal("DeliverGroupMessage unexpectedly rate limited within burst")
		}
	}
	if _, err := svc.DeliverMessage(t.Context(), connect.NewRequest(dmEnv)); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("3rd request across shared limiter code = %v, want ResourceExhausted", connect.CodeOf(err))
	}
}
