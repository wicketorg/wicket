package messaging

import (
	"bytes"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestDeliverMessageAndGroupMessageBlockedAndRateLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), t.TempDir()+"/wicket.db", store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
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

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://sender.example.com")
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Sender")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	var peerRow sqlcgen.Peer
	if txErr := st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrlCiphertext:       urlCT,
			BaseUrlNonce:            urlNonce,
			BaseUrlBlindIndex:       urlIdx,
			DisplayNameCiphertext:   nameCT,
			DisplayNameNonce:        nameNonce,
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
		&wicketv1.DeliverMessageRequest{
			MessageId: uuid.NewV7().String(),
			Payload: &wicketv1.EncryptedPayload{
				CipherSuite: peercrypto.CipherSuitePQXDHDR,
				Header:      []byte{1, 2, 3},
				Nonce:       make([]byte, peercrypto.AEADNonceSize),
				Ciphertext:  make([]byte, 272),
			},
		},
	)
	if err != nil {
		t.Fatalf("SignMessage DM: %v", err)
	}
	if _, err = svc.DeliverMessage(t.Context(), dmEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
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
		&wicketv1.DeliverGroupMessageRequest{
			GroupId:   uuid.NewV7().String(),
			MessageId: uuid.NewV7().String(),
			Payload: &wicketv1.EncryptedPayload{
				CipherSuite: peercrypto.CipherSuiteSenderKey,
				Header:      make([]byte, peercrypto.SenderKeyHeaderBytes),
				Nonce:       make([]byte, peercrypto.AEADNonceSize),
				Ciphertext:  make([]byte, 272),
			},
		},
	)
	if err != nil {
		t.Fatalf("SignMessage group: %v", err)
	}
	if _, err := svc.DeliverGroupMessage(t.Context(), grpEnv); connect.CodeOf(err) != connect.CodePermissionDenied {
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
	if _, err := svc.DeliverMessage(t.Context(), badEnv); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("spoofed DeliverMessage code = %v, want Unauthenticated", connect.CodeOf(err))
	}
	for range 2 {
		if _, err := svc.DeliverGroupMessage(t.Context(), grpEnv); connect.CodeOf(err) == connect.CodeResourceExhausted {
			t.Fatal("DeliverGroupMessage unexpectedly rate limited within burst")
		}
	}
	if _, err := svc.DeliverMessage(t.Context(), dmEnv); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("3rd request across shared limiter code = %v, want ResourceExhausted", connect.CodeOf(err))
	}
}
