package peer

import (
	"bytes"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestAcceptInviteBlockedPeerAndRateLimit(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	nowMs := now.UnixMilli()
	st, err := store.Open(t.Context(), t.TempDir()+"/wicket.db", store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err = EnsureServerKeys(t.Context(), st, peercrypto.DefaultRegistry(), func() time.Time { return now }); err != nil {
		t.Fatalf("EnsureServerKeys: %v", err)
	}
	limiter := edge.NewLimiter(30, 2)
	svc, err := NewService(st, Config{
		PublicURL:      "https://host.example.com",
		PeerKeyLimiter: limiter,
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

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://joiner.example.com")
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Joiner")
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
		t.Fatalf("seed blocked peer: %v", txErr)
	}

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return now }))
	signAccept := func() *wicketv1.SignedEnvelope {
		env, signErr := coder.SignMessage(
			wicketv1connect.PeerServiceAcceptInviteProcedure,
			peercrypto.DirectionRequest,
			suite.ID(),
			keyID,
			priv,
			"https://host.example.com",
			nil,
			&wicketv1.AcceptInviteRequest{
				Token:       "missing-token",
				BaseUrl:     "https://joiner.example.com",
				DisplayName: "Joiner",
				SuiteId:     suite.ID(),
				PublicKey:   pub,
			},
		)
		if signErr != nil {
			t.Fatalf("SignMessage: %v", signErr)
		}
		return env
	}

	if _, err := svc.AcceptInvite(t.Context(), signAccept()); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("blocked AcceptInvite code = %v, want PermissionDenied", connect.CodeOf(err))
	}

	if err := st.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 0,
		UpdatedAt: nowMs + 1,
		ID:        peerRow.ID,
	}); err != nil {
		t.Fatalf("unblock peer: %v", err)
	}
	for range 2 {
		if _, err := svc.AcceptInvite(t.Context(), signAccept()); connect.CodeOf(err) == connect.CodeResourceExhausted {
			t.Fatal("AcceptInvite unexpectedly rate limited within burst")
		}
	}
	if _, err := svc.AcceptInvite(t.Context(), signAccept()); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("3rd AcceptInvite code = %v, want ResourceExhausted", connect.CodeOf(err))
	}
}
