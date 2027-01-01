package peer_test

import (
	"database/sql"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestRevokeInviteForbidsExpiredToRevoked(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20201, clock, netw)

	created, err := alice.svc.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{Label: "expiring"})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	inviteID := created.GetInvite().GetId()

	// Advance past 24h invite TTL so it enters Expired state.
	clock.Advance(24*time.Hour + time.Second)

	if _, err = alice.svc.RevokeInvite(t.Context(), &wicketv1.RevokeInviteRequest{Id: inviteID}); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("RevokeInvite(expired) code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}

	row, err := alice.store.Reader().GetInviteByPublicID(t.Context(), inviteID)
	if err != nil {
		t.Fatalf("GetInviteByPublicID: %v", err)
	}
	if row.RevokedAt.Valid {
		t.Fatalf("expired invite must not have revoked_at set, got %+v", row.RevokedAt)
	}
	if got := peer.ClassifyInvite(row, clock.Now().UnixMilli()); got != peer.InviteExpired {
		t.Fatalf("ClassifyInvite = %v, want InviteExpired", got)
	}
}

func TestClassifyServerKeyStates(t *testing.T) {
	t.Parallel()

	nowMs := int64(1_700_000_000_000)
	graceMs := peercrypto.KeyRotationGracePeriod.Milliseconds()

	if got := peer.ClassifyServerKey(sqlcgen.ServerKey{IsActive: 1}, nowMs); got != peer.ServerKeyActive {
		t.Fatalf("active key = %v, want ServerKeyActive", got)
	}
	if got := peer.ClassifyServerKey(sqlcgen.ServerKey{IsActive: 0, RetiredAt: sql.NullInt64{Int64: nowMs - graceMs, Valid: true}}, nowMs); got != peer.ServerKeyGrace {
		t.Fatalf("grace boundary key = %v, want ServerKeyGrace", got)
	}
	if got := peer.ClassifyServerKey(sqlcgen.ServerKey{IsActive: 0, RetiredAt: sql.NullInt64{Int64: nowMs - graceMs - 1, Valid: true}}, nowMs); got != peer.ServerKeyExpired {
		t.Fatalf("expired key = %v, want ServerKeyExpired", got)
	}
}

func TestRedeemInviteRefusesLocallyBlockedHostBeforeDialing(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20202, clock, netw)
	bob := newPeerInstance(t, "Bob", 20203, clock, netw)

	created, err := alice.svc.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{Label: "blocked-host"})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Seed Alice as a locally blocked group-only peer in Bob's store.
	nowMs := clock.Now().UnixMilli()
	urlCT, urlNonce, urlIdx, err := bob.store.EncryptPeerBaseURL(alice.server.URL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := bob.store.EncryptPeerDisplayName(urlIdx, "Alice")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	peerRow, err := bob.store.Writer().InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
		PublicID:              uuid.NewV7().String(),
		BaseUrlCiphertext:     urlCT,
		BaseUrlNonce:          urlNonce,
		BaseUrlBlindIndex:     urlIdx,
		DisplayNameCiphertext: nameCT,
		DisplayNameNonce:      nameNonce,
		SupportedSuites:       alice.key.SuiteID,
		CreatedAt:             nowMs,
		UpdatedAt:             nowMs,
	})
	if err != nil {
		t.Fatalf("InsertVerifiedGroupPeer: %v", err)
	}
	if _, err = bob.store.Writer().UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
		PeerID:    peerRow.ID,
		SuiteID:   alice.key.SuiteID,
		KeyID:     alice.key.KeyID,
		PublicKey: alice.key.PublicKey,
		CreatedAt: nowMs,
	}); err != nil {
		t.Fatalf("UpsertPeerKey: %v", err)
	}
	if err = bob.store.Writer().SetPeerBlocked(t.Context(), sqlcgen.SetPeerBlockedParams{
		IsBlocked: 1,
		UpdatedAt: nowMs,
		ID:        peerRow.ID,
	}); err != nil {
		t.Fatalf("SetPeerBlocked: %v", err)
	}

	// Close Alice's server before Bob redeems: any outbound dial would return Unavailable
	// instead of PermissionDenied, proving the block check runs before dialing.
	alice.server.Close()

	_, err = bob.svc.RedeemInvite(t.Context(), &wicketv1.RedeemInviteRequest{
		Invite: created.GetInviteUrl(),
	})
	if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "peer is blocked") {
		t.Fatalf("RedeemInvite(blocked host) = %v (code %v), want PermissionDenied containing 'peer is blocked'", err, connect.CodeOf(err))
	}

	invRow, err := alice.store.Reader().GetInviteByPublicID(t.Context(), created.GetInvite().GetId())
	if err != nil {
		t.Fatalf("GetInviteByPublicID: %v", err)
	}
	if invRow.ConsumedAt.Valid {
		t.Fatalf("expected Alice's invite to remain unconsumed, got consumed_at=%+v", invRow.ConsumedAt)
	}
}

func TestInviteStateString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state peer.InviteState
		want  string
	}{
		{peer.InvitePending, "pending"},
		{peer.InviteConsumed, "consumed"},
		{peer.InviteRevoked, "revoked"},
		{peer.InviteExpired, "expired"},
		{peer.InviteState(99), "unknown"},
	}
	for _, tc := range cases {
		if got := tc.state.String(); got != tc.want {
			t.Errorf("InviteState(%d).String() = %q, want %q", tc.state, got, tc.want)
		}
	}
}
