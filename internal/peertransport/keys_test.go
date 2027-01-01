package peertransport

import (
	"database/sql"
	"errors"
	"testing"
	"time"
	"uuid"

	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestResolveActivePeerKey(t *testing.T) {
	t.Parallel()

	nowMs := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC).UnixMilli()
	st := newTestStore(t)

	urlCT, urlNonce, urlIdx, err := st.EncryptPeerBaseURL("https://keys.example.com")
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	nameCT, nameNonce, err := st.EncryptPeerDisplayName(urlIdx, "Keys")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	var peerRow sqlcgen.Peer
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		var pErr error
		peerRow, pErr = q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
			PublicID:                uuid.NewV7().String(),
			BaseUrlCiphertext:       urlCT,
			BaseUrlNonce:            urlNonce,
			BaseUrlBlindIndex:       urlIdx,
			DisplayNameCiphertext:   nameCT,
			DisplayNameNonce:        nameNonce,
			SupportedSuites:         peercrypto.SuiteIDMLDSA65Ed25519V1,
			DisplayNameSelfAsserted: 0,
			CreatedAt:               nowMs,
			UpdatedAt:               nowMs,
		})
		return pErr
	})
	if err != nil {
		t.Fatalf("insert peer: %v", err)
	}

	if _, err = ResolveActivePeerKey(t.Context(), st.Reader(), peerRow.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ResolveActivePeerKey with no keys = %v, want sql.ErrNoRows", err)
	}

	first := newTestIdentity(t)
	second := newTestIdentity(t)
	if err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		if _, firstErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   first.suiteID,
			KeyID:     first.keyID,
			PublicKey: first.pub,
			CreatedAt: nowMs,
		}); firstErr != nil {
			return firstErr
		}
		if retireErr := q.SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: sql.NullInt64{Int64: nowMs + peercrypto.KeyRotationGracePeriod.Milliseconds(), Valid: true},
			KeyID:      first.keyID,
		}); retireErr != nil {
			return retireErr
		}
		_, secondErr := q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    peerRow.ID,
			SuiteID:   second.suiteID,
			KeyID:     second.keyID,
			PublicKey: second.pub,
			CreatedAt: nowMs + 1000,
		})
		return secondErr
	}); err != nil {
		t.Fatalf("insert peer keys: %v", err)
	}

	got, err := ResolveActivePeerKey(t.Context(), st.Reader(), peerRow.ID)
	if err != nil {
		t.Fatalf("ResolveActivePeerKey: %v", err)
	}
	if got.KeyID != second.keyID {
		t.Fatalf("ResolveActivePeerKey KeyID = %q, want latest %q", got.KeyID, second.keyID)
	}

	// Retiring the active key leaves no active key; ResolveActivePeerKey must not fall back to retired/expired keys.
	if err = st.Writer().SetPeerKeyValidUntil(t.Context(), sqlcgen.SetPeerKeyValidUntilParams{
		ValidUntil: sql.NullInt64{Int64: nowMs - 1, Valid: true},
		KeyID:      second.keyID,
	}); err != nil {
		t.Fatalf("retire second key: %v", err)
	}
	if _, err = ResolveActivePeerKey(t.Context(), st.Reader(), peerRow.ID); !errors.Is(err, ErrNoActivePeerKey) || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ResolveActivePeerKey with only retired/expired keys = %v, want ErrNoActivePeerKey (wrapping sql.ErrNoRows)", err)
	}
}
