package peertransport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"uuid"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ApplyVerifiedRotationResult describes what ApplyVerifiedRotationTx persisted.
type ApplyVerifiedRotationResult struct {
	NewlyPinned   bool
	BrokerEventID int64
	OldKeyID      string
	NewKeyID      string
}

// ErrRotationPeerConflict is returned when a rotated key_id is already pinned
// to a different peer record.
var ErrRotationPeerConflict = errors.New("rotated key_id is already pinned to a different peer")

// ErrRotationOldKeyRetired is returned when an unpinned rotation hop attempts
// to branch from a missing, retired, or expired old_key_id.
var ErrRotationOldKeyRetired = errors.New("old_key_id is retired or expired and cannot authorize a new rotation")

// ApplyVerifiedRotationTx pins each verified rotation hop for peerID inside an
// active write transaction, requiring every unpinned hop to start from an
// active (valid_until IS NULL) key belonging to peerID (or chained from one in
// the same call), sets valid_until = nowMs + KeyRotationGracePeriod on
// superseded keys (without extending an existing valid_until), and inserts a
// quiet "peer_key_rotated" system message in the peer's DM conversation (if one
// exists and at least one new key was newly pinned).
func ApplyVerifiedRotationTx(
	ctx context.Context,
	st *store.Store,
	q *sqlcgen.Queries,
	peerID int64,
	peerPublicID string,
	hops []peercrypto.VerifiedRotation,
	nowMs int64,
) (ApplyVerifiedRotationResult, error) {
	if len(hops) == 0 {
		return ApplyVerifiedRotationResult{}, nil
	}

	graceUntil := sql.NullInt64{
		Int64: nowMs + peercrypto.KeyRotationGracePeriod.Milliseconds(),
		Valid: true,
	}

	newlyPinned := false
	for _, hop := range hops {
		existing, lookupErr := q.GetPeerKeyByKeyID(ctx, hop.NewKeyID)
		switch {
		case lookupErr == nil:
			if existing.PeerID != peerID {
				return ApplyVerifiedRotationResult{}, ErrRotationPeerConflict
			}
			// Idempotent replay: ensure old key is retired (intermediate keys are
			// retired by the subsequent hop or in the post-loop safety pass).
			if updErr := q.SetPeerKeyValidUntil(ctx, sqlcgen.SetPeerKeyValidUntilParams{
				ValidUntil: graceUntil,
				KeyID:      hop.OldKeyID,
			}); updErr != nil {
				return ApplyVerifiedRotationResult{}, fmt.Errorf("set old key valid_until: %w", updErr)
			}
		case errors.Is(lookupErr, sql.ErrNoRows):
			oldRow, oldErr := q.GetPeerKeyByKeyID(ctx, hop.OldKeyID)
			if oldErr != nil {
				if errors.Is(oldErr, sql.ErrNoRows) {
					return ApplyVerifiedRotationResult{}, ErrRotationOldKeyRetired
				}
				return ApplyVerifiedRotationResult{}, fmt.Errorf("lookup old peer key: %w", oldErr)
			}
			if oldRow.PeerID != peerID {
				return ApplyVerifiedRotationResult{}, ErrRotationPeerConflict
			}
			if oldRow.ValidUntil.Valid {
				return ApplyVerifiedRotationResult{}, ErrRotationOldKeyRetired
			}
			// Retire the superseded key BEFORE inserting the new active key so
			// the partial unique index (peer_id, suite_id) WHERE valid_until IS NULL
			// is never violated.
			if updErr := q.SetPeerKeyValidUntil(ctx, sqlcgen.SetPeerKeyValidUntilParams{
				ValidUntil: graceUntil,
				KeyID:      hop.OldKeyID,
			}); updErr != nil {
				return ApplyVerifiedRotationResult{}, fmt.Errorf("set old key valid_until: %w", updErr)
			}
			if _, insErr := q.UpsertPeerKey(ctx, sqlcgen.UpsertPeerKeyParams{
				PeerID:    peerID,
				SuiteID:   hop.SuiteID,
				KeyID:     hop.NewKeyID,
				PublicKey: hop.NewPublicKey,
				CreatedAt: nowMs,
			}); insErr != nil {
				return ApplyVerifiedRotationResult{}, fmt.Errorf("insert rotated peer key: %w", insErr)
			}
			newlyPinned = true
		default:
			return ApplyVerifiedRotationResult{}, fmt.Errorf("lookup rotated peer key: %w", lookupErr)
		}
	}
	for _, hop := range hops[:len(hops)-1] {
		if updErr := q.SetPeerKeyValidUntil(ctx, sqlcgen.SetPeerKeyValidUntilParams{
			ValidUntil: graceUntil,
			KeyID:      hop.NewKeyID,
		}); updErr != nil {
			return ApplyVerifiedRotationResult{}, fmt.Errorf("set intermediate key valid_until: %w", updErr)
		}
	}

	res := ApplyVerifiedRotationResult{
		NewlyPinned: newlyPinned,
		OldKeyID:    hops[0].OldKeyID,
		NewKeyID:    hops[len(hops)-1].NewKeyID,
	}
	if !newlyPinned {
		return res, nil
	}

	conv, convErr := q.GetDMConversationByPeerID(ctx, peerID)
	if convErr != nil {
		if errors.Is(convErr, sql.ErrNoRows) {
			return res, nil
		}
		return ApplyVerifiedRotationResult{}, fmt.Errorf("lookup DM conversation for key rotation event: %w", convErr)
	}

	sysEvent := &wicketv1.SystemEvent{
		Type:        events.SystemEventPeerKeyRotated,
		ActorPeerId: peerPublicID,
	}
	sysEventJSON, err := events.EncodeSystemEvent(sysEvent)
	if err != nil {
		return ApplyVerifiedRotationResult{}, err
	}
	msgRow, err := q.InsertSystemMessage(ctx, sqlcgen.InsertSystemMessageParams{
		PublicID:        uuid.NewV7().String(),
		ConversationID:  conv.ID,
		CreatedAt:       nowMs,
		UpdatedAt:       nowMs,
		SystemEventJson: sysEventJSON,
	})
	if err != nil {
		return ApplyVerifiedRotationResult{}, fmt.Errorf("insert peer_key_rotated system message: %w", err)
	}
	if touchErr := q.TouchConversation(ctx, sqlcgen.TouchConversationParams{
		UpdatedAt: nowMs,
		ID:        conv.ID,
	}); touchErr != nil {
		return ApplyVerifiedRotationResult{}, fmt.Errorf("touch DM conversation: %w", touchErr)
	}
	protoMsg := &wicketv1.Message{
		Id:              msgRow.PublicID,
		ConversationId:  conv.PublicID,
		Direction:       wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING,
		Status:          wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED,
		CreatedAtUnixMs: msgRow.CreatedAt,
		IsSystem:        true,
		SystemEvent:     sysEvent,
		StatusVersion:   uint64(msgRow.StatusVersion), //nolint:gosec // status_version is guaranteed >= 1 by DB CHECK constraint
	}
	ev, evErr := events.InsertTx(ctx, st, q, events.MessageCreated(protoMsg), nowMs)
	if evErr != nil {
		return ApplyVerifiedRotationResult{}, evErr
	}
	res.BrokerEventID = ev.ID
	return res, nil
}
