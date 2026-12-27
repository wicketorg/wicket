// Package peertransport centralizes inbound peer authentication and active
// peer-key selection across PeerService RPCs and outbound delivery workers.
package peertransport

import (
	"context"
	"database/sql"
	"slices"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// IsPeerKeyValid reports whether k is active or within its post-rotation grace
// period at nowMs.
func IsPeerKeyValid(k sqlcgen.PeerKey, nowMs int64) bool {
	return !k.ValidUntil.Valid || k.ValidUntil.Int64 >= nowMs
}

// ResolveActivePeerKey selects the active verified signing key for peerID,
// preferring the newest key without a valid_until retirement timestamp.
func ResolveActivePeerKey(ctx context.Context, q *sqlcgen.Queries, peerID int64) (sqlcgen.PeerKey, error) {
	keys, err := q.ListPeerKeysByPeerID(ctx, peerID)
	if err != nil {
		return sqlcgen.PeerKey{}, err
	}
	if len(keys) == 0 {
		return sqlcgen.PeerKey{}, sql.ErrNoRows
	}
	for _, key := range slices.Backward(keys) {
		if !key.ValidUntil.Valid {
			return key, nil
		}
	}
	return keys[len(keys)-1], nil
}

// LoadValidPeerServerKeys returns all active and unexpired grace-period server
// signing keys for peerID as protobuf PeerServerKey messages.
func LoadValidPeerServerKeys(ctx context.Context, q *sqlcgen.Queries, peerID int64, nowMs int64) ([]*wicketv1.PeerServerKey, error) {
	keys, err := q.ListPeerKeysByPeerID(ctx, peerID)
	if err != nil {
		return nil, err
	}
	out := make([]*wicketv1.PeerServerKey, 0, len(keys))
	for _, k := range keys {
		if !IsPeerKeyValid(k, nowMs) {
			continue
		}
		var validUntil int64
		if k.ValidUntil.Valid {
			validUntil = k.ValidUntil.Int64
		}
		out = append(out, &wicketv1.PeerServerKey{
			SuiteId:          k.SuiteID,
			KeyId:            k.KeyID,
			PublicKey:        slices.Clone(k.PublicKey),
			ValidUntilUnixMs: validUntil,
		})
	}
	return out, nil
}

// LoadAllValidPeerServerKeys returns all active and unexpired grace-period
// server signing keys grouped by internal peer ID.
func LoadAllValidPeerServerKeys(ctx context.Context, q *sqlcgen.Queries, nowMs int64) (map[int64][]*wicketv1.PeerServerKey, error) {
	keys, err := q.ListAllPeerKeys(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]*wicketv1.PeerServerKey)
	for _, k := range keys {
		if !IsPeerKeyValid(k, nowMs) {
			continue
		}
		var validUntil int64
		if k.ValidUntil.Valid {
			validUntil = k.ValidUntil.Int64
		}
		out[k.PeerID] = append(out[k.PeerID], &wicketv1.PeerServerKey{
			SuiteId:          k.SuiteID,
			KeyId:            k.KeyID,
			PublicKey:        slices.Clone(k.PublicKey),
			ValidUntilUnixMs: validUntil,
		})
	}
	return out, nil
}
