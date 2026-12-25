// Package peertransport centralizes inbound peer authentication and active
// peer-key selection across PeerService RPCs and outbound delivery workers.
package peertransport

import (
	"context"
	"database/sql"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ResolveActivePeerKey selects the active verified signing key for peerID,
// replacing scattered peerKeys[len-1] lookups across both outboxes.
// Multi-key SQL query changes are deferred to docs/deltas/key-rotation.md.
func ResolveActivePeerKey(ctx context.Context, q *sqlcgen.Queries, peerID int64) (sqlcgen.PeerKey, error) {
	keys, err := q.ListPeerKeysByPeerID(ctx, peerID)
	if err != nil {
		return sqlcgen.PeerKey{}, err
	}
	if len(keys) == 0 {
		return sqlcgen.PeerKey{}, sql.ErrNoRows
	}
	return keys[len(keys)-1], nil
}
