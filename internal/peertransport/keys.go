// Package peertransport centralizes inbound peer authentication and active
// peer-key selection across PeerService RPCs and outbound delivery workers.
package peertransport

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// PeerKeyState represents the lifecycle state of a pinned peer signing key.
type PeerKeyState uint8

const (
	PeerKeyActive PeerKeyState = iota + 1
	PeerKeyGrace
	PeerKeyExpired
)

// ClassifyPeerKey classifies a peer_keys row at nowMs.
func ClassifyPeerKey(k sqlcgen.PeerKey, nowMs int64) PeerKeyState {
	if !k.ValidUntil.Valid {
		return PeerKeyActive
	}
	if k.ValidUntil.Int64 >= nowMs {
		return PeerKeyGrace
	}
	return PeerKeyExpired
}

// PeerTrustState represents the mutually exclusive trust/block state of a peer.
type PeerTrustState uint8

const (
	PeerGroupOnly PeerTrustState = iota + 1
	PeerBlockedGroupOnly
	PeerContact
)

// ErrInvalidPeerTrustState is returned when a peer row violates the invariant
// that 1-on-1 contacts cannot be blocked.
var ErrInvalidPeerTrustState = errors.New("invalid peer trust state: contact cannot be blocked")

// ClassifyPeerTrust validates and classifies a peer's trust/block flags.
func ClassifyPeerTrust(isContact, isBlocked int64) (PeerTrustState, error) {
	if isContact != 0 && isBlocked != 0 {
		return 0, ErrInvalidPeerTrustState
	}
	if isContact != 0 {
		return PeerContact, nil
	}
	if isBlocked != 0 {
		return PeerBlockedGroupOnly, nil
	}
	return PeerGroupOnly, nil
}

// ErrNoActivePeerKey is returned when a peer has no active (valid_until IS NULL)
// signing key. It wraps sql.ErrNoRows for callers checking sql.ErrNoRows.
var ErrNoActivePeerKey = fmt.Errorf("no active peer key: %w", sql.ErrNoRows)

// IsPeerKeyValid reports whether k is active or within its post-rotation grace
// period at nowMs.
func IsPeerKeyValid(k sqlcgen.PeerKey, nowMs int64) bool {
	return ClassifyPeerKey(k, nowMs) != PeerKeyExpired
}

// ResolveActivePeerKey selects the active verified signing key for peerID
// (valid_until IS NULL). It never falls back to retired or expired keys.
func ResolveActivePeerKey(ctx context.Context, q *sqlcgen.Queries, peerID int64) (sqlcgen.PeerKey, error) {
	keys, err := q.ListPeerKeysByPeerID(ctx, peerID)
	if err != nil {
		return sqlcgen.PeerKey{}, err
	}
	for _, key := range slices.Backward(keys) {
		if !key.ValidUntil.Valid {
			return key, nil
		}
	}
	return sqlcgen.PeerKey{}, ErrNoActivePeerKey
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
