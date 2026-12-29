package store

import (
	"context"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// ListDueOutboxFair and ListDueControlOutboxFair live in Go rather than sqlc
// because sqlc v1.31.1's SQLite AST converter omits window_function_invocation
// expressions, causing outer WHERE clauses on ROW_NUMBER() aliases to fail.

const listDueOutboxFairSQL = `
WITH ranked AS (
    SELECT
        id,
        message_id,
        peer_id,
        attempts,
        next_attempt_at,
        last_error,
        created_at,
        updated_at,
        ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY next_attempt_at ASC, id ASC) AS peer_rank
    FROM outbox
    WHERE next_attempt_at <= ?1
)
SELECT id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at
FROM ranked
WHERE peer_rank <= ?2
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?3`

const listDueControlOutboxFairSQL = `
WITH ranked AS (
    SELECT
        id,
        rpc_type,
        peer_id,
        dedupe_key,
        group_id,
        event_type,
        payload_ciphertext,
        payload_nonce,
        attempts,
        next_attempt_at,
        max_retry_until,
        last_error,
        created_at,
        updated_at,
        ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY next_attempt_at ASC, id ASC) AS peer_rank
    FROM control_outbox
    WHERE next_attempt_at <= ?1
)
SELECT id, rpc_type, peer_id, dedupe_key, group_id, event_type, payload_ciphertext, payload_nonce, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM ranked
WHERE peer_rank <= ?2
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?3`

const listDueGroupPendingPeersSQL = `
WITH ranked AS (
    SELECT
        conversation_id,
        expected_key_id,
        base_url_ciphertext,
        base_url_nonce,
        base_url_blind_index,
        display_name_ciphertext,
        display_name_nonce,
        attempts,
        next_attempt_at,
        created_at,
        ROW_NUMBER() OVER (
            PARTITION BY expected_key_id, base_url_blind_index
            ORDER BY next_attempt_at ASC, created_at ASC, conversation_id ASC
        ) AS rn,
        MIN(attempts) OVER (PARTITION BY expected_key_id, base_url_blind_index) AS min_attempts,
        MIN(next_attempt_at) OVER (PARTITION BY expected_key_id, base_url_blind_index) AS min_next_attempt_at,
        MIN(created_at) OVER (PARTITION BY expected_key_id, base_url_blind_index) AS min_created_at
    FROM group_pending_peers
    WHERE next_attempt_at <= ?1
)
SELECT
    conversation_id,
    expected_key_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    min_attempts,
    min_next_attempt_at,
    min_created_at
FROM ranked
WHERE rn = 1
ORDER BY min_next_attempt_at ASC, min_created_at ASC
LIMIT ?2`

// ListDueOutboxFair returns due outbox rows ordered by next_attempt_at ASC, id ASC,
// capped at perPeerLimit rows per peer and rowLimit rows overall.
func (s *Store) ListDueOutboxFair(ctx context.Context, nextAttemptAt, perPeerLimit, rowLimit int64) ([]sqlcgen.Outbox, error) {
	rows, err := s.reader.QueryContext(ctx, listDueOutboxFairSQL, nextAttemptAt, perPeerLimit, rowLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]sqlcgen.Outbox, 0)
	for rows.Next() {
		var i sqlcgen.Outbox
		if err := rows.Scan(
			&i.ID,
			&i.MessageID,
			&i.PeerID,
			&i.Attempts,
			&i.NextAttemptAt,
			&i.LastError,
			&i.CreatedAt,
			&i.UpdatedAt,
		); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// ListDueControlOutboxFair returns due control_outbox rows ordered by
// next_attempt_at ASC, id ASC, capped at perPeerLimit rows per peer and
// rowLimit rows overall.
func (s *Store) ListDueControlOutboxFair(ctx context.Context, nextAttemptAt, perPeerLimit, rowLimit int64) ([]sqlcgen.ControlOutbox, error) {
	rows, err := s.reader.QueryContext(ctx, listDueControlOutboxFairSQL, nextAttemptAt, perPeerLimit, rowLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]sqlcgen.ControlOutbox, 0)
	for rows.Next() {
		var i sqlcgen.ControlOutbox
		if err := rows.Scan(
			&i.ID,
			&i.RpcType,
			&i.PeerID,
			&i.DedupeKey,
			&i.GroupID,
			&i.EventType,
			&i.PayloadCiphertext,
			&i.PayloadNonce,
			&i.Attempts,
			&i.NextAttemptAt,
			&i.MaxRetryUntil,
			&i.LastError,
			&i.CreatedAt,
			&i.UpdatedAt,
		); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// ListDueGroupPendingPeers returns due group_pending_peers deduplicated by
// (expected_key_id, base_url_blind_index) ordered by next_attempt_at ASC, created_at ASC.
func (s *Store) ListDueGroupPendingPeers(ctx context.Context, nextAttemptAt, rowLimit int64) ([]sqlcgen.GroupPendingPeer, error) {
	rows, err := s.reader.QueryContext(ctx, listDueGroupPendingPeersSQL, nextAttemptAt, rowLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]sqlcgen.GroupPendingPeer, 0)
	for rows.Next() {
		var i sqlcgen.GroupPendingPeer
		if err := rows.Scan(
			&i.ConversationID,
			&i.ExpectedKeyID,
			&i.BaseUrlCiphertext,
			&i.BaseUrlNonce,
			&i.BaseUrlBlindIndex,
			&i.DisplayNameCiphertext,
			&i.DisplayNameNonce,
			&i.Attempts,
			&i.NextAttemptAt,
			&i.CreatedAt,
		); err != nil {
			return nil, err
		}
		items = append(items, i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}
