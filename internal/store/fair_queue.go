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
        payload,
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
SELECT id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM ranked
WHERE peer_rank <= ?2
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?3`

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
			&i.Payload,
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
