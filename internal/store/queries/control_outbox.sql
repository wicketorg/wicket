-- name: UpsertControlOutbox :one
INSERT INTO control_outbox (
    rpc_type,
    peer_id,
    dedupe_key,
    payload,
    attempts,
    next_attempt_at,
    max_retry_until,
    last_error,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (rpc_type, peer_id, dedupe_key) DO UPDATE SET
    payload = excluded.payload,
    attempts = excluded.attempts,
    next_attempt_at = excluded.next_attempt_at,
    max_retry_until = excluded.max_retry_until,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at
RETURNING id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at;

-- name: GetNextControlOutboxAttemptAt :one
SELECT next_attempt_at
FROM control_outbox
ORDER BY next_attempt_at ASC
LIMIT 1;

-- name: ListDueControlOutbox :many
SELECT id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE next_attempt_at <= ?
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?;

-- name: ListDueControlOutboxFair :many
SELECT co.id, co.rpc_type, co.peer_id, co.dedupe_key, co.payload, co.attempts, co.next_attempt_at, co.max_retry_until, co.last_error, co.created_at, co.updated_at
FROM control_outbox co
WHERE co.next_attempt_at <= sqlc.arg(next_attempt_at)
  AND (
      SELECT COUNT(*)
      FROM control_outbox co2
      WHERE co2.peer_id = co.peer_id
        AND co2.next_attempt_at <= sqlc.arg(next_attempt_at)
        AND (co2.next_attempt_at < co.next_attempt_at OR (co2.next_attempt_at = co.next_attempt_at AND co2.id < co.id))
  ) < sqlc.arg(per_peer_limit)
ORDER BY co.next_attempt_at ASC, co.id ASC
LIMIT sqlc.arg(row_limit);

-- name: ListGroupControlOutbox :many
SELECT id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE rpc_type IN ('deliver_group_invite', 'deliver_group_event')
ORDER BY id ASC;

-- name: UpdateControlOutboxRetry :exec
UPDATE control_outbox
SET attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
WHERE id = ?;

-- name: DeleteControlOutboxByID :exec
DELETE FROM control_outbox
WHERE id = ?;

-- name: DeleteControlOutboxByRPCTypeAndDedupeKey :exec
DELETE FROM control_outbox
WHERE rpc_type = ? AND dedupe_key = ?;

-- name: GetControlOutboxByID :one
SELECT id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE id = ?;

-- name: ListControlOutboxByPeerID :many
SELECT id, rpc_type, peer_id, dedupe_key, payload, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE peer_id = ?
ORDER BY id ASC;

-- name: CountControlOutbox :one
SELECT COUNT(*)
FROM control_outbox;
