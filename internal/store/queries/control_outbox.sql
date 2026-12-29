-- name: UpsertControlOutbox :one
INSERT INTO control_outbox (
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
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (rpc_type, peer_id, dedupe_key) DO UPDATE SET
    group_id = excluded.group_id,
    event_type = excluded.event_type,
    payload_ciphertext = excluded.payload_ciphertext,
    payload_nonce = excluded.payload_nonce,
    attempts = excluded.attempts,
    next_attempt_at = excluded.next_attempt_at,
    max_retry_until = excluded.max_retry_until,
    last_error = excluded.last_error,
    updated_at = excluded.updated_at
RETURNING id, rpc_type, peer_id, dedupe_key, group_id, event_type, payload_ciphertext, payload_nonce, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at;

-- name: GetNextControlOutboxAttemptAt :one
SELECT next_attempt_at
FROM control_outbox
ORDER BY next_attempt_at ASC
LIMIT 1;

-- name: ListDueControlOutbox :many
SELECT id, rpc_type, peer_id, dedupe_key, group_id, event_type, payload_ciphertext, payload_nonce, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE next_attempt_at <= ?
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?;

-- name: DeleteGroupControlOutboxOnLeave :exec
DELETE FROM control_outbox
WHERE group_id = ?
  AND (
    rpc_type IN ('deliver_group_invite', 'deliver_sender_key_distribution')
    OR (rpc_type = 'deliver_group_event' AND COALESCE(event_type, '') != 'MEMBER_LEFT')
  );

-- name: DeleteGroupControlOutboxForPeer :exec
DELETE FROM control_outbox
WHERE group_id = ?
  AND peer_id = ?
  AND (
    rpc_type IN ('deliver_group_invite', 'deliver_sender_key_distribution')
    OR (rpc_type = 'deliver_group_event' AND COALESCE(event_type, '') NOT IN ('MEMBER_REMOVED', 'INVITE_REVOKED', 'MEMBER_LEFT'))
  );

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
SELECT id, rpc_type, peer_id, dedupe_key, group_id, event_type, payload_ciphertext, payload_nonce, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE id = ?;

-- name: ListControlOutboxByPeerID :many
SELECT id, rpc_type, peer_id, dedupe_key, group_id, event_type, payload_ciphertext, payload_nonce, attempts, next_attempt_at, max_retry_until, last_error, created_at, updated_at
FROM control_outbox
WHERE peer_id = ?
ORDER BY id ASC;

-- name: CountControlOutbox :one
SELECT COUNT(*)
FROM control_outbox;
