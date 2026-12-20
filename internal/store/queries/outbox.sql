-- name: InsertOutbox :one
INSERT INTO outbox (message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at;

-- name: UpsertOutbox :one
INSERT INTO outbox (message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (message_id, peer_id) DO UPDATE SET
    attempts = excluded.attempts,
    next_attempt_at = excluded.next_attempt_at,
    last_error = excluded.last_error,
    created_at = excluded.created_at,
    updated_at = excluded.updated_at
RETURNING id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at;

-- name: GetNextOutboxAttemptAt :one
SELECT next_attempt_at
FROM outbox
ORDER BY next_attempt_at ASC
LIMIT 1;

-- name: GetOutboxByID :one
SELECT id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at
FROM outbox
WHERE id = ?;

-- name: ListDueOutbox :many
SELECT id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at
FROM outbox
WHERE next_attempt_at <= ?
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?;

-- name: ListDueOutboxFair :many
SELECT o.id, o.message_id, o.peer_id, o.attempts, o.next_attempt_at, o.last_error, o.created_at, o.updated_at
FROM outbox o
WHERE o.next_attempt_at <= sqlc.arg(next_attempt_at)
  AND (
      SELECT COUNT(*)
      FROM outbox o2
      WHERE o2.peer_id = o.peer_id
        AND o2.next_attempt_at <= sqlc.arg(next_attempt_at)
        AND (o2.next_attempt_at < o.next_attempt_at OR (o2.next_attempt_at = o.next_attempt_at AND o2.id < o.id))
  ) < sqlc.arg(per_peer_limit)
ORDER BY o.next_attempt_at ASC, o.id ASC
LIMIT sqlc.arg(row_limit);

-- name: UpdateOutboxRetry :exec
UPDATE outbox
SET attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
WHERE id = ?;

-- name: DeleteOutboxByID :exec
DELETE FROM outbox
WHERE id = ?;

-- name: DeleteOutboxByMessageID :exec
DELETE FROM outbox
WHERE message_id = ?;

-- name: DeleteOutboxByConversationAndPeer :exec
DELETE FROM outbox
WHERE peer_id = ?
  AND message_id IN (SELECT id FROM messages WHERE conversation_id = ?);

-- name: DeleteOutboxByConversation :exec
DELETE FROM outbox
WHERE message_id IN (SELECT id FROM messages WHERE conversation_id = ?);
