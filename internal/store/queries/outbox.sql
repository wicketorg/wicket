-- name: InsertOutbox :one
INSERT INTO outbox (message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at;

-- name: ListDueOutbox :many
SELECT id, message_id, peer_id, attempts, next_attempt_at, last_error, created_at, updated_at
FROM outbox
WHERE next_attempt_at <= ?
ORDER BY next_attempt_at ASC, id ASC
LIMIT ?;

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
