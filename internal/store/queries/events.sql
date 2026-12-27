-- name: InsertEvent :one
INSERT INTO events (event_uid, event_type, payload_ciphertext, payload_nonce, created_at)
VALUES (?, ?, ?, ?, ?)
RETURNING id, event_uid, event_type, payload_ciphertext, payload_nonce, created_at;

-- name: ListEventsAfter :many
SELECT id, event_uid, event_type, payload_ciphertext, payload_nonce, created_at
FROM events
WHERE id > ?
ORDER BY id ASC
LIMIT ?;

-- name: GetEventBounds :one
SELECT
    CAST(COALESCE(MIN(id), 0) AS INTEGER) AS min_id,
    CAST(COALESCE(MAX(id), 0) AS INTEGER) AS max_id
FROM events;

-- name: PruneEventsBefore :execrows
DELETE FROM events
WHERE events.created_at < ?
  AND events.id NOT IN (
    SELECT recent.id
    FROM events AS recent
    ORDER BY recent.id DESC
    LIMIT ?
  );

-- name: PruneEventsExcess :execrows
DELETE FROM events
WHERE events.id NOT IN (
    SELECT recent.id
    FROM events AS recent
    ORDER BY recent.id DESC
    LIMIT ?
);
