-- name: UpsertMessageDelivery :exec
INSERT INTO message_deliveries (message_id, peer_id, status, error_message, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (message_id, peer_id) DO UPDATE SET
    status = excluded.status,
    error_message = excluded.error_message,
    updated_at = excluded.updated_at;

-- name: UpdateMessageDeliveryStatus :exec
UPDATE message_deliveries
SET status = ?, error_message = ?, updated_at = ?
WHERE message_id = ? AND peer_id = ?;

-- name: ListMessageDeliveriesByMessageID :many
SELECT
    md.id,
    md.message_id,
    md.peer_id,
    p.public_id AS peer_public_id,
    p.display_name,
    p.base_url,
    md.status,
    md.error_message,
    md.updated_at
FROM message_deliveries md
JOIN peers p ON p.id = md.peer_id
WHERE md.message_id = ?
ORDER BY md.id ASC;

-- name: CountMessageDeliveriesByStatus :one
SELECT
    CAST(COALESCE(SUM(CASE WHEN status = 'sent' THEN 1 ELSE 0 END), 0) AS INTEGER) AS delivered_count,
    CAST(COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS INTEGER) AS pending_count,
    CAST(COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS INTEGER) AS failed_count
FROM message_deliveries
WHERE message_id = ?;

-- name: ListFailedDeliveryPeerIDs :many
SELECT peer_id
FROM message_deliveries
WHERE message_id = ? AND status = 'failed'
ORDER BY id ASC;

-- name: ResetFailedMessageDeliveries :exec
UPDATE message_deliveries
SET status = 'pending', error_message = '', updated_at = ?
WHERE message_id = ? AND status = 'failed';
