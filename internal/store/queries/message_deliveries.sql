-- name: UpsertMessageDelivery :exec
INSERT INTO message_deliveries (message_id, peer_id, status, error_message, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (message_id, peer_id) DO UPDATE SET
    status = excluded.status,
    error_message = excluded.error_message,
    updated_at = excluded.updated_at;

-- name: UpdateMessageDeliveryStatus :execrows
UPDATE message_deliveries
SET status = ?, error_message = ?, updated_at = ?
WHERE message_id = ? AND peer_id = ? AND status = 'pending';

-- name: ListMessageDeliveriesByMessageID :many
SELECT
    md.id,
    md.message_id,
    md.peer_id,
    p.public_id AS peer_public_id,
    p.display_name_ciphertext,
    p.display_name_nonce,
    p.base_url_ciphertext,
    p.base_url_nonce,
    p.base_url_blind_index,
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

-- name: ListFailedActiveGroupDeliveryPeerIDs :many
SELECT md.peer_id
FROM message_deliveries md
JOIN conversation_members cm ON cm.peer_id = md.peer_id AND cm.conversation_id = ?
WHERE md.message_id = ? AND md.status = 'failed'
ORDER BY md.id ASC;

-- name: ResetFailedMessageDeliveries :exec
UPDATE message_deliveries
SET status = 'pending', error_message = '', updated_at = ?
WHERE message_id = ? AND status = 'failed';

-- name: ResetFailedGroupMessageDeliveries :exec
UPDATE message_deliveries
SET status = 'pending', error_message = '', updated_at = ?
WHERE message_id = ? AND status = 'failed'
  AND peer_id IN (SELECT peer_id FROM conversation_members WHERE conversation_id = ?);

-- name: ListPendingMessageIDsByConversationAndPeer :many
SELECT DISTINCT md.message_id
FROM message_deliveries md
JOIN messages m ON m.id = md.message_id
WHERE m.conversation_id = ? AND md.peer_id = ? AND md.status = 'pending'
ORDER BY md.message_id ASC;

-- name: ListPendingMessageIDsByConversation :many
SELECT DISTINCT md.message_id
FROM message_deliveries md
JOIN messages m ON m.id = md.message_id
WHERE m.conversation_id = ? AND md.status = 'pending'
ORDER BY md.message_id ASC;

-- name: DeletePendingMessageDeliveriesByConversationAndPeer :exec
DELETE FROM message_deliveries
WHERE peer_id = ?
  AND status = 'pending'
  AND message_id IN (SELECT id FROM messages WHERE conversation_id = ?);

-- name: DeletePendingMessageDeliveriesByConversation :exec
DELETE FROM message_deliveries
WHERE status = 'pending'
  AND message_id IN (SELECT id FROM messages WHERE conversation_id = ?);
