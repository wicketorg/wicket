-- name: InsertConversation :one
INSERT INTO conversations (public_id, kind, created_at, updated_at)
VALUES (?, ?, ?, ?)
RETURNING id, public_id, kind, created_at, updated_at;

-- name: InsertConversationMember :exec
INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id, created_at)
VALUES (?, ?, ?);

-- name: GetConversationByID :one
SELECT id, public_id, kind, created_at, updated_at
FROM conversations
WHERE id = ?;

-- name: GetConversationByPublicID :one
SELECT id, public_id, kind, created_at, updated_at
FROM conversations
WHERE public_id = ?;

-- name: GetDMConversationByPeerID :one
SELECT c.id, c.public_id, c.kind, c.created_at, c.updated_at
FROM conversations c
JOIN conversation_members cm ON cm.conversation_id = c.id
WHERE c.kind = 'dm' AND cm.peer_id = ?
LIMIT 1;

-- name: ListConversations :many
SELECT id, public_id, kind, created_at, updated_at
FROM conversations
ORDER BY updated_at DESC, id DESC;

-- name: TouchConversation :exec
UPDATE conversations
SET updated_at = ?
WHERE id = ?;

-- name: DeleteConversationByID :execrows
DELETE FROM conversations
WHERE id = ?;

-- name: ListConversationMemberPeerIDs :many
SELECT peer_id
FROM conversation_members
WHERE conversation_id = ?
ORDER BY id ASC;

-- name: InsertMessage :one
INSERT INTO messages (
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    content_type,
    body,
    status,
    error_message,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at;

-- name: GetMessageByID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE id = ?;

-- name: GetOwnerMessageByPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE public_id = ? AND direction = 'outgoing';

-- name: GetPeerMessageByPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE sender_peer_id = ? AND public_id = ?;

-- name: GetMessageByConversationAndPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE conversation_id = ? AND public_id = ?
ORDER BY id DESC
LIMIT 1;

-- name: ListMessages :many
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE conversation_id = ?
ORDER BY id DESC
LIMIT ?;

-- name: ListMessagesBeforeID :many
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE conversation_id = ? AND id < ?
ORDER BY id DESC
LIMIT ?;

-- name: GetLatestMessageByConversationID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at
FROM messages
WHERE conversation_id = ?
ORDER BY id DESC
LIMIT 1;

-- name: UpdateMessageStatus :one
UPDATE messages
SET status = ?, error_message = ?, updated_at = ?
WHERE id = ?
RETURNING id, public_id, conversation_id, sender_peer_id, direction, content_type, body, status, error_message, created_at, updated_at;
