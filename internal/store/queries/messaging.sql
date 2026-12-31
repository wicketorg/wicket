-- name: InsertConversation :one
INSERT INTO conversations (public_id, kind, own_role, created_at, updated_at)
VALUES (
    sqlc.arg(public_id),
    sqlc.arg(kind),
    CASE WHEN sqlc.arg(kind) = 'group' THEN 'member' ELSE '' END,
    sqlc.arg(created_at),
    sqlc.arg(updated_at)
)
RETURNING id, public_id, kind, created_at, updated_at, own_role, base_snapshot_ciphertext, base_snapshot_nonce, base_snapshot_hash, left_at, encrypted_name;

-- name: InsertConversationMember :exec
INSERT OR IGNORE INTO conversation_members (conversation_id, peer_id, created_at)
VALUES (?, ?, ?);

-- name: GetConversationByID :one
SELECT id, public_id, kind, created_at, updated_at, own_role, base_snapshot_ciphertext, base_snapshot_nonce, base_snapshot_hash, left_at, encrypted_name
FROM conversations
WHERE id = ?;

-- name: GetConversationByPublicID :one
SELECT id, public_id, kind, created_at, updated_at, own_role, base_snapshot_ciphertext, base_snapshot_nonce, base_snapshot_hash, left_at, encrypted_name
FROM conversations
WHERE public_id = ?;

-- name: GetDMConversationByPeerID :one
SELECT c.id, c.public_id, c.kind, c.created_at, c.updated_at, c.own_role, c.base_snapshot_ciphertext, c.base_snapshot_nonce, c.base_snapshot_hash, c.left_at, c.encrypted_name
FROM conversations c
JOIN conversation_members cm ON cm.conversation_id = c.id
WHERE c.kind = 'dm' AND cm.peer_id = ?
LIMIT 1;

-- name: ListConversations :many
SELECT id, public_id, kind, created_at, updated_at, own_role, base_snapshot_ciphertext, base_snapshot_nonce, base_snapshot_hash, left_at, encrypted_name
FROM conversations
ORDER BY updated_at DESC, id DESC;

-- name: ListConversationsWithDetails :many
SELECT
    c.id,
    c.public_id,
    c.kind,
    c.encrypted_name,
    c.own_role,
    c.left_at,
    CAST(CASE
        WHEN c.kind = 'group' THEN
            (SELECT COUNT(*) FROM conversation_members cm3 WHERE cm3.conversation_id = c.id)
            + CASE WHEN c.left_at IS NULL THEN 1 ELSE 0 END
        ELSE 0
    END AS INTEGER) AS member_count,
    c.created_at,
    c.updated_at,
    CAST(COALESCE(lm.created_at, c.updated_at, c.created_at) AS INTEGER) AS latest_activity_at,
    p.public_id AS peer_public_id,
    p.display_name_ciphertext AS peer_display_name_ciphertext,
    p.display_name_nonce AS peer_display_name_nonce,
    p.base_url_ciphertext AS peer_base_url_ciphertext,
    p.base_url_nonce AS peer_base_url_nonce,
    p.base_url_blind_index AS peer_base_url_blind_index,
    p.encrypted_nickname AS peer_encrypted_nickname,
    p.created_at AS peer_created_at,
    CAST(COALESCE(pk.key_id, '') AS TEXT) AS peer_key_id,
    CAST(COALESCE(pk.public_key, x'') AS BLOB) AS peer_public_key,
    CAST(COALESCE(pk.suite_id, '') AS TEXT) AS peer_suite_id,
    p.id AS peer_id,
    lm.public_id AS last_message_public_id,
    lm.direction AS last_message_direction,
    lm.cipher_suite AS last_message_cipher_suite,
    lm.sender_key_id AS last_message_sender_key_id,
    lm.transit_header AS last_message_transit_header,
    lm.transit_nonce AS last_message_transit_nonce,
    lm.transit_ciphertext AS last_message_transit_ciphertext,
    lm.vault_nonce AS last_message_vault_nonce,
    lm.vault_ciphertext AS last_message_vault_ciphertext,
    lm.signed_envelope_ciphertext AS last_message_signed_envelope_ciphertext,
    lm.signed_envelope_nonce AS last_message_signed_envelope_nonce,
    lm.status AS last_message_status,
    lm.error_message AS last_message_error_message,
    CAST(COALESCE(lm.status_version, 0) AS INTEGER) AS last_message_status_version,
    lm.created_at AS last_message_created_at,
    CAST(COALESCE(lm.is_system, 0) AS INTEGER) AS last_message_is_system,
    CAST(COALESCE(lm.system_event_json, '') AS TEXT) AS last_message_system_event_json,
    CAST(COALESCE(lsp.public_id, '') AS TEXT) AS last_message_sender_peer_public_id,
    lsp.display_name_ciphertext AS last_message_sender_display_name_ciphertext,
    lsp.display_name_nonce AS last_message_sender_display_name_nonce,
    lsp.base_url_ciphertext AS last_message_sender_base_url_ciphertext,
    lsp.base_url_nonce AS last_message_sender_base_url_nonce,
    lsp.base_url_blind_index AS last_message_sender_base_url_blind_index,
    CAST(CASE
        WHEN lm.id IS NOT NULL AND lm.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = lm.id AND md.status = 'sent')
        ELSE 0
    END AS INTEGER) AS last_message_delivered_count,
    CAST(CASE
        WHEN lm.id IS NOT NULL AND lm.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = lm.id AND md.status = 'pending')
        ELSE 0
    END AS INTEGER) AS last_message_pending_count,
    CAST(CASE
        WHEN lm.id IS NOT NULL AND lm.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = lm.id AND md.status = 'failed')
        ELSE 0
    END AS INTEGER) AS last_message_failed_count
FROM conversations c
LEFT JOIN conversation_members cm ON cm.id = (
    SELECT cm2.id
    FROM conversation_members cm2
    WHERE cm2.conversation_id = c.id
    ORDER BY cm2.id ASC
    LIMIT 1
)
LEFT JOIN peers p ON p.id = cm.peer_id
LEFT JOIN active_peer_keys pk ON pk.peer_id = p.id
LEFT JOIN messages lm ON lm.id = (
    SELECT m2.id
    FROM messages m2
    WHERE m2.conversation_id = c.id
    ORDER BY m2.id DESC
    LIMIT 1
)
LEFT JOIN peers lsp ON lsp.id = lm.sender_peer_id
ORDER BY COALESCE(lm.created_at, c.updated_at, c.created_at) DESC, COALESCE(lm.id, 0) DESC, c.id DESC;

-- name: TouchConversation :exec
UPDATE conversations
SET updated_at = ?
WHERE id = ?;

-- name: MarkConversationLeft :exec
UPDATE conversations
SET left_at = ?, own_role = '', updated_at = ?
WHERE id = ? AND kind = 'group';

-- name: DeleteConversationByID :execrows
DELETE FROM conversations
WHERE id = ?;

-- name: ListConversationMemberPeerIDs :many
SELECT peer_id
FROM conversation_members
WHERE conversation_id = ?
ORDER BY id ASC;

-- name: IsConversationMember :one
SELECT EXISTS (
    SELECT 1
    FROM conversation_members
    WHERE conversation_id = ? AND peer_id = ?
) AS is_member;

-- name: InsertMessage :one
INSERT INTO messages (
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    cipher_suite,
    sender_key_id,
    transit_header,
    transit_nonce,
    transit_ciphertext,
    vault_nonce,
    vault_ciphertext,
    signed_envelope_ciphertext,
    signed_envelope_nonce,
    status,
    error_message,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version;

-- name: InsertSystemMessage :one
INSERT INTO messages (
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    status,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json
)
VALUES (?, ?, NULL, 'incoming', 'received', '', ?, ?, 1, ?)
RETURNING id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version;

-- name: GetMessageByID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version
FROM messages
WHERE id = ?;

-- name: GetOwnerMessageByPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version
FROM messages
WHERE public_id = ? AND direction = 'outgoing';

-- name: CountMessagesByPublicID :one
SELECT COUNT(*)
FROM messages
WHERE public_id = ?;

-- name: GetPeerMessageByPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version
FROM messages
WHERE sender_peer_id = ? AND public_id = ?;

-- name: GetMessageByConversationAndPublicID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version
FROM messages
WHERE conversation_id = ? AND public_id = ?
ORDER BY id DESC
LIMIT 1;

-- name: ListMessages :many
SELECT
    m.id,
    m.public_id,
    m.conversation_id,
    m.sender_peer_id,
    m.direction,
    m.cipher_suite,
    m.sender_key_id,
    m.transit_header,
    m.transit_nonce,
    m.transit_ciphertext,
    m.vault_nonce,
    m.vault_ciphertext,
    m.signed_envelope_ciphertext,
    m.signed_envelope_nonce,
    m.status,
    m.error_message,
    m.status_version,
    m.created_at,
    m.updated_at,
    m.is_system,
    m.system_event_json,
    CAST(COALESCE(sp.public_id, '') AS TEXT) AS sender_peer_public_id,
    sp.display_name_ciphertext AS sender_display_name_ciphertext,
    sp.display_name_nonce AS sender_display_name_nonce,
    sp.base_url_ciphertext AS sender_base_url_ciphertext,
    sp.base_url_nonce AS sender_base_url_nonce,
    sp.base_url_blind_index AS sender_base_url_blind_index,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'sent')
        ELSE 0
    END AS INTEGER) AS delivered_count,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'pending')
        ELSE 0
    END AS INTEGER) AS pending_count,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'failed')
        ELSE 0
    END AS INTEGER) AS failed_count
FROM messages m
LEFT JOIN peers sp ON sp.id = m.sender_peer_id
WHERE m.conversation_id = ?
ORDER BY m.id DESC
LIMIT ?;

-- name: ListMessagesBeforeID :many
SELECT
    m.id,
    m.public_id,
    m.conversation_id,
    m.sender_peer_id,
    m.direction,
    m.cipher_suite,
    m.sender_key_id,
    m.transit_header,
    m.transit_nonce,
    m.transit_ciphertext,
    m.vault_nonce,
    m.vault_ciphertext,
    m.signed_envelope_ciphertext,
    m.signed_envelope_nonce,
    m.status,
    m.error_message,
    m.status_version,
    m.created_at,
    m.updated_at,
    m.is_system,
    m.system_event_json,
    CAST(COALESCE(sp.public_id, '') AS TEXT) AS sender_peer_public_id,
    sp.display_name_ciphertext AS sender_display_name_ciphertext,
    sp.display_name_nonce AS sender_display_name_nonce,
    sp.base_url_ciphertext AS sender_base_url_ciphertext,
    sp.base_url_nonce AS sender_base_url_nonce,
    sp.base_url_blind_index AS sender_base_url_blind_index,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'sent')
        ELSE 0
    END AS INTEGER) AS delivered_count,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'pending')
        ELSE 0
    END AS INTEGER) AS pending_count,
    CAST(CASE
        WHEN m.direction = 'outgoing' THEN
            (SELECT COUNT(*) FROM message_deliveries md WHERE md.message_id = m.id AND md.status = 'failed')
        ELSE 0
    END AS INTEGER) AS failed_count
FROM messages m
LEFT JOIN peers sp ON sp.id = m.sender_peer_id
WHERE m.conversation_id = ? AND m.id < ?
ORDER BY m.id DESC
LIMIT ?;

-- name: GetLatestMessageByConversationID :one
SELECT id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version
FROM messages
WHERE conversation_id = ?
ORDER BY id DESC
LIMIT 1;

-- name: UpdateMessageStatus :one
UPDATE messages
SET status = sqlc.arg(status), error_message = sqlc.arg(error_message), status_version = status_version + 1, updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id) AND status = sqlc.arg(from_status)
RETURNING id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version;

-- name: UpdatePendingMessageStatus :one
UPDATE messages
SET status = ?, error_message = ?, status_version = status_version + 1, updated_at = ?
WHERE id = ? AND status = 'pending'
RETURNING id, public_id, conversation_id, sender_peer_id, direction, status, error_message, created_at, updated_at, is_system, system_event_json, cipher_suite, sender_key_id, transit_header, transit_nonce, transit_ciphertext, vault_nonce, vault_ciphertext, signed_envelope_ciphertext, signed_envelope_nonce, status_version;

-- name: BumpMessageStatusVersion :one
UPDATE messages
SET status_version = status_version + 1, updated_at = ?
WHERE id = ?
RETURNING status_version;
