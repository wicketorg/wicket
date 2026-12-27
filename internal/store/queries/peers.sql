-- name: UpsertPeer :one
INSERT INTO peers (
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    is_contact,
    display_name_self_asserted,
    is_blocked,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0, ?, ?)
ON CONFLICT (base_url_blind_index) DO UPDATE SET
    display_name_ciphertext = excluded.display_name_ciphertext,
    display_name_nonce = excluded.display_name_nonce,
    supported_suites = excluded.supported_suites,
    is_contact = 1,
    display_name_self_asserted = 1,
    is_blocked = 0,
    updated_at = excluded.updated_at
RETURNING id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname;

-- name: GetPeerByID :one
SELECT id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname
FROM peers
WHERE id = ?;

-- name: GetPeerByPublicID :one
SELECT id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname
FROM peers
WHERE public_id = ?;

-- name: GetPeerByBaseURLBlindIndex :one
SELECT id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname
FROM peers
WHERE base_url_blind_index = ?;

-- name: ListPeers :many
SELECT id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname
FROM peers
ORDER BY created_at DESC, id DESC;

-- name: ListContacts :many
SELECT
    p.id,
    p.public_id,
    p.base_url_ciphertext,
    p.base_url_nonce,
    p.base_url_blind_index,
    p.display_name_ciphertext,
    p.display_name_nonce,
    p.encrypted_nickname,
    p.supported_suites,
    p.created_at,
    p.updated_at,
    CAST(COALESCE((
        SELECT pk.key_id
        FROM peer_keys pk
        WHERE pk.peer_id = p.id
        ORDER BY (pk.valid_until IS NULL) DESC, pk.id DESC
        LIMIT 1
    ), '') AS TEXT) AS key_id,
    CAST(COALESCE((
        SELECT pk.public_key
        FROM peer_keys pk
        WHERE pk.peer_id = p.id
        ORDER BY (pk.valid_until IS NULL) DESC, pk.id DESC
        LIMIT 1
    ), x'') AS BLOB) AS public_key,
    CAST(COALESCE((
        SELECT pk.suite_id
        FROM peer_keys pk
        WHERE pk.peer_id = p.id
        ORDER BY (pk.valid_until IS NULL) DESC, pk.id DESC
        LIMIT 1
    ), '') AS TEXT) AS suite_id,
    CAST(COALESCE((
        SELECT c.public_id
        FROM conversations c
        JOIN conversation_members cm ON cm.conversation_id = c.id
        WHERE c.kind = 'dm' AND cm.peer_id = p.id
        ORDER BY c.id DESC
        LIMIT 1
    ), '') AS TEXT) AS conversation_id
FROM peers p
WHERE p.is_contact = 1
ORDER BY p.created_at DESC, p.id DESC;

-- name: IsPeerInAnyGroupConversation :one
SELECT EXISTS (
    SELECT 1
    FROM conversation_members cm
    JOIN conversations c ON c.id = cm.conversation_id
    WHERE cm.peer_id = ? AND c.kind = 'group'
) AS in_group;

-- name: DowngradePeerToGroupOnly :exec
UPDATE peers
SET is_contact = 0, updated_at = ?
WHERE id = ?;

-- name: DeletePeerByID :execrows
DELETE FROM peers
WHERE id = ?;

-- name: DeletePeerByPublicID :execrows
DELETE FROM peers
WHERE public_id = ?;

-- name: UpsertPeerKey :one
INSERT INTO peer_keys (peer_id, suite_id, key_id, public_key, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (key_id) DO UPDATE SET
    suite_id = excluded.suite_id,
    public_key = excluded.public_key
WHERE peer_keys.peer_id = excluded.peer_id
RETURNING id, peer_id, suite_id, key_id, public_key, created_at, valid_until;

-- name: GetPeerKeyByKeyID :one
SELECT id, peer_id, suite_id, key_id, public_key, created_at, valid_until
FROM peer_keys
WHERE key_id = ?;

-- name: GetPeerWithKeyByKeyID :one
SELECT
    p.id AS peer_id,
    p.public_id AS peer_public_id,
    p.base_url_ciphertext,
    p.base_url_nonce,
    p.base_url_blind_index,
    p.display_name_ciphertext,
    p.display_name_nonce,
    p.encrypted_nickname,
    p.supported_suites,
    p.is_contact,
    p.display_name_self_asserted,
    p.is_blocked,
    pk.id AS peer_key_id,
    pk.suite_id,
    pk.key_id,
    pk.public_key,
    pk.valid_until
FROM peer_keys pk
JOIN peers p ON p.id = pk.peer_id
WHERE pk.key_id = ?;

-- name: ListPeerKeysByPeerID :many
SELECT id, peer_id, suite_id, key_id, public_key, created_at, valid_until
FROM peer_keys
WHERE peer_id = ?
ORDER BY id ASC;

-- name: ListAllPeerKeys :many
SELECT id, peer_id, suite_id, key_id, public_key, created_at, valid_until
FROM peer_keys
ORDER BY id ASC;

-- name: SetPeerKeyValidUntil :exec
UPDATE peer_keys
SET valid_until = ?
WHERE key_id = ? AND valid_until IS NULL;

-- name: DeletePeerKeysByPeerID :exec
DELETE FROM peer_keys
WHERE peer_id = ?;

-- name: InsertVerifiedGroupPeer :one
INSERT INTO peers (
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    is_contact,
    display_name_self_asserted,
    is_blocked,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
RETURNING id, public_id, base_url_ciphertext, base_url_nonce, base_url_blind_index, display_name_ciphertext, display_name_nonce, supported_suites, created_at, updated_at, is_contact, consecutive_failures, display_name_self_asserted, is_blocked, encrypted_nickname;

-- name: PromotePeerToContact :exec
UPDATE peers
SET is_contact = 1, is_blocked = 0, updated_at = ?
WHERE id = ?;

-- name: UpdateGroupPeerDisplayName :exec
UPDATE peers
SET display_name_ciphertext = ?, display_name_nonce = ?, updated_at = ?
WHERE id = ? AND is_contact = 0 AND display_name_self_asserted = 0 AND display_name_ciphertext IS NULL;

-- name: SetPeerSelfAssertedDisplayName :exec
UPDATE peers
SET display_name_ciphertext = ?, display_name_nonce = ?, display_name_self_asserted = 1, updated_at = ?
WHERE id = ? AND is_contact = 0;

-- name: SetPeerBlocked :exec
UPDATE peers
SET is_blocked = ?, updated_at = ?
WHERE id = ? AND is_contact = 0;

-- name: IncrementPeerConsecutiveFailures :exec
UPDATE peers
SET consecutive_failures = consecutive_failures + 1, updated_at = ?
WHERE id = ?;

-- name: ResetPeerConsecutiveFailures :exec
UPDATE peers
SET consecutive_failures = 0, updated_at = ?
WHERE id = ? AND consecutive_failures != 0;
