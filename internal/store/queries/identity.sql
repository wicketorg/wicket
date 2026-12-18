-- name: GetServerIdentity :one
SELECT id, display_name, initialized_at, created_at, updated_at
FROM server_identity
WHERE id = 1;

-- name: UpsertServerIdentity :one
INSERT INTO server_identity (id, display_name, initialized_at, created_at, updated_at)
VALUES (1, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    display_name = excluded.display_name,
    initialized_at = COALESCE(server_identity.initialized_at, excluded.initialized_at),
    updated_at = excluded.updated_at
RETURNING id, display_name, initialized_at, created_at, updated_at;

-- name: UpdateDisplayName :one
UPDATE server_identity
SET display_name = ?, updated_at = ?
WHERE id = 1
RETURNING id, display_name, initialized_at, created_at, updated_at;

-- name: InsertServerKey :one
INSERT INTO server_keys (suite_id, key_id, public_key, private_key, is_active, created_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING id, suite_id, key_id, public_key, private_key, is_active, created_at;

-- name: GetActiveServerKey :one
SELECT id, suite_id, key_id, public_key, private_key, is_active, created_at
FROM server_keys
WHERE is_active = 1
ORDER BY id DESC
LIMIT 1;

-- name: GetActiveServerKeyBySuite :one
SELECT id, suite_id, key_id, public_key, private_key, is_active, created_at
FROM server_keys
WHERE suite_id = ? AND is_active = 1
ORDER BY id DESC
LIMIT 1;

-- name: GetServerKeyByKeyID :one
SELECT id, suite_id, key_id, public_key, private_key, is_active, created_at
FROM server_keys
WHERE key_id = ?;

-- name: ListServerKeys :many
SELECT id, suite_id, key_id, public_key, private_key, is_active, created_at
FROM server_keys
ORDER BY id ASC;
