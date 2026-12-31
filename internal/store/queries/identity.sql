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

-- name: GetServerDEK :one
SELECT id, wrapped_dek, nonce, kek_fingerprint, updated_at
FROM server_dek
WHERE id = 1;

-- name: InsertServerDEK :one
INSERT INTO server_dek (id, wrapped_dek, nonce, kek_fingerprint, updated_at)
VALUES (1, ?, ?, ?, ?)
RETURNING id, wrapped_dek, nonce, kek_fingerprint, updated_at;

-- name: UpdateServerDEK :execrows
UPDATE server_dek
SET wrapped_dek = ?, nonce = ?, kek_fingerprint = ?, updated_at = ?
WHERE id = 1;

-- name: InsertServerKey :one
INSERT INTO server_keys (suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING id, suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at;

-- name: RetireServerKey :execrows
UPDATE server_keys
SET is_active = 0, retired_at = ?
WHERE id = ?
  AND is_active = 1
  AND retired_at IS NULL;

-- name: GetActiveServerKey :one
SELECT id, suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at
FROM server_keys
WHERE is_active = 1
ORDER BY id DESC
LIMIT 1;

-- name: GetActiveServerKeyBySuite :one
SELECT id, suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at
FROM server_keys
WHERE suite_id = ? AND is_active = 1
ORDER BY id DESC
LIMIT 1;

-- name: GetServerKeyByKeyID :one
SELECT id, suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at
FROM server_keys
WHERE key_id = ?;

-- name: ListServerKeys :many
SELECT id, suite_id, key_id, public_key, private_key_ciphertext, private_key_nonce, is_active, created_at, retired_at
FROM server_keys
ORDER BY id ASC;

-- name: InsertServerKeyRotation :one
INSERT INTO server_key_rotations (old_key_id, new_key_id, statement_proto, created_at)
VALUES (?, ?, ?, ?)
RETURNING id, old_key_id, new_key_id, statement_proto, created_at;

-- name: ListServerKeyRotations :many
SELECT id, old_key_id, new_key_id, statement_proto, created_at
FROM server_key_rotations
ORDER BY id ASC;
