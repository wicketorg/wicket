-- name: InsertPasskey :one
INSERT INTO passkeys (public_id, name, credential_id, credential_json, created_at, last_used_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING id, public_id, name, credential_id, credential_json, created_at, last_used_at;

-- name: ListPasskeys :many
SELECT id, public_id, name, credential_id, credential_json, created_at, last_used_at
FROM passkeys
ORDER BY created_at ASC, id ASC;

-- name: GetPasskeyByPublicID :one
SELECT id, public_id, name, credential_id, credential_json, created_at, last_used_at
FROM passkeys
WHERE public_id = ?;

-- name: GetPasskeyByCredentialID :one
SELECT id, public_id, name, credential_id, credential_json, created_at, last_used_at
FROM passkeys
WHERE credential_id = ?;

-- name: CountPasskeys :one
SELECT COUNT(*) AS count
FROM passkeys;

-- name: UpdatePasskeyCredential :exec
UPDATE passkeys
SET credential_json = ?, last_used_at = ?
WHERE id = ?;

-- name: DeletePasskeyByPublicID :execrows
DELETE FROM passkeys
WHERE public_id = ?;

-- name: DeleteAllPasskeys :exec
DELETE FROM passkeys;

-- name: InsertSession :one
INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at)
VALUES (?, ?, ?, ?)
RETURNING id, token_hash, created_at, expires_at, last_seen_at;

-- name: GetSessionByTokenHash :one
SELECT id, token_hash, created_at, expires_at, last_seen_at
FROM sessions
WHERE token_hash = ?;

-- name: TouchSession :exec
UPDATE sessions
SET last_seen_at = ?
WHERE id = ?;

-- name: DeleteSessionByTokenHash :exec
DELETE FROM sessions
WHERE token_hash = ?;

-- name: DeleteAllSessions :exec
DELETE FROM sessions;

-- name: DeleteOtherSessions :exec
DELETE FROM sessions
WHERE id != ?;

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions
WHERE expires_at <= sqlc.arg(now_ms)
   OR last_seen_at < sqlc.arg(idle_cutoff_ms);

-- name: InsertAuthToken :one
INSERT INTO auth_tokens (kind, token_hash, created_at, expires_at, used_at)
VALUES (?, ?, ?, ?, ?)
RETURNING id, kind, token_hash, created_at, expires_at, used_at;

-- name: GetAuthTokenByHash :one
SELECT id, kind, token_hash, created_at, expires_at, used_at
FROM auth_tokens
WHERE token_hash = ?;

-- name: HasUnusedAuthToken :one
SELECT EXISTS(
    SELECT 1
    FROM auth_tokens
    WHERE kind = sqlc.arg(kind)
      AND used_at IS NULL
      AND (expires_at IS NULL OR expires_at > CAST(sqlc.arg(now_ms) AS INTEGER))
) AS has_token;

-- name: ConsumeAuthToken :execrows
UPDATE auth_tokens
SET used_at = MAX(created_at, CAST(sqlc.arg(now_ms) AS INTEGER))
WHERE id = sqlc.arg(id)
  AND used_at IS NULL
  AND (expires_at IS NULL OR expires_at > CAST(sqlc.arg(now_ms) AS INTEGER));

-- name: DeleteUnusedAuthTokensByKind :exec
DELETE FROM auth_tokens
WHERE kind = ?
  AND used_at IS NULL;
