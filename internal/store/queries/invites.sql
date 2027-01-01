-- name: InsertInvite :one
INSERT INTO invites (public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?)
RETURNING id, public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, consumed_by_peer_id, revoked_at;

-- name: GetInviteByPublicID :one
SELECT id, public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, consumed_by_peer_id, revoked_at
FROM invites
WHERE public_id = ?;

-- name: GetInviteByTokenHash :one
SELECT id, public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, consumed_by_peer_id, revoked_at
FROM invites
WHERE token_hash = ?;

-- name: ListPendingInvites :many
SELECT id, public_id, token_hash, label_ciphertext, label_nonce, created_at, expires_at, consumed_at, consumed_by_peer_id, revoked_at
FROM invites
WHERE consumed_at IS NULL
  AND revoked_at IS NULL
  AND expires_at > ?
ORDER BY created_at DESC, id DESC;

-- name: ConsumeInvite :execrows
UPDATE invites
SET consumed_at = MAX(created_at, CAST(sqlc.arg(consumed_at) AS INTEGER)),
    consumed_by_peer_id = sqlc.arg(consumed_by_peer_id)
WHERE id = sqlc.arg(id)
  AND consumed_at IS NULL
  AND revoked_at IS NULL
  AND expires_at > sqlc.arg(expires_at);

-- name: RevokeInviteByPublicID :execrows
UPDATE invites
SET revoked_at = MAX(created_at, CAST(sqlc.arg(revoked_at) AS INTEGER))
WHERE public_id = sqlc.arg(public_id)
  AND consumed_at IS NULL
  AND revoked_at IS NULL
  AND expires_at > sqlc.arg(expires_at);

-- name: RevokePendingInvites :execrows
UPDATE invites
SET revoked_at = MAX(created_at, CAST(sqlc.arg(revoked_at) AS INTEGER))
WHERE consumed_at IS NULL
  AND revoked_at IS NULL
  AND expires_at > sqlc.arg(expires_at);
