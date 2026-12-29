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
SET consumed_at = ?, consumed_by_peer_id = ?
WHERE id = ?
  AND consumed_at IS NULL
  AND revoked_at IS NULL
  AND expires_at > ?;

-- name: RevokeInviteByPublicID :execrows
UPDATE invites
SET revoked_at = ?
WHERE public_id = ?
  AND consumed_at IS NULL
  AND revoked_at IS NULL;

-- name: RevokePendingInvites :execrows
UPDATE invites
SET revoked_at = ?
WHERE consumed_at IS NULL
  AND revoked_at IS NULL;
