-- name: InsertDMRequest :one
INSERT INTO dm_requests (
    request_id,
    peer_id,
    shared_group_id,
    direction,
    status,
    expires_at,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at;

-- name: GetDMRequestByRequestID :one
SELECT id, request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at
FROM dm_requests
WHERE request_id = ?;

-- name: ListDMRequests :many
SELECT
    dr.id,
    dr.request_id,
    dr.peer_id,
    dr.shared_group_id,
    dr.direction,
    dr.status,
    dr.expires_at,
    dr.created_at,
    dr.updated_at,
    p.public_id AS peer_public_id,
    p.display_name_ciphertext AS peer_display_name_ciphertext,
    p.display_name_nonce AS peer_display_name_nonce,
    p.base_url_ciphertext AS peer_base_url_ciphertext,
    p.base_url_nonce AS peer_base_url_nonce,
    p.base_url_blind_index AS peer_base_url_blind_index
FROM dm_requests dr
JOIN peers p ON p.id = dr.peer_id
ORDER BY dr.created_at DESC, dr.id DESC;

-- name: GetDMRequestByPeerDirectionStatus :one
SELECT id, request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at
FROM dm_requests
WHERE peer_id = ? AND direction = ? AND status = ?
ORDER BY created_at DESC, id DESC
LIMIT 1;

-- name: UpdateDMRequestStatus :one
UPDATE dm_requests
SET status = ?, updated_at = ?
WHERE request_id = ?
  AND status = 'pending'
RETURNING id, request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at;

-- name: RefreshPendingDMRequest :one
UPDATE dm_requests
SET request_id = ?, shared_group_id = ?, expires_at = ?, updated_at = ?
WHERE id = ? AND status = 'pending'
RETURNING id, request_id, peer_id, shared_group_id, direction, status, expires_at, created_at, updated_at;

-- name: ListExpiredPendingDMRequests :many
SELECT
    dr.id,
    dr.request_id,
    dr.peer_id,
    dr.shared_group_id,
    dr.direction,
    dr.status,
    dr.expires_at,
    dr.created_at,
    dr.updated_at
FROM dm_requests dr
WHERE dr.status = 'pending' AND dr.expires_at > 0 AND dr.expires_at <= ?;

-- name: ExpirePendingDMRequests :exec
UPDATE dm_requests
SET status = 'expired', updated_at = ?
WHERE status = 'pending' AND expires_at > 0 AND expires_at <= ?;

-- name: HasActiveSharedGroup :one
SELECT EXISTS (
    SELECT 1
    FROM conversations c
    JOIN conversation_members cm ON cm.conversation_id = c.id
    WHERE c.kind = 'group'
      AND c.left_at IS NULL
      AND c.public_id = ?
      AND cm.peer_id = ?
) AS shared;

-- name: ListActiveSharedGroupIDsByPeerID :many
SELECT c.public_id
FROM conversations c
JOIN conversation_members cm ON cm.conversation_id = c.id
WHERE c.kind = 'group'
  AND c.left_at IS NULL
  AND cm.peer_id = ?
ORDER BY c.id ASC;
