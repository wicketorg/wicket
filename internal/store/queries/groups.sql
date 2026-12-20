-- name: InsertGroupConversation :one
INSERT INTO conversations (public_id, kind, name, own_role, base_snapshot, left_at, created_at, updated_at)
VALUES (?, 'group', ?, ?, ?, ?, ?, ?)
RETURNING id, public_id, kind, created_at, updated_at, name, own_role, base_snapshot, left_at;

-- name: UpdateGroupConversationState :one
UPDATE conversations
SET name = ?, own_role = ?, left_at = ?, updated_at = ?
WHERE id = ?
RETURNING id, public_id, kind, created_at, updated_at, name, own_role, base_snapshot, left_at;

-- name: UpdateGroupBaseSnapshot :exec
UPDATE conversations
SET base_snapshot = ?, updated_at = ?
WHERE id = ?;

-- name: UpsertConversationMemberRole :exec
INSERT INTO conversation_members (conversation_id, peer_id, role, created_at)
VALUES (?, ?, ?, ?)
ON CONFLICT (conversation_id, peer_id) DO UPDATE SET
    role = excluded.role;

-- name: DeleteConversationMember :exec
DELETE FROM conversation_members
WHERE conversation_id = ? AND peer_id = ?;

-- name: ListGroupMembersWithDetails :many
SELECT
    cm.peer_id,
    cm.role,
    cm.created_at AS joined_at,
    p.public_id AS peer_public_id,
    p.base_url,
    p.display_name,
    p.is_contact,
    p.key_verified,
    p.expected_key_id,
    p.consecutive_failures,
    CAST(COALESCE((
        SELECT pk.key_id
        FROM peer_keys pk
        WHERE pk.peer_id = p.id
        ORDER BY pk.id DESC
        LIMIT 1
    ), '') AS TEXT) AS key_id
FROM conversation_members cm
JOIN peers p ON p.id = cm.peer_id
WHERE cm.conversation_id = ?
ORDER BY cm.created_at ASC, cm.id ASC;

-- name: InsertGroupEvent :one
INSERT INTO group_events (
    event_id,
    group_id,
    event_type,
    actor_key_id,
    target_key_id,
    target_base_url,
    target_display_name,
    group_name,
    successor_key_id,
    invite_id,
    invite_proof,
    timestamp_unix_ms,
    received_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, timestamp_unix_ms, received_at;

-- name: GetGroupEventByEventID :one
SELECT id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, timestamp_unix_ms, received_at
FROM group_events
WHERE event_id = ?;

-- name: ListGroupEventsByGroupID :many
SELECT id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, timestamp_unix_ms, received_at
FROM group_events
WHERE group_id = ?
ORDER BY timestamp_unix_ms ASC, event_id ASC;

-- name: ListGroupEventIDsByGroupID :many
SELECT event_id
FROM group_events
WHERE group_id = ?
ORDER BY timestamp_unix_ms ASC, event_id ASC;

-- name: InsertGroupConsumedInvite :exec
INSERT OR IGNORE INTO group_consumed_invites (group_id, invite_id, expires_at, consumed_at)
VALUES (?, ?, ?, ?);

-- name: IsGroupInviteConsumed :one
SELECT EXISTS (
    SELECT 1
    FROM group_consumed_invites
    WHERE group_id = ? AND invite_id = ?
) AS consumed;

-- name: ListUnexpiredConsumedInviteIDs :many
SELECT invite_id
FROM group_consumed_invites
WHERE group_id = ? AND (expires_at IS NULL OR expires_at > ?)
ORDER BY invite_id ASC;

-- name: InsertGroupInvite :one
INSERT INTO group_invites (
    invite_id,
    group_id,
    group_name,
    direction,
    inviter_base_url,
    inviter_display_name,
    inviter_key_id,
    invitee_base_url,
    invitee_display_name,
    invitee_key_id,
    proof,
    snapshot,
    status,
    expires_at,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at;

-- name: GetGroupInviteByInviteID :one
SELECT id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at
FROM group_invites
WHERE invite_id = ?;

-- name: ListGroupInvites :many
SELECT id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at
FROM group_invites
ORDER BY created_at DESC, id DESC;

-- name: UpdateGroupInviteStatus :one
UPDATE group_invites
SET status = ?, updated_at = ?
WHERE invite_id = ?
RETURNING id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at;
