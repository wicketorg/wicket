-- name: InsertGroupConversation :one
INSERT INTO conversations (public_id, kind, name, own_role, base_snapshot, base_snapshot_hash, left_at, created_at, updated_at)
VALUES (?, 'group', ?, ?, ?, ?, ?, ?, ?)
RETURNING id, public_id, kind, created_at, updated_at, name, own_role, base_snapshot, base_snapshot_hash, left_at;

-- name: UpdateGroupConversationState :one
UPDATE conversations
SET name = ?, own_role = ?, left_at = ?, updated_at = ?
WHERE id = ?
RETURNING id, public_id, kind, created_at, updated_at, name, own_role, base_snapshot, base_snapshot_hash, left_at;

-- name: UpdateGroupBaseSnapshot :exec
UPDATE conversations
SET base_snapshot = ?, base_snapshot_hash = ?, updated_at = ?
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
    p.is_blocked,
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
    event_signature,
    timestamp_unix_ms,
    received_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, event_signature, timestamp_unix_ms, received_at;

-- name: GetGroupEventByEventID :one
SELECT id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, event_signature, timestamp_unix_ms, received_at
FROM group_events
WHERE event_id = ?;

-- name: ListGroupEventsByGroupID :many
SELECT id, event_id, group_id, event_type, actor_key_id, target_key_id, target_base_url, target_display_name, group_name, successor_key_id, invite_id, invite_proof, event_signature, timestamp_unix_ms, received_at
FROM group_events
WHERE group_id = ?
ORDER BY timestamp_unix_ms ASC, event_id ASC;

-- name: ListGroupEventIDsByGroupID :many
SELECT event_id
FROM group_events
WHERE group_id = ?
ORDER BY timestamp_unix_ms ASC, event_id ASC;

-- name: ListRecentGroupEventIDsByGroupID :many
SELECT event_id
FROM group_events
WHERE group_id = ?
ORDER BY timestamp_unix_ms DESC, event_id DESC
LIMIT ?;

-- name: CountGroupEventsByGroupID :one
SELECT COUNT(*) AS count
FROM group_events
WHERE group_id = ?;

-- name: GetMaxGroupEventTimestampByGroupID :one
SELECT CAST(COALESCE(MAX(timestamp_unix_ms), 0) AS INTEGER) AS max_ts
FROM group_events
WHERE group_id = ?;

-- name: GetLatestGroupEventTimestampByActor :one
SELECT CAST(COALESCE(MAX(timestamp_unix_ms), 0) AS INTEGER) AS latest_ts
FROM group_events
WHERE group_id = ? AND actor_key_id = ?;

-- name: DeleteGroupEventsBeforeTimestamp :exec
DELETE FROM group_events
WHERE group_id = ? AND timestamp_unix_ms < ?;

-- name: DeleteGroupEventByGroupAndEventID :exec
DELETE FROM group_events
WHERE group_id = ? AND event_id = ?;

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

-- name: ListPendingGroupInvitesByGroupAndInvitee :many
SELECT id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at
FROM group_invites
WHERE group_id = ? AND invitee_key_id = ? AND direction = 'outgoing' AND status = 'pending'
ORDER BY created_at ASC, id ASC;

-- name: ListPendingIncomingGroupInvitesByGroupAndInvitee :many
SELECT id, invite_id, group_id, group_name, direction, inviter_base_url, inviter_display_name, inviter_key_id, invitee_base_url, invitee_display_name, invitee_key_id, proof, snapshot, status, expires_at, created_at, updated_at
FROM group_invites
WHERE group_id = ? AND invitee_key_id = ? AND direction = 'incoming' AND status = 'pending'
ORDER BY created_at ASC, id ASC;

-- name: ExpireStalePendingGroupInvites :exec
UPDATE group_invites
SET status = 'expired', updated_at = ?
WHERE status = 'pending' AND expires_at <= ?;

-- name: DeleteExpiredOrDeclinedIncomingGroupInvites :exec
DELETE FROM group_invites
WHERE direction = 'incoming'
  AND (status IN ('expired', 'declined') OR (status = 'pending' AND expires_at <= ?));

-- name: CountPendingIncomingGroupInvitesByInviter :one
SELECT COUNT(*) AS count
FROM group_invites
WHERE direction = 'incoming'
  AND inviter_key_id = ?
  AND status = 'pending'
  AND expires_at > ?;

-- name: UpsertGroupPendingPeer :one
INSERT INTO group_pending_peers (
    conversation_id,
    expected_key_id,
    base_url,
    display_name,
    attempts,
    next_attempt_at,
    created_at
)
VALUES (?, ?, ?, ?, 0, ?, ?)
ON CONFLICT (conversation_id, expected_key_id) DO UPDATE SET
    display_name = CASE
        WHEN group_pending_peers.display_name = '' THEN excluded.display_name
        ELSE group_pending_peers.display_name
    END
RETURNING conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at;

-- name: GetGroupPendingPeerByKeyID :one
SELECT conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at
FROM group_pending_peers
WHERE expected_key_id = ?
ORDER BY created_at ASC, conversation_id ASC
LIMIT 1;

-- name: GetGroupPendingPeer :one
SELECT conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at
FROM group_pending_peers
WHERE conversation_id = ? AND expected_key_id = ?;

-- name: ListGroupPendingPeersByKeyID :many
SELECT conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at
FROM group_pending_peers
WHERE expected_key_id = ?
ORDER BY conversation_id ASC;

-- name: ListGroupPendingPeersByConversationID :many
SELECT conversation_id, expected_key_id, base_url, display_name, attempts, next_attempt_at, created_at
FROM group_pending_peers
WHERE conversation_id = ?
ORDER BY created_at ASC, expected_key_id ASC;

-- name: ListDueGroupPendingPeers :many
SELECT
    CAST(MIN(conversation_id) AS INTEGER) AS conversation_id,
    expected_key_id,
    base_url,
    CAST(MAX(display_name) AS TEXT) AS display_name,
    CAST(MIN(attempts) AS INTEGER) AS attempts,
    CAST(MIN(next_attempt_at) AS INTEGER) AS next_attempt_at,
    CAST(MIN(created_at) AS INTEGER) AS created_at
FROM group_pending_peers
WHERE next_attempt_at <= ?
GROUP BY expected_key_id, base_url
ORDER BY MIN(next_attempt_at) ASC, MIN(created_at) ASC
LIMIT ?;

-- name: GetNextGroupPendingPeerAttemptAt :one
SELECT next_attempt_at
FROM group_pending_peers
ORDER BY next_attempt_at ASC
LIMIT 1;

-- name: UpdateGroupPendingPeerRetry :exec
UPDATE group_pending_peers
SET attempts = ?, next_attempt_at = ?
WHERE conversation_id = ? AND expected_key_id = ?;

-- name: DeleteGroupPendingPeer :exec
DELETE FROM group_pending_peers
WHERE conversation_id = ? AND expected_key_id = ?;
