-- +goose Up

ALTER TABLE peers ADD COLUMN is_contact INTEGER NOT NULL DEFAULT 1 CHECK (is_contact IN (0, 1));
ALTER TABLE peers ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN display_name_self_asserted INTEGER NOT NULL DEFAULT 0 CHECK (display_name_self_asserted IN (0, 1));
ALTER TABLE peers ADD COLUMN is_blocked INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0, 1));

ALTER TABLE conversations ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN own_role TEXT NOT NULL DEFAULT '' CHECK (own_role IN ('', 'owner', 'admin', 'member'));
ALTER TABLE conversations ADD COLUMN base_snapshot BLOB;
ALTER TABLE conversations ADD COLUMN base_snapshot_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN left_at INTEGER;

ALTER TABLE conversation_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member'));

ALTER TABLE messages ADD COLUMN is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1));
ALTER TABLE messages ADD COLUMN system_event_json TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id);

CREATE TABLE group_invites (
    id INTEGER PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL,
    group_name TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    inviter_base_url TEXT NOT NULL,
    inviter_display_name TEXT NOT NULL DEFAULT '',
    inviter_key_id TEXT NOT NULL,
    invitee_base_url TEXT NOT NULL,
    invitee_display_name TEXT NOT NULL DEFAULT '',
    invitee_key_id TEXT NOT NULL,
    proof BLOB NOT NULL,
    snapshot BLOB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'revoked')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_group_invites_group_id ON group_invites (group_id);
CREATE INDEX idx_group_invites_direction_status ON group_invites (direction, status, created_at DESC);
CREATE UNIQUE INDEX idx_group_invites_pending_unique ON group_invites (group_id, invitee_key_id) WHERE status = 'pending';

CREATE TABLE group_events (
    id INTEGER PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN (
        'MEMBER_JOINED',
        'MEMBER_REMOVED',
        'MEMBER_LEFT',
        'MEMBER_PROMOTED',
        'ADMIN_DEMOTED',
        'ADMIN_STEPPED_DOWN',
        'GROUP_RENAMED',
        'INVITE_REVOKED'
    )),
    actor_key_id TEXT NOT NULL,
    target_key_id TEXT NOT NULL DEFAULT '',
    target_base_url TEXT NOT NULL DEFAULT '',
    target_display_name TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    successor_key_id TEXT NOT NULL DEFAULT '',
    invite_id TEXT NOT NULL DEFAULT '',
    invite_proof BLOB,
    event_signature BLOB NOT NULL,
    timestamp_unix_ms INTEGER NOT NULL,
    received_at INTEGER NOT NULL
);

CREATE INDEX idx_group_events_group_order ON group_events (group_id, timestamp_unix_ms ASC, event_id ASC);
CREATE UNIQUE INDEX idx_group_events_invite_id ON group_events (group_id, invite_id)
    WHERE event_type = 'MEMBER_JOINED' AND invite_id != '';

CREATE TABLE group_consumed_invites (
    group_id TEXT NOT NULL,
    invite_id TEXT NOT NULL,
    expires_at INTEGER,
    consumed_at INTEGER NOT NULL,
    PRIMARY KEY (group_id, invite_id)
);

CREATE TABLE dm_requests (
    id INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    shared_group_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'cancelled', 'expired')),
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_dm_requests_peer_direction_status ON dm_requests (peer_id, direction, status);
CREATE INDEX idx_dm_requests_status_created_at ON dm_requests (status, created_at DESC);

CREATE TABLE message_deliveries (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    error_message TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    UNIQUE (message_id, peer_id)
);

CREATE INDEX idx_message_deliveries_peer_id ON message_deliveries (peer_id);

CREATE TABLE control_outbox (
    -- AUTOINCREMENT prevents SQLite from reusing an ID after deletion while an
    -- older worker delivery for that ID is still in flight.
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rpc_type TEXT NOT NULL CHECK (rpc_type IN (
        'deliver_group_invite',
        'deliver_group_event',
        'request_direct_message',
        'respond_direct_message'
    )),
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    dedupe_key TEXT NOT NULL,
    payload BLOB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    max_retry_until INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (rpc_type, peer_id, dedupe_key)
);

CREATE INDEX idx_control_outbox_next_attempt_at ON control_outbox (next_attempt_at);
CREATE INDEX idx_control_outbox_peer_id ON control_outbox (peer_id);

-- Unverified group roster entries are isolated here instead of peers so an
-- inviter cannot poison the peer table before GetServerKey verifies the key.
CREATE TABLE group_pending_peers (
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    expected_key_id TEXT NOT NULL,
    base_url TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, expected_key_id)
);

CREATE INDEX idx_group_pending_peers_next_attempt_at ON group_pending_peers (next_attempt_at);
CREATE INDEX idx_group_pending_peers_expected_key_id ON group_pending_peers (expected_key_id);

-- +goose Down

DROP TABLE IF EXISTS group_pending_peers;

DROP TABLE IF EXISTS control_outbox;
DROP TABLE IF EXISTS message_deliveries;
DROP TABLE IF EXISTS dm_requests;
DROP TABLE IF EXISTS group_consumed_invites;
DROP TABLE IF EXISTS group_events;
DROP TABLE IF EXISTS group_invites;

DELETE FROM conversations WHERE kind = 'group';
DELETE FROM peers WHERE is_contact = 0;

DROP INDEX IF EXISTS idx_messages_conversation_public_id;
ALTER TABLE messages DROP COLUMN system_event_json;
ALTER TABLE messages DROP COLUMN is_system;
ALTER TABLE conversation_members DROP COLUMN role;
ALTER TABLE conversations DROP COLUMN left_at;
ALTER TABLE conversations DROP COLUMN base_snapshot_hash;
ALTER TABLE conversations DROP COLUMN base_snapshot;
ALTER TABLE conversations DROP COLUMN own_role;
ALTER TABLE conversations DROP COLUMN name;
ALTER TABLE peers DROP COLUMN is_blocked;
ALTER TABLE peers DROP COLUMN display_name_self_asserted;
ALTER TABLE peers DROP COLUMN consecutive_failures;
ALTER TABLE peers DROP COLUMN is_contact;
