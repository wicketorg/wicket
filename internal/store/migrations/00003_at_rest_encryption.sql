-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

CREATE TABLE server_dek (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    wrapped_dek BLOB NOT NULL,
    nonce BLOB NOT NULL,
    kek_fingerprint TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

DROP INDEX IF EXISTS idx_server_keys_suite_active;
DROP TABLE server_keys;
CREATE TABLE server_keys (
    id INTEGER PRIMARY KEY,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    private_key_ciphertext BLOB NOT NULL,
    private_key_nonce BLOB NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_server_keys_suite_active ON server_keys (suite_id, is_active);

DROP TABLE peers;
CREATE TABLE peers (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    base_url_ciphertext BLOB NOT NULL,
    base_url_nonce BLOB NOT NULL,
    base_url_blind_index BLOB NOT NULL UNIQUE,
    display_name_ciphertext BLOB,
    display_name_nonce BLOB,
    supported_suites TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    is_contact INTEGER NOT NULL DEFAULT 1 CHECK (is_contact IN (0, 1)),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    display_name_self_asserted INTEGER NOT NULL DEFAULT 0 CHECK (display_name_self_asserted IN (0, 1)),
    is_blocked INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0, 1))
);

DROP INDEX IF EXISTS idx_conversations_updated_at;
DROP TABLE conversations;
CREATE TABLE conversations (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'dm' CHECK (kind IN ('dm', 'group')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    own_role TEXT NOT NULL DEFAULT '' CHECK (own_role IN ('', 'owner', 'admin', 'member')),
    base_snapshot_ciphertext BLOB,
    base_snapshot_nonce BLOB,
    base_snapshot_hash TEXT NOT NULL DEFAULT '',
    left_at INTEGER
);
CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

DROP INDEX IF EXISTS idx_group_invites_group_id;
DROP INDEX IF EXISTS idx_group_invites_direction_status;
DROP INDEX IF EXISTS idx_group_invites_pending_unique;
DROP TABLE group_invites;
CREATE TABLE group_invites (
    id INTEGER PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL,
    group_name TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    inviter_base_url_ciphertext BLOB NOT NULL,
    inviter_base_url_nonce BLOB NOT NULL,
    inviter_display_name TEXT NOT NULL DEFAULT '',
    inviter_key_id TEXT NOT NULL,
    invitee_base_url_ciphertext BLOB NOT NULL,
    invitee_base_url_nonce BLOB NOT NULL,
    invitee_display_name TEXT NOT NULL DEFAULT '',
    invitee_key_id TEXT NOT NULL,
    proof_ciphertext BLOB NOT NULL,
    proof_nonce BLOB NOT NULL,
    snapshot_ciphertext BLOB NOT NULL,
    snapshot_nonce BLOB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'revoked')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX idx_group_invites_group_id ON group_invites (group_id);
CREATE INDEX idx_group_invites_direction_status ON group_invites (direction, status, created_at DESC);
CREATE UNIQUE INDEX idx_group_invites_pending_unique ON group_invites (group_id, invitee_key_id) WHERE status = 'pending';

DROP INDEX IF EXISTS idx_group_events_group_order;
DROP INDEX IF EXISTS idx_group_events_invite_id;
DROP TABLE group_events;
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
    target_base_url_ciphertext BLOB NOT NULL,
    target_base_url_nonce BLOB NOT NULL,
    target_display_name TEXT NOT NULL DEFAULT '',
    group_name TEXT NOT NULL DEFAULT '',
    successor_key_id TEXT NOT NULL DEFAULT '',
    invite_id TEXT NOT NULL DEFAULT '',
    invite_proof_ciphertext BLOB,
    invite_proof_nonce BLOB,
    event_signature BLOB NOT NULL,
    timestamp_unix_ms INTEGER NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX idx_group_events_group_order ON group_events (group_id, timestamp_unix_ms ASC, event_id ASC);
CREATE UNIQUE INDEX idx_group_events_invite_id ON group_events (group_id, invite_id)
    WHERE event_type = 'MEMBER_JOINED' AND invite_id != '';

DROP INDEX IF EXISTS idx_control_outbox_next_attempt_at;
DROP INDEX IF EXISTS idx_control_outbox_peer_id;
DROP TABLE control_outbox;
CREATE TABLE control_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rpc_type TEXT NOT NULL CHECK (rpc_type IN (
        'deliver_group_invite',
        'deliver_group_event',
        'request_direct_message',
        'respond_direct_message'
    )),
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    dedupe_key TEXT NOT NULL,
    payload_ciphertext BLOB NOT NULL,
    payload_nonce BLOB NOT NULL,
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

DROP INDEX IF EXISTS idx_group_pending_peers_next_attempt_at;
DROP INDEX IF EXISTS idx_group_pending_peers_expected_key_id;
DROP TABLE group_pending_peers;
CREATE TABLE group_pending_peers (
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    expected_key_id TEXT NOT NULL,
    base_url_ciphertext BLOB NOT NULL,
    base_url_nonce BLOB NOT NULL,
    base_url_blind_index BLOB NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, expected_key_id)
);
CREATE INDEX idx_group_pending_peers_next_attempt_at ON group_pending_peers (next_attempt_at);
CREATE INDEX idx_group_pending_peers_expected_key_id ON group_pending_peers (expected_key_id);

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

DROP TABLE IF EXISTS server_dek;
