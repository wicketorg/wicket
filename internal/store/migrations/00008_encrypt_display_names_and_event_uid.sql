-- +goose Up
-- +goose NO TRANSACTION

-- Irreversible migration: encrypts remaining plaintext display-name/label
-- columns and adds pre-insert event_uid for row-bound at-rest AAD.
-- v0.2.0 requires a fresh database (see CHANGELOG).

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_invites_pending;
DROP TABLE invites;
CREATE TABLE invites (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    token_hash BLOB NOT NULL UNIQUE,
    label_ciphertext BLOB NOT NULL,
    label_nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_by_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    revoked_at INTEGER
);
CREATE INDEX idx_invites_pending ON invites (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

DROP INDEX IF EXISTS idx_group_invites_group_id;
DROP INDEX IF EXISTS idx_group_invites_direction_status;
DROP INDEX IF EXISTS idx_group_invites_pending_unique;
DROP TABLE group_invites;
CREATE TABLE group_invites (
    id INTEGER PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    inviter_base_url_ciphertext BLOB NOT NULL,
    inviter_base_url_nonce BLOB NOT NULL,
    inviter_display_name_ciphertext BLOB NOT NULL,
    inviter_display_name_nonce BLOB NOT NULL,
    inviter_key_id TEXT NOT NULL,
    invitee_base_url_ciphertext BLOB NOT NULL,
    invitee_base_url_nonce BLOB NOT NULL,
    invitee_display_name_ciphertext BLOB NOT NULL,
    invitee_display_name_nonce BLOB NOT NULL,
    invitee_key_id TEXT NOT NULL,
    proof_ciphertext BLOB NOT NULL,
    proof_nonce BLOB NOT NULL,
    snapshot_ciphertext BLOB NOT NULL,
    snapshot_nonce BLOB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'revoked')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    encrypted_name BLOB,
    encrypted_metadata_key BLOB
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
    target_display_name_ciphertext BLOB NOT NULL,
    target_display_name_nonce BLOB NOT NULL,
    successor_key_id TEXT NOT NULL DEFAULT '',
    invite_id TEXT NOT NULL DEFAULT '',
    invite_proof_ciphertext BLOB,
    invite_proof_nonce BLOB,
    event_signature BLOB NOT NULL,
    timestamp_unix_ms INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    encrypted_name BLOB
);
CREATE INDEX idx_group_events_group_order ON group_events (group_id, timestamp_unix_ms ASC, event_id ASC);
CREATE UNIQUE INDEX idx_group_events_invite_id ON group_events (group_id, invite_id)
    WHERE event_type = 'MEMBER_JOINED' AND invite_id != '';

DROP INDEX IF EXISTS idx_group_pending_peers_next_attempt_at;
DROP INDEX IF EXISTS idx_group_pending_peers_expected_key_id;
DROP TABLE group_pending_peers;
CREATE TABLE group_pending_peers (
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    expected_key_id TEXT NOT NULL,
    base_url_ciphertext BLOB NOT NULL,
    base_url_nonce BLOB NOT NULL,
    base_url_blind_index BLOB NOT NULL,
    display_name_ciphertext BLOB,
    display_name_nonce BLOB,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (conversation_id, expected_key_id)
);
CREATE INDEX idx_group_pending_peers_next_attempt_at ON group_pending_peers (next_attempt_at);
CREATE INDEX idx_group_pending_peers_expected_key_id ON group_pending_peers (expected_key_id);

DROP INDEX IF EXISTS idx_events_created_at;
DROP TABLE events;
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_uid TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    payload_ciphertext BLOB NOT NULL,
    payload_nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_events_created_at ON events (created_at);

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- Irreversible migration: down migration is intentionally a no-op.
SELECT 1;
