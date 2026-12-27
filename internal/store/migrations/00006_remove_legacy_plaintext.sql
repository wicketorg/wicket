-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

-- Rebuild conversations without legacy plaintext name column.
DROP INDEX IF EXISTS idx_conversations_updated_at;

CREATE TABLE conversations_new (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'dm' CHECK (kind IN ('dm', 'group')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    own_role TEXT NOT NULL DEFAULT '' CHECK (own_role IN ('', 'owner', 'admin', 'member')),
    base_snapshot_ciphertext BLOB,
    base_snapshot_nonce BLOB,
    base_snapshot_hash TEXT NOT NULL DEFAULT '',
    left_at INTEGER,
    encrypted_name BLOB
);

INSERT INTO conversations_new (
    id,
    public_id,
    kind,
    created_at,
    updated_at,
    own_role,
    base_snapshot_ciphertext,
    base_snapshot_nonce,
    base_snapshot_hash,
    left_at,
    encrypted_name
)
SELECT
    id,
    public_id,
    kind,
    created_at,
    updated_at,
    own_role,
    base_snapshot_ciphertext,
    base_snapshot_nonce,
    base_snapshot_hash,
    left_at,
    encrypted_name
FROM conversations;

DROP TABLE conversations;
ALTER TABLE conversations_new RENAME TO conversations;

CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

-- Rebuild messages without legacy plaintext content_type and body columns.
DROP INDEX IF EXISTS idx_messages_owner_public_id;
DROP INDEX IF EXISTS idx_messages_peer_public_id;
DROP INDEX IF EXISTS idx_messages_conversation_id_desc;
DROP INDEX IF EXISTS idx_messages_conversation_public_id;

CREATE TABLE messages_new (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL,
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    sender_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outgoing', 'incoming')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed', 'received')),
    error_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    system_event_json TEXT NOT NULL DEFAULT '',
    cipher_suite TEXT NOT NULL DEFAULT '',
    sender_key_id TEXT NOT NULL DEFAULT '',
    transit_header BLOB,
    transit_nonce BLOB,
    transit_ciphertext BLOB,
    vault_nonce BLOB,
    vault_ciphertext BLOB,
    CHECK ((direction = 'outgoing' AND sender_peer_id IS NULL) OR direction = 'incoming')
);

INSERT INTO messages_new (
    id,
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    status,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json,
    cipher_suite,
    sender_key_id,
    transit_header,
    transit_nonce,
    transit_ciphertext,
    vault_nonce,
    vault_ciphertext
)
SELECT
    id,
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    status,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json,
    cipher_suite,
    sender_key_id,
    transit_header,
    transit_nonce,
    transit_ciphertext,
    vault_nonce,
    vault_ciphertext
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_new RENAME TO messages;

CREATE UNIQUE INDEX idx_messages_owner_public_id ON messages (public_id)
    WHERE direction = 'outgoing';
CREATE UNIQUE INDEX idx_messages_peer_public_id ON messages (sender_peer_id, public_id)
    WHERE sender_peer_id IS NOT NULL;
CREATE INDEX idx_messages_conversation_id_desc ON messages (conversation_id, id DESC);
CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id);

-- Rebuild group_invites without legacy plaintext group_name column.
DROP INDEX IF EXISTS idx_group_invites_group_id;
DROP INDEX IF EXISTS idx_group_invites_direction_status;
DROP INDEX IF EXISTS idx_group_invites_pending_unique;

CREATE TABLE group_invites_new (
    id INTEGER PRIMARY KEY,
    invite_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL,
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
    updated_at INTEGER NOT NULL,
    encrypted_name BLOB,
    encrypted_metadata_key BLOB
);

INSERT INTO group_invites_new (
    id,
    invite_id,
    group_id,
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    status,
    expires_at,
    created_at,
    updated_at,
    encrypted_name,
    encrypted_metadata_key
)
SELECT
    id,
    invite_id,
    group_id,
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    status,
    expires_at,
    created_at,
    updated_at,
    encrypted_name,
    encrypted_metadata_key
FROM group_invites;

DROP TABLE group_invites;
ALTER TABLE group_invites_new RENAME TO group_invites;

CREATE INDEX idx_group_invites_group_id ON group_invites (group_id);
CREATE INDEX idx_group_invites_direction_status ON group_invites (direction, status, created_at DESC);
CREATE UNIQUE INDEX idx_group_invites_pending_unique ON group_invites (group_id, invitee_key_id) WHERE status = 'pending';

-- Rebuild group_events without legacy plaintext group_name column.
DROP INDEX IF EXISTS idx_group_events_group_order;
DROP INDEX IF EXISTS idx_group_events_invite_id;

CREATE TABLE group_events_new (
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
    successor_key_id TEXT NOT NULL DEFAULT '',
    invite_id TEXT NOT NULL DEFAULT '',
    invite_proof_ciphertext BLOB,
    invite_proof_nonce BLOB,
    event_signature BLOB NOT NULL,
    timestamp_unix_ms INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    encrypted_name BLOB
);

INSERT INTO group_events_new (
    id,
    event_id,
    group_id,
    event_type,
    actor_key_id,
    target_key_id,
    target_base_url_ciphertext,
    target_base_url_nonce,
    target_display_name,
    successor_key_id,
    invite_id,
    invite_proof_ciphertext,
    invite_proof_nonce,
    event_signature,
    timestamp_unix_ms,
    received_at,
    encrypted_name
)
SELECT
    id,
    event_id,
    group_id,
    event_type,
    actor_key_id,
    target_key_id,
    target_base_url_ciphertext,
    target_base_url_nonce,
    target_display_name,
    successor_key_id,
    invite_id,
    invite_proof_ciphertext,
    invite_proof_nonce,
    event_signature,
    timestamp_unix_ms,
    received_at,
    encrypted_name
FROM group_events;

DROP TABLE group_events;
ALTER TABLE group_events_new RENAME TO group_events;

CREATE INDEX idx_group_events_group_order ON group_events (group_id, timestamp_unix_ms ASC, event_id ASC);
CREATE UNIQUE INDEX idx_group_events_invite_id ON group_events (group_id, invite_id)
    WHERE event_type = 'MEMBER_JOINED' AND invite_id != '';

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_conversations_updated_at;

CREATE TABLE conversations_old (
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
    left_at INTEGER,
    encrypted_name BLOB
);

INSERT INTO conversations_old (
    id,
    public_id,
    kind,
    created_at,
    updated_at,
    name,
    own_role,
    base_snapshot_ciphertext,
    base_snapshot_nonce,
    base_snapshot_hash,
    left_at,
    encrypted_name
)
SELECT
    id,
    public_id,
    kind,
    created_at,
    updated_at,
    '',
    own_role,
    base_snapshot_ciphertext,
    base_snapshot_nonce,
    base_snapshot_hash,
    left_at,
    encrypted_name
FROM conversations;

DROP TABLE conversations;
ALTER TABLE conversations_old RENAME TO conversations;

CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

DROP INDEX IF EXISTS idx_messages_owner_public_id;
DROP INDEX IF EXISTS idx_messages_peer_public_id;
DROP INDEX IF EXISTS idx_messages_conversation_id_desc;
DROP INDEX IF EXISTS idx_messages_conversation_public_id;

CREATE TABLE messages_old (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL,
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    sender_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outgoing', 'incoming')),
    content_type TEXT NOT NULL DEFAULT 'text/plain',
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed', 'received')),
    error_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    is_system INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
    system_event_json TEXT NOT NULL DEFAULT '',
    cipher_suite TEXT NOT NULL DEFAULT '',
    sender_key_id TEXT NOT NULL DEFAULT '',
    transit_header BLOB,
    transit_nonce BLOB,
    transit_ciphertext BLOB,
    vault_nonce BLOB,
    vault_ciphertext BLOB,
    CHECK ((direction = 'outgoing' AND sender_peer_id IS NULL) OR direction = 'incoming')
);

INSERT INTO messages_old (
    id,
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    content_type,
    body,
    status,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json,
    cipher_suite,
    sender_key_id,
    transit_header,
    transit_nonce,
    transit_ciphertext,
    vault_nonce,
    vault_ciphertext
)
SELECT
    id,
    public_id,
    conversation_id,
    sender_peer_id,
    direction,
    'text/plain',
    '',
    status,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json,
    cipher_suite,
    sender_key_id,
    transit_header,
    transit_nonce,
    transit_ciphertext,
    vault_nonce,
    vault_ciphertext
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_old RENAME TO messages;

CREATE UNIQUE INDEX idx_messages_owner_public_id ON messages (public_id)
    WHERE direction = 'outgoing';
CREATE UNIQUE INDEX idx_messages_peer_public_id ON messages (sender_peer_id, public_id)
    WHERE sender_peer_id IS NOT NULL;
CREATE INDEX idx_messages_conversation_id_desc ON messages (conversation_id, id DESC);
CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id);

DROP INDEX IF EXISTS idx_group_invites_group_id;
DROP INDEX IF EXISTS idx_group_invites_direction_status;
DROP INDEX IF EXISTS idx_group_invites_pending_unique;

CREATE TABLE group_invites_old (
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
    updated_at INTEGER NOT NULL,
    encrypted_name BLOB,
    encrypted_metadata_key BLOB
);

INSERT INTO group_invites_old (
    id,
    invite_id,
    group_id,
    group_name,
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    status,
    expires_at,
    created_at,
    updated_at,
    encrypted_name,
    encrypted_metadata_key
)
SELECT
    id,
    invite_id,
    group_id,
    '',
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    status,
    expires_at,
    created_at,
    updated_at,
    encrypted_name,
    encrypted_metadata_key
FROM group_invites;

DROP TABLE group_invites;
ALTER TABLE group_invites_old RENAME TO group_invites;

CREATE INDEX idx_group_invites_group_id ON group_invites (group_id);
CREATE INDEX idx_group_invites_direction_status ON group_invites (direction, status, created_at DESC);
CREATE UNIQUE INDEX idx_group_invites_pending_unique ON group_invites (group_id, invitee_key_id) WHERE status = 'pending';

DROP INDEX IF EXISTS idx_group_events_group_order;
DROP INDEX IF EXISTS idx_group_events_invite_id;

CREATE TABLE group_events_old (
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
    received_at INTEGER NOT NULL,
    encrypted_name BLOB
);

INSERT INTO group_events_old (
    id,
    event_id,
    group_id,
    event_type,
    actor_key_id,
    target_key_id,
    target_base_url_ciphertext,
    target_base_url_nonce,
    target_display_name,
    group_name,
    successor_key_id,
    invite_id,
    invite_proof_ciphertext,
    invite_proof_nonce,
    event_signature,
    timestamp_unix_ms,
    received_at,
    encrypted_name
)
SELECT
    id,
    event_id,
    group_id,
    event_type,
    actor_key_id,
    target_key_id,
    target_base_url_ciphertext,
    target_base_url_nonce,
    target_display_name,
    '',
    successor_key_id,
    invite_id,
    invite_proof_ciphertext,
    invite_proof_nonce,
    event_signature,
    timestamp_unix_ms,
    received_at,
    encrypted_name
FROM group_events;

DROP TABLE group_events;
ALTER TABLE group_events_old RENAME TO group_events;

CREATE INDEX idx_group_events_group_order ON group_events (group_id, timestamp_unix_ms ASC, event_id ASC);
CREATE UNIQUE INDEX idx_group_events_invite_id ON group_events (group_id, invite_id)
    WHERE event_type = 'MEMBER_JOINED' AND invite_id != '';

COMMIT;

PRAGMA foreign_keys = ON;
