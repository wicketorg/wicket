-- +goose Up

CREATE TABLE server_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    display_name TEXT NOT NULL DEFAULT '',
    initialized_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE server_keys (
    id INTEGER PRIMARY KEY,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    private_key BLOB NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_server_keys_suite_active ON server_keys (suite_id, is_active);

CREATE TABLE passkeys (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    credential_id BLOB NOT NULL UNIQUE,
    credential_json BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);

CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);

CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

CREATE TABLE auth_tokens (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('setup', 'recovery')),
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    used_at INTEGER
);

CREATE INDEX idx_auth_tokens_kind_used ON auth_tokens (kind, used_at);

CREATE TABLE peers (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    base_url TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    supported_suites TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE peer_keys (
    id INTEGER PRIMARY KEY,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_peer_keys_peer_id ON peer_keys (peer_id);

CREATE TABLE invites (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    token_hash BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_by_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    revoked_at INTEGER
);

CREATE INDEX idx_invites_pending ON invites (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE conversations (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'dm' CHECK (kind IN ('dm', 'group')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

CREATE TABLE conversation_members (
    id INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    UNIQUE (conversation_id, peer_id)
);

CREATE INDEX idx_conversation_members_peer_id ON conversation_members (peer_id);

CREATE TABLE messages (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL,
    conversation_id INTEGER NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    sender_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outgoing', 'incoming')),
    content_type TEXT NOT NULL DEFAULT 'text/plain',
    body TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed', 'received')),
    error_message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((direction = 'outgoing' AND sender_peer_id IS NULL) OR direction = 'incoming')
);

-- Separate partial unique indexes avoid SQLite's NULL != NULL semantics on
-- owner-sent messages (direction = 'outgoing') while allowing distinct peers
-- to use independent public_ids without colliding (including after peer delete).
CREATE UNIQUE INDEX idx_messages_owner_public_id ON messages (public_id)
    WHERE direction = 'outgoing';

CREATE UNIQUE INDEX idx_messages_peer_public_id ON messages (sender_peer_id, public_id)
    WHERE sender_peer_id IS NOT NULL;

CREATE INDEX idx_messages_conversation_id_desc ON messages (conversation_id, id DESC);

CREATE TABLE outbox (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (message_id, peer_id)
);

CREATE INDEX idx_outbox_next_attempt_at ON outbox (next_attempt_at);
CREATE INDEX idx_outbox_peer_id ON outbox (peer_id);

CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_events_created_at ON events (created_at);

-- +goose Down

DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS outbox;
DROP TABLE IF EXISTS messages;
DROP TABLE IF EXISTS conversation_members;
DROP TABLE IF EXISTS conversations;
DROP TABLE IF EXISTS invites;
DROP TABLE IF EXISTS peer_keys;
DROP TABLE IF EXISTS peers;
DROP TABLE IF EXISTS auth_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS passkeys;
DROP TABLE IF EXISTS server_keys;
DROP TABLE IF EXISTS server_identity;
