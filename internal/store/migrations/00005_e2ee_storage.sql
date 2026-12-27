-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

CREATE TABLE owner_key_vault (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity_binding_proto BLOB NOT NULL,
    prf_wrapped_master_key BLOB,
    prf_salt BLOB,
    prf_credential_id BLOB,
    updated_at INTEGER NOT NULL
);

CREATE TABLE owner_prekeys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_type TEXT NOT NULL CHECK (key_type IN ('signed', 'onetime')),
    prekey_id INTEGER NOT NULL DEFAULT 0,
    public_bundle BLOB NOT NULL,
    consumed_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_owner_prekeys_type_consumed ON owner_prekeys (key_type, consumed_at, id);
CREATE UNIQUE INDEX idx_owner_prekeys_onetime_unique ON owner_prekeys (prekey_id) WHERE key_type = 'onetime';

CREATE TABLE ratchet_states (
    session_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    nonce BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    conversation_id INTEGER REFERENCES conversations (id) ON DELETE CASCADE,
    peer_id INTEGER REFERENCES peers (id) ON DELETE CASCADE
);

CREATE INDEX idx_ratchet_states_conversation_id ON ratchet_states (conversation_id) WHERE conversation_id IS NOT NULL;
CREATE INDEX idx_ratchet_states_peer_id ON ratchet_states (peer_id) WHERE peer_id IS NOT NULL;

CREATE TABLE pending_sender_key_distributions (
    distribution_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    sender_peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    sender_key_id TEXT NOT NULL DEFAULT '',
    payload_proto BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    acked_at INTEGER
);

CREATE INDEX idx_pending_sk_dist_acked ON pending_sender_key_distributions (acked_at, created_at, distribution_id);

ALTER TABLE peers ADD COLUMN encrypted_nickname BLOB;

ALTER TABLE messages ADD COLUMN cipher_suite TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN sender_key_id TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN transit_header BLOB;
ALTER TABLE messages ADD COLUMN transit_nonce BLOB;
ALTER TABLE messages ADD COLUMN transit_ciphertext BLOB;
ALTER TABLE messages ADD COLUMN vault_nonce BLOB;
ALTER TABLE messages ADD COLUMN vault_ciphertext BLOB;

ALTER TABLE conversations ADD COLUMN encrypted_name BLOB;

ALTER TABLE group_events ADD COLUMN encrypted_name BLOB;

ALTER TABLE group_invites ADD COLUMN encrypted_name BLOB;
ALTER TABLE group_invites ADD COLUMN encrypted_metadata_key BLOB;

DROP INDEX IF EXISTS idx_control_outbox_next_attempt_at;
DROP INDEX IF EXISTS idx_control_outbox_peer_id;

CREATE TABLE control_outbox_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rpc_type TEXT NOT NULL CHECK (rpc_type IN (
        'deliver_group_invite',
        'deliver_group_event',
        'request_direct_message',
        'respond_direct_message',
        'rotate_key',
        'deliver_sender_key_distribution'
    )),
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    dedupe_key TEXT NOT NULL,
    group_id TEXT,
    event_type TEXT,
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

INSERT INTO control_outbox_new (
    id,
    rpc_type,
    peer_id,
    dedupe_key,
    payload_ciphertext,
    payload_nonce,
    attempts,
    next_attempt_at,
    max_retry_until,
    last_error,
    created_at,
    updated_at
)
SELECT
    id,
    rpc_type,
    peer_id,
    dedupe_key,
    payload_ciphertext,
    payload_nonce,
    attempts,
    next_attempt_at,
    max_retry_until,
    last_error,
    created_at,
    updated_at
FROM control_outbox;

DROP TABLE control_outbox;
ALTER TABLE control_outbox_new RENAME TO control_outbox;

CREATE INDEX idx_control_outbox_next_attempt_at ON control_outbox (next_attempt_at);
CREATE INDEX idx_control_outbox_peer_id ON control_outbox (peer_id);
CREATE INDEX idx_control_outbox_group_id ON control_outbox (group_id) WHERE group_id IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_control_outbox_group_id;
DROP INDEX IF EXISTS idx_control_outbox_next_attempt_at;
DROP INDEX IF EXISTS idx_control_outbox_peer_id;

CREATE TABLE control_outbox_old (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rpc_type TEXT NOT NULL CHECK (rpc_type IN (
        'deliver_group_invite',
        'deliver_group_event',
        'request_direct_message',
        'respond_direct_message',
        'rotate_key'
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

INSERT INTO control_outbox_old (
    id,
    rpc_type,
    peer_id,
    dedupe_key,
    payload_ciphertext,
    payload_nonce,
    attempts,
    next_attempt_at,
    max_retry_until,
    last_error,
    created_at,
    updated_at
)
SELECT
    id,
    rpc_type,
    peer_id,
    dedupe_key,
    payload_ciphertext,
    payload_nonce,
    attempts,
    next_attempt_at,
    max_retry_until,
    last_error,
    created_at,
    updated_at
FROM control_outbox
WHERE rpc_type != 'deliver_sender_key_distribution';

DROP TABLE control_outbox;
ALTER TABLE control_outbox_old RENAME TO control_outbox;

CREATE INDEX idx_control_outbox_next_attempt_at ON control_outbox (next_attempt_at);
CREATE INDEX idx_control_outbox_peer_id ON control_outbox (peer_id);

ALTER TABLE group_invites DROP COLUMN encrypted_metadata_key;
ALTER TABLE group_invites DROP COLUMN encrypted_name;
ALTER TABLE group_events DROP COLUMN encrypted_name;
ALTER TABLE conversations DROP COLUMN encrypted_name;
ALTER TABLE messages DROP COLUMN vault_ciphertext;
ALTER TABLE messages DROP COLUMN vault_nonce;
ALTER TABLE messages DROP COLUMN transit_ciphertext;
ALTER TABLE messages DROP COLUMN transit_nonce;
ALTER TABLE messages DROP COLUMN transit_header;
ALTER TABLE messages DROP COLUMN sender_key_id;
ALTER TABLE messages DROP COLUMN cipher_suite;
ALTER TABLE peers DROP COLUMN encrypted_nickname;

DROP INDEX IF EXISTS idx_pending_sk_dist_acked;
DROP TABLE IF EXISTS pending_sender_key_distributions;
DROP TABLE IF EXISTS ratchet_states;
DROP INDEX IF EXISTS idx_owner_prekeys_onetime_unique;
DROP INDEX IF EXISTS idx_owner_prekeys_type_consumed;
DROP TABLE IF EXISTS owner_prekeys;
DROP TABLE IF EXISTS owner_key_vault;

COMMIT;

PRAGMA foreign_keys = ON;
