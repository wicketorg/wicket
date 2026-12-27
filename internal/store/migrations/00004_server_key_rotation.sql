-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

ALTER TABLE server_keys ADD COLUMN retired_at INTEGER;

CREATE TABLE server_key_rotations (
    id INTEGER PRIMARY KEY,
    old_key_id TEXT NOT NULL UNIQUE,
    new_key_id TEXT NOT NULL UNIQUE,
    statement_proto BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

ALTER TABLE peer_keys ADD COLUMN valid_until INTEGER;

DROP INDEX IF EXISTS idx_control_outbox_next_attempt_at;
DROP INDEX IF EXISTS idx_control_outbox_peer_id;

CREATE TABLE control_outbox_new (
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

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_control_outbox_next_attempt_at;
DROP INDEX IF EXISTS idx_control_outbox_peer_id;

CREATE TABLE control_outbox_old (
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
WHERE rpc_type != 'rotate_key';

DROP TABLE control_outbox;
ALTER TABLE control_outbox_old RENAME TO control_outbox;

CREATE INDEX idx_control_outbox_next_attempt_at ON control_outbox (next_attempt_at);
CREATE INDEX idx_control_outbox_peer_id ON control_outbox (peer_id);

ALTER TABLE peer_keys DROP COLUMN valid_until;
DROP TABLE IF EXISTS server_key_rotations;
ALTER TABLE server_keys DROP COLUMN retired_at;

COMMIT;

PRAGMA foreign_keys = ON;
