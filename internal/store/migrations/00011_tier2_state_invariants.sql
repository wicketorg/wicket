-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

-- 1. peers: forbid impossible (is_contact = 1 AND is_blocked = 1) state.
CREATE TABLE peers_new (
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
    is_blocked INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0, 1)),
    encrypted_nickname BLOB,
    CHECK (NOT (is_contact = 1 AND is_blocked = 1))
);

INSERT INTO peers_new (
    id,
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    created_at,
    updated_at,
    is_contact,
    consecutive_failures,
    display_name_self_asserted,
    is_blocked,
    encrypted_nickname
)
SELECT
    id,
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    created_at,
    updated_at,
    CASE WHEN is_blocked = 1 THEN 0 ELSE is_contact END,
    consecutive_failures,
    display_name_self_asserted,
    is_blocked,
    encrypted_nickname
FROM peers;

DROP TABLE peers;
ALTER TABLE peers_new RENAME TO peers;

-- 2. server_keys: couple is_active with retired_at and enforce at most one active key per suite_id.
DROP INDEX IF EXISTS idx_server_keys_suite_active;
DROP INDEX IF EXISTS idx_server_keys_one_active_per_suite;

CREATE TABLE server_keys_new (
    id INTEGER PRIMARY KEY,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    private_key_ciphertext BLOB NOT NULL,
    private_key_nonce BLOB NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at INTEGER NOT NULL,
    retired_at INTEGER,
    CHECK ((is_active = 1 AND retired_at IS NULL) OR (is_active = 0 AND retired_at IS NOT NULL))
);

INSERT INTO server_keys_new (
    id,
    suite_id,
    key_id,
    public_key,
    private_key_ciphertext,
    private_key_nonce,
    is_active,
    created_at,
    retired_at
)
SELECT
    sk.id,
    sk.suite_id,
    sk.key_id,
    sk.public_key,
    sk.private_key_ciphertext,
    sk.private_key_nonce,
    CASE
        WHEN sk.is_active = 1 AND sk.id = (
            SELECT MAX(sk2.id)
            FROM server_keys sk2
            WHERE sk2.suite_id = sk.suite_id AND sk2.is_active = 1
        )
        THEN 1
        ELSE 0
    END,
    sk.created_at,
    CASE
        WHEN sk.is_active = 1 AND sk.id = (
            SELECT MAX(sk2.id)
            FROM server_keys sk2
            WHERE sk2.suite_id = sk.suite_id AND sk2.is_active = 1
        )
        THEN NULL
        ELSE COALESCE(sk.retired_at, sk.created_at)
    END
FROM server_keys sk;

DROP TABLE server_keys;
ALTER TABLE server_keys_new RENAME TO server_keys;

CREATE INDEX idx_server_keys_suite_active ON server_keys (suite_id, is_active);
CREATE UNIQUE INDEX idx_server_keys_one_active_per_suite ON server_keys (suite_id) WHERE is_active = 1;

-- 3. peer_keys: enforce at most one active (valid_until IS NULL) key per (peer_id, suite_id).
DROP VIEW IF EXISTS active_peer_keys;
DROP INDEX IF EXISTS idx_peer_keys_peer_id;
DROP INDEX IF EXISTS idx_peer_keys_one_active_per_peer_suite;

CREATE TABLE peer_keys_new (
    id INTEGER PRIMARY KEY,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    valid_until INTEGER
);

INSERT INTO peer_keys_new (
    id,
    peer_id,
    suite_id,
    key_id,
    public_key,
    created_at,
    valid_until
)
SELECT
    pk.id,
    pk.peer_id,
    pk.suite_id,
    pk.key_id,
    pk.public_key,
    pk.created_at,
    CASE
        WHEN pk.valid_until IS NULL AND pk.id = (
            SELECT MAX(pk2.id)
            FROM peer_keys pk2
            WHERE pk2.peer_id = pk.peer_id
              AND pk2.suite_id = pk.suite_id
              AND pk2.valid_until IS NULL
        )
        THEN NULL
        ELSE COALESCE(pk.valid_until, pk.created_at)
    END
FROM peer_keys pk;

DROP TABLE peer_keys;
ALTER TABLE peer_keys_new RENAME TO peer_keys;

CREATE INDEX idx_peer_keys_peer_id ON peer_keys (peer_id);
CREATE UNIQUE INDEX idx_peer_keys_one_active_per_peer_suite ON peer_keys (peer_id, suite_id) WHERE valid_until IS NULL;

CREATE VIEW active_peer_keys AS
SELECT peer_id, suite_id, key_id, public_key, created_at
FROM (
    SELECT
        peer_id,
        suite_id,
        key_id,
        public_key,
        created_at,
        ROW_NUMBER() OVER (PARTITION BY peer_id ORDER BY id DESC) AS rn
    FROM peer_keys
    WHERE valid_until IS NULL
)
WHERE rn = 1;

-- 4. invites: forbid simultaneous consumed_at and revoked_at, and enforce timestamp ordering.
DROP INDEX IF EXISTS idx_invites_pending;

CREATE TABLE invites_new (
    id INTEGER PRIMARY KEY,
    public_id TEXT NOT NULL UNIQUE,
    token_hash BLOB NOT NULL UNIQUE,
    label_ciphertext BLOB NOT NULL,
    label_nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    consumed_by_peer_id INTEGER REFERENCES peers (id) ON DELETE SET NULL,
    revoked_at INTEGER,
    CHECK (NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)),
    CHECK (consumed_by_peer_id IS NULL OR consumed_at IS NOT NULL),
    CHECK (expires_at >= created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

INSERT INTO invites_new (
    id,
    public_id,
    token_hash,
    label_ciphertext,
    label_nonce,
    created_at,
    expires_at,
    consumed_at,
    consumed_by_peer_id,
    revoked_at
)
SELECT
    id,
    public_id,
    token_hash,
    label_ciphertext,
    label_nonce,
    created_at,
    CASE WHEN expires_at < created_at THEN created_at ELSE expires_at END,
    CASE
        WHEN consumed_at IS NOT NULL AND consumed_at < created_at THEN created_at
        ELSE consumed_at
    END,
    CASE WHEN consumed_at IS NULL THEN NULL ELSE consumed_by_peer_id END,
    CASE
        WHEN consumed_at IS NOT NULL THEN NULL
        WHEN revoked_at IS NOT NULL AND revoked_at < created_at THEN created_at
        ELSE revoked_at
    END
FROM invites;

DROP TABLE invites;
ALTER TABLE invites_new RENAME TO invites;

CREATE INDEX idx_invites_pending ON invites (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

-- 5. group_invites: forbid impossible (direction, status) pairs and allow explicit outgoing 'failed' status.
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
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'expired', 'revoked', 'failed')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    encrypted_name BLOB,
    encrypted_metadata_key BLOB,
    CHECK (
        (direction = 'outgoing' AND status IN ('pending', 'accepted', 'expired', 'revoked', 'failed'))
        OR (direction = 'incoming' AND status IN ('pending', 'accepted', 'declined', 'expired', 'revoked'))
    )
);

INSERT INTO group_invites_new (
    id,
    invite_id,
    group_id,
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name_ciphertext,
    inviter_display_name_nonce,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name_ciphertext,
    invitee_display_name_nonce,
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
    inviter_display_name_ciphertext,
    inviter_display_name_nonce,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name_ciphertext,
    invitee_display_name_nonce,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    CASE
        WHEN direction = 'outgoing' AND status = 'declined' THEN 'revoked'
        ELSE status
    END,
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

-- 6. dm_requests: forbid impossible (direction, status) pairs, add explicit outgoing 'failed' status,
-- and enforce at most one pending request per (peer_id, direction).
DROP INDEX IF EXISTS idx_dm_requests_peer_direction_status;
DROP INDEX IF EXISTS idx_dm_requests_status_created_at;
DROP INDEX IF EXISTS idx_dm_requests_pending_unique;

CREATE TABLE dm_requests_new (
    id INTEGER PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    shared_group_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'cancelled', 'expired', 'failed')),
    expires_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK (
        (direction = 'outgoing' AND status IN ('pending', 'accepted', 'declined', 'cancelled', 'expired', 'failed'))
        OR (direction = 'incoming' AND status IN ('pending', 'accepted', 'declined', 'expired'))
    )
);

INSERT INTO dm_requests_new (
    id,
    request_id,
    peer_id,
    shared_group_id,
    direction,
    status,
    expires_at,
    created_at,
    updated_at
)
SELECT
    dr.id,
    dr.request_id,
    dr.peer_id,
    dr.shared_group_id,
    dr.direction,
    CASE
        WHEN dr.direction = 'incoming' AND dr.status = 'cancelled' THEN 'expired'
        WHEN dr.status = 'pending' AND dr.id != (
            SELECT MAX(dr2.id)
            FROM dm_requests dr2
            WHERE dr2.peer_id = dr.peer_id
              AND dr2.direction = dr.direction
              AND dr2.status = 'pending'
        )
        THEN 'expired'
        ELSE dr.status
    END,
    dr.expires_at,
    dr.created_at,
    dr.updated_at
FROM dm_requests dr;

DROP TABLE dm_requests;
ALTER TABLE dm_requests_new RENAME TO dm_requests;

CREATE INDEX idx_dm_requests_peer_direction_status ON dm_requests (peer_id, direction, status);
CREATE INDEX idx_dm_requests_status_created_at ON dm_requests (status, created_at DESC);
CREATE UNIQUE INDEX idx_dm_requests_pending_unique ON dm_requests (peer_id, direction) WHERE status = 'pending';

-- 7. auth_tokens: enforce timestamp monotonicity invariants.
DROP INDEX IF EXISTS idx_auth_tokens_kind_used;

CREATE TABLE auth_tokens_new (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('setup', 'recovery')),
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    used_at INTEGER,
    CHECK (expires_at IS NULL OR expires_at >= created_at),
    CHECK (used_at IS NULL OR used_at >= created_at)
);

INSERT INTO auth_tokens_new (
    id,
    kind,
    token_hash,
    created_at,
    expires_at,
    used_at
)
SELECT
    id,
    kind,
    token_hash,
    created_at,
    CASE
        WHEN expires_at IS NOT NULL AND expires_at < created_at THEN created_at
        ELSE expires_at
    END,
    CASE
        WHEN used_at IS NOT NULL AND used_at < created_at THEN created_at
        ELSE used_at
    END
FROM auth_tokens;

DROP TABLE auth_tokens;
ALTER TABLE auth_tokens_new RENAME TO auth_tokens;

CREATE INDEX idx_auth_tokens_kind_used ON auth_tokens (kind, used_at);

-- 8. sessions: enforce timestamp monotonicity invariants and index last_seen_at for idle pruning.
DROP INDEX IF EXISTS idx_sessions_expires_at;
DROP INDEX IF EXISTS idx_sessions_last_seen_at;

CREATE TABLE sessions_new (
    id INTEGER PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    CHECK (expires_at >= created_at),
    CHECK (last_seen_at >= created_at)
);

INSERT INTO sessions_new (
    id,
    token_hash,
    created_at,
    expires_at,
    last_seen_at
)
SELECT
    id,
    token_hash,
    created_at,
    CASE WHEN expires_at < created_at THEN created_at ELSE expires_at END,
    CASE WHEN last_seen_at < created_at THEN created_at ELSE last_seen_at END
FROM sessions;

DROP TABLE sessions;
ALTER TABLE sessions_new RENAME TO sessions;

CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);
CREATE INDEX idx_sessions_last_seen_at ON sessions (last_seen_at);

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_sessions_expires_at;
DROP INDEX IF EXISTS idx_sessions_last_seen_at;

CREATE TABLE sessions_old (
    id INTEGER PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);

INSERT INTO sessions_old (id, token_hash, created_at, expires_at, last_seen_at)
SELECT id, token_hash, created_at, expires_at, last_seen_at
FROM sessions;

DROP TABLE sessions;
ALTER TABLE sessions_old RENAME TO sessions;

CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

DROP INDEX IF EXISTS idx_auth_tokens_kind_used;

CREATE TABLE auth_tokens_old (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('setup', 'recovery')),
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    used_at INTEGER
);

INSERT INTO auth_tokens_old (id, kind, token_hash, created_at, expires_at, used_at)
SELECT id, kind, token_hash, created_at, expires_at, used_at
FROM auth_tokens;

DROP TABLE auth_tokens;
ALTER TABLE auth_tokens_old RENAME TO auth_tokens;

CREATE INDEX idx_auth_tokens_kind_used ON auth_tokens (kind, used_at);

DROP INDEX IF EXISTS idx_dm_requests_peer_direction_status;
DROP INDEX IF EXISTS idx_dm_requests_status_created_at;
DROP INDEX IF EXISTS idx_dm_requests_pending_unique;

CREATE TABLE dm_requests_old (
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

INSERT INTO dm_requests_old (
    id,
    request_id,
    peer_id,
    shared_group_id,
    direction,
    status,
    expires_at,
    created_at,
    updated_at
)
SELECT
    id,
    request_id,
    peer_id,
    shared_group_id,
    direction,
    CASE WHEN status = 'failed' THEN 'declined' ELSE status END,
    expires_at,
    created_at,
    updated_at
FROM dm_requests;

DROP TABLE dm_requests;
ALTER TABLE dm_requests_old RENAME TO dm_requests;

CREATE INDEX idx_dm_requests_peer_direction_status ON dm_requests (peer_id, direction, status);
CREATE INDEX idx_dm_requests_status_created_at ON dm_requests (status, created_at DESC);

DROP INDEX IF EXISTS idx_group_invites_group_id;
DROP INDEX IF EXISTS idx_group_invites_direction_status;
DROP INDEX IF EXISTS idx_group_invites_pending_unique;

CREATE TABLE group_invites_old (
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

INSERT INTO group_invites_old (
    id,
    invite_id,
    group_id,
    direction,
    inviter_base_url_ciphertext,
    inviter_base_url_nonce,
    inviter_display_name_ciphertext,
    inviter_display_name_nonce,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name_ciphertext,
    invitee_display_name_nonce,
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
    inviter_display_name_ciphertext,
    inviter_display_name_nonce,
    inviter_key_id,
    invitee_base_url_ciphertext,
    invitee_base_url_nonce,
    invitee_display_name_ciphertext,
    invitee_display_name_nonce,
    invitee_key_id,
    proof_ciphertext,
    proof_nonce,
    snapshot_ciphertext,
    snapshot_nonce,
    CASE WHEN status = 'failed' THEN 'expired' ELSE status END,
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

DROP INDEX IF EXISTS idx_invites_pending;

CREATE TABLE invites_old (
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

INSERT INTO invites_old (
    id,
    public_id,
    token_hash,
    label_ciphertext,
    label_nonce,
    created_at,
    expires_at,
    consumed_at,
    consumed_by_peer_id,
    revoked_at
)
SELECT
    id,
    public_id,
    token_hash,
    label_ciphertext,
    label_nonce,
    created_at,
    expires_at,
    consumed_at,
    consumed_by_peer_id,
    revoked_at
FROM invites;

DROP TABLE invites;
ALTER TABLE invites_old RENAME TO invites;

CREATE INDEX idx_invites_pending ON invites (expires_at)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;

DROP VIEW IF EXISTS active_peer_keys;
DROP INDEX IF EXISTS idx_peer_keys_peer_id;
DROP INDEX IF EXISTS idx_peer_keys_one_active_per_peer_suite;

CREATE TABLE peer_keys_old (
    id INTEGER PRIMARY KEY,
    peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    valid_until INTEGER
);

INSERT INTO peer_keys_old (id, peer_id, suite_id, key_id, public_key, created_at, valid_until)
SELECT id, peer_id, suite_id, key_id, public_key, created_at, valid_until
FROM peer_keys;

DROP TABLE peer_keys;
ALTER TABLE peer_keys_old RENAME TO peer_keys;

CREATE INDEX idx_peer_keys_peer_id ON peer_keys (peer_id);

DROP INDEX IF EXISTS idx_server_keys_suite_active;
DROP INDEX IF EXISTS idx_server_keys_one_active_per_suite;

CREATE TABLE server_keys_old (
    id INTEGER PRIMARY KEY,
    suite_id TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    private_key_ciphertext BLOB NOT NULL,
    private_key_nonce BLOB NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at INTEGER NOT NULL,
    retired_at INTEGER
);

INSERT INTO server_keys_old (
    id,
    suite_id,
    key_id,
    public_key,
    private_key_ciphertext,
    private_key_nonce,
    is_active,
    created_at,
    retired_at
)
SELECT
    id,
    suite_id,
    key_id,
    public_key,
    private_key_ciphertext,
    private_key_nonce,
    is_active,
    created_at,
    retired_at
FROM server_keys;

DROP TABLE server_keys;
ALTER TABLE server_keys_old RENAME TO server_keys;

CREATE INDEX idx_server_keys_suite_active ON server_keys (suite_id, is_active);

CREATE TABLE peers_old (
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
    is_blocked INTEGER NOT NULL DEFAULT 0 CHECK (is_blocked IN (0, 1)),
    encrypted_nickname BLOB
);

INSERT INTO peers_old (
    id,
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    created_at,
    updated_at,
    is_contact,
    consecutive_failures,
    display_name_self_asserted,
    is_blocked,
    encrypted_nickname
)
SELECT
    id,
    public_id,
    base_url_ciphertext,
    base_url_nonce,
    base_url_blind_index,
    display_name_ciphertext,
    display_name_nonce,
    supported_suites,
    created_at,
    updated_at,
    is_contact,
    consecutive_failures,
    display_name_self_asserted,
    is_blocked,
    encrypted_nickname
FROM peers;

DROP TABLE peers;
ALTER TABLE peers_old RENAME TO peers;

COMMIT;

PRAGMA foreign_keys = ON;
