-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

-- 1. owner_key_vault: enforce all-or-nothing PRF columns.
CREATE TABLE owner_key_vault_new (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity_binding_proto BLOB NOT NULL,
    prf_wrapped_master_key BLOB,
    prf_salt BLOB,
    prf_credential_id BLOB,
    updated_at INTEGER NOT NULL,
    CHECK (
        (prf_wrapped_master_key IS NULL AND prf_salt IS NULL AND prf_credential_id IS NULL)
        OR (
            prf_wrapped_master_key IS NOT NULL AND length(prf_wrapped_master_key) > 0
            AND prf_salt IS NOT NULL AND length(prf_salt) > 0
            AND prf_credential_id IS NOT NULL AND length(prf_credential_id) > 0
        )
    )
);

INSERT INTO owner_key_vault_new (
    id,
    identity_binding_proto,
    prf_wrapped_master_key,
    prf_salt,
    prf_credential_id,
    updated_at
)
SELECT
    id,
    identity_binding_proto,
    CASE
        WHEN prf_wrapped_master_key IS NOT NULL AND length(prf_wrapped_master_key) > 0
         AND prf_salt IS NOT NULL AND length(prf_salt) > 0
         AND prf_credential_id IS NOT NULL AND length(prf_credential_id) > 0
        THEN prf_wrapped_master_key
        ELSE NULL
    END,
    CASE
        WHEN prf_wrapped_master_key IS NOT NULL AND length(prf_wrapped_master_key) > 0
         AND prf_salt IS NOT NULL AND length(prf_salt) > 0
         AND prf_credential_id IS NOT NULL AND length(prf_credential_id) > 0
        THEN prf_salt
        ELSE NULL
    END,
    CASE
        WHEN prf_wrapped_master_key IS NOT NULL AND length(prf_wrapped_master_key) > 0
         AND prf_salt IS NOT NULL AND length(prf_salt) > 0
         AND prf_credential_id IS NOT NULL AND length(prf_credential_id) > 0
        THEN prf_credential_id
        ELSE NULL
    END,
    updated_at
FROM owner_key_vault;

DROP TABLE owner_key_vault;
ALTER TABLE owner_key_vault_new RENAME TO owner_key_vault;

-- 2. owner_prekeys: tie key_type to prekey_id, consumed_at, and opk_sig invariants.
DROP INDEX IF EXISTS idx_owner_prekeys_type_consumed;
DROP INDEX IF EXISTS idx_owner_prekeys_onetime_unique;

CREATE TABLE owner_prekeys_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_type TEXT NOT NULL CHECK (key_type IN ('signed', 'onetime')),
    prekey_id INTEGER NOT NULL DEFAULT 0,
    public_bundle BLOB NOT NULL,
    consumed_at INTEGER,
    created_at INTEGER NOT NULL,
    opk_sig BLOB NOT NULL DEFAULT x'',
    CHECK (
        (key_type = 'signed' AND prekey_id = 0 AND consumed_at IS NULL AND length(opk_sig) = 0)
        OR (key_type = 'onetime' AND prekey_id > 0 AND length(opk_sig) = 64)
    )
);

INSERT INTO owner_prekeys_new (
    id,
    key_type,
    prekey_id,
    public_bundle,
    consumed_at,
    created_at,
    opk_sig
)
SELECT
    id,
    key_type,
    CASE WHEN key_type = 'signed' THEN 0 ELSE prekey_id END,
    public_bundle,
    CASE WHEN key_type = 'signed' THEN NULL ELSE consumed_at END,
    created_at,
    CASE WHEN key_type = 'signed' THEN x'' ELSE opk_sig END
FROM owner_prekeys
WHERE key_type = 'signed'
   OR (key_type = 'onetime' AND prekey_id > 0 AND length(opk_sig) = 64);

DROP TABLE owner_prekeys;
ALTER TABLE owner_prekeys_new RENAME TO owner_prekeys;

CREATE INDEX idx_owner_prekeys_type_consumed ON owner_prekeys (key_type, consumed_at, id);
CREATE UNIQUE INDEX idx_owner_prekeys_onetime_unique ON owner_prekeys (prekey_id) WHERE key_type = 'onetime';

-- 3. conversations: couple kind, own_role, left_at, and group-only columns.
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
    encrypted_name BLOB,
    CHECK (
        (
            kind = 'dm'
            AND own_role = ''
            AND left_at IS NULL
            AND base_snapshot_ciphertext IS NULL
            AND base_snapshot_nonce IS NULL
            AND base_snapshot_hash = ''
            AND encrypted_name IS NULL
        )
        OR (
            kind = 'group'
            AND (
                (left_at IS NULL AND own_role IN ('owner', 'admin', 'member'))
                OR (left_at IS NOT NULL AND own_role = '')
            )
            AND (
                (base_snapshot_ciphertext IS NULL AND base_snapshot_nonce IS NULL)
                OR (base_snapshot_ciphertext IS NOT NULL AND base_snapshot_nonce IS NOT NULL)
            )
        )
    )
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
    CASE
        WHEN kind = 'dm' THEN ''
        WHEN left_at IS NOT NULL THEN ''
        WHEN own_role IN ('owner', 'admin', 'member') THEN own_role
        ELSE 'member'
    END,
    CASE
        WHEN kind = 'group' AND base_snapshot_ciphertext IS NOT NULL AND base_snapshot_nonce IS NOT NULL
        THEN base_snapshot_ciphertext
        ELSE NULL
    END,
    CASE
        WHEN kind = 'group' AND base_snapshot_ciphertext IS NOT NULL AND base_snapshot_nonce IS NOT NULL
        THEN base_snapshot_nonce
        ELSE NULL
    END,
    CASE WHEN kind = 'group' THEN base_snapshot_hash ELSE '' END,
    CASE WHEN kind = 'group' THEN left_at ELSE NULL END,
    CASE WHEN kind = 'group' THEN encrypted_name ELSE NULL END
FROM conversations;

DROP TABLE conversations;
ALTER TABLE conversations_new RENAME TO conversations;

CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

-- 4. messages: enforce valid (direction, status, is_system) tuples and all-or-nothing E2EE column groups.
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
    signed_envelope_ciphertext BLOB,
    signed_envelope_nonce BLOB,
    CHECK (
        (direction = 'outgoing' AND is_system = 0 AND sender_peer_id IS NULL AND status IN ('pending', 'sent', 'failed'))
        OR (direction = 'incoming' AND is_system = 0 AND status = 'received')
        OR (direction = 'incoming' AND is_system = 1 AND sender_peer_id IS NULL AND status = 'received')
    ),
    CHECK (
        (transit_header IS NULL AND transit_nonce IS NULL AND transit_ciphertext IS NULL)
        OR (transit_header IS NOT NULL AND transit_nonce IS NOT NULL AND transit_ciphertext IS NOT NULL)
    ),
    CHECK (
        (vault_nonce IS NULL AND vault_ciphertext IS NULL)
        OR (vault_nonce IS NOT NULL AND vault_ciphertext IS NOT NULL)
    ),
    CHECK (
        (signed_envelope_ciphertext IS NULL AND signed_envelope_nonce IS NULL)
        OR (signed_envelope_ciphertext IS NOT NULL AND signed_envelope_nonce IS NOT NULL)
    ),
    CHECK (
        is_system = 0 OR (
            transit_header IS NULL
            AND vault_nonce IS NULL
            AND signed_envelope_ciphertext IS NULL
        )
    )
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
    vault_ciphertext,
    signed_envelope_ciphertext,
    signed_envelope_nonce
)
SELECT
    id,
    public_id,
    conversation_id,
    CASE WHEN is_system = 1 OR direction = 'outgoing' THEN NULL ELSE sender_peer_id END,
    CASE WHEN is_system = 1 THEN 'incoming' ELSE direction END,
    CASE
        WHEN is_system = 1 THEN 'received'
        WHEN direction = 'incoming' THEN 'received'
        WHEN status IN ('pending', 'sent', 'failed') THEN status
        ELSE 'failed'
    END,
    error_message,
    created_at,
    updated_at,
    is_system,
    system_event_json,
    cipher_suite,
    sender_key_id,
    CASE
        WHEN is_system = 0 AND transit_header IS NOT NULL AND transit_nonce IS NOT NULL AND transit_ciphertext IS NOT NULL
        THEN transit_header
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND transit_header IS NOT NULL AND transit_nonce IS NOT NULL AND transit_ciphertext IS NOT NULL
        THEN transit_nonce
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND transit_header IS NOT NULL AND transit_nonce IS NOT NULL AND transit_ciphertext IS NOT NULL
        THEN transit_ciphertext
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND vault_nonce IS NOT NULL AND vault_ciphertext IS NOT NULL
        THEN vault_nonce
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND vault_nonce IS NOT NULL AND vault_ciphertext IS NOT NULL
        THEN vault_ciphertext
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND signed_envelope_ciphertext IS NOT NULL AND signed_envelope_nonce IS NOT NULL
        THEN signed_envelope_ciphertext
        ELSE NULL
    END,
    CASE
        WHEN is_system = 0 AND signed_envelope_ciphertext IS NOT NULL AND signed_envelope_nonce IS NOT NULL
        THEN signed_envelope_nonce
        ELSE NULL
    END
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_new RENAME TO messages;

CREATE UNIQUE INDEX idx_messages_owner_public_id ON messages (public_id)
    WHERE direction = 'outgoing';
CREATE UNIQUE INDEX idx_messages_peer_public_id ON messages (sender_peer_id, public_id)
    WHERE sender_peer_id IS NOT NULL;
CREATE INDEX idx_messages_conversation_id_desc ON messages (conversation_id, id DESC);
CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id);

-- 5. pending_sender_key_distributions: enforce acked_at >= created_at when acknowledged.
DROP INDEX IF EXISTS idx_pending_sk_dist_acked;

CREATE TABLE pending_sender_key_distributions_new (
    distribution_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    sender_peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    sender_key_id TEXT NOT NULL DEFAULT '',
    payload_proto BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    acked_at INTEGER,
    CHECK (acked_at IS NULL OR acked_at >= created_at)
);

INSERT INTO pending_sender_key_distributions_new (
    distribution_id,
    group_id,
    sender_peer_id,
    sender_key_id,
    payload_proto,
    created_at,
    acked_at
)
SELECT
    distribution_id,
    group_id,
    sender_peer_id,
    sender_key_id,
    payload_proto,
    created_at,
    CASE
        WHEN acked_at IS NOT NULL AND acked_at < created_at THEN created_at
        ELSE acked_at
    END
FROM pending_sender_key_distributions;

DROP TABLE pending_sender_key_distributions;
ALTER TABLE pending_sender_key_distributions_new RENAME TO pending_sender_key_distributions;

CREATE INDEX idx_pending_sk_dist_acked ON pending_sender_key_distributions (acked_at, created_at, distribution_id);

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_pending_sk_dist_acked;

CREATE TABLE pending_sender_key_distributions_old (
    distribution_id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL,
    sender_peer_id INTEGER NOT NULL REFERENCES peers (id) ON DELETE CASCADE,
    sender_key_id TEXT NOT NULL DEFAULT '',
    payload_proto BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    acked_at INTEGER
);

INSERT INTO pending_sender_key_distributions_old (
    distribution_id,
    group_id,
    sender_peer_id,
    sender_key_id,
    payload_proto,
    created_at,
    acked_at
)
SELECT
    distribution_id,
    group_id,
    sender_peer_id,
    sender_key_id,
    payload_proto,
    created_at,
    acked_at
FROM pending_sender_key_distributions;

DROP TABLE pending_sender_key_distributions;
ALTER TABLE pending_sender_key_distributions_old RENAME TO pending_sender_key_distributions;

CREATE INDEX idx_pending_sk_dist_acked ON pending_sender_key_distributions (acked_at, created_at, distribution_id);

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
    signed_envelope_ciphertext BLOB,
    signed_envelope_nonce BLOB,
    CHECK ((direction = 'outgoing' AND sender_peer_id IS NULL) OR direction = 'incoming')
);

INSERT INTO messages_old (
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
    vault_ciphertext,
    signed_envelope_ciphertext,
    signed_envelope_nonce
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
    vault_ciphertext,
    signed_envelope_ciphertext,
    signed_envelope_nonce
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_old RENAME TO messages;

CREATE UNIQUE INDEX idx_messages_owner_public_id ON messages (public_id)
    WHERE direction = 'outgoing';
CREATE UNIQUE INDEX idx_messages_peer_public_id ON messages (sender_peer_id, public_id)
    WHERE sender_peer_id IS NOT NULL;
CREATE INDEX idx_messages_conversation_id_desc ON messages (conversation_id, id DESC);
CREATE UNIQUE INDEX idx_messages_conversation_public_id ON messages (conversation_id, public_id);

DROP INDEX IF EXISTS idx_conversations_updated_at;

CREATE TABLE conversations_old (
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

INSERT INTO conversations_old (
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
ALTER TABLE conversations_old RENAME TO conversations;

CREATE INDEX idx_conversations_updated_at ON conversations (updated_at DESC, id DESC);

DROP INDEX IF EXISTS idx_owner_prekeys_type_consumed;
DROP INDEX IF EXISTS idx_owner_prekeys_onetime_unique;

CREATE TABLE owner_prekeys_old (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_type TEXT NOT NULL CHECK (key_type IN ('signed', 'onetime')),
    prekey_id INTEGER NOT NULL DEFAULT 0,
    public_bundle BLOB NOT NULL,
    consumed_at INTEGER,
    created_at INTEGER NOT NULL,
    opk_sig BLOB NOT NULL DEFAULT x''
);

INSERT INTO owner_prekeys_old (
    id,
    key_type,
    prekey_id,
    public_bundle,
    consumed_at,
    created_at,
    opk_sig
)
SELECT
    id,
    key_type,
    prekey_id,
    public_bundle,
    consumed_at,
    created_at,
    opk_sig
FROM owner_prekeys;

DROP TABLE owner_prekeys;
ALTER TABLE owner_prekeys_old RENAME TO owner_prekeys;

CREATE INDEX idx_owner_prekeys_type_consumed ON owner_prekeys (key_type, consumed_at, id);
CREATE UNIQUE INDEX idx_owner_prekeys_onetime_unique ON owner_prekeys (prekey_id) WHERE key_type = 'onetime';

CREATE TABLE owner_key_vault_old (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    identity_binding_proto BLOB NOT NULL,
    prf_wrapped_master_key BLOB,
    prf_salt BLOB,
    prf_credential_id BLOB,
    updated_at INTEGER NOT NULL
);

INSERT INTO owner_key_vault_old (
    id,
    identity_binding_proto,
    prf_wrapped_master_key,
    prf_salt,
    prf_credential_id,
    updated_at
)
SELECT
    id,
    identity_binding_proto,
    prf_wrapped_master_key,
    prf_salt,
    prf_credential_id,
    updated_at
FROM owner_key_vault;

DROP TABLE owner_key_vault;
ALTER TABLE owner_key_vault_old RENAME TO owner_key_vault;

COMMIT;

PRAGMA foreign_keys = ON;
