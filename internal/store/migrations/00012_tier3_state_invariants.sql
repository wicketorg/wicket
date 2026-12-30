-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

-- ratchet_states: enforce positive version and mutual exclusion of peer_id and conversation_id.
DROP INDEX IF EXISTS idx_ratchet_states_conversation_id;
DROP INDEX IF EXISTS idx_ratchet_states_peer_id;

CREATE TABLE ratchet_states_new (
    session_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL CHECK (version >= 1),
    ciphertext BLOB NOT NULL,
    nonce BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    conversation_id INTEGER REFERENCES conversations (id) ON DELETE CASCADE,
    peer_id INTEGER REFERENCES peers (id) ON DELETE CASCADE,
    CHECK (NOT (peer_id IS NOT NULL AND conversation_id IS NOT NULL))
);

INSERT INTO ratchet_states_new (
    session_id,
    version,
    ciphertext,
    nonce,
    updated_at,
    conversation_id,
    peer_id
)
SELECT
    session_id,
    CASE WHEN version < 1 THEN 1 ELSE version END,
    ciphertext,
    nonce,
    updated_at,
    CASE
        WHEN peer_id IS NOT NULL AND conversation_id IS NOT NULL THEN
            CASE
                WHEN session_id LIKE 'group-meta:%'
                  OR session_id LIKE 'group-sk-self:%'
                  OR session_id LIKE 'group-sk-peer:%'
                THEN conversation_id
                ELSE NULL
            END
        ELSE conversation_id
    END,
    CASE
        WHEN peer_id IS NOT NULL AND conversation_id IS NOT NULL THEN
            CASE
                WHEN session_id LIKE 'dm:%' THEN peer_id
                ELSE NULL
            END
        ELSE peer_id
    END
FROM ratchet_states;

DROP TABLE ratchet_states;
ALTER TABLE ratchet_states_new RENAME TO ratchet_states;

CREATE INDEX idx_ratchet_states_conversation_id ON ratchet_states (conversation_id) WHERE conversation_id IS NOT NULL;
CREATE INDEX idx_ratchet_states_peer_id ON ratchet_states (peer_id) WHERE peer_id IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_ratchet_states_conversation_id;
DROP INDEX IF EXISTS idx_ratchet_states_peer_id;

CREATE TABLE ratchet_states_old (
    session_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    ciphertext BLOB NOT NULL,
    nonce BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    conversation_id INTEGER REFERENCES conversations (id) ON DELETE CASCADE,
    peer_id INTEGER REFERENCES peers (id) ON DELETE CASCADE
);

INSERT INTO ratchet_states_old (
    session_id,
    version,
    ciphertext,
    nonce,
    updated_at,
    conversation_id,
    peer_id
)
SELECT
    session_id,
    version,
    ciphertext,
    nonce,
    updated_at,
    conversation_id,
    peer_id
FROM ratchet_states;

DROP TABLE ratchet_states;
ALTER TABLE ratchet_states_old RENAME TO ratchet_states;

CREATE INDEX idx_ratchet_states_conversation_id ON ratchet_states (conversation_id) WHERE conversation_id IS NOT NULL;
CREATE INDEX idx_ratchet_states_peer_id ON ratchet_states (peer_id) WHERE peer_id IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;
