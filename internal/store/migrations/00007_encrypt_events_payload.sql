-- +goose Up
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_events_created_at;
DROP TABLE events;

CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload_ciphertext BLOB NOT NULL,
    payload_nonce BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_events_created_at ON events (created_at);

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
-- +goose NO TRANSACTION

PRAGMA foreign_keys = OFF;

BEGIN;

DROP INDEX IF EXISTS idx_events_created_at;
DROP TABLE events;

CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload BLOB NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_events_created_at ON events (created_at);

COMMIT;

PRAGMA foreign_keys = ON;
