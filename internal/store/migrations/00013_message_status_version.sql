-- +goose Up
ALTER TABLE messages ADD COLUMN status_version INTEGER NOT NULL DEFAULT 1 CHECK (status_version >= 1);

-- +goose Down
ALTER TABLE messages DROP COLUMN status_version;
