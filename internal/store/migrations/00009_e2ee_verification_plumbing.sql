-- +goose Up
ALTER TABLE messages ADD COLUMN signed_envelope_ciphertext BLOB;
ALTER TABLE messages ADD COLUMN signed_envelope_nonce BLOB;
ALTER TABLE owner_prekeys ADD COLUMN opk_sig BLOB NOT NULL DEFAULT x'';

-- +goose Down
ALTER TABLE owner_prekeys DROP COLUMN opk_sig;
ALTER TABLE messages DROP COLUMN signed_envelope_nonce;
ALTER TABLE messages DROP COLUMN signed_envelope_ciphertext;
