-- name: GetOwnerKeyVault :one
SELECT id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at
FROM owner_key_vault
WHERE id = 1;

-- name: UpsertOwnerKeyVault :one
INSERT INTO owner_key_vault (
    id,
    identity_binding_proto,
    prf_wrapped_master_key,
    prf_salt,
    prf_credential_id,
    updated_at
)
VALUES (1, ?, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    identity_binding_proto = excluded.identity_binding_proto,
    prf_wrapped_master_key = excluded.prf_wrapped_master_key,
    prf_salt = excluded.prf_salt,
    prf_credential_id = excluded.prf_credential_id,
    updated_at = excluded.updated_at
RETURNING id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at;

-- name: UpdateOwnerKeyVaultBindingIfMatches :execrows
UPDATE owner_key_vault
SET identity_binding_proto = ?, updated_at = ?
WHERE id = 1 AND identity_binding_proto = ?;

-- name: InsertOwnerKeyVaultIfAbsent :execrows
INSERT OR IGNORE INTO owner_key_vault (
    id,
    identity_binding_proto,
    prf_wrapped_master_key,
    prf_salt,
    prf_credential_id,
    updated_at
)
VALUES (1, ?, ?, ?, ?, ?);

-- name: UpdateOwnerKeyVaultPRF :one
UPDATE owner_key_vault
SET
    identity_binding_proto = ?,
    prf_wrapped_master_key = ?,
    prf_salt = ?,
    prf_credential_id = ?,
    updated_at = ?
WHERE id = 1
RETURNING id, identity_binding_proto, prf_wrapped_master_key, prf_salt, prf_credential_id, updated_at;

-- name: DeleteAllOwnerPreKeys :exec
DELETE FROM owner_prekeys;

-- name: DeleteSignedPreKeys :exec
DELETE FROM owner_prekeys
WHERE key_type = 'signed';

-- name: InsertOwnerPreKey :one
INSERT INTO owner_prekeys (
    key_type,
    prekey_id,
    public_bundle,
    consumed_at,
    created_at,
    opk_sig
)
VALUES (?, ?, ?, NULL, ?, ?)
RETURNING id, key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig;

-- name: InsertOwnerOneTimePreKey :execrows
INSERT OR IGNORE INTO owner_prekeys (
    key_type,
    prekey_id,
    public_bundle,
    consumed_at,
    created_at,
    opk_sig
)
VALUES ('onetime', ?, ?, NULL, ?, ?);

-- name: GetActiveSignedPreKey :one
SELECT id, key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig
FROM owner_prekeys
WHERE key_type = 'signed'
ORDER BY id DESC
LIMIT 1;

-- name: PopOneTimePreKey :one
UPDATE owner_prekeys
SET consumed_at = ?
WHERE id = (
    SELECT op.id
    FROM owner_prekeys op
    WHERE op.key_type = 'onetime' AND op.consumed_at IS NULL
    ORDER BY op.id ASC
    LIMIT 1
)
RETURNING id, key_type, prekey_id, public_bundle, consumed_at, created_at, opk_sig;

-- name: CountAvailableOneTimePreKeys :one
SELECT COUNT(*) AS count
FROM owner_prekeys
WHERE key_type = 'onetime' AND consumed_at IS NULL;

-- name: GetRatchetState :one
SELECT session_id, version, ciphertext, nonce, updated_at
FROM ratchet_states
WHERE session_id = ?;

-- name: InsertRatchetState :execrows
INSERT OR IGNORE INTO ratchet_states (
    session_id,
    version,
    ciphertext,
    nonce,
    updated_at,
    conversation_id,
    peer_id
)
VALUES (?, 1, ?, ?, ?, ?, ?);

-- name: UpdateRatchetStateCAS :execrows
UPDATE ratchet_states
SET version = version + 1, ciphertext = ?, nonce = ?, updated_at = ?
WHERE session_id = ? AND version = ?;

-- name: UpdateMessageVaultCiphertext :execrows
UPDATE messages
SET vault_nonce = ?, vault_ciphertext = ?, updated_at = ?
WHERE conversation_id = ? AND public_id = ?;

-- name: InsertPendingSenderKeyDistribution :execrows
INSERT OR IGNORE INTO pending_sender_key_distributions (
    distribution_id,
    group_id,
    sender_peer_id,
    sender_key_id,
    payload_proto,
    created_at,
    acked_at
)
VALUES (?, ?, ?, ?, ?, ?, NULL);

-- name: GetPendingSenderKeyDistribution :one
SELECT distribution_id, group_id, sender_peer_id, sender_key_id, payload_proto, created_at, acked_at
FROM pending_sender_key_distributions
WHERE distribution_id = ?;

-- name: CountUnackedPendingSenderKeyDistributionsBySenderGroup :one
SELECT COUNT(*) AS count
FROM pending_sender_key_distributions
WHERE sender_peer_id = ? AND group_id = ? AND acked_at IS NULL;

-- name: ListUnackedPendingSenderKeyDistributions :many
SELECT
    d.distribution_id,
    d.group_id,
    d.sender_peer_id,
    d.sender_key_id,
    d.payload_proto,
    d.created_at,
    d.acked_at,
    p.public_id AS sender_peer_public_id
FROM pending_sender_key_distributions d
JOIN peers p ON p.id = d.sender_peer_id
WHERE d.acked_at IS NULL
  AND (
    CAST(sqlc.arg(after_distribution_id) AS TEXT) = ''
    OR d.created_at > sqlc.arg(after_created_at)
    OR (d.created_at = sqlc.arg(after_created_at) AND d.distribution_id > CAST(sqlc.arg(after_distribution_id) AS TEXT))
  )
ORDER BY d.created_at ASC, d.distribution_id ASC
LIMIT sqlc.arg(page_limit);

-- name: AckPendingSenderKeyDistribution :execrows
UPDATE pending_sender_key_distributions
SET acked_at = COALESCE(acked_at, ?)
WHERE distribution_id = ?;

-- name: PruneAckedPendingSenderKeyDistributions :execrows
DELETE FROM pending_sender_key_distributions
WHERE acked_at IS NOT NULL AND acked_at < ?;

-- name: PruneExpiredPendingSenderKeyDistributions :execrows
DELETE FROM pending_sender_key_distributions
WHERE acked_at IS NULL AND created_at < ?;

-- name: UpdatePeerEncryptedNickname :execrows
UPDATE peers
SET encrypted_nickname = ?, updated_at = ?
WHERE public_id = ? AND is_contact = 1;
