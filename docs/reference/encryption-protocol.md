---
title: Encryption protocol
description: Canonical v0.2.0 specification for Wicket E2EE, key hierarchy, domain-separation strings, KDFs, AAD layouts, server at-rest KEK/DEK, and server signing-key rotation.
order: 4
---

This document defines the canonical cryptographic protocol for Wicket v0.2.0. The Go reference oracle (`internal/e2ee/`), the Rust protocol/WASM engine (`crypto-core/`), the server at-rest encryption layer (`internal/atrest/`), and the ProVerif models (`formal/proverif/`) implement these exact byte layouts, domain-separation strings, KDF inputs, and AAD values.

Note: While this repository includes automated ProVerif symbolic models, they have not yet been extensively human-reviewed.

### Threat model boundary

Wicket v0.2.0 defends against two threat classes and explicitly excludes a third:

- **Offline database theft (in scope):** An attacker copies a database backup or disk snapshot without the server's Key Encryption Key (`KEK`) or the owner's Master Key (`MK`). At-rest KEK/DEK encryption protects server-stored metadata and private server signing keys; E2EE protects message bodies, group names, and encrypted ratchet state.
- **Compromised live server (in scope):** An attacker controls the running server process or TLS-terminating proxy and can inspect, drop, replay, or roll back API responses to browsers. E2EE keeps message plaintext and Master Key material confidential; browsers enforce local freshness and verification checks against rollback and tampering.
- **Active local database writer (out of scope for at-rest encryption):** An attacker with direct write access to the SQLite database file can already alter unencrypted metadata tables (such as `peer_keys` or group membership) or drop rows. At-rest encryption does not attempt to authenticate the database against a live SQLite writer.

### Identity trust boundary

Server signing keys (`mldsa65-ed25519-v1`) are the initial root of identity trust until out-of-band safety numbers are introduced. Clients pin each peer's server signing key and owner E2EE identity keys on first use (TOFU) inside MK-encrypted `ratchet_states`. Clients reject missing, empty, or invalid `OwnerE2EEBinding` proofs and warn or block on pin changes. Existing devices also persist local monotonic version floors in IndexedDB for all `ratchet_states` rows (pins, DM ratchets, group sender keys, and group metadata state) and refuse deleted or lower-version rows; operators who legitimately restore a server database from an older backup can explicitly reset local freshness marks in Settings. A fresh device with empty local storage cannot distinguish a server that deleted both a peer's pin row and its DM session row from a newly linked contact until out-of-band safety numbers are introduced.

## Notation and primitives

| Notation | Meaning |
| --- | --- |
| `a \|\| b` | Byte concatenation |
| `lp(x)` | 4-byte unsigned big-endian byte length prefix followed by `x` (`uint32_be(len(x)) \|\| x`) |
| `be32(n)` | 4-byte unsigned big-endian `uint32` |
| `be64(n)` | 8-byte big-endian two's-complement `int64` |
| `b64u(x)` | Unpadded base64url (RFC 4648 Section 5) |
| `hex(x)` | Lowercase hexadecimal encoding |
| `0^N` | `N` zero bytes (`0x00`) |
| `0xFF^N` | `N` bytes of `0xFF` |
| `salt = nil` | Empty salt in HKDF-SHA256, equivalent to `0^32` per RFC 5869 Section 2.2 |

| Primitive | Algorithm and parameters |
| --- | --- |
| Server signing | `mldsa65-ed25519-v1`: ML-DSA-65 (FIPS 204) + Ed25519 (RFC 8032) AND-combiner |
| Key agreement | X25519 (RFC 7748, 32-byte keys; reject all-zero shared secrets) |
| Post-quantum KEM | ML-KEM-768 (NIST FIPS 203: 1184-byte `ek`, 64-byte `(d \|\| z)` seed, 1088-byte `ct`, 32-byte `ss`) |
| Prekey identity signing | Ed25519 (RFC 8032, 32-byte public key, 64-byte signature) |
| KDF | HKDF-SHA256 (RFC 5869) |
| Hash / MAC | SHA-256 (FIPS 180-4) / HMAC-SHA256 (RFC 2104) |
| AEAD | AES-256-GCM (NIST SP 800-38D, 32-byte key, 12-byte random nonce, 16-byte tag appended to ciphertext) |

| Identifier | Scope |
| --- | --- |
| `mldsa65-ed25519-v1` | Server `SignedEnvelope`, `OwnerE2EEBinding`, and `KeyRotationStatement` signatures |
| `pqxdh-dr-v1` | 1-on-1 DM transit encryption (`EncryptedPayload.cipher_suite`) |
| `sender-key-v1` | Group message transit encryption (`EncryptedPayload.cipher_suite`) |
| `sk-dist-v1` | Pairwise Sender Key and group Metadata Key distribution (`EncryptedPayload.cipher_suite`) |

Server `KeyID` matches `internal/peercrypto/suite.go`:

```text
key_id = b64u(SHA-256(suite_id || 0x00 || canonical_pub_key))
```

Canonical `mldsa65-ed25519-v1` encodings use a 4-byte big-endian length prefix for the ML-DSA-65 component followed directly by the Ed25519 component:

- Public key (1988 bytes): `lp(mldsa65_pub[1952]) || ed25519_pub[32]`
- Private key: `lp(mldsa65_seed[32]) || ed25519_priv[64]`
- Signature (3377 bytes): `lp(mldsa65_sig[3309]) || ed25519_sig[64]`

## Key hierarchy

Wicket uses one Owner Master Key (`MK`) and one E2EE identity per Wicket server (not per device). Message decryption keys stay on owner devices; the server and TLS-terminating proxies only handle ciphertext and opaque key material.

### Owner Master Key and Recovery Kit

- `MK`: 32-byte random value generated in the browser during setup. Never transmitted to the server in plaintext.
- Recovery Kit payload (35 bytes):
  ```text
  body     = 0x01 || MK[32]
  checksum = SHA-256("wicket-recovery-kit-v1" || body)[0:2]
  kit      = body || checksum
  ```
- Text encoding: uppercase RFC 4648 base32 without padding (56 characters), displayed as 14 groups of 4 characters separated by `-`.
- QR encoding: `wicket-recovery:v1:<base32_no_pad>`.
- Decoding rule: trim leading and trailing ASCII whitespace. If the input starts with `wicket-recovery:v1:`, require exactly 56 uppercase RFC 4648 base32 characters (`[A-Z2-7]`) with no hyphens or whitespace; otherwise strip hyphens (`-`) and ASCII whitespace (` `, `\t`, `\r`, `\n`) and require exactly 56 uppercase RFC 4648 base32 characters. Validate version `0x01` and the 2-byte SHA-256 checksum in constant time.

### WebAuthn PRF wrapping (`owner_key_vault`)

When the authenticator supports the WebAuthn Level 3 PRF extension:

```text
prf_salt = random(32)
wrap_key = HKDF-SHA256(ikm=prf_out, salt=prf_salt, info="wicket-prf-wrap-v1", len=32)
nonce    = random(12)
aad      = "wicket-owner-key-vault-v1" || lp(prf_credential_id)
ct       = AES-256-GCM-Seal(key=wrap_key, nonce=nonce, aad=aad, pt=MK)
```

`owner_key_vault.prf_wrapped_master_key` stores `nonce[12] || ct`. After unlock (PRF, QR device pairing, or Recovery Kit), the browser caches a non-extractable `CryptoKey` in IndexedDB.

### Owner E2EE identity keys

All three owner E2EE identity key pairs are derived deterministically from `MK` so Recovery Kit restore recovers the same identity:

```text
id_x25519_seed   = HKDF-SHA256(ikm=MK, salt=nil, info="wicket-id-x25519-v1", len=32)
id_mlkem768_seed = HKDF-SHA256(ikm=MK, salt=nil, info="wicket-id-mlkem768-v1", len=64)
id_ed25519_seed  = HKDF-SHA256(ikm=MK, salt=nil, info="wicket-id-ed25519-v1", len=32)
```

- `id_x25519_seed`: clamped X25519 private scalar per RFC 7748.
- `id_mlkem768_seed`: `(d[32] || z[32])` seed for deterministic FIPS 203 `ML-KEM.KeyGen_internal`.
- `id_ed25519_seed`: Ed25519 private seed per RFC 8032; signs `PreKeyBundle.signed_prekey_sig`, `OneTimePreKey.onetime_prekey_sig`, and `sender-key-v1` per-message device signatures.

Canonical owner identity identifier:

```text
owner_identity_id = b64u(SHA-256(
  "wicket-owner-id-v1" || 0x00 ||
  lp(identity_x25519_pub) ||
  lp(identity_mlkem768_pub) ||
  lp(identity_ed25519_pub)
))
```

## Signed transcripts

### `OwnerE2EEBinding`

Signed by the active server `mldsa65-ed25519-v1` signing key:

```text
transcript = "wicket-owner-e2ee-binding-v1" || 0x00 ||
             lp(signing_key_id) ||
             lp(identity_x25519_pub) ||
             lp(identity_mlkem768_pub) ||
             lp(identity_ed25519_pub)
```

Verifiers MUST check that `signing_key_id` equals the peer's pinned server key (or a valid rotated key in `peer_keys`) before accepting `server_signature`.

### `PreKeyBundle.signed_prekey_sig`

Signed by `identity_binding.identity_ed25519_pub` (Ed25519):

```text
transcript = "wicket-signed-prekey-v1" || 0x00 ||
             lp(signed_prekey_x25519_pub) ||
             lp(signed_prekey_mlkem768_pub)
```

Verifiers MUST verify `identity_binding.server_signature` first, then verify `signed_prekey_sig`.

### `PreKeyBundle.onetime_prekey_sig`

Each one-time prekey is signed by `identity_binding.identity_ed25519_pub` (Ed25519):

```text
transcript = "wicket-onetime-prekey-v1" || 0x00 ||
             be32(onetime_prekey_id) ||
             lp(onetime_prekey_x25519_pub) ||
             lp(onetime_prekey_mlkem768_pub)
```

Verifiers MUST verify `identity_binding.server_signature`, `signed_prekey_sig`, and (when `onetime_prekey_id != 0`) `onetime_prekey_sig` directly in the browser before running PQXDH. Servers expose peer server `public_key` bytes (and unexpired rotation keys) on `Contact` and `GroupMember`, encrypt and store incoming DM `SignedEnvelope` bytes in `messages.signed_envelope_ciphertext` / `messages.signed_envelope_nonce`, and return `Message.signed_envelope` so the browser verifies DM envelopes directly.

## PQXDH initial handshake (`pqxdh-dr-v1`)

1. Initiator (Alice) fetches responder (Bob) `PreKeyBundle`, verifies `OwnerE2EEBinding` against Bob's pinned `bob_signing_key_id` and server public key, verifies `signed_prekey_sig` against `IK_B_ed25519_pub`, and (when `onetime_prekey_id != 0`) verifies `onetime_prekey_sig` against `IK_B_ed25519_pub`.
2. Alice generates ephemeral X25519 key pair `(EK_A_priv, EK_A_pub)`.
3. Alice computes X25519 agreements (rejecting any all-zero output):
   - `DH1 = X25519(IK_A_x25519_priv, SPK_B_x25519_pub)`
   - `DH2 = X25519(EK_A_priv, IK_B_x25519_pub)`
   - `DH3 = X25519(EK_A_priv, SPK_B_x25519_pub)`
   - `DH4 = X25519(EK_A_priv, OPK_B_x25519_pub)` (included only when `onetime_prekey_id != 0`)
4. Alice encapsulates against `OPK_B_mlkem768_pub` when `onetime_prekey_id != 0`, otherwise `SPK_B_mlkem768_pub`:
   ```text
   (KEM_CT, KEM_SS) = ML-KEM-768.Encaps(kem_target)
   ```
5. Alice derives the shared secret `SK`. Both parties' `signing_key_id`s and public keys are bound into `info`; `base_url` is never included:
   ```text
   F          = 0xFF^32
   ikm        = F || DH1 || DH2 || DH3 || [DH4] || KEM_SS
   transcript = lp(alice_signing_key_id) ||
                lp(bob_signing_key_id) ||
                lp(IK_A_x25519_pub) ||
                lp(IK_A_mlkem768_pub) ||
                lp(IK_A_ed25519_pub) ||
                lp(IK_B_x25519_pub) ||
                lp(IK_B_mlkem768_pub) ||
                lp(IK_B_ed25519_pub) ||
                lp(SPK_B_x25519_pub) ||
                lp(SPK_B_mlkem768_pub) ||
                be32(onetime_prekey_id) ||
                lp(OPK_B_x25519_pub) ||
                lp(OPK_B_mlkem768_pub) ||
                lp(EK_A_pub) ||
                lp(KEM_CT)
   info       = "wicket-pqxdh-v1" || 0x00 || transcript
   SK         = HKDF-SHA256(ikm=ikm, salt=nil, info=info, len=32)
   ```

When `onetime_prekey_id == 0`, `DH4` is omitted from `ikm`, and `OPK_B_x25519_pub` and `OPK_B_mlkem768_pub` are empty byte slices in `transcript`.

Bob reproduces the same `SK` after verifying Alice's `OwnerE2EEBinding` carried in `init_ext` against Alice's pinned server public key (or an unexpired rotated key in `server_keys`) and checking the incoming DM `SignedEnvelope`. Bob rejects missing or empty bindings and consumes the referenced one-time prekey atomically upon accepting the session.

## Double Ratchet (`pqxdh-dr-v1` and `sk-dist-v1`)

### Initialization

- Initiator (Alice): sets `RK = SK`, generates initial DH ratchet key pair `DHs`, sets `DHr = SPK_B_x25519_pub`, and runs `KDF_RK(RK, X25519(DHs, DHr))` to obtain `(RK, CKs)`.
- Responder (Bob): sets `RK = SK`, `DHs = SPK_B_x25519`, `CKs = unset`, `CKr = unset`. On the first message carrying `dh_pub`, Bob runs `KDF_RK(RK, X25519(DHs, dh_pub))` to obtain `(RK, CKr)`.
- Simultaneous initiation tie-break: if both peers initiate PQXDH before receiving each other's first message, the initiator with the lexicographically smaller `signing_key_id` wins as the active sending session.

### KDFs and limits

```text
KDF_RK(root_key, dh_out):
  out           = HKDF-SHA256(ikm=dh_out, salt=root_key, info="wicket-dr-root-v1", len=64)
  new_root_key  = out[0:32]
  chain_key     = out[32:64]

KDF_CK(chain_key):
  new_chain_key = HKDF-SHA256(ikm=chain_key, salt=nil, info="wicket-dr-chain-v1", len=32)
  message_key   = HKDF-SHA256(ikm=chain_key, salt=nil, info="wicket-dr-msg-v1", len=32)
```

- `MAX_SKIP = 1000`: maximum skipped message keys stored per session and maximum forward index jump (`n - Nr > MAX_SKIP` or `pn - Nr > MAX_SKIP` MUST be rejected without mutating ratchet state). Skipped message keys use bounded FIFO eviction so permanently lost messages cannot wedge a session.
- A message key MUST be deleted immediately after decryption and never reused.

### Serialized header (`EncryptedPayload.header`)

```text
header = flags[1] || dh_pub[32] || be32(pn) || be32(n) [|| init_ext]
```

- `flags = 0x00`: steady-state ratchet message (`init_ext` omitted).
- `flags = 0x01`: initial PQXDH handshake message, where:
  ```text
  init_ext = be32(onetime_prekey_id) ||
             EK_A_pub[32] ||
             KEM_CT[1088] ||
             lp(IK_A_x25519_pub) ||
             lp(IK_A_mlkem768_pub) ||
             lp(IK_A_ed25519_pub) ||
             lp(owner_e2ee_binding_proto)
  ```

`owner_e2ee_binding_proto` is the serialized `wicket.v1.OwnerE2EEBinding` for Alice so Bob's browser verifies the binding directly on receipt. `MaxEncryptedHeaderBytes` allows up to 16384 bytes for `pqxdh-dr-v1` and `sk-dist-v1` headers carrying `init_ext`.

### AEAD layout

```text
nonce = random(12)
aad   = "wicket-dr-aad-v1" || 0x00 ||
        lp(cipher_suite) ||
        lp(sender_identity_id) ||
        lp(recipient_identity_id) ||
        lp(conversation_id) ||
        lp(message_id) ||
        lp(header)
ct    = AES-256-GCM-Seal(key=message_key, nonce=nonce, aad=aad, pt=padded_inner)
```

AAD binds stable identity identifiers (`owner_identity_id` / peer ID) rather than rotating server signing `key_id` values so server key rotation preserves E2EE continuity. For `pqxdh-dr-v1` DM transit payloads, `cipher_suite` is `"pqxdh-dr-v1"` and `conversation_id` is the empty string `""` (DM conversation IDs are server-local UUIDs not carried in `DeliverMessageRequest`). For `sk-dist-v1`, `cipher_suite` is `"sk-dist-v1"`, `conversation_id` is `group_id`, and `message_id` is `distribution_id` for Sender Key distributions or `invite_id` for group-invite `encrypted_metadata_key` payloads. The local History Vault always binds the server-local `conversation_id`. `base_url` is never included in `aad`.

## Inner plaintext framing and 256-byte padding

```text
inner      = lp(content_type) || lp(body)
min_len    = 4 + len(inner)
padded_len = ceil(min_len / 256) * 256
padded     = be32(len(inner)) || inner || 0^(padded_len - min_len)
```

Unpadding MUST reject if any check fails:

1. `len(padded) == 0` or `len(padded) % 256 != 0`.
2. `inner_len = be32(padded[0:4])` satisfies `4 + inner_len > len(padded)`.
3. `len(padded) - (4 + inner_len) >= 256` (non-minimal bucket).
4. Any byte in `padded[4 + inner_len : len(padded)]` is non-zero.
5. Parsing `padded[4 : 4 + inner_len]` as `lp(content_type) || lp(body)` leaves trailing bytes or overflows.

## Sender Keys (`sender-key-v1`) and group Metadata Key

### Group Metadata Key

Each group has a symmetric 32-byte `meta_key` and monotonically increasing `uint32` `meta_key_version` (starting at `1`), persisted in `ratchet_states` under the Owner Master Key:

```text
group_meta_aead_key = HKDF-SHA256(ikm=meta_key, salt=nil, info="wicket-group-meta-v1", len=32)
```

Group name encryption (`GroupSnapshot.encrypted_name`, `conversations.encrypted_name`, `group_events.encrypted_name`):

```text
nonce = random(12)
aad   = "wicket-group-name-v1" || 0x00 || lp(group_id) || be32(meta_key_version)
ct    = AES-256-GCM-Seal(key=group_meta_aead_key, nonce=nonce, aad=aad, pt=nfc_utf8_name)
blob  = be32(meta_key_version) || nonce[12] || ct
```

### Distribution over pairwise Double Ratchet (`sk-dist-v1`)

Sender Key + Metadata Key distribution (`content_type = "application/x-wicket-sk-dist"`, 88-byte body):

```text
body = chain_id[16] || chain_key[32] || be32(iteration) || be32(meta_key_version) || meta_key[32]
```

Group invite Metadata Key delivery (`DeliverGroupInviteRequest.encrypted_metadata_key`, `content_type = "application/x-wicket-group-meta"`, 36-byte body):

```text
body = be32(meta_key_version) || meta_key[32]
```

### Group message encryption (`sender-key-v1`)

Each `(group_id, sender_identity_id)` maintains `(chain_id[16], chain_key[32], iteration)` (using the stable `owner_identity_id` rather than a rotating server `key_id`):

```text
new_chain_key = HKDF-SHA256(ikm=chain_key, salt=nil, info="wicket-sk-chain-v1", len=32)
message_key   = HKDF-SHA256(ikm=chain_key, salt=nil, info="wicket-sk-msg-v1", len=32)
```

```text
aad    = "wicket-sk-aad-v1" || 0x00 ||
         lp("sender-key-v1") ||
         lp(sender_identity_id) ||
         lp(group_id) ||
         lp(message_id) ||
         lp(chain_id || be32(iteration))
ct     = AES-256-GCM-Seal(key=message_key, nonce=nonce, aad=aad, pt=padded_inner)
sig    = Ed25519-Sign(sender_identity_ed25519_priv,
           "wicket-sk-sig-v1" || 0x00 || lp(aad) || lp(nonce) || lp(ct))
header = chain_id[16] || be32(iteration) || sig[64]
nonce  = random(12)
```

- `SenderKeyHeaderBytes` is 84 bytes (`chain_id[16] || be32(iteration) || ed25519_sig[64]`). Receivers MUST verify `sig` against the sender's pinned `identity_ed25519_pub` before mutating Sender Key state or returning plaintext.
- `MAX_SKIP = 1000` per `(group_id, sender_identity_id, chain_id)`, with bounded FIFO eviction of skipped keys.
- Previous receiver chains: each `(group_id, sender_identity_id)` keeps up to 3 previous receiver chains keyed by `chain_id` with a 7-day TTL so offline backlog messages decrypt across Sender Key rotations. Receivers select the decrypt chain by `header.chain_id` and enforce `meta_key_version` monotonicity.
- Message keys are deleted immediately after decryption.
- Rotation policy:
  - On member removal or leave: every remaining member generates a fresh `(chain_id, chain_key, iteration=0)` Sender Key. Only the removing actor (admin) increments `meta_key_version` and generates a fresh `meta_key`; other members wait (retrying on disconnect). Clients never overwrite an existing `meta_key_version` with different key bytes. Distribute over pairwise `sk-dist-v1` sessions to every remaining member (contacts and `is_contact=0` group peers).
  - On server signing-key rotation: clients update their local signing `key_id` and force a Sender Key rotation for all active groups.
  - Periodic rotation: rotate Sender Key after 100 sent messages or 7 days, whichever comes first.

## Encrypted History Vault, ratchet state, and contact nicknames

All three subkeys derive from Owner Master Key (`MK`) with `salt = nil`:

| Purpose | HKDF `info` (32-byte key) | AAD | Storage format |
| --- | --- | --- | --- |
| History Vault (`messages.vault_*`) | `"wicket-vault-v1"` | `"wicket-vault-aad-v1" \|\| 0x00 \|\| lp(conversation_id) \|\| lp(message_id)` | `nonce[12]` + `ct` of 256-byte padded `InnerPlaintext` |
| Ratchet state (`ratchet_states`) | `"wicket-ratchet-state-v1"` | `"wicket-ratchet-state-aad-v1" \|\| 0x00 \|\| lp(session_id) \|\| be64(version)` | `nonce[12]` + `ct`; CAS guard on `version` (`0` for insert) |
| Contact nickname (`peers.encrypted_nickname`) | `"wicket-contact-nickname-v1"` | `"wicket-contact-nickname-aad-v1" \|\| 0x00 \|\| lp(peer_public_id)` | `nonce[12] \|\| ct` of NFC UTF-8 nickname |

## Server at-rest encryption (KEK/DEK)

The operator supplies a 32-byte Key Encryption Key (`KEK`) encoded as 64 lowercase hexadecimal characters via `WICKET_KEY_ENCRYPTION_KEY` or `WICKET_KEY_ENCRYPTION_KEY_FILE`. The server fails fast on startup if the KEK is missing, malformed, or cannot unwrap `server_dek.wrapped_dek` (logging `server_dek.kek_fingerprint` for diagnostics).

```text
kek_fingerprint = hex(SHA-256("wicket-kek-fp-v1" || KEK))

dek_wrap_key    = HKDF-SHA256(ikm=KEK, salt=nil, info="wicket-kek-wrap-v1", len=32)
wrapped_dek     = AES-256-GCM-Seal(key=dek_wrap_key, nonce=random(12), aad="wicket-server-dek-v1", pt=DEK)

row_aead_key    = HKDF-SHA256(ikm=DEK, salt=nil, info="wicket-dek-aead-v1", len=32)
row_ciphertext  = AES-256-GCM-Seal(
                    key=row_aead_key,
                    nonce=random(12),
                    aad="wicket-atrest-v1" || 0x00 || lp(table) || lp(column) || lp(part_1) || ... || lp(part_k),
                    pt=value
                  )

blind_idx_key   = HKDF-SHA256(ikm=DEK, salt=nil, info="wicket-dek-blind-index-v1", len=32)
blind_index     = HMAC-SHA256(
                    key=blind_idx_key,
                    msg="wicket-blind-index-v1" || 0x00 || lp(table) || lp(column) || lp(value)
                  )
```

Every non-NULL protected value (including empty byte slices or strings) is sealed with AES-256-GCM; unset optional values use SQL `NULL`.

The row-key parts `(part_1, ..., part_k)` are each table's immutable pre-insert natural key (preventing ciphertext swapping across rows; composite keys are passed as separate length-prefixed parts, and every part must be non-empty):

- `peers`: `(hex(base_url_blind_index))`
- `invites`: `(public_id)`
- `server_keys`: `(key_id)`
- `conversations`: `(public_id)`
- `group_invites`: `(invite_id)`
- `group_events`: `(event_id)`
- `group_pending_peers`: `(decimal(conversation_id), expected_key_id)`
- `control_outbox`: `(rpc_type, decimal(peer_id), dedupe_key)`
- `events`: `(event_uid)` (UUID assigned before insert)
- `messages`: `(conversation_public_id, message_public_id)`

`wicket rotate-kek` unwraps the existing 32-byte `DEK` using the old `KEK`, re-wraps it with the new `KEK` and a fresh 12-byte random nonce, and updates `server_dek.kek_fingerprint`. Row ciphertexts and blind indexes are not re-encrypted.

Transaction boundary: single-row AES-256-GCM seal/open with the cached in-memory `DEK` is permitted inside SQLite `BEGIN IMMEDIATE` write transactions; asymmetric cryptography, KEK wrapping, and multi-row decrypt loops must stay outside write transactions.

Protected columns:

- `server_keys.private_key` (AEAD)
- `invites.label` (AEAD)
- `peers.base_url` (AEAD + blind index), `peers.display_name` (AEAD)
- `group_pending_peers.base_url` (AEAD + blind index), `group_pending_peers.display_name` (AEAD)
- `group_invites.proof`, `group_invites.snapshot`, `group_invites.inviter_base_url`, `group_invites.invitee_base_url`, `group_invites.inviter_display_name`, `group_invites.invitee_display_name` (AEAD)
- `conversations.base_snapshot` (AEAD)
- `group_events.target_base_url`, `group_events.target_display_name`, `group_events.invite_proof` (AEAD)
- `control_outbox.payload` (AEAD)
- `events.payload` (AEAD)
- `messages.signed_envelope` (AEAD)

## Server signing-key rotation (`RotateKey`)

`KeyRotationStatement` carries two `mldsa65-ed25519-v1` signatures over the same canonical transcript:

```text
transcript = "wicket-key-rotation-v1" || 0x00 ||
             lp(suite_id) ||
             lp(old_key_id) ||
             lp(new_public_key) ||
             be64(rotated_at_unix_ms)
```

- `old_signature`: signed by `K1` (`old_key_id`), proving continuity.
- `new_signature`: signed by `K2` (`new_public_key`), proving possession.

Verification rules:

1. `suite_id` must be supported (`mldsa65-ed25519-v1`) and match the pinned key's suite.
2. `old_key_id` must match `KeyID(suite_id, K1_pub)`.
3. `KeyID(suite_id, new_public_key)` must differ from `old_key_id`.
4. Both `old_signature` (under `K1`) and `new_signature` (under `K2`) must verify over `transcript`.
5. In `GetServerKeyResponse.rotation_chain`, statements are ordered oldest to newest and must link contiguously from the pinned key to the newly presented key.
6. Grace period: on accepting `K2`, the peer sets `K1`'s `peer_keys.valid_until` to 7 days after acceptance (`now + 7d`). Messages signed by `K1` after `valid_until` are rejected with `Unauthenticated`.
7. If an owner E2EE identity exists, the rotating server re-signs `OwnerE2EEBinding` with `K2` and includes it in `RotateKeyRequest.re_signed_binding` and `GetServerKeyResponse.owner_e2ee_binding`.

## Device pairing

One-time ephemeral device pairing transfers `MK` from an already-unlocked browser (sender) to a newly signed-in browser (receiver) without exposing `MK` in the pairing QR code or to the server:

1. The receiver creates an ephemeral X25519 key pair `(recv_eph_priv, recv_eph_pub)` and requests a single-use, 2-minute `session_id` from the server without sending `recv_eph_pub`.
2. The receiver displays an out-of-band pairing URI (`wicket-pair-v2:<base32_no_pad>`):
   ```text
   body     = 0x02 || be64(expires_at_ms) || recv_eph_pub[32] || uint8(len(session_id)) || session_id
   checksum = SHA-256("wicket-pair-v2" || body)[0:2]
   payload  = body || checksum
   ```
   `session_id` is UTF-8 encoded, 1 to 128 bytes.
3. Both devices compute the confirmation code (SAS) from `(session_id, recv_eph_pub)` and display it for visual verification before the sender seals `MK`:
   ```text
   sas_digest = SHA-256("wicket-pairing-sas-v2\x00" || lp(session_id) || lp(recv_eph_pub))
   sas        = base32_no_pad(sas_digest[0:10])  # 16 uppercase RFC 4648 base32 chars (80 bits), grouped XXXX-XXXX-XXXX-XXXX
   ```
4. After the user confirms the SAS matches on both screens, the sender generates an ephemeral X25519 key pair `(send_eph_priv, send_eph_pub)`, derives the pairing key, seals `MK`, and submits `sealed_payload` (93 bytes) to the server for single-use relay:
   ```text
   dh             = X25519(send_eph_priv, recv_eph_pub)   # reject all-zero shared secret
   pair_key       = HKDF-SHA256(ikm=dh, salt=session_id, info="wicket-pairing-v2", len=32)
   nonce          = random(12)
   aad            = "wicket-pairing-v2-aad\x00" || lp(session_id) || lp(recv_eph_pub) || lp(send_eph_pub)
   ct             = AES-256-GCM-Seal(key=pair_key, nonce=nonce, aad=aad, pt=MK[32])
   sealed_payload = 0x02 || send_eph_pub[32] || nonce[12] || ct[48]
   ```
5. The receiver claims `sealed_payload`, derives `pair_key` with `X25519(recv_eph_priv, send_eph_pub)`, verifies `aad` and opens `ct` to recover `MK`.

## Domain-separation registry

| String (exact bytes) | Algorithm | Purpose |
| --- | --- | --- |
| `"wicket-server-key-v1\x00"` | `mldsa65-ed25519-v1` | `GetServerKey` proof of possession (existing) |
| `"wicket-peer-envelope-v2\x00"` | `mldsa65-ed25519-v1` | `SignedEnvelope` authentication (existing) |
| `"wicket-group-invite-proof-v1\x00"` | `mldsa65-ed25519-v1` | `GroupInviteProof` signature (existing) |
| `"wicket-group-snapshot-v1\x00"` | `mldsa65-ed25519-v1` | `GroupSnapshot` signature (existing) |
| `"wicket-group-event-v1\x00"` | `mldsa65-ed25519-v1` | `DeliverGroupEventRequest` signature (existing) |
| `"wicket-recovery-kit-v1"` | SHA-256 | Recovery Kit 2-byte checksum |
| `"wicket-prf-wrap-v1"` | HKDF-SHA256 | WebAuthn PRF Master Key wrapping key |
| `"wicket-owner-key-vault-v1"` | AES-256-GCM AAD | `owner_key_vault.prf_wrapped_master_key` |
| `"wicket-id-x25519-v1"` | HKDF-SHA256 | Owner X25519 identity key seed |
| `"wicket-id-mlkem768-v1"` | HKDF-SHA256 | Owner ML-KEM-768 identity key seed |
| `"wicket-id-ed25519-v1"` | HKDF-SHA256 | Owner Ed25519 identity key seed |
| `"wicket-owner-id-v1\x00"` | SHA-256 | Canonical `owner_identity_id` |
| `"wicket-owner-e2ee-binding-v1\x00"` | `mldsa65-ed25519-v1` | `OwnerE2EEBinding` server signature |
| `"wicket-signed-prekey-v1\x00"` | Ed25519 | `PreKeyBundle.signed_prekey_sig` |
| `"wicket-onetime-prekey-v1\x00"` | Ed25519 | `PreKeyBundle.onetime_prekey_sig` |
| `"wicket-pqxdh-v1\x00"` | HKDF-SHA256 | PQXDH initial shared secret |
| `"wicket-dr-root-v1"` | HKDF-SHA256 | Double Ratchet root KDF |
| `"wicket-dr-chain-v1"` | HKDF-SHA256 | Double Ratchet chain KDF |
| `"wicket-dr-msg-v1"` | HKDF-SHA256 | Double Ratchet message key derivation |
| `"wicket-dr-aad-v1\x00"` | AES-256-GCM AAD | Double Ratchet (`pqxdh-dr-v1`, `sk-dist-v1`) |
| `"wicket-group-meta-v1"` | HKDF-SHA256 | Group Metadata Key AEAD key |
| `"wicket-group-name-v1\x00"` | AES-256-GCM AAD | Encrypted group names |
| `"wicket-sk-chain-v1"` | HKDF-SHA256 | Sender Key chain ratchet KDF |
| `"wicket-sk-msg-v1"` | HKDF-SHA256 | Sender Key message key derivation |
| `"wicket-sk-aad-v1\x00"` | AES-256-GCM AAD | Group message (`sender-key-v1`) |
| `"wicket-sk-sig-v1\x00"` | Ed25519 | Per-message Sender Key device signature |
| `"wicket-vault-v1"` | HKDF-SHA256 | Encrypted History Vault key |
| `"wicket-vault-aad-v1\x00"` | AES-256-GCM AAD | `messages.vault_*` |
| `"wicket-ratchet-state-v1"` | HKDF-SHA256 | Encrypted `ratchet_states` key |
| `"wicket-ratchet-state-aad-v1\x00"` | AES-256-GCM AAD | `ratchet_states` |
| `"wicket-contact-nickname-v1"` | HKDF-SHA256 | Local contact nickname key |
| `"wicket-contact-nickname-aad-v1\x00"` | AES-256-GCM AAD | `peers.encrypted_nickname` |
| `"wicket-pair-v2"` | SHA-256 | Device pairing v2 URI 2-byte checksum |
| `"wicket-pairing-sas-v2\x00"` | SHA-256 | Device pairing v2 confirmation code (SAS) digest |
| `"wicket-pairing-v2"` | HKDF-SHA256 | Device pairing v2 AEAD wrapping key |
| `"wicket-pairing-v2-aad\x00"` | AES-256-GCM AAD | Device pairing v2 sealed Master Key payload |
| `"wicket-kek-fp-v1"` | SHA-256 | `server_dek.kek_fingerprint` |
| `"wicket-kek-wrap-v1"` | HKDF-SHA256 | DEK wrap key |
| `"wicket-server-dek-v1"` | AES-256-GCM AAD | `server_dek.wrapped_dek` |
| `"wicket-dek-aead-v1"` | HKDF-SHA256 | Server at-rest row encryption key |
| `"wicket-atrest-v1\x00"` | AES-256-GCM AAD | Server at-rest row columns |
| `"wicket-dek-blind-index-v1"` | HKDF-SHA256 | Server at-rest blind index HMAC key |
| `"wicket-blind-index-v1\x00"` | HMAC-SHA256 | Server at-rest blind index |
| `"wicket-key-rotation-v1\x00"` | `mldsa65-ed25519-v1` | `KeyRotationStatement` dual signature |
