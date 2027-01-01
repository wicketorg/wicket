//! Pure-Rust, `no_std`-compatible core protocol logic for Wicket E2EE.
//!
//! This crate is the single source of truth extracted by `hax` into ProVerif
//! models (`formal/proverif/generated/`) and executed in the browser via
//! `crypto-core-wasm`.
//!
//! Protocol components that stay outside the hax-extracted core live in
//! `crypto-core-wasm`:
//! - Inner plaintext framing and 256-byte bucket padding (`wasm/src/codec.rs`)
//! - Double Ratchet wire header codec (`wasm/src/ratchet.rs`)
//! - Ratchet and Sender Key state serialization (`wasm/src/ratchet.rs`, `wasm/src/sender_key.rs`)
//! - Multi-chain Sender Key receiver store and TTL pruning (`wasm/src/sender_key.rs`)
//! - Concrete cryptographic primitives and WASM bindings (`wasm/src/lib.rs`)

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

pub const PROTOCOL_VERSION: u8 = 1;

pub const SUITE_MLDSA65_ED25519_V1: &[u8] = b"mldsa65-ed25519-v1";
pub const CIPHER_SUITE_PQXDH_DR: &[u8] = b"pqxdh-dr-v1";
pub const CIPHER_SUITE_SENDER_KEY: &[u8] = b"sender-key-v1";
pub const CIPHER_SUITE_SK_DIST: &[u8] = b"sk-dist-v1";

pub const DIRECTION_REQUEST: &[u8] = b"request";
pub const DIRECTION_RESPONSE: &[u8] = b"response";

pub const X25519_PUB_SIZE: usize = 32;
pub const MLKEM768_PUB_SIZE: usize = 1184;
pub const MLKEM768_CT_SIZE: usize = 1088;
pub const ED25519_PUB_SIZE: usize = 32;
pub const ED25519_SEED_SIZE: usize = 32;
pub const ED25519_SIG_SIZE: usize = 64;
pub const MLDSA65_PUB_SIZE: usize = 1952;
pub const MLDSA65_SIG_SIZE: usize = 3309;
pub const SERVER_PUB_SIZE: usize = 4 + MLDSA65_PUB_SIZE + ED25519_PUB_SIZE;
pub const SERVER_SIG_SIZE: usize = 4 + MLDSA65_SIG_SIZE + ED25519_SIG_SIZE;
pub const SHA256_SIZE: usize = 32;
pub const AEAD_NONCE_SIZE: usize = 12;
pub const AEAD_TAG_SIZE: usize = 16;
pub const KEY_SIZE: usize = 32;
pub const DR_FLAG_STEADY: u8 = 0x00;
pub const DR_FLAG_INIT: u8 = 0x01;
pub const DR_BASE_HEADER_SIZE: usize = 1 + X25519_PUB_SIZE + 8;
pub const MAX_ENCRYPTED_HEADER_BYTES: usize = 16384;
pub const MAX_SKIP: usize = 1000;
pub const PADDING_BUCKET_SIZE: usize = 256;

pub const SENDER_KEY_CHAIN_ID_SIZE: usize = 16;
pub const SENDER_KEY_CORE_HEADER_SIZE: usize = SENDER_KEY_CHAIN_ID_SIZE + 4;
pub const SENDER_KEY_HEADER_SIZE: usize = SENDER_KEY_CORE_HEADER_SIZE + ED25519_SIG_SIZE;
pub const SENDER_KEY_MAX_MESSAGES: u32 = 100;
pub const SENDER_KEY_MAX_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
pub const SENDER_KEY_MAX_PREV_CHAINS: usize = 3;
pub const SK_DIST_BODY_SIZE: usize = 88;
pub const GROUP_META_BODY_SIZE: usize = 36;

pub const DOMAIN_SERVER_KEY: &[u8] = b"wicket-server-key-v1\x00";
pub const DOMAIN_PEER_ENVELOPE: &[u8] = b"wicket-peer-envelope-v2\x00";
pub const DOMAIN_OWNER_ID: &[u8] = b"wicket-owner-id-v1\x00";
pub const DOMAIN_OWNER_E2EE_BINDING: &[u8] = b"wicket-owner-e2ee-binding-v1\x00";
pub const DOMAIN_SIGNED_PREKEY: &[u8] = b"wicket-signed-prekey-v1\x00";
pub const DOMAIN_ONETIME_PREKEY: &[u8] = b"wicket-onetime-prekey-v1\x00";
pub const DOMAIN_PQXDH: &[u8] = b"wicket-pqxdh-v1\x00";
pub const DOMAIN_DR_ROOT: &[u8] = b"wicket-dr-root-v1";
pub const DOMAIN_DR_CHAIN: &[u8] = b"wicket-dr-chain-v1";
pub const DOMAIN_DR_MSG: &[u8] = b"wicket-dr-msg-v1";
pub const DOMAIN_DR_AAD: &[u8] = b"wicket-dr-aad-v1\x00";
pub const DOMAIN_GROUP_META: &[u8] = b"wicket-group-meta-v1";
pub const DOMAIN_GROUP_NAME: &[u8] = b"wicket-group-name-v1\x00";
pub const DOMAIN_SK_CHAIN: &[u8] = b"wicket-sk-chain-v1";
pub const DOMAIN_SK_MSG: &[u8] = b"wicket-sk-msg-v1";
pub const DOMAIN_SK_AAD: &[u8] = b"wicket-sk-aad-v1\x00";
pub const DOMAIN_SK_SIG: &[u8] = b"wicket-sk-sig-v1\x00";
pub const DOMAIN_VAULT: &[u8] = b"wicket-vault-v1";
pub const DOMAIN_VAULT_AAD: &[u8] = b"wicket-vault-aad-v1\x00";
pub const DOMAIN_RATCHET_STATE: &[u8] = b"wicket-ratchet-state-v1";
pub const DOMAIN_RATCHET_STATE_AAD: &[u8] = b"wicket-ratchet-state-aad-v1\x00";
pub const DOMAIN_CONTACT_NICKNAME: &[u8] = b"wicket-contact-nickname-v1";
pub const DOMAIN_CONTACT_NICKNAME_AAD: &[u8] = b"wicket-contact-nickname-aad-v1\x00";
pub const DOMAIN_PRF_WRAP: &[u8] = b"wicket-prf-wrap-v1";
pub const DOMAIN_OWNER_KEY_VAULT: &[u8] = b"wicket-owner-key-vault-v1";
pub const DOMAIN_ID_X25519: &[u8] = b"wicket-id-x25519-v1";
pub const DOMAIN_ID_MLKEM768: &[u8] = b"wicket-id-mlkem768-v1";
pub const DOMAIN_ID_ED25519: &[u8] = b"wicket-id-ed25519-v1";
pub const DOMAIN_RECOVERY_KIT: &[u8] = b"wicket-recovery-kit-v1";
pub const DOMAIN_KEY_ROTATION: &[u8] = b"wicket-key-rotation-v1\x00";
pub const PAIRING_V2_VERSION: u8 = 0x02;
pub const PAIRING_SEALED_SIZE: usize = 1 + X25519_PUB_SIZE + AEAD_NONCE_SIZE + KEY_SIZE + AEAD_TAG_SIZE;
pub const DOMAIN_PAIRING_KDF: &[u8] = b"wicket-pairing-v2";
pub const DOMAIN_PAIRING_AAD: &[u8] = b"wicket-pairing-v2-aad\x00";
pub const DOMAIN_PAIRING_SAS: &[u8] = b"wicket-pairing-sas-v2\x00";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoError {
    UnsupportedSuite,
    InvalidKey,
    InvalidSignature,
    InvalidEnvelope,
    KeyIdMismatch,
    TimestampOutOfWindow,
    InvalidPrekeyId,
    MissingBinding,
    InvalidBinding,
    AeadFailed,
    InvalidHeader,
    InvalidPadding,
    InvalidCipherSuite,
    ReplayRejected,
    MaxSkipExceeded,
    DuplicateOrStaleMessage,
    ChainExhausted,
    SenderKeyMismatch,
    InvalidGroupMetaVersion,
    MetaKeyConflict,
    StaleMetaKeyVersion,
    InvalidUtf8,
    InvalidState,
}

pub const PQXDH_F: &[u8; 32] = &[0xff; 32];

pub trait HashSha256 {
    fn sha256(&self, data: &[u8]) -> [u8; SHA256_SIZE];
}

pub trait ByteOps {
    fn constant_time_eq(&self, a: &[u8], b: &[u8]) -> bool;
    fn is_all_zero(&self, data: &[u8]) -> bool;
    fn has_len(&self, data: &[u8], expected: usize) -> bool;
    fn len_in_range(&self, data: &[u8], min: usize, max: usize) -> bool;
    fn split_at<'a>(&self, data: &'a [u8], mid: usize) -> (&'a [u8], &'a [u8]);
    fn base64url_encode_no_pad(&self, data: &[u8]) -> Vec<u8>;
}

pub trait HybridSignVerify {
    fn verify_hybrid(&self, pub_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

pub trait Ed25519Verify {
    fn verify_ed25519(&self, pub_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

pub trait Ed25519Sign {
    fn sign_ed25519(&self, priv_seed: &[u8], message: &[u8]) -> Result<[u8; ED25519_SIG_SIZE], ProtoError>;
}

pub trait HkdfSha256 {
    fn hkdf_sha256(&self, ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, ProtoError>;
}

pub trait Aead {
    fn seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtoError>;

    fn open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtoError>;
}

pub trait X25519Dh {
    fn x25519_dh(
        &self,
        priv_bytes: &[u8],
        pub_bytes: &[u8],
    ) -> Result<[u8; X25519_PUB_SIZE], ProtoError>;
}

pub trait MlKem768 {
    fn ml_kem_encapsulate(&self, ek_pub: &[u8]) -> Result<(Vec<u8>, [u8; KEY_SIZE]), ProtoError>;
    fn ml_kem_decapsulate(&self, dk_seed: &[u8], ct: &[u8]) -> Result<[u8; KEY_SIZE], ProtoError>;
}

pub trait ArrayConv {
    fn slice_to_32(&self, data: &[u8]) -> Result<[u8; KEY_SIZE], ProtoError>;
    fn split_two_32(&self, data: &[u8]) -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), ProtoError>;
}

pub fn protocol_version() -> u8 {
    PROTOCOL_VERSION
}

pub fn is_supported_version(version: u8) -> bool {
    version == PROTOCOL_VERSION
}

pub fn append_be32(out: &mut Vec<u8>, val: u32) {
    let bytes = val.to_be_bytes();
    out.extend_from_slice(&bytes);
}

pub fn append_be64(out: &mut Vec<u8>, val: i64) {
    let bytes = (val as u64).to_be_bytes();
    out.extend_from_slice(&bytes);
}

pub fn append_lp(out: &mut Vec<u8>, data: &[u8]) {
    append_be32(out, data.len() as u32);
    out.extend_from_slice(data);
}

pub fn compute_server_key_id<H: HashSha256 + ByteOps>(
    crypto: &H,
    suite_id: &[u8],
    canonical_pub_key: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(suite_id.len() + 1 + canonical_pub_key.len());
    buf.extend_from_slice(suite_id);
    buf.push(0x00);
    buf.extend_from_slice(canonical_pub_key);
    let digest = crypto.sha256(&buf);
    crypto.base64url_encode_no_pad(&digest)
}

pub fn validate_owner_identity_pubs<B: ByteOps>(
    ops: &B,
    x25519_pub: &[u8],
    mlkem768_pub: &[u8],
    ed25519_pub: &[u8],
) -> Result<(), ProtoError> {
    if !ops.has_len(x25519_pub, X25519_PUB_SIZE)
        || !ops.has_len(mlkem768_pub, MLKEM768_PUB_SIZE)
        || !ops.has_len(ed25519_pub, ED25519_PUB_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }
    if ops.is_all_zero(x25519_pub) || ops.is_all_zero(mlkem768_pub) || ops.is_all_zero(ed25519_pub) {
        return Err(ProtoError::InvalidKey);
    }
    Ok(())
}

pub fn compute_owner_identity_id<C: HashSha256 + ByteOps>(
    crypto: &C,
    x25519_pub: &[u8],
    mlkem768_pub: &[u8],
    ed25519_pub: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    validate_owner_identity_pubs(crypto, x25519_pub, mlkem768_pub, ed25519_pub)?;
    let mut buf = Vec::with_capacity(
        DOMAIN_OWNER_ID.len() + 12 + x25519_pub.len() + mlkem768_pub.len() + ed25519_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_OWNER_ID);
    append_lp(&mut buf, x25519_pub);
    append_lp(&mut buf, mlkem768_pub);
    append_lp(&mut buf, ed25519_pub);
    let digest = crypto.sha256(&buf);
    Ok(crypto.base64url_encode_no_pad(&digest))
}

pub fn build_owner_e2ee_binding_transcript<B: ByteOps>(
    ops: &B,
    signing_key_id: &[u8],
    x25519_pub: &[u8],
    mlkem768_pub: &[u8],
    ed25519_pub: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if signing_key_id.is_empty() {
        return Err(ProtoError::MissingBinding);
    }
    validate_owner_identity_pubs(ops, x25519_pub, mlkem768_pub, ed25519_pub)?;
    let mut buf = Vec::with_capacity(
        DOMAIN_OWNER_E2EE_BINDING.len()
            + 16
            + signing_key_id.len()
            + x25519_pub.len()
            + mlkem768_pub.len()
            + ed25519_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_OWNER_E2EE_BINDING);
    append_lp(&mut buf, signing_key_id);
    append_lp(&mut buf, x25519_pub);
    append_lp(&mut buf, mlkem768_pub);
    append_lp(&mut buf, ed25519_pub);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_owner_e2ee_binding<C: HashSha256 + ByteOps + HybridSignVerify>(
    crypto: &C,
    suite_id: &[u8],
    server_pub_key: &[u8],
    signing_key_id: &[u8],
    server_signature: &[u8],
    identity_x25519_pub: &[u8],
    identity_mlkem768_pub: &[u8],
    identity_ed25519_pub: &[u8],
) -> Result<(), ProtoError> {
    if signing_key_id.is_empty() || server_signature.is_empty() {
        return Err(ProtoError::MissingBinding);
    }
    if server_pub_key.is_empty() || crypto.is_all_zero(server_pub_key) {
        return Err(ProtoError::InvalidKey);
    }
    if !crypto.constant_time_eq(suite_id, SUITE_MLDSA65_ED25519_V1) {
        return Err(ProtoError::UnsupportedSuite);
    }
    let expected_key_id = compute_server_key_id(crypto, suite_id, server_pub_key);
    if !crypto.constant_time_eq(signing_key_id, &expected_key_id) {
        return Err(ProtoError::KeyIdMismatch);
    }
    let transcript = build_owner_e2ee_binding_transcript(
        crypto,
        signing_key_id,
        identity_x25519_pub,
        identity_mlkem768_pub,
        identity_ed25519_pub,
    )?;
    if !crypto.verify_hybrid(server_pub_key, &transcript, server_signature) {
        return Err(ProtoError::InvalidSignature);
    }
    Ok(())
}

pub fn build_signed_prekey_transcript<B: ByteOps>(
    ops: &B,
    spk_x25519_pub: &[u8],
    spk_mlkem768_pub: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !ops.has_len(spk_x25519_pub, X25519_PUB_SIZE)
        || !ops.has_len(spk_mlkem768_pub, MLKEM768_PUB_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }
    if ops.is_all_zero(spk_x25519_pub) || ops.is_all_zero(spk_mlkem768_pub) {
        return Err(ProtoError::InvalidKey);
    }
    let mut buf = Vec::with_capacity(
        DOMAIN_SIGNED_PREKEY.len() + 8 + spk_x25519_pub.len() + spk_mlkem768_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_SIGNED_PREKEY);
    append_lp(&mut buf, spk_x25519_pub);
    append_lp(&mut buf, spk_mlkem768_pub);
    Ok(buf)
}

pub fn verify_signed_prekey<V: ByteOps + Ed25519Verify>(
    verifier: &V,
    identity_ed25519_pub: &[u8],
    spk_x25519_pub: &[u8],
    spk_mlkem768_pub: &[u8],
    signature: &[u8],
) -> Result<(), ProtoError> {
    if !verifier.has_len(identity_ed25519_pub, ED25519_PUB_SIZE)
        || verifier.is_all_zero(identity_ed25519_pub)
    {
        return Err(ProtoError::InvalidKey);
    }
    if !verifier.has_len(signature, ED25519_SIG_SIZE) {
        return Err(ProtoError::InvalidSignature);
    }
    let transcript = build_signed_prekey_transcript(verifier, spk_x25519_pub, spk_mlkem768_pub)?;
    if !verifier.verify_ed25519(identity_ed25519_pub, &transcript, signature) {
        return Err(ProtoError::InvalidSignature);
    }
    Ok(())
}

pub fn build_onetime_prekey_transcript<B: ByteOps>(
    ops: &B,
    prekey_id: u32,
    opk_x25519_pub: &[u8],
    opk_mlkem768_pub: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if prekey_id == 0 {
        return Err(ProtoError::InvalidPrekeyId);
    }
    if !ops.has_len(opk_x25519_pub, X25519_PUB_SIZE)
        || !ops.has_len(opk_mlkem768_pub, MLKEM768_PUB_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }
    if ops.is_all_zero(opk_x25519_pub) || ops.is_all_zero(opk_mlkem768_pub) {
        return Err(ProtoError::InvalidKey);
    }
    let mut buf = Vec::with_capacity(
        DOMAIN_ONETIME_PREKEY.len() + 12 + opk_x25519_pub.len() + opk_mlkem768_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_ONETIME_PREKEY);
    append_be32(&mut buf, prekey_id);
    append_lp(&mut buf, opk_x25519_pub);
    append_lp(&mut buf, opk_mlkem768_pub);
    Ok(buf)
}

pub fn sign_onetime_prekey<S: ByteOps + Ed25519Sign>(
    signer: &S,
    identity_ed25519_seed: &[u8],
    prekey_id: u32,
    opk_x25519_pub: &[u8],
    opk_mlkem768_pub: &[u8],
) -> Result<[u8; ED25519_SIG_SIZE], ProtoError> {
    if !signer.has_len(identity_ed25519_seed, ED25519_SEED_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let transcript =
        build_onetime_prekey_transcript(signer, prekey_id, opk_x25519_pub, opk_mlkem768_pub)?;
    signer.sign_ed25519(identity_ed25519_seed, &transcript)
}

pub fn verify_onetime_prekey<V: ByteOps + Ed25519Verify>(
    verifier: &V,
    identity_ed25519_pub: &[u8],
    prekey_id: u32,
    opk_x25519_pub: &[u8],
    opk_mlkem768_pub: &[u8],
    signature: &[u8],
) -> Result<(), ProtoError> {
    if !verifier.has_len(identity_ed25519_pub, ED25519_PUB_SIZE)
        || verifier.is_all_zero(identity_ed25519_pub)
    {
        return Err(ProtoError::InvalidKey);
    }
    if !verifier.has_len(signature, ED25519_SIG_SIZE) {
        return Err(ProtoError::InvalidSignature);
    }
    let transcript =
        build_onetime_prekey_transcript(verifier, prekey_id, opk_x25519_pub, opk_mlkem768_pub)?;
    if !verifier.verify_ed25519(identity_ed25519_pub, &transcript, signature) {
        return Err(ProtoError::InvalidSignature);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn build_signed_envelope_transcript<B: ByteOps>(
    ops: &B,
    procedure: &[u8],
    direction: &[u8],
    suite_id: &[u8],
    key_id: &[u8],
    timestamp_unix: i64,
    audience: &[u8],
    request_hash: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let is_request = ops.constant_time_eq(direction, DIRECTION_REQUEST);
    let is_response = ops.constant_time_eq(direction, DIRECTION_RESPONSE);
    if !is_request && !is_response {
        return Err(ProtoError::InvalidEnvelope);
    }
    if procedure.is_empty() || suite_id.is_empty() || key_id.is_empty() || audience.is_empty() {
        return Err(ProtoError::InvalidEnvelope);
    }
    if is_request && !request_hash.is_empty() {
        return Err(ProtoError::InvalidEnvelope);
    }
    if is_response && !ops.has_len(request_hash, SHA256_SIZE) {
        return Err(ProtoError::InvalidEnvelope);
    }
    let mut buf = Vec::with_capacity(
        DOMAIN_PEER_ENVELOPE.len()
            + 28
            + 8
            + procedure.len()
            + direction.len()
            + suite_id.len()
            + key_id.len()
            + audience.len()
            + request_hash.len()
            + payload.len(),
    );
    buf.extend_from_slice(DOMAIN_PEER_ENVELOPE);
    append_lp(&mut buf, procedure);
    append_lp(&mut buf, direction);
    append_lp(&mut buf, suite_id);
    append_lp(&mut buf, key_id);
    append_be64(&mut buf, timestamp_unix);
    append_lp(&mut buf, audience);
    append_lp(&mut buf, request_hash);
    append_lp(&mut buf, payload);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_signed_envelope<C: HashSha256 + ByteOps + HybridSignVerify>(
    crypto: &C,
    procedure: &[u8],
    direction: &[u8],
    suite_id: &[u8],
    key_id: &[u8],
    timestamp_unix: i64,
    audience: &[u8],
    request_hash: &[u8],
    payload: &[u8],
    signature: &[u8],
    expected_pub_key: &[u8],
) -> Result<(), ProtoError> {
    if signature.is_empty() {
        return Err(ProtoError::InvalidEnvelope);
    }
    if expected_pub_key.is_empty() || crypto.is_all_zero(expected_pub_key) {
        return Err(ProtoError::InvalidKey);
    }
    if timestamp_unix <= 0 {
        return Err(ProtoError::TimestampOutOfWindow);
    }
    if !crypto.constant_time_eq(suite_id, SUITE_MLDSA65_ED25519_V1) {
        return Err(ProtoError::UnsupportedSuite);
    }
    let expected_key_id = compute_server_key_id(crypto, suite_id, expected_pub_key);
    if !crypto.constant_time_eq(key_id, &expected_key_id) {
        return Err(ProtoError::KeyIdMismatch);
    }
    let transcript = build_signed_envelope_transcript(
        crypto,
        procedure,
        direction,
        suite_id,
        key_id,
        timestamp_unix,
        audience,
        request_hash,
        payload,
    )?;
    if !crypto.verify_hybrid(expected_pub_key, &transcript, signature) {
        return Err(ProtoError::InvalidSignature);
    }
    Ok(())
}

pub fn build_dr_aad(
    cipher_suite: &[u8],
    sender_identity_id: &[u8],
    recipient_identity_id: &[u8],
    conversation_id: &[u8],
    message_id: &[u8],
    header: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_DR_AAD.len()
            + 24
            + cipher_suite.len()
            + sender_identity_id.len()
            + recipient_identity_id.len()
            + conversation_id.len()
            + message_id.len()
            + header.len(),
    );
    buf.extend_from_slice(DOMAIN_DR_AAD);
    append_lp(&mut buf, cipher_suite);
    append_lp(&mut buf, sender_identity_id);
    append_lp(&mut buf, recipient_identity_id);
    append_lp(&mut buf, conversation_id);
    append_lp(&mut buf, message_id);
    append_lp(&mut buf, header);
    buf
}

pub fn build_sk_aad(
    sender_identity_id: &[u8],
    group_id: &[u8],
    message_id: &[u8],
    core_header: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_SK_AAD.len()
            + 20
            + CIPHER_SUITE_SENDER_KEY.len()
            + sender_identity_id.len()
            + group_id.len()
            + message_id.len()
            + core_header.len(),
    );
    buf.extend_from_slice(DOMAIN_SK_AAD);
    append_lp(&mut buf, CIPHER_SUITE_SENDER_KEY);
    append_lp(&mut buf, sender_identity_id);
    append_lp(&mut buf, group_id);
    append_lp(&mut buf, message_id);
    append_lp(&mut buf, core_header);
    buf
}

pub fn build_sk_sig_transcript(aad: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(DOMAIN_SK_SIG.len() + 12 + aad.len() + nonce.len() + ciphertext.len());
    buf.extend_from_slice(DOMAIN_SK_SIG);
    append_lp(&mut buf, aad);
    append_lp(&mut buf, nonce);
    append_lp(&mut buf, ciphertext);
    buf
}

pub fn build_group_name_aad(group_id: &[u8], version: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_GROUP_NAME.len() + 8 + group_id.len());
    buf.extend_from_slice(DOMAIN_GROUP_NAME);
    append_lp(&mut buf, group_id);
    append_be32(&mut buf, version);
    buf
}

pub fn build_vault_aad(conversation_id: &[u8], message_id: &[u8]) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(DOMAIN_VAULT_AAD.len() + 8 + conversation_id.len() + message_id.len());
    buf.extend_from_slice(DOMAIN_VAULT_AAD);
    append_lp(&mut buf, conversation_id);
    append_lp(&mut buf, message_id);
    buf
}

pub fn build_ratchet_state_aad(session_id: &[u8], version: i64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_RATCHET_STATE_AAD.len() + 12 + session_id.len());
    buf.extend_from_slice(DOMAIN_RATCHET_STATE_AAD);
    append_lp(&mut buf, session_id);
    append_be64(&mut buf, version);
    buf
}

pub fn build_contact_nickname_aad(peer_public_id: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_CONTACT_NICKNAME_AAD.len() + 4 + peer_public_id.len());
    buf.extend_from_slice(DOMAIN_CONTACT_NICKNAME_AAD);
    append_lp(&mut buf, peer_public_id);
    buf
}

pub fn build_prf_wrap_aad(prf_credential_id: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_OWNER_KEY_VAULT.len() + 4 + prf_credential_id.len());
    buf.extend_from_slice(DOMAIN_OWNER_KEY_VAULT);
    append_lp(&mut buf, prf_credential_id);
    buf
}

pub fn build_pqxdh_ikm(
    dh1: &[u8],
    dh2: &[u8],
    dh3: &[u8],
    dh4: &[u8],
    kem_ss: &[u8],
) -> Vec<u8> {
    let mut ikm =
        Vec::with_capacity(PQXDH_F.len() + dh1.len() + dh2.len() + dh3.len() + dh4.len() + kem_ss.len());
    ikm.extend_from_slice(PQXDH_F);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    ikm.extend_from_slice(dh4);
    ikm.extend_from_slice(kem_ss);
    ikm
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqxdhInfoMode<'a> {
    /// Precondition: `id != 0`. Callers parsing untrusted or wire inputs must
    /// construct via [`PqxdhInfoMode::from_wire`].
    WithOneTimePreKey {
        id: u32,
        x25519_pub: &'a [u8],
        mlkem768_pub: &'a [u8],
    },
    SignedPreKeyOnly,
}

impl<'a> PqxdhInfoMode<'a> {
    pub fn from_wire(
        onetime_prekey_id: u32,
        bob_opk_x25519_pub: &'a [u8],
        bob_opk_mlkem768_pub: &'a [u8],
    ) -> Result<Self, ProtoError> {
        if onetime_prekey_id == 0 {
            if !bob_opk_x25519_pub.is_empty() || !bob_opk_mlkem768_pub.is_empty() {
                return Err(ProtoError::InvalidState);
            }
            Ok(Self::SignedPreKeyOnly)
        } else {
            Ok(Self::WithOneTimePreKey {
                id: onetime_prekey_id,
                x25519_pub: bob_opk_x25519_pub,
                mlkem768_pub: bob_opk_mlkem768_pub,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqxdhInitMode<'a> {
    WithOneTimePreKey {
        id: u32,
        x25519_pub: &'a [u8],
        mlkem768_pub: &'a [u8],
        sig: &'a [u8],
    },
    SignedPreKeyOnly,
}

impl<'a> PqxdhInitMode<'a> {
    pub fn from_wire(
        onetime_prekey_id: u32,
        bob_opk_x25519_pub: &'a [u8],
        bob_opk_mlkem768_pub: &'a [u8],
        bob_opk_sig: &'a [u8],
    ) -> Result<Self, ProtoError> {
        if onetime_prekey_id == 0 {
            if !bob_opk_x25519_pub.is_empty()
                || !bob_opk_mlkem768_pub.is_empty()
                || !bob_opk_sig.is_empty()
            {
                return Err(ProtoError::InvalidState);
            }
            Ok(Self::SignedPreKeyOnly)
        } else {
            Ok(Self::WithOneTimePreKey {
                id: onetime_prekey_id,
                x25519_pub: bob_opk_x25519_pub,
                mlkem768_pub: bob_opk_mlkem768_pub,
                sig: bob_opk_sig,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqxdhRespondMode<'a> {
    WithOneTimePreKey {
        id: u32,
        x25519_priv: &'a [u8],
        x25519_pub: &'a [u8],
        mlkem768_seed: &'a [u8],
        mlkem768_pub: &'a [u8],
    },
    SignedPreKeyOnly,
}

impl<'a> PqxdhRespondMode<'a> {
    pub fn from_wire(
        onetime_prekey_id: u32,
        bob_opk_x25519_priv: &'a [u8],
        bob_opk_x25519_pub: &'a [u8],
        bob_opk_mlkem768_seed: &'a [u8],
        bob_opk_mlkem768_pub: &'a [u8],
    ) -> Result<Self, ProtoError> {
        if onetime_prekey_id == 0 {
            if !bob_opk_x25519_priv.is_empty()
                || !bob_opk_x25519_pub.is_empty()
                || !bob_opk_mlkem768_seed.is_empty()
                || !bob_opk_mlkem768_pub.is_empty()
            {
                return Err(ProtoError::InvalidState);
            }
            Ok(Self::SignedPreKeyOnly)
        } else {
            Ok(Self::WithOneTimePreKey {
                id: onetime_prekey_id,
                x25519_priv: bob_opk_x25519_priv,
                x25519_pub: bob_opk_x25519_pub,
                mlkem768_seed: bob_opk_mlkem768_seed,
                mlkem768_pub: bob_opk_mlkem768_pub,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_pqxdh_info(
    alice_signing_key_id: &[u8],
    bob_signing_key_id: &[u8],
    alice_id_x25519: &[u8],
    alice_id_mlkem768: &[u8],
    alice_id_ed25519: &[u8],
    bob_id_x25519: &[u8],
    bob_id_mlkem768: &[u8],
    bob_id_ed25519: &[u8],
    bob_spk_x25519: &[u8],
    bob_spk_mlkem768: &[u8],
    mode: PqxdhInfoMode<'_>,
    ek_a_pub: &[u8],
    kem_ct: &[u8],
) -> Vec<u8> {
    let empty: &[u8] = &[];
    let (onetime_prekey_id, opk_x, opk_kem) = match mode {
        PqxdhInfoMode::WithOneTimePreKey {
            id,
            x25519_pub,
            mlkem768_pub,
        } => (id, x25519_pub, mlkem768_pub),
        PqxdhInfoMode::SignedPreKeyOnly => (0u32, empty, empty),
    };
    let mut buf = Vec::with_capacity(
        DOMAIN_PQXDH.len()
            + 64
            + alice_signing_key_id.len()
            + bob_signing_key_id.len()
            + alice_id_x25519.len()
            + alice_id_mlkem768.len()
            + alice_id_ed25519.len()
            + bob_id_x25519.len()
            + bob_id_mlkem768.len()
            + bob_id_ed25519.len()
            + bob_spk_x25519.len()
            + bob_spk_mlkem768.len()
            + opk_x.len()
            + opk_kem.len()
            + ek_a_pub.len()
            + kem_ct.len(),
    );
    buf.extend_from_slice(DOMAIN_PQXDH);
    append_lp(&mut buf, alice_signing_key_id);
    append_lp(&mut buf, bob_signing_key_id);
    append_lp(&mut buf, alice_id_x25519);
    append_lp(&mut buf, alice_id_mlkem768);
    append_lp(&mut buf, alice_id_ed25519);
    append_lp(&mut buf, bob_id_x25519);
    append_lp(&mut buf, bob_id_mlkem768);
    append_lp(&mut buf, bob_id_ed25519);
    append_lp(&mut buf, bob_spk_x25519);
    append_lp(&mut buf, bob_spk_mlkem768);
    append_be32(&mut buf, onetime_prekey_id);
    append_lp(&mut buf, opk_x);
    append_lp(&mut buf, opk_kem);
    append_lp(&mut buf, ek_a_pub);
    append_lp(&mut buf, kem_ct);
    buf
}

pub fn compute_accepted_init_fingerprint<H: HashSha256>(
    crypto: &H,
    ek_a_pub: &[u8],
    kem_ct: &[u8],
) -> Result<[u8; SHA256_SIZE], ProtoError> {
    if ek_a_pub.len() != X25519_PUB_SIZE || kem_ct.len() != MLKEM768_CT_SIZE {
        return Err(ProtoError::InvalidHeader);
    }
    let mut buf = Vec::with_capacity(ek_a_pub.len() + kem_ct.len());
    buf.extend_from_slice(ek_a_pub);
    buf.extend_from_slice(kem_ct);
    Ok(crypto.sha256(&buf))
}

pub struct PqxdhInitParams<'a> {
    pub suite_id: &'a [u8],
    pub alice_signing_key_id: &'a [u8],
    pub bob_signing_key_id: &'a [u8],
    pub bob_server_pub_key: &'a [u8],
    pub bob_binding_signing_key_id: &'a [u8],
    pub bob_binding_signature: &'a [u8],
    pub alice_id_x25519_priv: &'a [u8],
    pub alice_id_x25519_pub: &'a [u8],
    pub alice_id_mlkem768_pub: &'a [u8],
    pub alice_id_ed25519_pub: &'a [u8],
    pub bob_id_x25519_pub: &'a [u8],
    pub bob_id_mlkem768_pub: &'a [u8],
    pub bob_id_ed25519_pub: &'a [u8],
    pub bob_spk_x25519_pub: &'a [u8],
    pub bob_spk_mlkem768_pub: &'a [u8],
    pub bob_spk_sig: &'a [u8],
    pub mode: PqxdhInitMode<'a>,
    pub ek_a_priv: &'a [u8],
    pub ek_a_pub: &'a [u8],
}

pub struct PqxdhInitResult {
    pub shared_secret: [u8; KEY_SIZE],
    pub ephemeral_x25519_pub: [u8; X25519_PUB_SIZE],
    pub kem_ciphertext: Vec<u8>,
    pub onetime_prekey_id: u32,
}

pub fn pqxdh_initiate<
    C: HashSha256 + ByteOps + HybridSignVerify + Ed25519Verify + HkdfSha256 + X25519Dh + MlKem768 + ArrayConv,
>(
    crypto: &C,
    p: &PqxdhInitParams<'_>,
) -> Result<PqxdhInitResult, ProtoError> {
    if p.bob_binding_signing_key_id.is_empty() || p.bob_binding_signature.is_empty() {
        return Err(ProtoError::MissingBinding);
    }
    if !crypto.constant_time_eq(p.bob_signing_key_id, p.bob_binding_signing_key_id) {
        return Err(ProtoError::KeyIdMismatch);
    }
    validate_owner_identity_pubs(
        crypto,
        p.alice_id_x25519_pub,
        p.alice_id_mlkem768_pub,
        p.alice_id_ed25519_pub,
    )?;
    verify_owner_e2ee_binding(
        crypto,
        p.suite_id,
        p.bob_server_pub_key,
        p.bob_binding_signing_key_id,
        p.bob_binding_signature,
        p.bob_id_x25519_pub,
        p.bob_id_mlkem768_pub,
        p.bob_id_ed25519_pub,
    )?;
    verify_signed_prekey(
        crypto,
        p.bob_id_ed25519_pub,
        p.bob_spk_x25519_pub,
        p.bob_spk_mlkem768_pub,
        p.bob_spk_sig,
    )?;
    match p.mode {
        PqxdhInitMode::WithOneTimePreKey {
            id,
            x25519_pub,
            mlkem768_pub,
            sig,
        } => {
            verify_onetime_prekey(
                crypto,
                p.bob_id_ed25519_pub,
                id,
                x25519_pub,
                mlkem768_pub,
                sig,
            )?;
        }
        PqxdhInitMode::SignedPreKeyOnly => {}
    }
    if !crypto.has_len(p.alice_id_x25519_priv, X25519_PUB_SIZE)
        || !crypto.has_len(p.ek_a_priv, X25519_PUB_SIZE)
        || !crypto.has_len(p.ek_a_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(p.ek_a_pub)
    {
        return Err(ProtoError::InvalidKey);
    }

    let dh1 = crypto.x25519_dh(p.alice_id_x25519_priv, p.bob_spk_x25519_pub)?;
    let dh2 = crypto.x25519_dh(p.ek_a_priv, p.bob_id_x25519_pub)?;
    let dh3 = crypto.x25519_dh(p.ek_a_priv, p.bob_spk_x25519_pub)?;

    let (dh4_vec, kem_target, info_mode, out_opk_id): (Vec<u8>, &[u8], PqxdhInfoMode<'_>, u32) =
        match p.mode {
            PqxdhInitMode::WithOneTimePreKey {
                id,
                x25519_pub,
                mlkem768_pub,
                ..
            } => {
                let dh4 = crypto.x25519_dh(p.ek_a_priv, x25519_pub)?;
                (
                    dh4.to_vec(),
                    mlkem768_pub,
                    PqxdhInfoMode::WithOneTimePreKey {
                        id,
                        x25519_pub,
                        mlkem768_pub,
                    },
                    id,
                )
            }
            PqxdhInitMode::SignedPreKeyOnly => (
                Vec::new(),
                p.bob_spk_mlkem768_pub,
                PqxdhInfoMode::SignedPreKeyOnly,
                0,
            ),
        };

    let (kem_ct, kem_ss) = crypto.ml_kem_encapsulate(kem_target)?;
    if !crypto.has_len(&kem_ct, MLKEM768_CT_SIZE) {
        return Err(ProtoError::InvalidKey);
    }

    let ikm = build_pqxdh_ikm(&dh1, &dh2, &dh3, &dh4_vec, &kem_ss);
    let info = build_pqxdh_info(
        p.alice_signing_key_id,
        p.bob_signing_key_id,
        p.alice_id_x25519_pub,
        p.alice_id_mlkem768_pub,
        p.alice_id_ed25519_pub,
        p.bob_id_x25519_pub,
        p.bob_id_mlkem768_pub,
        p.bob_id_ed25519_pub,
        p.bob_spk_x25519_pub,
        p.bob_spk_mlkem768_pub,
        info_mode,
        p.ek_a_pub,
        &kem_ct,
    );
    let sk_vec = crypto.hkdf_sha256(&ikm, &[], &info, KEY_SIZE)?;
    let shared_secret = crypto.slice_to_32(&sk_vec)?;
    let ephemeral_x25519_pub = crypto.slice_to_32(p.ek_a_pub)?;
    Ok(PqxdhInitResult {
        shared_secret,
        ephemeral_x25519_pub,
        kem_ciphertext: kem_ct,
        onetime_prekey_id: out_opk_id,
    })
}

pub struct PqxdhRespondParams<'a> {
    pub suite_id: &'a [u8],
    pub alice_signing_key_id: &'a [u8],
    pub bob_signing_key_id: &'a [u8],
    pub alice_server_pub_key: &'a [u8],
    pub alice_binding_signing_key_id: &'a [u8],
    pub alice_binding_signature: &'a [u8],
    pub alice_id_x25519_pub: &'a [u8],
    pub alice_id_mlkem768_pub: &'a [u8],
    pub alice_id_ed25519_pub: &'a [u8],
    pub bob_id_x25519_priv: &'a [u8],
    pub bob_id_x25519_pub: &'a [u8],
    pub bob_id_mlkem768_pub: &'a [u8],
    pub bob_id_ed25519_pub: &'a [u8],
    pub bob_spk_x25519_priv: &'a [u8],
    pub bob_spk_x25519_pub: &'a [u8],
    pub bob_spk_mlkem768_seed: &'a [u8],
    pub bob_spk_mlkem768_pub: &'a [u8],
    pub mode: PqxdhRespondMode<'a>,
    pub ek_a_pub: &'a [u8],
    pub kem_ct: &'a [u8],
}

pub fn pqxdh_respond<
    C: HashSha256 + ByteOps + HybridSignVerify + HkdfSha256 + X25519Dh + MlKem768 + ArrayConv,
>(
    crypto: &C,
    p: &PqxdhRespondParams<'_>,
) -> Result<[u8; KEY_SIZE], ProtoError> {
    if p.alice_binding_signing_key_id.is_empty() || p.alice_binding_signature.is_empty() {
        return Err(ProtoError::MissingBinding);
    }
    if !crypto.constant_time_eq(p.alice_signing_key_id, p.alice_binding_signing_key_id) {
        return Err(ProtoError::KeyIdMismatch);
    }
    verify_owner_e2ee_binding(
        crypto,
        p.suite_id,
        p.alice_server_pub_key,
        p.alice_binding_signing_key_id,
        p.alice_binding_signature,
        p.alice_id_x25519_pub,
        p.alice_id_mlkem768_pub,
        p.alice_id_ed25519_pub,
    )?;
    validate_owner_identity_pubs(
        crypto,
        p.bob_id_x25519_pub,
        p.bob_id_mlkem768_pub,
        p.bob_id_ed25519_pub,
    )?;
    if !crypto.has_len(p.bob_id_x25519_priv, X25519_PUB_SIZE)
        || !crypto.has_len(p.bob_spk_x25519_priv, X25519_PUB_SIZE)
        || !crypto.has_len(p.bob_spk_x25519_pub, X25519_PUB_SIZE)
        || !crypto.has_len(p.bob_spk_mlkem768_pub, MLKEM768_PUB_SIZE)
        || !crypto.has_len(p.ek_a_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(p.ek_a_pub)
        || !crypto.has_len(p.kem_ct, MLKEM768_CT_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }

    let dh1 = crypto.x25519_dh(p.bob_spk_x25519_priv, p.alice_id_x25519_pub)?;
    let dh2 = crypto.x25519_dh(p.bob_id_x25519_priv, p.ek_a_pub)?;
    let dh3 = crypto.x25519_dh(p.bob_spk_x25519_priv, p.ek_a_pub)?;

    let (dh4_vec, kem_seed, info_mode): (Vec<u8>, &[u8], PqxdhInfoMode<'_>) = match p.mode {
        PqxdhRespondMode::WithOneTimePreKey {
            id,
            x25519_priv,
            x25519_pub,
            mlkem768_seed,
            mlkem768_pub,
        } => {
            if id == 0 {
                return Err(ProtoError::InvalidPrekeyId);
            }
            if !crypto.has_len(x25519_priv, X25519_PUB_SIZE)
                || !crypto.has_len(x25519_pub, X25519_PUB_SIZE)
                || !crypto.has_len(mlkem768_pub, MLKEM768_PUB_SIZE)
            {
                return Err(ProtoError::InvalidKey);
            }
            let dh4 = crypto.x25519_dh(x25519_priv, p.ek_a_pub)?;
            (
                dh4.to_vec(),
                mlkem768_seed,
                PqxdhInfoMode::WithOneTimePreKey {
                    id,
                    x25519_pub,
                    mlkem768_pub,
                },
            )
        }
        PqxdhRespondMode::SignedPreKeyOnly => (
            Vec::new(),
            p.bob_spk_mlkem768_seed,
            PqxdhInfoMode::SignedPreKeyOnly,
        ),
    };

    let kem_ss = crypto.ml_kem_decapsulate(kem_seed, p.kem_ct)?;
    let ikm = build_pqxdh_ikm(&dh1, &dh2, &dh3, &dh4_vec, &kem_ss);
    let info = build_pqxdh_info(
        p.alice_signing_key_id,
        p.bob_signing_key_id,
        p.alice_id_x25519_pub,
        p.alice_id_mlkem768_pub,
        p.alice_id_ed25519_pub,
        p.bob_id_x25519_pub,
        p.bob_id_mlkem768_pub,
        p.bob_id_ed25519_pub,
        p.bob_spk_x25519_pub,
        p.bob_spk_mlkem768_pub,
        info_mode,
        p.ek_a_pub,
        p.kem_ct,
    );
    let sk_vec = crypto.hkdf_sha256(&ikm, &[], &info, KEY_SIZE)?;
    crypto.slice_to_32(&sk_vec)
}

pub fn validate_dr_cipher_suite<B: ByteOps>(ops: &B, suite: &[u8]) -> Result<(), ProtoError> {
    if ops.constant_time_eq(suite, CIPHER_SUITE_PQXDH_DR)
        || ops.constant_time_eq(suite, CIPHER_SUITE_SK_DIST)
    {
        Ok(())
    } else {
        Err(ProtoError::InvalidCipherSuite)
    }
}

pub fn kdf_rk<K: ByteOps + HkdfSha256 + ArrayConv>(
    crypto: &K,
    root_key: &[u8],
    dh_out: &[u8],
) -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), ProtoError> {
    if !crypto.has_len(root_key, KEY_SIZE) || !crypto.has_len(dh_out, X25519_PUB_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let out = crypto.hkdf_sha256(dh_out, root_key, DOMAIN_DR_ROOT, KEY_SIZE * 2)?;
    crypto.split_two_32(&out)
}

pub fn kdf_ck<K: ByteOps + HkdfSha256 + ArrayConv>(
    crypto: &K,
    chain_key: &[u8],
) -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), ProtoError> {
    if !crypto.has_len(chain_key, KEY_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let next_ck_vec = crypto.hkdf_sha256(chain_key, &[], DOMAIN_DR_CHAIN, KEY_SIZE)?;
    let msg_key_vec = crypto.hkdf_sha256(chain_key, &[], DOMAIN_DR_MSG, KEY_SIZE)?;
    let next_ck = crypto.slice_to_32(&next_ck_vec)?;
    let msg_key = crypto.slice_to_32(&msg_key_vec)?;
    Ok((next_ck, msg_key))
}

pub struct DrStepOutput {
    pub next_chain_key: [u8; KEY_SIZE],
    pub data: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub fn ratchet_encrypt_step<C: ByteOps + HkdfSha256 + Aead + ArrayConv>(
    crypto: &C,
    cipher_suite: &[u8],
    sender_identity_id: &[u8],
    recipient_identity_id: &[u8],
    conversation_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    sending_chain_key: &[u8],
    nonce: &[u8],
    padded_plaintext: &[u8],
) -> Result<DrStepOutput, ProtoError> {
    validate_dr_cipher_suite(crypto, cipher_suite)?;
    if !crypto.len_in_range(header, DR_BASE_HEADER_SIZE, MAX_ENCRYPTED_HEADER_BYTES) {
        return Err(ProtoError::InvalidHeader);
    }
    if !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let (next_chain_key, msg_key) = kdf_ck(crypto, sending_chain_key)?;
    let aad = build_dr_aad(
        cipher_suite,
        sender_identity_id,
        recipient_identity_id,
        conversation_id,
        message_id,
        header,
    );
    let ciphertext = crypto.seal(&msg_key, nonce, &aad, padded_plaintext)?;
    Ok(DrStepOutput {
        next_chain_key,
        data: ciphertext,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn ratchet_decrypt_step<C: ByteOps + HkdfSha256 + Aead + ArrayConv>(
    crypto: &C,
    cipher_suite: &[u8],
    sender_identity_id: &[u8],
    recipient_identity_id: &[u8],
    conversation_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    receiving_chain_key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<DrStepOutput, ProtoError> {
    validate_dr_cipher_suite(crypto, cipher_suite)?;
    if !crypto.len_in_range(header, DR_BASE_HEADER_SIZE, MAX_ENCRYPTED_HEADER_BYTES) {
        return Err(ProtoError::InvalidHeader);
    }
    if !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let (next_chain_key, msg_key) = kdf_ck(crypto, receiving_chain_key)?;
    let aad = build_dr_aad(
        cipher_suite,
        sender_identity_id,
        recipient_identity_id,
        conversation_id,
        message_id,
        header,
    );
    let plaintext = crypto.open(&msg_key, nonce, &aad, ciphertext)?;
    Ok(DrStepOutput {
        next_chain_key,
        data: plaintext,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn ratchet_decrypt_with_msg_key<C: ByteOps + Aead>(
    crypto: &C,
    cipher_suite: &[u8],
    sender_identity_id: &[u8],
    recipient_identity_id: &[u8],
    conversation_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    msg_key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    validate_dr_cipher_suite(crypto, cipher_suite)?;
    if !crypto.len_in_range(header, DR_BASE_HEADER_SIZE, MAX_ENCRYPTED_HEADER_BYTES) {
        return Err(ProtoError::InvalidHeader);
    }
    if !crypto.has_len(msg_key, KEY_SIZE) || !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let aad = build_dr_aad(
        cipher_suite,
        sender_identity_id,
        recipient_identity_id,
        conversation_id,
        message_id,
        header,
    );
    crypto.open(msg_key, nonce, &aad, ciphertext)
}

pub fn kdf_sk_chain<K: ByteOps + HkdfSha256 + ArrayConv>(
    crypto: &K,
    chain_key: &[u8],
) -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), ProtoError> {
    if !crypto.has_len(chain_key, KEY_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let next_ck_vec = crypto.hkdf_sha256(chain_key, &[], DOMAIN_SK_CHAIN, KEY_SIZE)?;
    let msg_key_vec = crypto.hkdf_sha256(chain_key, &[], DOMAIN_SK_MSG, KEY_SIZE)?;
    let next_ck = crypto.slice_to_32(&next_ck_vec)?;
    let msg_key = crypto.slice_to_32(&msg_key_vec)?;
    Ok((next_ck, msg_key))
}

pub fn build_sender_key_core_header_with_ops<B: ByteOps>(
    ops: &B,
    chain_id: &[u8],
    iteration: u32,
) -> Result<Vec<u8>, ProtoError> {
    if !ops.has_len(chain_id, SENDER_KEY_CHAIN_ID_SIZE) {
        return Err(ProtoError::InvalidHeader);
    }
    let mut out = Vec::with_capacity(SENDER_KEY_CORE_HEADER_SIZE);
    out.extend_from_slice(chain_id);
    append_be32(&mut out, iteration);
    Ok(out)
}

pub fn should_rotate_sender_key(iteration: u32, created_at_unix_ms: i64, now_unix_ms: i64) -> bool {
    if iteration >= SENDER_KEY_MAX_MESSAGES {
        return true;
    }
    now_unix_ms.saturating_sub(created_at_unix_ms) >= SENDER_KEY_MAX_AGE_MS
}

pub struct SkEncryptOutput {
    pub next_chain_key: [u8; KEY_SIZE],
    pub header: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub fn sk_encrypt_step<C: ByteOps + HkdfSha256 + Aead + Ed25519Sign + ArrayConv>(
    crypto: &C,
    sender_identity_id: &[u8],
    group_id: &[u8],
    message_id: &[u8],
    chain_id: &[u8],
    iteration: u32,
    chain_key: &[u8],
    sender_ed25519_seed: &[u8],
    nonce: &[u8],
    padded_plaintext: &[u8],
) -> Result<SkEncryptOutput, ProtoError> {
    if !crypto.has_len(sender_ed25519_seed, ED25519_SEED_SIZE)
        || !crypto.has_len(nonce, AEAD_NONCE_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }
    let core_header = build_sender_key_core_header_with_ops(crypto, chain_id, iteration)?;
    let (next_chain_key, msg_key) = kdf_sk_chain(crypto, chain_key)?;
    let aad = build_sk_aad(sender_identity_id, group_id, message_id, &core_header);
    let ciphertext = crypto.seal(&msg_key, nonce, &aad, padded_plaintext)?;
    let sig_transcript = build_sk_sig_transcript(&aad, nonce, &ciphertext);
    let sig = crypto.sign_ed25519(sender_ed25519_seed, &sig_transcript)?;

    let mut header = Vec::with_capacity(SENDER_KEY_HEADER_SIZE);
    header.extend_from_slice(&core_header);
    header.extend_from_slice(&sig);
    Ok(SkEncryptOutput {
        next_chain_key,
        header,
        ciphertext,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_sk_message_signature<C: ByteOps + Ed25519Verify>(
    crypto: &C,
    sender_ed25519_pub: &[u8],
    sender_identity_id: &[u8],
    group_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<(), ProtoError> {
    if !crypto.has_len(sender_ed25519_pub, ED25519_PUB_SIZE)
        || crypto.is_all_zero(sender_ed25519_pub)
    {
        return Err(ProtoError::InvalidKey);
    }
    if !crypto.has_len(header, SENDER_KEY_HEADER_SIZE) {
        return Err(ProtoError::InvalidHeader);
    }
    if !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let (core_header, sig) = crypto.split_at(header, SENDER_KEY_CORE_HEADER_SIZE);
    let aad = build_sk_aad(sender_identity_id, group_id, message_id, core_header);
    let sig_transcript = build_sk_sig_transcript(&aad, nonce, ciphertext);
    if !crypto.verify_ed25519(sender_ed25519_pub, &sig_transcript, sig) {
        return Err(ProtoError::InvalidSignature);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn sk_decrypt_step<C: ByteOps + HkdfSha256 + Aead + Ed25519Verify + ArrayConv>(
    crypto: &C,
    sender_ed25519_pub: &[u8],
    sender_identity_id: &[u8],
    group_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    chain_key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<DrStepOutput, ProtoError> {
    verify_sk_message_signature(
        crypto,
        sender_ed25519_pub,
        sender_identity_id,
        group_id,
        message_id,
        header,
        nonce,
        ciphertext,
    )?;
    let (core_header, _) = crypto.split_at(header, SENDER_KEY_CORE_HEADER_SIZE);
    let (next_chain_key, msg_key) = kdf_sk_chain(crypto, chain_key)?;
    let aad = build_sk_aad(sender_identity_id, group_id, message_id, core_header);
    let plaintext = crypto.open(&msg_key, nonce, &aad, ciphertext)?;
    Ok(DrStepOutput {
        next_chain_key,
        data: plaintext,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn sk_decrypt_with_msg_key<C: ByteOps + Ed25519Verify + Aead>(
    crypto: &C,
    sender_ed25519_pub: &[u8],
    sender_identity_id: &[u8],
    group_id: &[u8],
    message_id: &[u8],
    header: &[u8],
    msg_key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !crypto.has_len(msg_key, KEY_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    verify_sk_message_signature(
        crypto,
        sender_ed25519_pub,
        sender_identity_id,
        group_id,
        message_id,
        header,
        nonce,
        ciphertext,
    )?;
    let (core_header, _) = crypto.split_at(header, SENDER_KEY_CORE_HEADER_SIZE);
    let aad = build_sk_aad(sender_identity_id, group_id, message_id, core_header);
    crypto.open(msg_key, nonce, &aad, ciphertext)
}

pub fn check_meta_key_version_monotonic(
    current_version: u32,
    incoming_version: u32,
) -> Result<(), ProtoError> {
    if incoming_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    if incoming_version < current_version {
        return Err(ProtoError::StaleMetaKeyVersion);
    }
    Ok(())
}

pub fn check_meta_key_never_overwrite<B: ByteOps>(
    ops: &B,
    has_existing: bool,
    existing_key: &[u8],
    incoming_key: &[u8],
) -> Result<(), ProtoError> {
    if !ops.has_len(incoming_key, KEY_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    if has_existing
        && (!ops.has_len(existing_key, KEY_SIZE) || !ops.constant_time_eq(existing_key, incoming_key))
    {
        return Err(ProtoError::MetaKeyConflict);
    }
    Ok(())
}

pub fn derive_group_meta_aead_key<K: ByteOps + HkdfSha256 + ArrayConv>(
    crypto: &K,
    meta_key_version: u32,
    meta_key: &[u8],
) -> Result<[u8; KEY_SIZE], ProtoError> {
    if meta_key_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    if !crypto.has_len(meta_key, KEY_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let out = crypto.hkdf_sha256(meta_key, &[], DOMAIN_GROUP_META, KEY_SIZE)?;
    crypto.slice_to_32(&out)
}

pub fn group_meta_encrypt_name<C: ByteOps + HkdfSha256 + Aead + ArrayConv>(
    crypto: &C,
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &[u8],
    nonce: &[u8],
    normalized_utf8_name: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let aead_key = derive_group_meta_aead_key(crypto, meta_key_version, meta_key)?;
    let aad = build_group_name_aad(group_id, meta_key_version);
    let ct = crypto.seal(&aead_key, nonce, &aad, normalized_utf8_name)?;
    let mut out = Vec::with_capacity(4 + AEAD_NONCE_SIZE + ct.len());
    append_be32(&mut out, meta_key_version);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn group_meta_decrypt_name<C: ByteOps + HkdfSha256 + Aead + ArrayConv>(
    crypto: &C,
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &[u8],
    blob_version: u32,
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if meta_key_version == 0 || blob_version != meta_key_version {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    if !crypto.has_len(nonce, AEAD_NONCE_SIZE) {
        return Err(ProtoError::InvalidKey);
    }
    let aead_key = derive_group_meta_aead_key(crypto, meta_key_version, meta_key)?;
    let aad = build_group_name_aad(group_id, blob_version);
    crypto.open(&aead_key, nonce, &aad, ciphertext)
}

pub fn compute_pairing_sas_digest<C: HashSha256 + ByteOps>(
    crypto: &C,
    session_id: &[u8],
    receiver_ephemeral_pub: &[u8],
) -> Result<[u8; SHA256_SIZE], ProtoError> {
    if session_id.is_empty() {
        return Err(ProtoError::InvalidKey);
    }
    if !crypto.has_len(receiver_ephemeral_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(receiver_ephemeral_pub)
    {
        return Err(ProtoError::InvalidKey);
    }
    let mut buf = Vec::with_capacity(
        DOMAIN_PAIRING_SAS.len() + 8 + session_id.len() + receiver_ephemeral_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_PAIRING_SAS);
    append_lp(&mut buf, session_id);
    append_lp(&mut buf, receiver_ephemeral_pub);
    Ok(crypto.sha256(&buf))
}

pub fn build_pairing_aad(
    session_id: &[u8],
    receiver_ephemeral_pub: &[u8],
    sender_ephemeral_pub: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_PAIRING_AAD.len()
            + 12
            + session_id.len()
            + receiver_ephemeral_pub.len()
            + sender_ephemeral_pub.len(),
    );
    buf.extend_from_slice(DOMAIN_PAIRING_AAD);
    append_lp(&mut buf, session_id);
    append_lp(&mut buf, receiver_ephemeral_pub);
    append_lp(&mut buf, sender_ephemeral_pub);
    buf
}

pub fn derive_pairing_key<C: ByteOps + HkdfSha256 + X25519Dh + ArrayConv>(
    crypto: &C,
    own_eph_priv: &[u8],
    peer_eph_pub: &[u8],
    session_id: &[u8],
) -> Result<[u8; KEY_SIZE], ProtoError> {
    if session_id.is_empty()
        || !crypto.has_len(own_eph_priv, X25519_PUB_SIZE)
        || !crypto.has_len(peer_eph_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(peer_eph_pub)
    {
        return Err(ProtoError::InvalidKey);
    }
    let dh = crypto.x25519_dh(own_eph_priv, peer_eph_pub)?;
    let key_vec = crypto.hkdf_sha256(&dh, session_id, DOMAIN_PAIRING_KDF, KEY_SIZE)?;
    crypto.slice_to_32(&key_vec)
}

#[allow(clippy::too_many_arguments)]
pub fn seal_pairing_master_key<C: ByteOps + HkdfSha256 + X25519Dh + Aead + ArrayConv>(
    crypto: &C,
    sender_eph_priv: &[u8],
    sender_eph_pub: &[u8],
    receiver_eph_pub: &[u8],
    session_id: &[u8],
    nonce: &[u8],
    master_key: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !crypto.has_len(sender_eph_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(sender_eph_pub)
        || !crypto.has_len(nonce, AEAD_NONCE_SIZE)
        || !crypto.has_len(master_key, KEY_SIZE)
    {
        return Err(ProtoError::InvalidKey);
    }
    let key = derive_pairing_key(crypto, sender_eph_priv, receiver_eph_pub, session_id)?;
    let aad = build_pairing_aad(session_id, receiver_eph_pub, sender_eph_pub);
    let ct = crypto.seal(&key, nonce, &aad, master_key)?;
    let mut out = Vec::with_capacity(PAIRING_SEALED_SIZE);
    out.push(PAIRING_V2_VERSION);
    out.extend_from_slice(sender_eph_pub);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn unseal_pairing_master_key<C: ByteOps + HkdfSha256 + X25519Dh + Aead + ArrayConv>(
    crypto: &C,
    receiver_eph_priv: &[u8],
    receiver_eph_pub: &[u8],
    sender_eph_pub: &[u8],
    session_id: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    if !crypto.has_len(receiver_eph_pub, X25519_PUB_SIZE)
        || crypto.is_all_zero(receiver_eph_pub)
        || !crypto.has_len(nonce, AEAD_NONCE_SIZE)
        || ciphertext.is_empty()
    {
        return Err(ProtoError::InvalidKey);
    }
    let key = derive_pairing_key(crypto, receiver_eph_priv, sender_eph_pub, session_id)?;
    let aad = build_pairing_aad(session_id, receiver_eph_pub, sender_eph_pub);
    crypto.open(&key, nonce, &aad, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestOps;

    const B64U_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    impl ByteOps for TestOps {
        fn constant_time_eq(&self, a: &[u8], b: &[u8]) -> bool {
            a == b
        }

        fn is_all_zero(&self, data: &[u8]) -> bool {
            data.iter().all(|b| *b == 0)
        }

        fn has_len(&self, data: &[u8], expected: usize) -> bool {
            data.len() == expected
        }

        fn len_in_range(&self, data: &[u8], min: usize, max: usize) -> bool {
            data.len() >= min && data.len() <= max
        }

        fn split_at<'a>(&self, data: &'a [u8], mid: usize) -> (&'a [u8], &'a [u8]) {
            data.split_at(mid)
        }

        fn base64url_encode_no_pad(&self, data: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity((data.len() * 4).div_ceil(3));
            let mut i = 0;
            while i + 3 <= data.len() {
                let b0 = data[i] as usize;
                let b1 = data[i + 1] as usize;
                let b2 = data[i + 2] as usize;
                out.push(B64U_ALPHABET[b0 >> 2]);
                out.push(B64U_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
                out.push(B64U_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)]);
                out.push(B64U_ALPHABET[b2 & 0x3f]);
                i += 3;
            }
            match data.len() - i {
                1 => {
                    let b0 = data[i] as usize;
                    out.push(B64U_ALPHABET[b0 >> 2]);
                    out.push(B64U_ALPHABET[(b0 & 0x03) << 4]);
                }
                2 => {
                    let b0 = data[i] as usize;
                    let b1 = data[i + 1] as usize;
                    out.push(B64U_ALPHABET[b0 >> 2]);
                    out.push(B64U_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
                    out.push(B64U_ALPHABET[(b1 & 0x0f) << 2]);
                }
                _ => {}
            }
            out
        }
    }

    #[test]
    fn protocol_version_matches_supported() {
        assert_eq!(protocol_version(), 1);
        assert!(is_supported_version(PROTOCOL_VERSION));
        assert!(!is_supported_version(0));
        assert!(!is_supported_version(2));
    }

    #[test]
    fn zeroed_identity_keys_rejected() {
        let ops = TestOps;
        let zero_x = [0u8; X25519_PUB_SIZE];
        let ok_kem = [1u8; MLKEM768_PUB_SIZE];
        let ok_ed = [2u8; ED25519_PUB_SIZE];
        assert_eq!(
            validate_owner_identity_pubs(&ops, &zero_x, &ok_kem, &ok_ed),
            Err(ProtoError::InvalidKey)
        );
        assert_eq!(
            build_owner_e2ee_binding_transcript(&ops, b"", &[1u8; 32], &ok_kem, &ok_ed),
            Err(ProtoError::MissingBinding)
        );
        assert_eq!(
            build_onetime_prekey_transcript(&ops, 0, &[1u8; 32], &ok_kem),
            Err(ProtoError::InvalidPrekeyId)
        );
    }

    #[test]
    fn pqxdh_mode_from_wire_rejects_inconsistent_opk_buffers() {
        assert_eq!(
            PqxdhInitMode::from_wire(0, b"", b"", b""),
            Ok(PqxdhInitMode::SignedPreKeyOnly)
        );
        assert_eq!(
            PqxdhInitMode::from_wire(0, &[1u8; 32], b"", b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhInitMode::from_wire(0, b"", &[2u8; 4], b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhInitMode::from_wire(0, b"", b"", &[3u8; 64]),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhRespondMode::from_wire(0, b"", b"", b"", b""),
            Ok(PqxdhRespondMode::SignedPreKeyOnly)
        );
        assert_eq!(
            PqxdhRespondMode::from_wire(0, &[1u8; 32], b"", b"", b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhRespondMode::from_wire(0, b"", &[1u8; 32], b"", b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhRespondMode::from_wire(0, b"", b"", &[1u8; 64], b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhRespondMode::from_wire(0, b"", b"", b"", &[1u8; 4]),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhInfoMode::from_wire(0, &[1u8; 32], b""),
            Err(ProtoError::InvalidState)
        );
        assert_eq!(
            PqxdhInfoMode::from_wire(0, b"", &[2u8; 4]),
            Err(ProtoError::InvalidState)
        );
    }

    #[test]
    fn pqxdh_info_encodes_mode_consistently() {
        let spk_only = build_pqxdh_info(
            b"a",
            b"b",
            &[1u8; 32],
            &[2u8; 4],
            &[3u8; 32],
            &[4u8; 32],
            &[5u8; 4],
            &[6u8; 32],
            &[7u8; 32],
            &[8u8; 4],
            PqxdhInfoMode::SignedPreKeyOnly,
            &[11u8; 32],
            &[12u8; 4],
        );
        let with_opk = build_pqxdh_info(
            b"a",
            b"b",
            &[1u8; 32],
            &[2u8; 4],
            &[3u8; 32],
            &[4u8; 32],
            &[5u8; 4],
            &[6u8; 32],
            &[7u8; 32],
            &[8u8; 4],
            PqxdhInfoMode::WithOneTimePreKey {
                id: 7,
                x25519_pub: &[9u8; 32],
                mlkem768_pub: &[10u8; 4],
            },
            &[11u8; 32],
            &[12u8; 4],
        );
        assert_ne!(spk_only, with_opk);
    }
}
