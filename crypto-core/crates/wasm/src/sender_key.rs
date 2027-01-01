use std::collections::{BTreeMap, VecDeque};

use crypto_core_proto::{
    append_be32, append_be64, check_meta_key_never_overwrite, check_meta_key_version_monotonic,
    group_meta_decrypt_name, group_meta_encrypt_name, kdf_sk_chain, sk_decrypt_step,
    sk_decrypt_with_msg_key, sk_encrypt_step, ByteOps as _, ProtoError, AEAD_NONCE_SIZE,
    AEAD_TAG_SIZE, ED25519_SIG_SIZE, GROUP_META_BODY_SIZE, KEY_SIZE, MAX_SKIP,
    SENDER_KEY_CHAIN_ID_SIZE, SENDER_KEY_CORE_HEADER_SIZE, SENDER_KEY_HEADER_SIZE,
    SENDER_KEY_MAX_AGE_MS, SENDER_KEY_MAX_PREV_CHAINS, SK_DIST_BODY_SIZE,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::codec::{
    marshal_and_pad_inner, random_bytes, read_be32, read_exact, read_u8, slice_to_16, slice_to_32,
    unpad_and_unmarshal_inner, InnerPlaintext,
};
use crate::ConcreteCrypto;

const SK_STATE_MAGIC: &[u8; 4] = b"WSK1";
const SK_STORE_MAGIC: &[u8; 4] = b"WSR1";

fn read_be64(input: &[u8]) -> Result<(i64, &[u8]), ProtoError> {
    if input.len() < 8 {
        return Err(ProtoError::InvalidHeader);
    }
    let val = u64::from_be_bytes([
        input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
    ]);
    Ok((val as i64, &input[8..]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkDistBody {
    pub chain_id: [u8; SENDER_KEY_CHAIN_ID_SIZE],
    pub chain_key: [u8; KEY_SIZE],
    pub iteration: u32,
    pub meta_key_version: u32,
    pub meta_key: [u8; KEY_SIZE],
}

impl Drop for SkDistBody {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.meta_key.zeroize();
    }
}

pub fn encode_sk_dist_body(body: &SkDistBody) -> Result<Vec<u8>, ProtoError> {
    if body.meta_key_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    let mut out = Vec::with_capacity(SK_DIST_BODY_SIZE);
    out.extend_from_slice(&body.chain_id);
    out.extend_from_slice(&body.chain_key);
    append_be32(&mut out, body.iteration);
    append_be32(&mut out, body.meta_key_version);
    out.extend_from_slice(&body.meta_key);
    Ok(out)
}

pub fn decode_sk_dist_body(raw: &[u8]) -> Result<SkDistBody, ProtoError> {
    if raw.len() != SK_DIST_BODY_SIZE {
        return Err(ProtoError::InvalidHeader);
    }
    let meta_key_version = u32::from_be_bytes([raw[52], raw[53], raw[54], raw[55]]);
    if meta_key_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    Ok(SkDistBody {
        chain_id: slice_to_16(&raw[0..16])?,
        chain_key: slice_to_32(&raw[16..48])?,
        iteration: u32::from_be_bytes([raw[48], raw[49], raw[50], raw[51]]),
        meta_key_version,
        meta_key: slice_to_32(&raw[56..88])?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMetaBody {
    pub meta_key_version: u32,
    pub meta_key: [u8; KEY_SIZE],
}

impl Drop for GroupMetaBody {
    fn drop(&mut self) {
        self.meta_key.zeroize();
    }
}

pub fn encode_group_meta_body(body: &GroupMetaBody) -> Result<Vec<u8>, ProtoError> {
    if body.meta_key_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    let mut out = Vec::with_capacity(GROUP_META_BODY_SIZE);
    append_be32(&mut out, body.meta_key_version);
    out.extend_from_slice(&body.meta_key);
    Ok(out)
}

pub fn decode_group_meta_body(raw: &[u8]) -> Result<GroupMetaBody, ProtoError> {
    if raw.len() != GROUP_META_BODY_SIZE {
        return Err(ProtoError::InvalidHeader);
    }
    let meta_key_version = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if meta_key_version == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    Ok(GroupMetaBody {
        meta_key_version,
        meta_key: slice_to_32(&raw[4..36])?,
    })
}

pub fn decode_sk_header(
    raw: &[u8],
) -> Result<([u8; SENDER_KEY_CHAIN_ID_SIZE], u32, [u8; ED25519_SIG_SIZE]), ProtoError> {
    if raw.len() != SENDER_KEY_HEADER_SIZE {
        return Err(ProtoError::InvalidHeader);
    }
    let chain_id = slice_to_16(&raw[0..SENDER_KEY_CHAIN_ID_SIZE])?;
    let iteration = u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let sig: [u8; ED25519_SIG_SIZE] = raw[SENDER_KEY_CORE_HEADER_SIZE..SENDER_KEY_HEADER_SIZE]
        .try_into()
        .map_err(|_| ProtoError::InvalidHeader)?;
    Ok((chain_id, iteration, sig))
}

pub fn peek_group_name_version(blob: &[u8]) -> Result<u32, ProtoError> {
    if blob.len() < 4 + AEAD_NONCE_SIZE + AEAD_TAG_SIZE {
        return Err(ProtoError::AeadFailed);
    }
    let v = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    if v == 0 {
        return Err(ProtoError::InvalidGroupMetaVersion);
    }
    Ok(v)
}

/// Encrypts an NFC-normalized UTF-8 group name under `(meta_key_version, meta_key)`.
/// Returned blob is `be32(meta_key_version) || nonce[12] || ct`.
pub fn encrypt_group_name(
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &str,
    nfc_utf8_name: &str,
    nonce_opt: Option<&[u8]>,
) -> Result<Vec<u8>, ProtoError> {
    let nonce = match nonce_opt {
        Some(bytes) if !bytes.is_empty() => {
            if bytes.len() != AEAD_NONCE_SIZE {
                return Err(ProtoError::InvalidKey);
            }
            let mut arr = [0u8; AEAD_NONCE_SIZE];
            arr.copy_from_slice(bytes);
            arr
        }
        _ => random_bytes::<AEAD_NONCE_SIZE>()?,
    };
    group_meta_encrypt_name(
        &ConcreteCrypto,
        meta_key_version,
        meta_key,
        group_id.as_bytes(),
        &nonce,
        nfc_utf8_name.as_bytes(),
    )
}

pub fn decrypt_group_name(
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &str,
    blob: &[u8],
) -> Result<String, ProtoError> {
    let blob_version = peek_group_name_version(blob)?;
    let nonce = &blob[4..4 + AEAD_NONCE_SIZE];
    let ct = &blob[4 + AEAD_NONCE_SIZE..];
    let pt = group_meta_decrypt_name(
        &ConcreteCrypto,
        meta_key_version,
        meta_key,
        group_id.as_bytes(),
        blob_version,
        nonce,
        ct,
    )?;
    String::from_utf8(pt).map_err(|_| ProtoError::InvalidUtf8)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SkSkippedEntry {
    iteration: u32,
    key: [u8; KEY_SIZE],
}

impl Drop for SkSkippedEntry {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkEncryptedMessage {
    pub header: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone)]
pub struct SenderKeyState {
    pub chain_id: [u8; SENDER_KEY_CHAIN_ID_SIZE],
    pub chain_key: [u8; KEY_SIZE],
    pub iteration: u32,
    pub created_at_unix_ms: i64,
    skipped: VecDeque<SkSkippedEntry>,
}

impl Drop for SenderKeyState {
    fn drop(&mut self) {
        self.chain_key.zeroize();
    }
}

impl SenderKeyState {
    pub fn new_random(created_at_unix_ms: i64) -> Result<Self, ProtoError> {
        let chain_id = random_bytes::<SENDER_KEY_CHAIN_ID_SIZE>()?;
        let chain_key = random_bytes::<KEY_SIZE>()?;
        Ok(Self {
            chain_id,
            chain_key,
            iteration: 0,
            created_at_unix_ms,
            skipped: VecDeque::new(),
        })
    }

    pub fn from_dist(dist: &SkDistBody, created_at_unix_ms: i64) -> Self {
        Self {
            chain_id: dist.chain_id,
            chain_key: dist.chain_key,
            iteration: dist.iteration,
            created_at_unix_ms,
            skipped: VecDeque::new(),
        }
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_signed(
        &mut self,
        sender_identity_id: &str,
        group_id: &str,
        message_id: &str,
        sender_ed25519_seed: &[u8],
        content_type: &str,
        body: &[u8],
        nonce_opt: Option<&[u8]>,
    ) -> Result<SkEncryptedMessage, ProtoError> {
        if self.iteration == u32::MAX {
            return Err(ProtoError::ChainExhausted);
        }
        let nonce = match nonce_opt {
            Some(bytes) if !bytes.is_empty() => {
                if bytes.len() != AEAD_NONCE_SIZE {
                    return Err(ProtoError::InvalidKey);
                }
                let mut arr = [0u8; AEAD_NONCE_SIZE];
                arr.copy_from_slice(bytes);
                arr
            }
            _ => random_bytes::<AEAD_NONCE_SIZE>()?,
        };
        let padded = Zeroizing::new(marshal_and_pad_inner(content_type, body)?);
        let out = sk_encrypt_step(
            &ConcreteCrypto,
            sender_identity_id.as_bytes(),
            group_id.as_bytes(),
            message_id.as_bytes(),
            &self.chain_id,
            self.iteration,
            &self.chain_key,
            sender_ed25519_seed,
            &nonce,
            &padded,
        )?;
        self.chain_key = out.next_chain_key;
        self.iteration += 1;
        Ok(SkEncryptedMessage {
            header: out.header,
            nonce,
            ciphertext: out.ciphertext,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decrypt_signed(
        &mut self,
        sender_identity_id: &str,
        group_id: &str,
        message_id: &str,
        sender_ed25519_pub: &[u8],
        header: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<InnerPlaintext, ProtoError> {
        let (chain_id, iter, _sig) = decode_sk_header(header)?;
        if !ConcreteCrypto.constant_time_eq(&chain_id, &self.chain_id) {
            return Err(ProtoError::SenderKeyMismatch);
        }

        if let Some(idx) = self.skipped.iter().position(|entry| entry.iteration == iter) {
            let mk = Zeroizing::new(self.skipped[idx].key);
            let padded = Zeroizing::new(sk_decrypt_with_msg_key(
                &ConcreteCrypto,
                sender_ed25519_pub,
                sender_identity_id.as_bytes(),
                group_id.as_bytes(),
                message_id.as_bytes(),
                header,
                &*mk,
                nonce,
                ciphertext,
            )?);
            let pt = unpad_and_unmarshal_inner(&padded)?;
            self.skipped.remove(idx);
            return Ok(pt);
        }

        if iter < self.iteration {
            return Err(ProtoError::DuplicateOrStaleMessage);
        }
        let skip_count = (iter as u64) - (self.iteration as u64);
        if skip_count > MAX_SKIP as u64 {
            return Err(ProtoError::MaxSkipExceeded);
        }

        let mut next = self.clone();
        while next.iteration < iter {
            let (next_ck, mk) = kdf_sk_chain(&ConcreteCrypto, &next.chain_key)?;
            if next.skipped.len() >= MAX_SKIP {
                next.skipped.pop_front();
            }
            next.skipped.push_back(SkSkippedEntry {
                iteration: next.iteration,
                key: mk,
            });
            next.chain_key = next_ck;
            next.iteration += 1;
        }

        let out = sk_decrypt_step(
            &ConcreteCrypto,
            sender_ed25519_pub,
            sender_identity_id.as_bytes(),
            group_id.as_bytes(),
            message_id.as_bytes(),
            header,
            &next.chain_key,
            nonce,
            ciphertext,
        )?;
        let padded = Zeroizing::new(out.data);
        let pt = unpad_and_unmarshal_inner(&padded)?;

        if next.iteration == u32::MAX {
            return Err(ProtoError::ChainExhausted);
        }
        next.chain_key = out.next_chain_key;
        next.iteration += 1;
        *self = next;
        Ok(pt)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.skipped.len() * 36);
        out.extend_from_slice(SK_STATE_MAGIC);
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.chain_key);
        append_be32(&mut out, self.iteration);
        append_be64(&mut out, self.created_at_unix_ms);
        append_be32(&mut out, self.skipped.len() as u32);
        for entry in &self.skipped {
            append_be32(&mut out, entry.iteration);
            out.extend_from_slice(&entry.key);
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, ProtoError> {
        let (magic, rest) = read_exact(data, 4)?;
        if magic != SK_STATE_MAGIC {
            return Err(ProtoError::InvalidKey);
        }
        let (state, rest) = Self::deserialize_body(rest)?;
        if !rest.is_empty() {
            return Err(ProtoError::InvalidKey);
        }
        Ok(state)
    }

    fn serialize_body(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.chain_key);
        append_be32(out, self.iteration);
        append_be64(out, self.created_at_unix_ms);
        append_be32(out, self.skipped.len() as u32);
        for entry in &self.skipped {
            append_be32(out, entry.iteration);
            out.extend_from_slice(&entry.key);
        }
    }

    fn deserialize_body(rest: &[u8]) -> Result<(Self, &[u8]), ProtoError> {
        let (chain_id_s, rest) = read_exact(rest, SENDER_KEY_CHAIN_ID_SIZE)?;
        let (chain_key_s, rest) = read_exact(rest, KEY_SIZE)?;
        let (iteration, rest) = read_be32(rest)?;
        let (created_at_unix_ms, rest) = read_be64(rest)?;
        let (skip_count, mut rest) = read_be32(rest)?;
        if skip_count as usize > MAX_SKIP {
            return Err(ProtoError::MaxSkipExceeded);
        }
        let mut skipped = VecDeque::with_capacity(skip_count as usize);
        for _ in 0..skip_count {
            let (iter, r) = read_be32(rest)?;
            let (key_s, r) = read_exact(r, KEY_SIZE)?;
            rest = r;
            skipped.push_back(SkSkippedEntry {
                iteration: iter,
                key: slice_to_32(key_s)?,
            });
        }
        Ok((
            Self {
                chain_id: slice_to_16(chain_id_s)?,
                chain_key: slice_to_32(chain_key_s)?,
                iteration,
                created_at_unix_ms,
                skipped,
            },
            rest,
        ))
    }
}

#[derive(Clone)]
struct PrevChainEntry {
    retired_at_unix_ms: i64,
    state: SenderKeyState,
}

/// Per `(group_id, sender_identity_id)` receiver store implementing:
/// - B8: bounded map of up to 3 previous chains keyed by `chain_id` with 7-day TTL,
///   plus `metaKeyVersion` monotonicity check.
/// - B9: Metadata Key never-overwrite guard.
#[derive(Clone, Default)]
pub struct SenderKeyReceiverStore {
    current: Option<SenderKeyState>,
    previous: VecDeque<PrevChainEntry>,
    highest_meta_key_version: u32,
    meta_keys: BTreeMap<u32, [u8; KEY_SIZE]>,
}

impl Drop for SenderKeyReceiverStore {
    fn drop(&mut self) {
        for val in self.meta_keys.values_mut() {
            val.zeroize();
        }
    }
}

impl SenderKeyReceiverStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn highest_meta_key_version(&self) -> u32 {
        self.highest_meta_key_version
    }

    pub fn current_chain_id(&self) -> Option<[u8; SENDER_KEY_CHAIN_ID_SIZE]> {
        self.current.as_ref().map(|c| c.chain_id)
    }

    pub fn prev_chain_count(&mut self, now_ms: i64) -> usize {
        self.prune_expired(now_ms);
        self.previous.len()
    }

    pub fn get_meta_key(&self, version: u32) -> Option<[u8; KEY_SIZE]> {
        self.meta_keys.get(&version).copied()
    }

    fn prune_expired(&mut self, now_ms: i64) {
        self.previous
            .retain(|entry| now_ms.saturating_sub(entry.retired_at_unix_ms) <= SENDER_KEY_MAX_AGE_MS);
    }

    /// Enforces both `metaKeyVersion` monotonicity (B8) and the B9 never-overwrite guard:
    /// idempotent when version == highest and existing bytes match, errors with
    /// `StaleMetaKeyVersion` on downgrade and `MetaKeyConflict` on differing bytes.
    pub fn record_meta_key(&mut self, version: u32, key: &[u8]) -> Result<(), ProtoError> {
        check_meta_key_version_monotonic(self.highest_meta_key_version, version)?;
        let existing = self.meta_keys.get(&version);
        check_meta_key_never_overwrite(
            &ConcreteCrypto,
            existing.is_some(),
            existing.map_or(&[], |k| k.as_slice()),
            key,
        )?;
        if existing.is_none() {
            let key_arr = slice_to_32(key)?;
            self.meta_keys.insert(version, key_arr);
        }
        if version > self.highest_meta_key_version {
            self.highest_meta_key_version = version;
        }
        Ok(())
    }

    /// Installs a newly received Sender Key + Metadata Key distribution.
    /// Enforces `metaKeyVersion` monotonicity (B8), Metadata Key never-overwrite (B9),
    /// and retains up to 3 previous chains for 7 days so offline backlog decrypts (B8).
    pub fn install_distribution(
        &mut self,
        dist: &SkDistBody,
        now_ms: i64,
    ) -> Result<(), ProtoError> {
        self.record_meta_key(dist.meta_key_version, &dist.meta_key)?;
        self.prune_expired(now_ms);

        if let Some(ref cur) = self.current {
            if ConcreteCrypto.constant_time_eq(&cur.chain_id, &dist.chain_id) {
                return Ok(());
            }
        }
        if self
            .previous
            .iter()
            .any(|p| ConcreteCrypto.constant_time_eq(&p.state.chain_id, &dist.chain_id))
        {
            return Ok(());
        }

        if let Some(old_cur) = self.current.take() {
            self.previous.push_back(PrevChainEntry {
                retired_at_unix_ms: now_ms,
                state: old_cur,
            });
            while self.previous.len() > SENDER_KEY_MAX_PREV_CHAINS {
                self.previous.pop_front();
            }
        }
        self.current = Some(SenderKeyState::from_dist(dist, now_ms));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decrypt(
        &mut self,
        sender_identity_id: &str,
        group_id: &str,
        message_id: &str,
        sender_ed25519_pub: &[u8],
        header: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        now_ms: i64,
    ) -> Result<InnerPlaintext, ProtoError> {
        self.prune_expired(now_ms);
        let (chain_id, _iter, _sig) = decode_sk_header(header)?;

        if let Some(ref mut cur) = self.current {
            if ConcreteCrypto.constant_time_eq(&cur.chain_id, &chain_id) {
                return cur.decrypt_signed(
                    sender_identity_id,
                    group_id,
                    message_id,
                    sender_ed25519_pub,
                    header,
                    nonce,
                    ciphertext,
                );
            }
        }

        if let Some(entry) = self
            .previous
            .iter_mut()
            .find(|p| ConcreteCrypto.constant_time_eq(&p.state.chain_id, &chain_id))
        {
            return entry.state.decrypt_signed(
                sender_identity_id,
                group_id,
                message_id,
                sender_ed25519_pub,
                header,
                nonce,
                ciphertext,
            );
        }

        Err(ProtoError::SenderKeyMismatch)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut out, self.highest_meta_key_version);
        append_be32(&mut out, self.meta_keys.len() as u32);
        for (&ver, key) in &self.meta_keys {
            append_be32(&mut out, ver);
            out.extend_from_slice(key);
        }
        match &self.current {
            Some(cur) => {
                out.push(1);
                cur.serialize_body(&mut out);
            }
            None => out.push(0),
        }
        append_be32(&mut out, self.previous.len() as u32);
        for entry in &self.previous {
            append_be64(&mut out, entry.retired_at_unix_ms);
            entry.state.serialize_body(&mut out);
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, ProtoError> {
        let (magic, rest) = read_exact(data, 4)?;
        if magic != SK_STORE_MAGIC {
            return Err(ProtoError::InvalidKey);
        }
        let (highest_meta_key_version, rest) = read_be32(rest)?;
        let (mk_count, mut rest) = read_be32(rest)?;
        let mut meta_keys: BTreeMap<u32, [u8; KEY_SIZE]> = BTreeMap::new();
        for _ in 0..mk_count {
            let (ver, r) = read_be32(rest)?;
            if ver == 0 {
                return Err(ProtoError::InvalidGroupMetaVersion);
            }
            let (k_s, r) = read_exact(r, KEY_SIZE)?;
            rest = r;
            let k = slice_to_32(k_s)?;
            if let Some(existing) = meta_keys.get(&ver) {
                if !ConcreteCrypto.constant_time_eq(existing, &k) {
                    return Err(ProtoError::MetaKeyConflict);
                }
            } else {
                meta_keys.insert(ver, k);
            }
        }
        let (has_cur, mut rest) = read_u8(rest)?;
        let current = match has_cur {
            0 => None,
            1 => {
                let (state, r) = SenderKeyState::deserialize_body(rest)?;
                rest = r;
                Some(state)
            }
            _ => return Err(ProtoError::InvalidKey),
        };
        let (prev_count, mut rest) = read_be32(rest)?;
        if prev_count as usize > SENDER_KEY_MAX_PREV_CHAINS {
            return Err(ProtoError::InvalidKey);
        }
        let mut previous = VecDeque::with_capacity(prev_count as usize);
        for _ in 0..prev_count {
            let (retired_at_unix_ms, r) = read_be64(rest)?;
            let (state, r) = SenderKeyState::deserialize_body(r)?;
            rest = r;
            previous.push_back(PrevChainEntry {
                retired_at_unix_ms,
                state,
            });
        }
        if !rest.is_empty() {
            return Err(ProtoError::InvalidKey);
        }
        if current.is_none() && !previous.is_empty() {
            return Err(ProtoError::InvalidState);
        }
        let expected_highest = meta_keys.keys().next_back().copied().unwrap_or(0);
        if highest_meta_key_version != expected_highest {
            return Err(ProtoError::InvalidState);
        }
        if current.is_some() && highest_meta_key_version == 0 {
            return Err(ProtoError::InvalidState);
        }
        if let Some(ref cur) = current {
            if previous
                .iter()
                .any(|p| ConcreteCrypto.constant_time_eq(&p.state.chain_id, &cur.chain_id))
            {
                return Err(ProtoError::InvalidState);
            }
        }
        for i in 0..previous.len() {
            for j in (i + 1)..previous.len() {
                if ConcreteCrypto
                    .constant_time_eq(&previous[i].state.chain_id, &previous[j].state.chain_id)
                {
                    return Err(ProtoError::InvalidState);
                }
            }
        }
        Ok(Self {
            current,
            previous,
            highest_meta_key_version,
            meta_keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn ed_keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
        let s = [seed; 32];
        let sk = SigningKey::from_bytes(&s);
        let pk = sk.verifying_key().to_bytes();
        (s, pk)
    }

    fn make_dist(chain_seed: u8, meta_version: u32, meta_seed: u8) -> SkDistBody {
        SkDistBody {
            chain_id: [chain_seed; 16],
            chain_key: [chain_seed.wrapping_add(10); 32],
            iteration: 0,
            meta_key_version: meta_version,
            meta_key: [meta_seed; 32],
        }
    }

    #[test]
    fn s1_signed_sender_key_roundtrip_and_tamper_rejection() {
        let (seed, pub_key) = ed_keypair(7);
        let mut sender = SenderKeyState::from_dist(&make_dist(1, 1, 50), 1000);
        let mut receiver = sender.clone();

        let msg = sender
            .encrypt_signed(
                "alice-id",
                "group-1",
                "msg-1",
                &seed,
                "text/plain",
                b"hello group",
                Some(&[1u8; 12]),
            )
            .unwrap();
        assert_eq!(msg.header.len(), SENDER_KEY_HEADER_SIZE);

        // Tampered signature rejected without mutating receiver state.
        let before = receiver.serialize();
        let mut bad_hdr = msg.header.clone();
        bad_hdr[83] ^= 0xff;
        assert_eq!(
            receiver
                .decrypt_signed(
                    "alice-id",
                    "group-1",
                    "msg-1",
                    &pub_key,
                    &bad_hdr,
                    &msg.nonce,
                    &msg.ciphertext,
                )
                .err(),
            Some(ProtoError::InvalidSignature)
        );
        assert_eq!(receiver.serialize(), before);

        // Wrong sender Ed25519 pub key rejected.
        let (_other_seed, other_pub) = ed_keypair(8);
        assert_eq!(
            receiver
                .decrypt_signed(
                    "alice-id",
                    "group-1",
                    "msg-1",
                    &other_pub,
                    &msg.header,
                    &msg.nonce,
                    &msg.ciphertext,
                )
                .err(),
            Some(ProtoError::InvalidSignature)
        );
        assert_eq!(receiver.serialize(), before);

        // Valid message decrypts cleanly.
        let pt = receiver
            .decrypt_signed(
                "alice-id",
                "group-1",
                "msg-1",
                &pub_key,
                &msg.header,
                &msg.nonce,
                &msg.ciphertext,
            )
            .unwrap();
        assert_eq!(pt.content_type, "text/plain");
        assert_eq!(pt.body, b"hello group");

        // Replay rejected.
        assert_eq!(
            receiver
                .decrypt_signed(
                    "alice-id",
                    "group-1",
                    "msg-1",
                    &pub_key,
                    &msg.header,
                    &msg.nonce,
                    &msg.ciphertext,
                )
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );
    }

    #[test]
    fn b8_prev_chain_retention_eviction_ttl_and_monotonicity() {
        let (seed, pub_key) = ed_keypair(12);
        let t0: i64 = 1_700_000_000_000;
        let mut store = SenderKeyReceiverStore::new();

        // Create 5 sequential chains (c1..c5) with monotonic meta versions 1..5.
        let mut chains = Vec::new();
        let mut msgs = Vec::new();
        for i in 1..=5u8 {
            let dist = make_dist(i, i as u32, 100 + i);
            let mut s = SenderKeyState::from_dist(&dist, t0 + (i as i64) * 1000);
            let m = s
                .encrypt_signed(
                    "alice-id",
                    "grp",
                    &format!("m-{i}"),
                    &seed,
                    "text/plain",
                    format!("body-{i}").as_bytes(),
                    Some(&[i; 12]),
                )
                .unwrap();
            chains.push(dist);
            msgs.push(m);
        }

        // Install c1..c4 (so c4 is current, previous = [c1, c2, c3]).
        for (idx, dist) in chains.iter().take(4).enumerate() {
            store
                .install_distribution(dist, t0 + (idx as i64) * 1000)
                .unwrap();
        }
        assert_eq!(store.prev_chain_count(t0 + 4000), 3);

        // Offline backlog message from c1, c2, c3 all decrypt within 7 days!
        for (i, msg) in msgs.iter().enumerate().take(3) {
            let pt = store
                .decrypt(
                    "alice-id",
                    "grp",
                    &format!("m-{}", i + 1),
                    &pub_key,
                    &msg.header,
                    &msg.nonce,
                    &msg.ciphertext,
                    t0 + 10_000,
                )
                .unwrap();
            assert_eq!(pt.body, format!("body-{}", i + 1).as_bytes());
        }

        // Installing c5 evicts c1 (only 3 previous chains kept: c2, c3, c4).
        store.install_distribution(&chains[4], t0 + 5000).unwrap();
        assert_eq!(store.prev_chain_count(t0 + 5000), 3);
        assert_eq!(
            store
                .decrypt(
                    "alice-id",
                    "grp",
                    "m-1",
                    &pub_key,
                    &msgs[0].header,
                    &msgs[0].nonce,
                    &msgs[0].ciphertext,
                    t0 + 5000,
                )
                .err(),
            Some(ProtoError::SenderKeyMismatch)
        );

        // Exact 7-day boundary for c2 (retired at t0 + 2000): still valid at retired + 7d.
        let c2_retired = t0 + 2000;
        assert_eq!(
            store.prev_chain_count(c2_retired + SENDER_KEY_MAX_AGE_MS),
            3
        );
        // 1ms past 7 days: c2 expires and is evicted.
        assert_eq!(
            store.prev_chain_count(c2_retired + SENDER_KEY_MAX_AGE_MS + 1),
            2
        );
        assert_eq!(
            store
                .decrypt(
                    "alice-id",
                    "grp",
                    "m-2",
                    &pub_key,
                    &msgs[1].header,
                    &msgs[1].nonce,
                    &msgs[1].ciphertext,
                    c2_retired + SENDER_KEY_MAX_AGE_MS + 1,
                )
                .err(),
            Some(ProtoError::SenderKeyMismatch)
        );

        // Stale metaKeyVersion rejected (current highest is 5).
        let stale = make_dist(99, 4, 200);
        assert_eq!(
            store.install_distribution(&stale, t0 + 6000).err(),
            Some(ProtoError::StaleMetaKeyVersion)
        );
    }

    #[test]
    fn b9_metadata_key_never_overwrite_guard() {
        let mut store = SenderKeyReceiverStore::new();
        let d1 = make_dist(1, 2, 0xaa);
        store.install_distribution(&d1, 1000).unwrap();

        // Same version + same bytes is idempotent.
        let d1_dup = make_dist(2, 2, 0xaa);
        assert!(store.install_distribution(&d1_dup, 2000).is_ok());

        // Same version + different bytes is rejected (B9).
        let d1_conflict = make_dist(3, 2, 0xbb);
        assert_eq!(
            store.install_distribution(&d1_conflict, 3000).err(),
            Some(ProtoError::MetaKeyConflict)
        );
        assert_eq!(store.get_meta_key(2), Some([0xaa; 32]));

        // Direct record_meta_key enforces the same monotonicity and never-overwrite guards.
        assert!(store.record_meta_key(2, &[0xaa; 32]).is_ok());
        assert_eq!(
            store.record_meta_key(1, &[0x11; 32]).err(),
            Some(ProtoError::StaleMetaKeyVersion)
        );
        assert_eq!(
            store.record_meta_key(2, &[0xcc; 32]).err(),
            Some(ProtoError::MetaKeyConflict)
        );
        assert_eq!(store.record_meta_key(0, &[0xcc; 32]).err(), Some(ProtoError::InvalidGroupMetaVersion));
        assert!(store.record_meta_key(3, &[0xdd; 32]).is_ok());
        assert_eq!(store.highest_meta_key_version(), 3);
        assert_eq!(
            store.record_meta_key(2, &[0xaa; 32]).err(),
            Some(ProtoError::StaleMetaKeyVersion)
        );
    }

    #[test]
    fn s1_sender_key_fifo_skipped_keys_do_not_wedge() {
        let (seed, pub_key) = ed_keypair(21);
        let mut sender = SenderKeyState::from_dist(&make_dist(9, 1, 77), 1000);
        let mut receiver = sender.clone();

        let mut msgs = Vec::new();
        for i in 0..1010usize {
            let mut nonce = [0u8; 12];
            nonce[8..12].copy_from_slice(&(i as u32).to_be_bytes());
            let m = sender
                .encrypt_signed(
                    "alice-id",
                    "grp-fifo",
                    &format!("id-{i}"),
                    &seed,
                    "text/plain",
                    format!("msg-{i}").as_bytes(),
                    Some(&nonce),
                )
                .unwrap();
            msgs.push((i, m));
        }

        // Jump to 1000 -> skips 0..1000.
        let (i, ref m) = msgs[1000];
        assert_eq!(
            receiver
                .decrypt_signed("alice-id", "grp-fifo", &format!("id-{i}"), &pub_key, &m.header, &m.nonce, &m.ciphertext)
                .unwrap()
                .body,
            b"msg-1000"
        );
        assert_eq!(receiver.skipped_count(), MAX_SKIP);

        // Jump to 1006 -> skips 1001..1006, evicts 0..5 FIFO.
        let (i, ref m) = msgs[1006];
        assert_eq!(
            receiver
                .decrypt_signed("alice-id", "grp-fifo", &format!("id-{i}"), &pub_key, &m.header, &m.nonce, &m.ciphertext)
                .unwrap()
                .body,
            b"msg-1006"
        );
        assert_eq!(receiver.skipped_count(), MAX_SKIP);

        // Evicted msg 0 fails.
        let (i, ref m) = msgs[0];
        assert_eq!(
            receiver
                .decrypt_signed("alice-id", "grp-fifo", &format!("id-{i}"), &pub_key, &m.header, &m.nonce, &m.ciphertext)
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );

        // Retained msg 1005 decrypts and deletes key.
        let (i, ref m) = msgs[1005];
        assert_eq!(
            receiver
                .decrypt_signed("alice-id", "grp-fifo", &format!("id-{i}"), &pub_key, &m.header, &m.nonce, &m.ciphertext)
                .unwrap()
                .body,
            b"msg-1005"
        );
        assert_eq!(receiver.skipped_count(), MAX_SKIP - 1);
    }

    #[test]
    fn group_name_and_codecs_roundtrip() {
        let mk = [0x55u8; 32];
        let blob = encrypt_group_name(3, &mk, "grp-1", "Team Alpha", Some(&[4u8; 12])).unwrap();
        assert_eq!(peek_group_name_version(&blob).unwrap(), 3);
        assert_eq!(decrypt_group_name(3, &mk, "grp-1", &blob).unwrap(), "Team Alpha");
        assert_eq!(
            decrypt_group_name(4, &mk, "grp-1", &blob).err(),
            Some(ProtoError::InvalidGroupMetaVersion)
        );
        assert_eq!(
            decrypt_group_name(3, &mk, "grp-other", &blob).err(),
            Some(ProtoError::AeadFailed)
        );

        let dist = make_dist(7, 2, 0x33);
        let enc = encode_sk_dist_body(&dist).unwrap();
        assert_eq!(enc.len(), SK_DIST_BODY_SIZE);
        assert_eq!(decode_sk_dist_body(&enc).unwrap(), dist);

        let gm = GroupMetaBody {
            meta_key_version: 5,
            meta_key: [0x99u8; 32],
        };
        let gm_enc = encode_group_meta_body(&gm).unwrap();
        assert_eq!(gm_enc.len(), GROUP_META_BODY_SIZE);
        assert_eq!(decode_group_meta_body(&gm_enc).unwrap(), gm);
    }

    #[test]
    fn receiver_store_serialize_roundtrip() {
        let (seed, pub_key) = ed_keypair(31);
        let mut store = SenderKeyReceiverStore::new();
        let d1 = make_dist(1, 1, 0x11);
        let d2 = make_dist(2, 2, 0x22);
        let mut s1 = SenderKeyState::from_dist(&d1, 100);
        let m1 = s1
            .encrypt_signed("a", "g", "m1", &seed, "text/plain", b"old-chain", Some(&[1u8; 12]))
            .unwrap();
        store.install_distribution(&d1, 100).unwrap();
        store.install_distribution(&d2, 200).unwrap();

        let saved = store.serialize();
        let mut restored = SenderKeyReceiverStore::deserialize(&saved).unwrap();
        assert_eq!(restored.highest_meta_key_version(), 2);
        assert_eq!(restored.get_meta_key(1), Some([0x11; 32]));
        assert_eq!(restored.get_meta_key(2), Some([0x22; 32]));
        assert_eq!(restored.prev_chain_count(300), 1);
        assert_eq!(
            restored
                .decrypt("a", "g", "m1", &pub_key, &m1.header, &m1.nonce, &m1.ciphertext, 300)
                .unwrap()
                .body,
            b"old-chain"
        );
    }

    #[test]
    fn receiver_store_deserialize_rejects_invalid_state_invariants() {
        let d1 = make_dist(1, 1, 0x11);
        let s1 = SenderKeyState::from_dist(&d1, 100);

        // 1. current = None with non-empty previous.
        let mut bad_prev_without_cur = Vec::new();
        bad_prev_without_cur.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut bad_prev_without_cur, 1); // highest_meta_key_version
        append_be32(&mut bad_prev_without_cur, 1); // mk_count
        append_be32(&mut bad_prev_without_cur, 1);
        bad_prev_without_cur.extend_from_slice(&[0x11; KEY_SIZE]);
        bad_prev_without_cur.push(0); // current = None
        append_be32(&mut bad_prev_without_cur, 1); // prev_count = 1
        append_be64(&mut bad_prev_without_cur, 100);
        s1.serialize_body(&mut bad_prev_without_cur);
        assert_eq!(
            SenderKeyReceiverStore::deserialize(&bad_prev_without_cur).err(),
            Some(ProtoError::InvalidState)
        );

        // 2. highest_meta_key_version != max(meta_keys) (higher than map).
        let mut bad_highest_too_high = Vec::new();
        bad_highest_too_high.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut bad_highest_too_high, 5); // highest = 5, but meta_keys only has 1
        append_be32(&mut bad_highest_too_high, 1);
        append_be32(&mut bad_highest_too_high, 1);
        bad_highest_too_high.extend_from_slice(&[0x11; KEY_SIZE]);
        bad_highest_too_high.push(0); // current = None
        append_be32(&mut bad_highest_too_high, 0); // prev_count = 0
        assert_eq!(
            SenderKeyReceiverStore::deserialize(&bad_highest_too_high).err(),
            Some(ProtoError::InvalidState)
        );

        // 3. highest_meta_key_version < max(meta_keys).
        let mut bad_highest_too_low = Vec::new();
        bad_highest_too_low.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut bad_highest_too_low, 1); // highest = 1, but meta_keys has 2
        append_be32(&mut bad_highest_too_low, 1);
        append_be32(&mut bad_highest_too_low, 2);
        bad_highest_too_low.extend_from_slice(&[0x22; KEY_SIZE]);
        bad_highest_too_low.push(0);
        append_be32(&mut bad_highest_too_low, 0);
        assert_eq!(
            SenderKeyReceiverStore::deserialize(&bad_highest_too_low).err(),
            Some(ProtoError::InvalidState)
        );

        // 4. current = Some with no meta keys (highest = 0).
        let mut bad_cur_no_meta = Vec::new();
        bad_cur_no_meta.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut bad_cur_no_meta, 0);
        append_be32(&mut bad_cur_no_meta, 0);
        bad_cur_no_meta.push(1);
        s1.serialize_body(&mut bad_cur_no_meta);
        append_be32(&mut bad_cur_no_meta, 0);
        assert_eq!(
            SenderKeyReceiverStore::deserialize(&bad_cur_no_meta).err(),
            Some(ProtoError::InvalidState)
        );

        // 5. Duplicate chain_id across current and previous.
        let mut bad_dup_chain = Vec::new();
        bad_dup_chain.extend_from_slice(SK_STORE_MAGIC);
        append_be32(&mut bad_dup_chain, 1);
        append_be32(&mut bad_dup_chain, 1);
        append_be32(&mut bad_dup_chain, 1);
        bad_dup_chain.extend_from_slice(&[0x11; KEY_SIZE]);
        bad_dup_chain.push(1);
        s1.serialize_body(&mut bad_dup_chain);
        append_be32(&mut bad_dup_chain, 1);
        append_be64(&mut bad_dup_chain, 200);
        s1.serialize_body(&mut bad_dup_chain);
        assert_eq!(
            SenderKeyReceiverStore::deserialize(&bad_dup_chain).err(),
            Some(ProtoError::InvalidState)
        );
    }
}
