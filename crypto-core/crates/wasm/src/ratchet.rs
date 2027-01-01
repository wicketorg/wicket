use std::collections::VecDeque;

use crypto_core_proto::{
    append_be32, append_lp, compute_accepted_init_fingerprint, kdf_rk, ratchet_decrypt_step,
    ratchet_decrypt_with_msg_key, ratchet_encrypt_step, validate_dr_cipher_suite,
    validate_owner_identity_pubs, ByteOps as _, ProtoError, X25519Dh as _, AEAD_NONCE_SIZE,
    DR_BASE_HEADER_SIZE, DR_FLAG_INIT, DR_FLAG_STEADY, ED25519_PUB_SIZE, KEY_SIZE,
    MAX_ENCRYPTED_HEADER_BYTES, MAX_SKIP, MLKEM768_CT_SIZE, MLKEM768_PUB_SIZE, SHA256_SIZE,
    X25519_PUB_SIZE,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::codec::{
    marshal_and_pad_inner, random_bytes, read_be32, read_exact, read_lp, read_u8, slice_to_32,
    unpad_and_unmarshal_inner, InnerPlaintext,
};
use crate::{x25519_pub_from_priv, ConcreteCrypto};

const DR_STATE_MAGIC: &[u8; 4] = b"WDR1";
const MAX_ACCEPTED_INIT_FINGERPRINTS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitExt {
    pub onetime_prekey_id: u32,
    pub ephemeral_x25519_pub: [u8; X25519_PUB_SIZE],
    pub kem_ciphertext: Vec<u8>,
    pub ik_x25519_pub: [u8; X25519_PUB_SIZE],
    pub ik_mlkem768_pub: Vec<u8>,
    pub ik_ed25519_pub: [u8; ED25519_PUB_SIZE],
    pub owner_e2ee_binding_proto: Vec<u8>,
}

impl InitExt {
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.kem_ciphertext.len() != MLKEM768_CT_SIZE {
            return Err(ProtoError::InvalidHeader);
        }
        if ConcreteCrypto.is_all_zero(&self.ephemeral_x25519_pub) {
            return Err(ProtoError::InvalidHeader);
        }
        validate_owner_identity_pubs(
            &ConcreteCrypto,
            &self.ik_x25519_pub,
            &self.ik_mlkem768_pub,
            &self.ik_ed25519_pub,
        )?;
        if self.owner_e2ee_binding_proto.is_empty() {
            return Err(ProtoError::MissingBinding);
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> Result<[u8; SHA256_SIZE], ProtoError> {
        compute_accepted_init_fingerprint(
            &ConcreteCrypto,
            &self.ephemeral_x25519_pub,
            &self.kem_ciphertext,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrHeader {
    pub flags: u8,
    pub dh_pub: [u8; X25519_PUB_SIZE],
    pub pn: u32,
    pub n: u32,
    pub init_ext: Option<InitExt>,
}

pub fn encode_dr_header(hdr: &DrHeader) -> Result<Vec<u8>, ProtoError> {
    if ConcreteCrypto.is_all_zero(&hdr.dh_pub) {
        return Err(ProtoError::InvalidHeader);
    }
    match hdr.flags {
        DR_FLAG_STEADY => {
            if hdr.init_ext.is_some() {
                return Err(ProtoError::InvalidHeader);
            }
            let mut out = Vec::with_capacity(DR_BASE_HEADER_SIZE);
            out.push(DR_FLAG_STEADY);
            out.extend_from_slice(&hdr.dh_pub);
            append_be32(&mut out, hdr.pn);
            append_be32(&mut out, hdr.n);
            Ok(out)
        }
        DR_FLAG_INIT => {
            let ext = hdr.init_ext.as_ref().ok_or(ProtoError::InvalidHeader)?;
            ext.validate()?;
            let total = DR_BASE_HEADER_SIZE
                + 4
                + X25519_PUB_SIZE
                + MLKEM768_CT_SIZE
                + 16
                + X25519_PUB_SIZE
                + MLKEM768_PUB_SIZE
                + ED25519_PUB_SIZE
                + ext.owner_e2ee_binding_proto.len();
            if total > MAX_ENCRYPTED_HEADER_BYTES {
                return Err(ProtoError::InvalidHeader);
            }
            let mut out = Vec::with_capacity(total);
            out.push(DR_FLAG_INIT);
            out.extend_from_slice(&hdr.dh_pub);
            append_be32(&mut out, hdr.pn);
            append_be32(&mut out, hdr.n);
            append_be32(&mut out, ext.onetime_prekey_id);
            out.extend_from_slice(&ext.ephemeral_x25519_pub);
            out.extend_from_slice(&ext.kem_ciphertext);
            append_lp(&mut out, &ext.ik_x25519_pub);
            append_lp(&mut out, &ext.ik_mlkem768_pub);
            append_lp(&mut out, &ext.ik_ed25519_pub);
            append_lp(&mut out, &ext.owner_e2ee_binding_proto);
            Ok(out)
        }
        _ => Err(ProtoError::InvalidHeader),
    }
}

pub fn decode_dr_header(raw: &[u8]) -> Result<DrHeader, ProtoError> {
    if raw.len() < DR_BASE_HEADER_SIZE || raw.len() > MAX_ENCRYPTED_HEADER_BYTES {
        return Err(ProtoError::InvalidHeader);
    }
    let (flags, rest) = read_u8(raw)?;
    let (dh_pub_slice, rest) = read_exact(rest, X25519_PUB_SIZE)?;
    let dh_pub = slice_to_32(dh_pub_slice)?;
    if ConcreteCrypto.is_all_zero(&dh_pub) {
        return Err(ProtoError::InvalidHeader);
    }
    let (pn, rest) = read_be32(rest)?;
    let (n, rest) = read_be32(rest)?;
    match flags {
        DR_FLAG_STEADY => {
            if !rest.is_empty() {
                return Err(ProtoError::InvalidHeader);
            }
            Ok(DrHeader {
                flags,
                dh_pub,
                pn,
                n,
                init_ext: None,
            })
        }
        DR_FLAG_INIT => {
            let (onetime_prekey_id, rest) = read_be32(rest)?;
            let (ek_slice, rest) = read_exact(rest, X25519_PUB_SIZE)?;
            let ephemeral_x25519_pub = slice_to_32(ek_slice)?;
            let (kem_ct_slice, rest) = read_exact(rest, MLKEM768_CT_SIZE)?;
            let (ik_x_slice, rest) = read_lp(rest)?;
            let (ik_kem_slice, rest) = read_lp(rest)?;
            let (ik_ed_slice, rest) = read_lp(rest)?;
            let (binding_slice, rest) = read_lp(rest)?;
            if !rest.is_empty() {
                return Err(ProtoError::InvalidHeader);
            }
            if ik_x_slice.len() != X25519_PUB_SIZE
                || ik_kem_slice.len() != MLKEM768_PUB_SIZE
                || ik_ed_slice.len() != ED25519_PUB_SIZE
            {
                return Err(ProtoError::InvalidHeader);
            }
            let ext = InitExt {
                onetime_prekey_id,
                ephemeral_x25519_pub,
                kem_ciphertext: kem_ct_slice.to_vec(),
                ik_x25519_pub: slice_to_32(ik_x_slice)?,
                ik_mlkem768_pub: ik_kem_slice.to_vec(),
                ik_ed25519_pub: slice_to_32(ik_ed_slice)?,
                owner_e2ee_binding_proto: binding_slice.to_vec(),
            };
            ext.validate()?;
            Ok(DrHeader {
                flags,
                dh_pub,
                pn,
                n,
                init_ext: Some(ext),
            })
        }
        _ => Err(ProtoError::InvalidHeader),
    }
}

pub fn should_keep_initiator_session(local_signing_key_id: &str, remote_signing_key_id: &str) -> bool {
    local_signing_key_id < remote_signing_key_id
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SkippedEntry {
    dh_pub: [u8; X25519_PUB_SIZE],
    n: u32,
    key: [u8; KEY_SIZE],
}

impl Drop for SkippedEntry {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrEncryptedMessage {
    pub cipher_suite: Vec<u8>,
    pub header: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RatchetPhase {
    InitiatorPendingInit {
        dhr_pub: [u8; X25519_PUB_SIZE],
        cks: [u8; KEY_SIZE],
        pending_init: InitExt,
    },
    ResponderAwaitingFirstMsg,
    Established {
        dhr_pub: [u8; X25519_PUB_SIZE],
        cks: [u8; KEY_SIZE],
        ckr: [u8; KEY_SIZE],
    },
}

#[derive(Clone)]
pub struct DoubleRatchetState {
    pub rk: [u8; KEY_SIZE],
    pub dhs_priv: [u8; X25519_PUB_SIZE],
    pub dhs_pub: [u8; X25519_PUB_SIZE],
    pub phase: RatchetPhase,
    pub ns: u32,
    pub nr: u32,
    pub pn: u32,
    pub accepted_init_opk_id: u32,
    accepted_init_fingerprints: VecDeque<[u8; SHA256_SIZE]>,
    skipped: VecDeque<SkippedEntry>,
}

impl Drop for DoubleRatchetState {
    fn drop(&mut self) {
        self.rk.zeroize();
        self.dhs_priv.zeroize();
        match &mut self.phase {
            RatchetPhase::InitiatorPendingInit { cks, .. } => {
                cks.zeroize();
            }
            RatchetPhase::ResponderAwaitingFirstMsg => {}
            RatchetPhase::Established { cks, ckr, .. } => {
                cks.zeroize();
                ckr.zeroize();
            }
        }
    }
}

impl DoubleRatchetState {
    pub fn has_pending_init(&self) -> bool {
        matches!(self.phase, RatchetPhase::InitiatorPendingInit { .. })
    }

    pub fn dhr_pub(&self) -> Option<[u8; X25519_PUB_SIZE]> {
        match &self.phase {
            RatchetPhase::InitiatorPendingInit { dhr_pub, .. }
            | RatchetPhase::Established { dhr_pub, .. } => Some(*dhr_pub),
            RatchetPhase::ResponderAwaitingFirstMsg => None,
        }
    }

    pub fn new_initiator(
        sk: &[u8],
        bob_spk_x25519_pub: &[u8],
        init_ext: InitExt,
        dhs_priv_opt: Option<&[u8]>,
    ) -> Result<Self, ProtoError> {
        let sk_arr = slice_to_32(sk)?;
        let bob_spk = slice_to_32(bob_spk_x25519_pub)?;
        if ConcreteCrypto.is_all_zero(&bob_spk) {
            return Err(ProtoError::InvalidKey);
        }
        init_ext.validate()?;

        let dhs_priv = match dhs_priv_opt {
            Some(bytes) if !bytes.is_empty() => slice_to_32(bytes)?,
            _ => random_bytes::<X25519_PUB_SIZE>()?,
        };
        let dhs_pub = x25519_pub_from_priv(&dhs_priv)?;
        let dh_out = Zeroizing::new(ConcreteCrypto.x25519_dh(&dhs_priv, &bob_spk)?);
        let (rk, cks) = kdf_rk(&ConcreteCrypto, &sk_arr, &*dh_out)?;

        Ok(Self {
            rk,
            dhs_priv,
            dhs_pub,
            phase: RatchetPhase::InitiatorPendingInit {
                dhr_pub: bob_spk,
                cks,
                pending_init: init_ext,
            },
            ns: 0,
            nr: 0,
            pn: 0,
            accepted_init_opk_id: 0,
            accepted_init_fingerprints: VecDeque::new(),
            skipped: VecDeque::new(),
        })
    }

    pub fn new_responder(
        sk: &[u8],
        bob_spk_x25519_priv: &[u8],
        accepted_ek_a_pub: Option<&[u8]>,
        accepted_kem_ct: Option<&[u8]>,
        accepted_opk_id: u32,
    ) -> Result<Self, ProtoError> {
        let sk_arr = slice_to_32(sk)?;
        let dhs_priv = slice_to_32(bob_spk_x25519_priv)?;
        let dhs_pub = x25519_pub_from_priv(&dhs_priv)?;

        let mut accepted_init_fingerprints = VecDeque::new();
        match (accepted_ek_a_pub, accepted_kem_ct) {
            (Some(ek), Some(ct)) if !ek.is_empty() && !ct.is_empty() => {
                let fp = compute_accepted_init_fingerprint(&ConcreteCrypto, ek, ct)?;
                accepted_init_fingerprints.push_back(fp);
            }
            (None, None) => {
                if accepted_opk_id != 0 {
                    return Err(ProtoError::InvalidState);
                }
            }
            (Some(ek), Some(ct)) if ek.is_empty() && ct.is_empty() => {
                if accepted_opk_id != 0 {
                    return Err(ProtoError::InvalidState);
                }
            }
            _ => return Err(ProtoError::InvalidState),
        }

        Ok(Self {
            rk: sk_arr,
            dhs_priv,
            dhs_pub,
            phase: RatchetPhase::ResponderAwaitingFirstMsg,
            ns: 0,
            nr: 0,
            pn: 0,
            accepted_init_opk_id: accepted_opk_id,
            accepted_init_fingerprints,
            skipped: VecDeque::new(),
        })
    }

    pub fn record_accepted_init(
        &mut self,
        ek_a_pub: &[u8],
        kem_ct: &[u8],
        opk_id: u32,
    ) -> Result<(), ProtoError> {
        let fp = compute_accepted_init_fingerprint(&ConcreteCrypto, ek_a_pub, kem_ct)?;
        if !self.accepted_init_fingerprints.contains(&fp) {
            if self.accepted_init_fingerprints.len() >= MAX_ACCEPTED_INIT_FINGERPRINTS {
                self.accepted_init_fingerprints.pop_front();
            }
            self.accepted_init_fingerprints.push_back(fp);
        }
        if opk_id != 0 {
            self.accepted_init_opk_id = opk_id;
        }
        Ok(())
    }

    pub fn has_accepted_init(&self) -> bool {
        !self.accepted_init_fingerprints.is_empty()
    }

    /// Returns true if `header_bytes` is an INIT message matching an already-accepted
    /// INIT handshake on this session (so in-flight messages carrying the same `init_ext`
    /// continue decrypting on this session without re-running PQXDH).
    pub fn matches_accepted_init(&self, header_bytes: &[u8]) -> Result<bool, ProtoError> {
        let hdr = decode_dr_header(header_bytes)?;
        let Some(ext) = hdr.init_ext else {
            return Ok(false);
        };
        let fp = ext.fingerprint()?;
        Ok(self.accepted_init_fingerprints.contains(&fp))
    }

    /// B2 replay guard: returns true when an incoming INIT header must be rejected as a
    /// replay instead of initializing a new responder session.
    /// - If `onetime_prekey_id == 0` and this session already exists with an accepted INIT
    ///   (or already saw this fingerprint), returns `true`.
    /// - If the fingerprint was previously accepted and the session has already moved past
    ///   it (caller is checking whether to re-init), returns `true`.
    pub fn is_init_replay(&self, header_bytes: &[u8]) -> Result<bool, ProtoError> {
        let hdr = decode_dr_header(header_bytes)?;
        let Some(ext) = hdr.init_ext else {
            return Ok(false);
        };
        let fp = ext.fingerprint()?;
        if self.accepted_init_fingerprints.contains(&fp) {
            return Ok(true);
        }
        if ext.onetime_prekey_id == 0 && (self.has_accepted_init() || self.dhr_pub().is_some()) {
            return Ok(true);
        }
        Ok(false)
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped.len()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encrypt(
        &mut self,
        cipher_suite: &str,
        sender_identity_id: &str,
        recipient_identity_id: &str,
        conversation_id: &str,
        message_id: &str,
        content_type: &str,
        body: &[u8],
        nonce_opt: Option<&[u8]>,
    ) -> Result<DrEncryptedMessage, ProtoError> {
        validate_dr_cipher_suite(&ConcreteCrypto, cipher_suite.as_bytes())?;
        let (cks, flags, init_ext) = match &self.phase {
            RatchetPhase::InitiatorPendingInit {
                cks, pending_init, ..
            } => (*cks, DR_FLAG_INIT, Some(pending_init.clone())),
            RatchetPhase::Established { cks, .. } => (*cks, DR_FLAG_STEADY, None),
            RatchetPhase::ResponderAwaitingFirstMsg => return Err(ProtoError::InvalidState),
        };
        if self.ns == u32::MAX {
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
        let hdr = DrHeader {
            flags,
            dh_pub: self.dhs_pub,
            pn: self.pn,
            n: self.ns,
            init_ext,
        };
        let header_bytes = encode_dr_header(&hdr)?;
        let out = ratchet_encrypt_step(
            &ConcreteCrypto,
            cipher_suite.as_bytes(),
            sender_identity_id.as_bytes(),
            recipient_identity_id.as_bytes(),
            conversation_id.as_bytes(),
            message_id.as_bytes(),
            &header_bytes,
            &cks,
            &nonce,
            &padded,
        )?;
        match &mut self.phase {
            RatchetPhase::InitiatorPendingInit { cks, .. }
            | RatchetPhase::Established { cks, .. } => {
                *cks = out.next_chain_key;
            }
            RatchetPhase::ResponderAwaitingFirstMsg => return Err(ProtoError::InvalidState),
        }
        self.ns += 1;
        Ok(DrEncryptedMessage {
            cipher_suite: cipher_suite.as_bytes().to_vec(),
            header: header_bytes,
            nonce,
            ciphertext: out.data,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decrypt(
        &mut self,
        cipher_suite: &str,
        sender_identity_id: &str,
        recipient_identity_id: &str,
        conversation_id: &str,
        message_id: &str,
        header_bytes: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        next_dhs_priv_opt: Option<&[u8]>,
    ) -> Result<InnerPlaintext, ProtoError> {
        validate_dr_cipher_suite(&ConcreteCrypto, cipher_suite.as_bytes())?;
        let hdr = decode_dr_header(header_bytes)?;
        if nonce.len() != AEAD_NONCE_SIZE {
            return Err(ProtoError::InvalidKey);
        }

        // S1: For simultaneous-init / multi-message initial flight, accept additional
        // in-flight messages carrying the exact accepted init_ext on this session.
        // Reject unknown OPK=0 INIT headers attempting to re-init an established session.
        if let Some(ref ext) = hdr.init_ext {
            let fp = ext.fingerprint()?;
            if !self.accepted_init_fingerprints.contains(&fp)
                && ext.onetime_prekey_id == 0
                && (self.has_accepted_init() || self.dhr_pub().is_some())
            {
                return Err(ProtoError::ReplayRejected);
            }
        }

        let mut next = self.clone();

        // Check skipped message keys first.
        if let Some(idx) = next
            .skipped
            .iter()
            .position(|entry| entry.dh_pub == hdr.dh_pub && entry.n == hdr.n)
        {
            let mk = Zeroizing::new(next.skipped[idx].key);
            let padded = Zeroizing::new(ratchet_decrypt_with_msg_key(
                &ConcreteCrypto,
                cipher_suite.as_bytes(),
                sender_identity_id.as_bytes(),
                recipient_identity_id.as_bytes(),
                conversation_id.as_bytes(),
                message_id.as_bytes(),
                header_bytes,
                &*mk,
                nonce,
                ciphertext,
            )?);
            let pt = unpad_and_unmarshal_inner(&padded)?;
            next.skipped.remove(idx);
            if let Some(ref ext) = hdr.init_ext {
                next.record_accepted_init(
                    &ext.ephemeral_x25519_pub,
                    &ext.kem_ciphertext,
                    ext.onetime_prekey_id,
                )?;
            }
            *self = next;
            return Ok(pt);
        }

        if next.dhr_pub() != Some(hdr.dh_pub) {
            next.skip_message_keys(hdr.pn)?;
            next.dh_ratchet(hdr.dh_pub, next_dhs_priv_opt)?;
        }

        if !matches!(next.phase, RatchetPhase::Established { .. }) {
            return Err(ProtoError::InvalidState);
        }
        if hdr.n < next.nr {
            return Err(ProtoError::DuplicateOrStaleMessage);
        }
        next.skip_message_keys(hdr.n)?;

        let ckr = match &next.phase {
            RatchetPhase::Established { ckr, .. } => *ckr,
            _ => return Err(ProtoError::InvalidState),
        };
        let out = ratchet_decrypt_step(
            &ConcreteCrypto,
            cipher_suite.as_bytes(),
            sender_identity_id.as_bytes(),
            recipient_identity_id.as_bytes(),
            conversation_id.as_bytes(),
            message_id.as_bytes(),
            header_bytes,
            &ckr,
            nonce,
            ciphertext,
        )?;
        let padded = Zeroizing::new(out.data);
        let pt = unpad_and_unmarshal_inner(&padded)?;

        if next.nr == u32::MAX {
            return Err(ProtoError::ChainExhausted);
        }
        if let RatchetPhase::Established { ckr, .. } = &mut next.phase {
            *ckr = out.next_chain_key;
        }
        next.nr += 1;

        if let Some(ref ext) = hdr.init_ext {
            next.record_accepted_init(
                &ext.ephemeral_x25519_pub,
                &ext.kem_ciphertext,
                ext.onetime_prekey_id,
            )?;
        }

        *self = next;
        Ok(pt)
    }

    /// Skips forward from `self.nr` to `until`, storing skipped keys with bounded FIFO
    /// eviction at `MAX_SKIP` so lost messages never permanently wedge the session (S1).
    fn skip_message_keys(&mut self, until: u32) -> Result<(), ProtoError> {
        let RatchetPhase::Established { dhr_pub, ckr, .. } = &mut self.phase else {
            return Ok(());
        };
        if until < self.nr {
            return Err(ProtoError::DuplicateOrStaleMessage);
        }
        let skip_count = (until as u64) - (self.nr as u64);
        if skip_count > MAX_SKIP as u64 {
            return Err(ProtoError::MaxSkipExceeded);
        }
        let dhr = *dhr_pub;
        while self.nr < until {
            let (next_ckr, mk) = crypto_core_proto::kdf_ck(&ConcreteCrypto, ckr)?;
            if self.skipped.len() >= MAX_SKIP {
                self.skipped.pop_front();
            }
            self.skipped.push_back(SkippedEntry {
                dh_pub: dhr,
                n: self.nr,
                key: mk,
            });
            *ckr = next_ckr;
            self.nr += 1;
        }
        Ok(())
    }

    fn dh_ratchet(
        &mut self,
        new_dhr: [u8; X25519_PUB_SIZE],
        next_dhs_priv_opt: Option<&[u8]>,
    ) -> Result<(), ProtoError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;

        let dh1 = Zeroizing::new(ConcreteCrypto.x25519_dh(&self.dhs_priv, &new_dhr)?);
        let (rk1, ckr) = kdf_rk(&ConcreteCrypto, &self.rk, &*dh1)?;

        let new_priv = match next_dhs_priv_opt {
            Some(bytes) if !bytes.is_empty() => slice_to_32(bytes)?,
            _ => random_bytes::<X25519_PUB_SIZE>()?,
        };
        let new_pub = x25519_pub_from_priv(&new_priv)?;
        let dh2 = Zeroizing::new(ConcreteCrypto.x25519_dh(&new_priv, &new_dhr)?);
        let (rk2, cks) = kdf_rk(&ConcreteCrypto, &rk1, &*dh2)?;

        self.rk = rk2;
        self.dhs_priv = new_priv;
        self.dhs_pub = new_pub;
        self.phase = RatchetPhase::Established {
            dhr_pub: new_dhr,
            cks,
            ckr,
        };
        Ok(())
    }

    /// Serializes the full Double Ratchet state to a compact, deterministic binary format.
    pub fn serialize(&self) -> Vec<u8> {
        let (dhr_pub, cks, ckr, pending_init) = match &self.phase {
            RatchetPhase::InitiatorPendingInit {
                dhr_pub,
                cks,
                pending_init,
            } => (Some(*dhr_pub), Some(*cks), None, Some(pending_init)),
            RatchetPhase::ResponderAwaitingFirstMsg => (None, None, None, None),
            RatchetPhase::Established { dhr_pub, cks, ckr } => {
                (Some(*dhr_pub), Some(*cks), Some(*ckr), None)
            }
        };
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DR_STATE_MAGIC);
        out.extend_from_slice(&self.rk);
        out.extend_from_slice(&self.dhs_priv);
        out.extend_from_slice(&self.dhs_pub);
        match dhr_pub {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v);
            }
            None => out.push(0),
        }
        match cks {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v);
            }
            None => out.push(0),
        }
        match ckr {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v);
            }
            None => out.push(0),
        }
        append_be32(&mut out, self.ns);
        append_be32(&mut out, self.nr);
        append_be32(&mut out, self.pn);
        match pending_init {
            Some(ext) => {
                out.push(1);
                append_be32(&mut out, ext.onetime_prekey_id);
                out.extend_from_slice(&ext.ephemeral_x25519_pub);
                append_lp(&mut out, &ext.kem_ciphertext);
                out.extend_from_slice(&ext.ik_x25519_pub);
                append_lp(&mut out, &ext.ik_mlkem768_pub);
                out.extend_from_slice(&ext.ik_ed25519_pub);
                append_lp(&mut out, &ext.owner_e2ee_binding_proto);
            }
            None => out.push(0),
        }
        append_be32(&mut out, self.accepted_init_opk_id);
        append_be32(&mut out, self.accepted_init_fingerprints.len() as u32);
        for fp in &self.accepted_init_fingerprints {
            out.extend_from_slice(fp);
        }
        append_be32(&mut out, self.skipped.len() as u32);
        for entry in &self.skipped {
            out.extend_from_slice(&entry.dh_pub);
            append_be32(&mut out, entry.n);
            out.extend_from_slice(&entry.key);
        }
        out
    }

    /// Deserializes a state produced by `serialize`, enforcing strict phase invariants.
    pub fn deserialize(data: &[u8]) -> Result<Self, ProtoError> {
        let (magic, rest) = read_exact(data, 4)?;
        if magic != DR_STATE_MAGIC {
            return Err(ProtoError::InvalidKey);
        }
        let (rk_s, rest) = read_exact(rest, KEY_SIZE)?;
        let (dhs_priv_s, rest) = read_exact(rest, X25519_PUB_SIZE)?;
        let (dhs_pub_s, rest) = read_exact(rest, X25519_PUB_SIZE)?;
        let dhs_pub = slice_to_32(dhs_pub_s)?;
        if ConcreteCrypto.is_all_zero(&dhs_pub) {
            return Err(ProtoError::InvalidState);
        }
        let (has_dhr, mut rest) = read_u8(rest)?;
        let dhr_pub = match has_dhr {
            0 => None,
            1 => {
                let (s, r) = read_exact(rest, X25519_PUB_SIZE)?;
                rest = r;
                Some(slice_to_32(s)?)
            }
            _ => return Err(ProtoError::InvalidKey),
        };
        let (has_cks, mut rest) = read_u8(rest)?;
        let cks = match has_cks {
            0 => None,
            1 => {
                let (s, r) = read_exact(rest, KEY_SIZE)?;
                rest = r;
                Some(slice_to_32(s)?)
            }
            _ => return Err(ProtoError::InvalidKey),
        };
        let (has_ckr, mut rest) = read_u8(rest)?;
        let ckr = match has_ckr {
            0 => None,
            1 => {
                let (s, r) = read_exact(rest, KEY_SIZE)?;
                rest = r;
                Some(slice_to_32(s)?)
            }
            _ => return Err(ProtoError::InvalidKey),
        };
        let (ns, rest) = read_be32(rest)?;
        let (nr, rest) = read_be32(rest)?;
        let (pn, rest) = read_be32(rest)?;
        let (has_init, mut rest) = read_u8(rest)?;
        let pending_init = match has_init {
            0 => None,
            1 => {
                let (opk_id, r) = read_be32(rest)?;
                let (ek_s, r) = read_exact(r, X25519_PUB_SIZE)?;
                let (kem_ct_s, r) = read_lp(r)?;
                let (ik_x_s, r) = read_exact(r, X25519_PUB_SIZE)?;
                let (ik_kem_s, r) = read_lp(r)?;
                let (ik_ed_s, r) = read_exact(r, ED25519_PUB_SIZE)?;
                let (binding_s, r) = read_lp(r)?;
                rest = r;
                let ext = InitExt {
                    onetime_prekey_id: opk_id,
                    ephemeral_x25519_pub: slice_to_32(ek_s)?,
                    kem_ciphertext: kem_ct_s.to_vec(),
                    ik_x25519_pub: slice_to_32(ik_x_s)?,
                    ik_mlkem768_pub: ik_kem_s.to_vec(),
                    ik_ed25519_pub: slice_to_32(ik_ed_s)?,
                    owner_e2ee_binding_proto: binding_s.to_vec(),
                };
                ext.validate()?;
                Some(ext)
            }
            _ => return Err(ProtoError::InvalidKey),
        };
        let (accepted_init_opk_id, rest) = read_be32(rest)?;
        let (fp_count, mut rest) = read_be32(rest)?;
        if fp_count as usize > MAX_ACCEPTED_INIT_FINGERPRINTS {
            return Err(ProtoError::InvalidKey);
        }
        let mut accepted_init_fingerprints = VecDeque::with_capacity(fp_count as usize);
        for _ in 0..fp_count {
            let (fp_s, r) = read_exact(rest, SHA256_SIZE)?;
            rest = r;
            accepted_init_fingerprints.push_back(slice_to_32(fp_s)?);
        }
        let (skip_count, mut rest) = read_be32(rest)?;
        if skip_count as usize > MAX_SKIP {
            return Err(ProtoError::MaxSkipExceeded);
        }
        let mut skipped = VecDeque::with_capacity(skip_count as usize);
        for _ in 0..skip_count {
            let (dh_s, r) = read_exact(rest, X25519_PUB_SIZE)?;
            let (n, r) = read_be32(r)?;
            let (k_s, r) = read_exact(r, KEY_SIZE)?;
            rest = r;
            skipped.push_back(SkippedEntry {
                dh_pub: slice_to_32(dh_s)?,
                n,
                key: slice_to_32(k_s)?,
            });
        }
        if !rest.is_empty() {
            return Err(ProtoError::InvalidKey);
        }

        let phase = match (dhr_pub, cks, ckr, pending_init) {
            (Some(dhr_pub), Some(cks), None, Some(pending_init)) => {
                if ConcreteCrypto.is_all_zero(&dhr_pub)
                    || nr != 0
                    || pn != 0
                    || !skipped.is_empty()
                {
                    return Err(ProtoError::InvalidState);
                }
                RatchetPhase::InitiatorPendingInit {
                    dhr_pub,
                    cks,
                    pending_init,
                }
            }
            (None, None, None, None) => {
                if ns != 0 || nr != 0 || pn != 0 || !skipped.is_empty() {
                    return Err(ProtoError::InvalidState);
                }
                RatchetPhase::ResponderAwaitingFirstMsg
            }
            (Some(dhr_pub), Some(cks), Some(ckr), None) => {
                if ConcreteCrypto.is_all_zero(&dhr_pub) {
                    return Err(ProtoError::InvalidState);
                }
                RatchetPhase::Established { dhr_pub, cks, ckr }
            }
            _ => return Err(ProtoError::InvalidState),
        };

        Ok(Self {
            rk: slice_to_32(rk_s)?,
            dhs_priv: slice_to_32(dhs_priv_s)?,
            dhs_pub,
            phase,
            ns,
            nr,
            pn,
            accepted_init_opk_id,
            accepted_init_fingerprints,
            skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_core_proto::{
        build_owner_e2ee_binding_transcript, build_signed_prekey_transcript, compute_server_key_id,
        pqxdh_initiate, pqxdh_respond, sign_onetime_prekey, PqxdhInitMode, PqxdhInitParams,
        PqxdhRespondMode, PqxdhRespondParams, ED25519_SIG_SIZE, MLDSA65_PUB_SIZE,
        MLDSA65_SIG_SIZE, SERVER_PUB_SIZE, SERVER_SIG_SIZE, SUITE_MLDSA65_ED25519_V1,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};

    use crate::ml_kem_768_pub_from_seed;

    struct ServerKey {
        pub_bytes: Vec<u8>,
        key_id: Vec<u8>,
        mldsa_sk: ml_dsa_65::PrivateKey,
        ed_sk: SigningKey,
    }

    impl ServerKey {
        fn generate(seed: u8) -> Self {
            let mldsa_seed = [seed; 32];
            let (mldsa_pk, mldsa_sk) = ml_dsa_65::KG::keygen_from_seed(&mldsa_seed);
            let ed_seed = [seed.wrapping_add(100); 32];
            let ed_sk = SigningKey::from_bytes(&ed_seed);
            let ed_pk = ed_sk.verifying_key().to_bytes();

            let mut pub_bytes = Vec::with_capacity(SERVER_PUB_SIZE);
            append_be32(&mut pub_bytes, MLDSA65_PUB_SIZE as u32);
            pub_bytes.extend_from_slice(&mldsa_pk.into_bytes());
            pub_bytes.extend_from_slice(&ed_pk);
            let key_id =
                compute_server_key_id(&ConcreteCrypto, SUITE_MLDSA65_ED25519_V1, &pub_bytes);
            Self {
                pub_bytes,
                key_id,
                mldsa_sk,
                ed_sk,
            }
        }

        fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let mldsa_sig = self
                .mldsa_sk
                .try_sign_with_seed(&[0x42; 32], msg, &[])
                .expect("mldsa sign");
            let ed_sig = self.ed_sk.sign(msg).to_bytes();
            let mut sig = Vec::with_capacity(SERVER_SIG_SIZE);
            append_be32(&mut sig, MLDSA65_SIG_SIZE as u32);
            sig.extend_from_slice(&mldsa_sig);
            sig.extend_from_slice(&ed_sig);
            sig
        }

        fn sign_binding(&self, id: &OwnerFixture) -> Vec<u8> {
            let transcript = build_owner_e2ee_binding_transcript(
                &ConcreteCrypto,
                &self.key_id,
                &id.id_x_pub,
                &id.id_kem_pub,
                &id.id_ed_pub,
            )
            .expect("binding transcript");
            self.sign(&transcript)
        }
    }

    struct OwnerFixture {
        server: ServerKey,
        id_x_priv: [u8; 32],
        id_x_pub: [u8; 32],
        id_kem_pub: Vec<u8>,
        id_ed_pub: [u8; 32],
        binding_sig: Vec<u8>,
        spk_x_priv: [u8; 32],
        spk_x_pub: [u8; 32],
        spk_kem_seed: [u8; 64],
        spk_kem_pub: Vec<u8>,
        spk_sig: [u8; ED25519_SIG_SIZE],
        opk_id: u32,
        opk_x_priv: [u8; 32],
        opk_x_pub: [u8; 32],
        opk_kem_seed: [u8; 64],
        opk_kem_pub: Vec<u8>,
        opk_sig: [u8; ED25519_SIG_SIZE],
    }

    impl OwnerFixture {
        fn new(seed: u8, opk_id: u32) -> Self {
            let server = ServerKey::generate(seed);
            let id_x_priv = [seed.wrapping_add(1); 32];
            let id_x_pub = x25519_pub_from_priv(&id_x_priv).unwrap();
            let id_kem_seed = [seed.wrapping_add(2); 64];
            let id_kem_pub = ml_kem_768_pub_from_seed(&id_kem_seed).unwrap();
            let id_ed_seed = [seed.wrapping_add(3); 32];
            let id_ed_sk = SigningKey::from_bytes(&id_ed_seed);
            let id_ed_pub = id_ed_sk.verifying_key().to_bytes();

            let spk_x_priv = [seed.wrapping_add(4); 32];
            let spk_x_pub = x25519_pub_from_priv(&spk_x_priv).unwrap();
            let spk_kem_seed = [seed.wrapping_add(5); 64];
            let spk_kem_pub = ml_kem_768_pub_from_seed(&spk_kem_seed).unwrap();
            let spk_transcript =
                build_signed_prekey_transcript(&ConcreteCrypto, &spk_x_pub, &spk_kem_pub).unwrap();
            let spk_sig = id_ed_sk.sign(&spk_transcript).to_bytes();

            let opk_x_priv = [seed.wrapping_add(6); 32];
            let opk_x_pub = x25519_pub_from_priv(&opk_x_priv).unwrap();
            let opk_kem_seed = [seed.wrapping_add(7); 64];
            let opk_kem_pub = ml_kem_768_pub_from_seed(&opk_kem_seed).unwrap();
            let opk_sig =
                sign_onetime_prekey(&ConcreteCrypto, &id_ed_seed, opk_id, &opk_x_pub, &opk_kem_pub)
                    .unwrap();

            let mut fx = Self {
                server,
                id_x_priv,
                id_x_pub,
                id_kem_pub,
                id_ed_pub,
                binding_sig: Vec::new(),
                spk_x_priv,
                spk_x_pub,
                spk_kem_seed,
                spk_kem_pub,
                spk_sig,
                opk_id,
                opk_x_priv,
                opk_x_pub,
                opk_kem_seed,
                opk_kem_pub,
                opk_sig,
            };
            fx.binding_sig = fx.server.sign_binding(&fx);
            fx
        }

        fn make_init_params<'a>(
            &'a self,
            bob: &'a OwnerFixture,
            use_opk: bool,
            ek_priv: &'a [u8; 32],
            ek_pub: &'a [u8; 32],
        ) -> PqxdhInitParams<'a> {
            PqxdhInitParams {
                suite_id: SUITE_MLDSA65_ED25519_V1,
                alice_signing_key_id: &self.server.key_id,
                bob_signing_key_id: &bob.server.key_id,
                bob_server_pub_key: &bob.server.pub_bytes,
                bob_binding_signing_key_id: &bob.server.key_id,
                bob_binding_signature: &bob.binding_sig,
                alice_id_x25519_priv: &self.id_x_priv,
                alice_id_x25519_pub: &self.id_x_pub,
                alice_id_mlkem768_pub: &self.id_kem_pub,
                alice_id_ed25519_pub: &self.id_ed_pub,
                bob_id_x25519_pub: &bob.id_x_pub,
                bob_id_mlkem768_pub: &bob.id_kem_pub,
                bob_id_ed25519_pub: &bob.id_ed_pub,
                bob_spk_x25519_pub: &bob.spk_x_pub,
                bob_spk_mlkem768_pub: &bob.spk_kem_pub,
                bob_spk_sig: &bob.spk_sig,
                mode: if use_opk {
                    PqxdhInitMode::WithOneTimePreKey {
                        id: bob.opk_id,
                        x25519_pub: &bob.opk_x_pub,
                        mlkem768_pub: &bob.opk_kem_pub,
                        sig: &bob.opk_sig,
                    }
                } else {
                    PqxdhInitMode::SignedPreKeyOnly
                },
                ek_a_priv: ek_priv,
                ek_a_pub: ek_pub,
            }
        }

        fn make_respond_params<'a>(
            &'a self,
            alice: &'a OwnerFixture,
            use_opk: bool,
            ek_a_pub: &'a [u8],
            kem_ct: &'a [u8],
        ) -> PqxdhRespondParams<'a> {
            PqxdhRespondParams {
                suite_id: SUITE_MLDSA65_ED25519_V1,
                alice_signing_key_id: &alice.server.key_id,
                bob_signing_key_id: &self.server.key_id,
                alice_server_pub_key: &alice.server.pub_bytes,
                alice_binding_signing_key_id: &alice.server.key_id,
                alice_binding_signature: &alice.binding_sig,
                alice_id_x25519_pub: &alice.id_x_pub,
                alice_id_mlkem768_pub: &alice.id_kem_pub,
                alice_id_ed25519_pub: &alice.id_ed_pub,
                bob_id_x25519_priv: &self.id_x_priv,
                bob_id_x25519_pub: &self.id_x_pub,
                bob_id_mlkem768_pub: &self.id_kem_pub,
                bob_id_ed25519_pub: &self.id_ed_pub,
                bob_spk_x25519_priv: &self.spk_x_priv,
                bob_spk_x25519_pub: &self.spk_x_pub,
                bob_spk_mlkem768_seed: &self.spk_kem_seed,
                bob_spk_mlkem768_pub: &self.spk_kem_pub,
                mode: if use_opk {
                    PqxdhRespondMode::WithOneTimePreKey {
                        id: self.opk_id,
                        x25519_priv: &self.opk_x_priv,
                        x25519_pub: &self.opk_x_pub,
                        mlkem768_seed: &self.opk_kem_seed,
                        mlkem768_pub: &self.opk_kem_pub,
                    }
                } else {
                    PqxdhRespondMode::SignedPreKeyOnly
                },
                ek_a_pub,
                kem_ct,
            }
        }
    }

    fn setup_pair(
        use_opk: bool,
    ) -> (OwnerFixture, OwnerFixture, DoubleRatchetState, DoubleRatchetState, Vec<u8>) {
        let alice = OwnerFixture::new(11, 101);
        let bob = OwnerFixture::new(22, 202);
        let ek_priv = [33u8; 32];
        let ek_pub = x25519_pub_from_priv(&ek_priv).unwrap();

        let init_res = pqxdh_initiate(
            &ConcreteCrypto,
            &alice.make_init_params(&bob, use_opk, &ek_priv, &ek_pub),
        )
        .expect("pqxdh initiate");
        let bob_sk = pqxdh_respond(
            &ConcreteCrypto,
            &bob.make_respond_params(
                &alice,
                use_opk,
                &init_res.ephemeral_x25519_pub,
                &init_res.kem_ciphertext,
            ),
        )
        .expect("pqxdh respond");
        assert_eq!(init_res.shared_secret, bob_sk);

        let binding_proto = b"mock-serialized-owner-e2ee-binding".to_vec();
        let init_ext = InitExt {
            onetime_prekey_id: init_res.onetime_prekey_id,
            ephemeral_x25519_pub: init_res.ephemeral_x25519_pub,
            kem_ciphertext: init_res.kem_ciphertext.clone(),
            ik_x25519_pub: alice.id_x_pub,
            ik_mlkem768_pub: alice.id_kem_pub.clone(),
            ik_ed25519_pub: alice.id_ed_pub,
            owner_e2ee_binding_proto: binding_proto,
        };
        let alice_dr = DoubleRatchetState::new_initiator(
            &init_res.shared_secret,
            &bob.spk_x_pub,
            init_ext,
            Some(&[44u8; 32]),
        )
        .expect("alice dr");
        let bob_dr = DoubleRatchetState::new_responder(
            &bob_sk,
            &bob.spk_x_priv,
            Some(&init_res.ephemeral_x25519_pub),
            Some(&init_res.kem_ciphertext),
            init_res.onetime_prekey_id,
        )
        .expect("bob dr");

        (alice, bob, alice_dr, bob_dr, init_res.kem_ciphertext)
    }

    #[test]
    fn pqxdh_roundtrip_with_and_without_opk() {
        for use_opk in [true, false] {
            let (_alice, _bob, mut a_dr, mut b_dr, _) = setup_pair(use_opk);
            let m1 = a_dr
                .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "msg-1", "text/plain", b"hello", Some(&[1u8; 12]))
                .unwrap();
            assert_eq!(m1.header[0], DR_FLAG_INIT);
            let p1 = b_dr
                .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "msg-1", &m1.header, &m1.nonce, &m1.ciphertext, Some(&[55u8; 32]))
                .unwrap();
            assert_eq!(p1.content_type, "text/plain");
            assert_eq!(p1.body, b"hello");

            // Bob replies; clears Alice's pending_init after DH ratchet.
            let m2 = b_dr
                .encrypt("pqxdh-dr-v1", "bob-id", "alice-id", "", "msg-2", "text/plain", b"world", Some(&[2u8; 12]))
                .unwrap();
            assert_eq!(m2.header[0], DR_FLAG_STEADY);
            let p2 = a_dr
                .decrypt("pqxdh-dr-v1", "bob-id", "alice-id", "", "msg-2", &m2.header, &m2.nonce, &m2.ciphertext, Some(&[66u8; 32]))
                .unwrap();
            assert_eq!(p2.body, b"world");
            assert!(!a_dr.has_pending_init());

            let m3 = a_dr
                .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "msg-3", "text/plain", b"steady", Some(&[3u8; 12]))
                .unwrap();
            assert_eq!(m3.header[0], DR_FLAG_STEADY);
            let p3 = b_dr
                .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "msg-3", &m3.header, &m3.nonce, &m3.ciphertext, None)
                .unwrap();
            assert_eq!(p3.body, b"steady");
        }
    }

    #[test]
    fn b1_pqxdh_rejects_tampered_or_missing_bindings_and_sigs() {
        let alice = OwnerFixture::new(11, 101);
        let bob = OwnerFixture::new(22, 202);
        let ek_priv = [33u8; 32];
        let ek_pub = x25519_pub_from_priv(&ek_priv).unwrap();

        // 1. Tampered Bob binding signature
        let mut bad_binding = bob.binding_sig.clone();
        bad_binding[10] ^= 0xff;
        let mut p = alice.make_init_params(&bob, true, &ek_priv, &ek_pub);
        p.bob_binding_signature = &bad_binding;
        assert_eq!(
            pqxdh_initiate(&ConcreteCrypto, &p).err(),
            Some(ProtoError::InvalidSignature)
        );

        // 2. Empty Bob binding
        let mut p = alice.make_init_params(&bob, true, &ek_priv, &ek_pub);
        p.bob_binding_signature = &[];
        assert_eq!(
            pqxdh_initiate(&ConcreteCrypto, &p).err(),
            Some(ProtoError::MissingBinding)
        );

        // 3. Tampered SPK sig
        let mut bad_spk = bob.spk_sig;
        bad_spk[0] ^= 0x01;
        let mut p = alice.make_init_params(&bob, true, &ek_priv, &ek_pub);
        p.bob_spk_sig = &bad_spk;
        assert_eq!(
            pqxdh_initiate(&ConcreteCrypto, &p).err(),
            Some(ProtoError::InvalidSignature)
        );

        // 4. Tampered OPK sig
        let mut bad_opk = bob.opk_sig;
        bad_opk[5] ^= 0x80;
        let mut p = alice.make_init_params(&bob, true, &ek_priv, &ek_pub);
        p.mode = PqxdhInitMode::WithOneTimePreKey {
            id: bob.opk_id,
            x25519_pub: &bob.opk_x_pub,
            mlkem768_pub: &bob.opk_kem_pub,
            sig: &bad_opk,
        };
        assert_eq!(
            pqxdh_initiate(&ConcreteCrypto, &p).err(),
            Some(ProtoError::InvalidSignature)
        );

        // 5. Missing OPK sig when OPK id != 0
        let mut p = alice.make_init_params(&bob, true, &ek_priv, &ek_pub);
        p.mode = PqxdhInitMode::WithOneTimePreKey {
            id: bob.opk_id,
            x25519_pub: &bob.opk_x_pub,
            mlkem768_pub: &bob.opk_kem_pub,
            sig: &[],
        };
        assert_eq!(
            pqxdh_initiate(&ConcreteCrypto, &p).err(),
            Some(ProtoError::InvalidSignature)
        );

        // 6. Responder rejects empty Alice binding
        let valid_init = pqxdh_initiate(
            &ConcreteCrypto,
            &alice.make_init_params(&bob, true, &ek_priv, &ek_pub),
        )
        .unwrap();
        let mut rp = bob.make_respond_params(
            &alice,
            true,
            &valid_init.ephemeral_x25519_pub,
            &valid_init.kem_ciphertext,
        );
        rp.alice_binding_signature = &[];
        assert_eq!(
            pqxdh_respond(&ConcreteCrypto, &rp).err(),
            Some(ProtoError::MissingBinding)
        );

        // 7. Responder rejects tampered Alice binding sig
        let mut bad_alice_binding = alice.binding_sig.clone();
        *bad_alice_binding.last_mut().unwrap() ^= 0xff;
        let mut rp = bob.make_respond_params(
            &alice,
            true,
            &valid_init.ephemeral_x25519_pub,
            &valid_init.kem_ciphertext,
        );
        rp.alice_binding_signature = &bad_alice_binding;
        assert_eq!(
            pqxdh_respond(&ConcreteCrypto, &rp).err(),
            Some(ProtoError::InvalidSignature)
        );

        // 8. INIT header rejects empty owner_e2ee_binding_proto
        let bad_hdr = DrHeader {
            flags: DR_FLAG_INIT,
            dh_pub: alice.id_x_pub,
            pn: 0,
            n: 0,
            init_ext: Some(InitExt {
                onetime_prekey_id: 0,
                ephemeral_x25519_pub: ek_pub,
                kem_ciphertext: valid_init.kem_ciphertext,
                ik_x25519_pub: alice.id_x_pub,
                ik_mlkem768_pub: alice.id_kem_pub.clone(),
                ik_ed25519_pub: alice.id_ed_pub,
                owner_e2ee_binding_proto: Vec::new(),
            }),
        };
        assert_eq!(encode_dr_header(&bad_hdr).err(), Some(ProtoError::MissingBinding));

        // 9. DM SignedEnvelope tamper rejected
        let env_msg = b"dm-payload";
        let env_ts = 1_700_000_000i64;
        let env_aud = b"https://bob.example";
        let env_proc = b"/wicket.v1.PeerService/DeliverMessage";
        let env_transcript = crypto_core_proto::build_signed_envelope_transcript(
            &ConcreteCrypto,
            env_proc,
            crypto_core_proto::DIRECTION_REQUEST,
            SUITE_MLDSA65_ED25519_V1,
            &alice.server.key_id,
            env_ts,
            env_aud,
            b"",
            env_msg,
        )
        .unwrap();
        let mut env_sig = alice.server.sign(&env_transcript);
        env_sig[12] ^= 0xff;
        assert_eq!(
            crypto_core_proto::verify_signed_envelope(
                &ConcreteCrypto,
                env_proc,
                crypto_core_proto::DIRECTION_REQUEST,
                SUITE_MLDSA65_ED25519_V1,
                &alice.server.key_id,
                env_ts,
                env_aud,
                b"",
                env_msg,
                &env_sig,
                &alice.server.pub_bytes,
            ),
            Err(ProtoError::InvalidSignature)
        );
    }

    #[test]
    fn b2_opk_depleted_init_replay_rejected() {
        let (_alice, _bob, mut a_dr, mut b_dr, _) = setup_pair(false);
        let m1 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", "text/plain", b"first", Some(&[1u8; 12]))
            .unwrap();
        assert_eq!(m1.header[0], DR_FLAG_INIT);
        assert!(b_dr.is_init_replay(&m1.header).unwrap());

        // First message decrypts under the established responder session.
        let p1 = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", &m1.header, &m1.nonce, &m1.ciphertext, None)
            .unwrap();
        assert_eq!(p1.body, b"first");

        // Replaying the exact same OPK=0 INIT message fails.
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", &m1.header, &m1.nonce, &m1.ciphertext, None)
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );

        // An unrelated OPK=0 INIT header against the established session is rejected as replay.
        let (_a2, _b2, mut a2_dr, _b2_dr, _) = setup_pair(false);
        let bogus = a2_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "bogus", "text/plain", b"reset", Some(&[9u8; 12]))
            .unwrap();
        assert!(b_dr.is_init_replay(&bogus.header).unwrap());
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "bogus", &bogus.header, &bogus.nonce, &bogus.ciphertext, None)
                .err(),
            Some(ProtoError::ReplayRejected)
        );
    }

    #[test]
    fn s1_fifo_skipped_keys_do_not_wedge_session() {
        let (_alice, _bob, mut a_dr, mut b_dr, _) = setup_pair(true);
        let mut msgs = Vec::new();
        for i in 0..1010usize {
            let mut nonce = [0u8; 12];
            nonce[8..12].copy_from_slice(&(i as u32).to_be_bytes());
            let body = format!("m-{i}");
            let m = a_dr
                .encrypt(
                    "pqxdh-dr-v1",
                    "alice-id",
                    "bob-id",
                    "",
                    &format!("id-{i}"),
                    "text/plain",
                    body.as_bytes(),
                    Some(&nonce),
                )
                .unwrap();
            msgs.push((i, m));
        }

        // Receive msg 1000 first -> skips 0..1000 (1000 skipped keys stored).
        let (i, ref m) = msgs[1000];
        let pt = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", &format!("id-{i}"), &m.header, &m.nonce, &m.ciphertext, None)
            .unwrap();
        assert_eq!(pt.body, b"m-1000");
        assert_eq!(b_dr.skipped_count(), MAX_SKIP);

        // Receive msg 1006 -> skips 1001..1006 (FIFO evicts 0..5, keeps count at MAX_SKIP).
        let (i, ref m) = msgs[1006];
        let pt = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", &format!("id-{i}"), &m.header, &m.nonce, &m.ciphertext, None)
            .unwrap();
        assert_eq!(pt.body, b"m-1006");
        assert_eq!(b_dr.skipped_count(), MAX_SKIP);

        // Evicted oldest key (msg 0) fails cleanly.
        let (i, ref m) = msgs[0];
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", &format!("id-{i}"), &m.header, &m.nonce, &m.ciphertext, None)
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );

        // Recent skipped key (msg 1005) still decrypts and is deleted immediately.
        let (i, ref m) = msgs[1005];
        let pt = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", &format!("id-{i}"), &m.header, &m.nonce, &m.ciphertext, None)
            .unwrap();
        assert_eq!(pt.body, b"m-1005");
        assert_eq!(b_dr.skipped_count(), MAX_SKIP - 1);

        // Re-decrypting msg 1005 fails because the skipped key was deleted.
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", &format!("id-{i}"), &m.header, &m.nonce, &m.ciphertext, None)
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );
    }

    #[test]
    fn s1_simultaneous_init_with_opk_decrypts_all_inflight_messages() {
        let (_alice, _bob, mut a_dr, mut b_dr, _) = setup_pair(true);
        let a1 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a1", "text/plain", b"one", Some(&[1u8; 12]))
            .unwrap();
        let a2 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a2", "text/plain", b"two", Some(&[2u8; 12]))
            .unwrap();
        let a3 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a3", "text/plain", b"three", Some(&[3u8; 12]))
            .unwrap();

        // All three carry the exact same init_ext with Bob's OPK ID.
        assert_eq!(a1.header[0], DR_FLAG_INIT);
        assert_eq!(a2.header[0], DR_FLAG_INIT);
        assert_eq!(a3.header[0], DR_FLAG_INIT);
        assert!(b_dr.matches_accepted_init(&a1.header).unwrap());
        assert!(b_dr.matches_accepted_init(&a2.header).unwrap());
        assert!(b_dr.matches_accepted_init(&a3.header).unwrap());
        assert_eq!(b_dr.accepted_init_opk_id, 202);

        // Decrypt out of order: a3, a1, a2.
        let p3 = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a3", &a3.header, &a3.nonce, &a3.ciphertext, None)
            .unwrap();
        assert_eq!(p3.body, b"three");
        let p1 = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a1", &a1.header, &a1.nonce, &a1.ciphertext, None)
            .unwrap();
        assert_eq!(p1.body, b"one");
        let p2 = b_dr
            .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a2", &a2.header, &a2.nonce, &a2.ciphertext, None)
            .unwrap();
        assert_eq!(p2.body, b"two");

        // Replay of a1 fails.
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "a1", &a1.header, &a1.nonce, &a1.ciphertext, None)
                .err(),
            Some(ProtoError::DuplicateOrStaleMessage)
        );
    }

    #[test]
    fn state_serialize_deserialize_preserves_state_and_atomicity() {
        let (_alice, _bob, mut a_dr, mut b_dr, _) = setup_pair(true);
        let m1 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", "text/plain", b"first", Some(&[1u8; 12]))
            .unwrap();
        let m2 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m2", "text/plain", b"second", Some(&[2u8; 12]))
            .unwrap();

        // Failed decrypt (wrong message_id) must not mutate Bob's state.
        let before = b_dr.serialize();
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "wrong", &m2.header, &m2.nonce, &m2.ciphertext, None)
                .err(),
            Some(ProtoError::AeadFailed)
        );
        assert_eq!(b_dr.serialize(), before);

        // Decrypt m2 (skipping m1), serialize, deserialize, then decrypt m1.
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m2", &m2.header, &m2.nonce, &m2.ciphertext, None)
                .unwrap()
                .body,
            b"second"
        );
        let saved = b_dr.serialize();
        let mut restored = DoubleRatchetState::deserialize(&saved).unwrap();
        assert_eq!(restored.skipped_count(), 1);
        assert_eq!(restored.accepted_init_opk_id, 202);
        assert!(restored.matches_accepted_init(&m1.header).unwrap());
        assert_eq!(
            restored
                .decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", &m1.header, &m1.nonce, &m1.ciphertext, None)
                .unwrap()
                .body,
            b"first"
        );
        assert_eq!(restored.skipped_count(), 0);
    }

    #[test]
    fn padding_strict_rules() {
        let padded = marshal_and_pad_inner("text/plain", b"hi").unwrap();
        assert_eq!(padded.len(), 256);
        let pt = unpad_and_unmarshal_inner(&padded).unwrap();
        assert_eq!(pt.content_type, "text/plain");
        assert_eq!(pt.body, b"hi");

        // Non-multiple of 256
        assert_eq!(unpad_and_unmarshal_inner(&padded[..255]).err(), Some(ProtoError::InvalidPadding));
        // Non-zero pad byte
        let mut bad = padded.clone();
        bad[255] = 1;
        assert_eq!(unpad_and_unmarshal_inner(&bad).err(), Some(ProtoError::InvalidPadding));
        // Non-minimal bucket
        let mut bloated = padded;
        bloated.extend_from_slice(&[0u8; 256]);
        assert_eq!(unpad_and_unmarshal_inner(&bloated).err(), Some(ProtoError::InvalidPadding));
    }

    #[allow(clippy::too_many_arguments)]
    fn build_raw_ratchet_blob(
        has_dhr: bool,
        has_cks: bool,
        has_ckr: bool,
        has_init: bool,
        ns: u32,
        nr: u32,
        pn: u32,
        skipped_count: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(DR_STATE_MAGIC);
        out.extend_from_slice(&[0x11u8; KEY_SIZE]); // rk
        out.extend_from_slice(&[0x22u8; X25519_PUB_SIZE]); // dhs_priv
        out.extend_from_slice(&[0x33u8; X25519_PUB_SIZE]); // dhs_pub
        if has_dhr {
            out.push(1);
            out.extend_from_slice(&[0x44u8; X25519_PUB_SIZE]);
        } else {
            out.push(0);
        }
        if has_cks {
            out.push(1);
            out.extend_from_slice(&[0x55u8; KEY_SIZE]);
        } else {
            out.push(0);
        }
        if has_ckr {
            out.push(1);
            out.extend_from_slice(&[0x66u8; KEY_SIZE]);
        } else {
            out.push(0);
        }
        append_be32(&mut out, ns);
        append_be32(&mut out, nr);
        append_be32(&mut out, pn);
        if has_init {
            out.push(1);
            append_be32(&mut out, 7);
            out.extend_from_slice(&[0x77u8; X25519_PUB_SIZE]);
            append_lp(&mut out, &[0x88u8; MLKEM768_CT_SIZE]);
            out.extend_from_slice(&[0x99u8; X25519_PUB_SIZE]);
            append_lp(&mut out, &[0xaau8; MLKEM768_PUB_SIZE]);
            out.extend_from_slice(&[0xbbu8; ED25519_PUB_SIZE]);
            append_lp(&mut out, b"binding");
        } else {
            out.push(0);
        }
        append_be32(&mut out, 0); // accepted_init_opk_id
        append_be32(&mut out, 0); // fp_count
        append_be32(&mut out, skipped_count);
        for i in 0..skipped_count {
            out.extend_from_slice(&[0xccu8; X25519_PUB_SIZE]);
            append_be32(&mut out, i);
            out.extend_from_slice(&[0xddu8; KEY_SIZE]);
        }
        out
    }

    #[test]
    fn ratchet_deserialize_rejects_all_13_impossible_phase_combinations() {
        for bits in 0u8..16 {
            let has_dhr = (bits & 1) != 0;
            let has_cks = (bits & 2) != 0;
            let has_ckr = (bits & 4) != 0;
            let has_init = (bits & 8) != 0;
            let is_valid = matches!(
                (has_dhr, has_cks, has_ckr, has_init),
                (true, true, false, true)
                    | (false, false, false, false)
                    | (true, true, true, false)
            );
            let blob = build_raw_ratchet_blob(has_dhr, has_cks, has_ckr, has_init, 0, 0, 0, 0);
            let res = DoubleRatchetState::deserialize(&blob);
            if is_valid {
                assert!(res.is_ok(), "expected valid combination {bits:04b} to deserialize");
            } else {
                assert_eq!(
                    res.err(),
                    Some(ProtoError::InvalidState),
                    "expected invalid combination {bits:04b} to return InvalidState"
                );
            }
        }

        // Cross-field counter and skipped-key invariants per phase.
        assert_eq!(
            DoubleRatchetState::deserialize(&build_raw_ratchet_blob(
                false, false, false, false, 1, 0, 0, 0
            ))
            .err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::deserialize(&build_raw_ratchet_blob(
                false, false, false, false, 0, 0, 0, 1
            ))
            .err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::deserialize(&build_raw_ratchet_blob(
                true, true, false, true, 0, 1, 0, 0
            ))
            .err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::deserialize(&build_raw_ratchet_blob(
                true, true, false, true, 0, 0, 1, 0
            ))
            .err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::deserialize(&build_raw_ratchet_blob(
                true, true, false, true, 0, 0, 0, 1
            ))
            .err(),
            Some(ProtoError::InvalidState)
        );
    }

    #[test]
    fn responder_cannot_encrypt_before_first_message() {
        let (_alice, _bob, _a_dr, mut b_dr, _) = setup_pair(true);
        assert_eq!(
            b_dr.encrypt(
                "pqxdh-dr-v1",
                "bob-id",
                "alice-id",
                "",
                "early",
                "text/plain",
                b"too early",
                Some(&[9u8; 12]),
            )
            .err(),
            Some(ProtoError::InvalidState)
        );
    }

    #[test]
    fn skipped_key_decrypt_records_accepted_init_fingerprint() {
        let (_alice, bob, mut a_dr, mut b_dr, _) = setup_pair(true);
        // Send two initial messages before Bob replies so both carry init_ext.
        let m1 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", "text/plain", b"first", Some(&[1u8; 12]))
            .unwrap();
        let m2 = a_dr
            .encrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m2", "text/plain", b"second", Some(&[2u8; 12]))
            .unwrap();

        // Clear pre-seeded fingerprints and decrypt m2 first (stores m1 as skipped key).
        b_dr.accepted_init_fingerprints.clear();
        b_dr.accepted_init_opk_id = 0;
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m2", &m2.header, &m2.nonce, &m2.ciphertext, Some(&[55u8; 32]))
                .unwrap()
                .body,
            b"second"
        );
        // Clear fingerprints again to isolate the skipped-key decrypt path directly.
        b_dr.accepted_init_fingerprints.clear();
        b_dr.accepted_init_opk_id = 0;
        assert!(!b_dr.has_accepted_init());

        // Decrypting skipped m1 MUST record the accepted init fingerprint and OPK ID.
        assert_eq!(
            b_dr.decrypt("pqxdh-dr-v1", "alice-id", "bob-id", "", "m1", &m1.header, &m1.nonce, &m1.ciphertext, None)
                .unwrap()
                .body,
            b"first"
        );
        assert!(b_dr.has_accepted_init());
        assert!(b_dr.matches_accepted_init(&m1.header).unwrap());
        assert_eq!(b_dr.accepted_init_opk_id, bob.opk_id);
    }

    #[test]
    fn new_responder_rejects_inconsistent_accepted_init_inputs() {
        let sk = [0x11u8; KEY_SIZE];
        let spk_priv = [0x22u8; X25519_PUB_SIZE];

        // Non-zero accepted_opk_id without accepted_ek_a_pub / accepted_kem_ct must fail.
        assert_eq!(
            DoubleRatchetState::new_responder(&sk, &spk_priv, None, None, 7).err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::new_responder(&sk, &spk_priv, Some(&[]), Some(&[]), 7).err(),
            Some(ProtoError::InvalidState)
        );

        // Half-populated (ek, ct) must fail.
        assert_eq!(
            DoubleRatchetState::new_responder(
                &sk,
                &spk_priv,
                Some(&[0x33u8; X25519_PUB_SIZE]),
                Some(&[]),
                0
            )
            .err(),
            Some(ProtoError::InvalidState)
        );
        assert_eq!(
            DoubleRatchetState::new_responder(
                &sk,
                &spk_priv,
                Some(&[]),
                Some(&[0x44u8; 1088]),
                0
            )
            .err(),
            Some(ProtoError::InvalidState)
        );

        // Empty (ek, ct) with accepted_opk_id == 0 succeeds.
        assert!(DoubleRatchetState::new_responder(&sk, &spk_priv, None, None, 0).is_ok());
        assert!(
            DoubleRatchetState::new_responder(&sk, &spk_priv, Some(&[]), Some(&[]), 0).is_ok()
        );
    }
}
