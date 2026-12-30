use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use crypto_core_proto::{
    Aead, ArrayConv, ByteOps, Ed25519Sign, Ed25519Verify, HashSha256, HkdfSha256,
    HybridSignVerify, MlKem768, PqxdhInfoMode, PqxdhInitMode, PqxdhInitParams, PqxdhRespondMode,
    PqxdhRespondParams, ProtoError, X25519Dh, AEAD_NONCE_SIZE, ED25519_PUB_SIZE,
    ED25519_SEED_SIZE, ED25519_SIG_SIZE, KEY_SIZE, MLDSA65_PUB_SIZE, MLDSA65_SIG_SIZE,
    MLKEM768_CT_SIZE, MLKEM768_PUB_SIZE, PAIRING_SEALED_SIZE, PAIRING_V2_VERSION, SERVER_PUB_SIZE,
    SERVER_SIG_SIZE, SHA256_SIZE, X25519_PUB_SIZE,
};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate as _, DecapsulationKey, EncapsulationKey};
use ml_kem::{
    EncapsulateDeterministic as _, EncodedSizeUser as _, KemCore as _,
    MlKem768 as MlKem768Alg, MlKem768Params, B32,
};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use wasm_bindgen::prelude::*;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

pub mod codec;
pub mod ratchet;
pub mod sender_key;

use crate::codec::{marshal_and_pad_inner, random_bytes, slice_to_32, unpad_and_unmarshal_inner};
use crate::ratchet::{decode_dr_header, encode_dr_header, DoubleRatchetState, DrHeader, InitExt};
use crate::sender_key::{
    decode_group_meta_body, decode_sk_dist_body, decrypt_group_name as sk_decrypt_group_name,
    encode_group_meta_body, encode_sk_dist_body, encrypt_group_name as sk_encrypt_group_name,
    peek_group_name_version as sk_peek_group_name_version, GroupMetaBody, SenderKeyReceiverStore,
    SenderKeyState, SkDistBody,
};

const B64U_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy, Default)]
pub struct ConcreteCrypto;

impl HashSha256 for ConcreteCrypto {
    fn sha256(&self, data: &[u8]) -> [u8; SHA256_SIZE] {
        let digest = Sha256::digest(data);
        let mut out = [0u8; SHA256_SIZE];
        out.copy_from_slice(&digest);
        out
    }
}

impl ByteOps for ConcreteCrypto {
    fn constant_time_eq(&self, a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.ct_eq(b))
    }

    fn is_all_zero(&self, data: &[u8]) -> bool {
        let mut acc: u8 = 0;
        for b in data {
            acc |= *b;
        }
        bool::from(acc.ct_eq(&0u8))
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

impl HybridSignVerify for ConcreteCrypto {
    fn verify_hybrid(&self, pub_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if pub_key.len() != SERVER_PUB_SIZE || signature.len() != SERVER_SIG_SIZE {
            return false;
        }
        let pub_prefix = u32::from_be_bytes([pub_key[0], pub_key[1], pub_key[2], pub_key[3]]);
        if pub_prefix as usize != MLDSA65_PUB_SIZE {
            return false;
        }
        let sig_prefix =
            u32::from_be_bytes([signature[0], signature[1], signature[2], signature[3]]);
        if sig_prefix as usize != MLDSA65_SIG_SIZE {
            return false;
        }

        let mldsa_pub_end = 4 + MLDSA65_PUB_SIZE;
        let Ok(mldsa_pub_arr): Result<[u8; MLDSA65_PUB_SIZE], _> =
            pub_key[4..mldsa_pub_end].try_into()
        else {
            return false;
        };
        let Ok(mldsa_pub) = ml_dsa_65::PublicKey::try_from_bytes(mldsa_pub_arr) else {
            return false;
        };
        let mldsa_sig_end = 4 + MLDSA65_SIG_SIZE;
        let Ok(mldsa_sig_arr): Result<[u8; MLDSA65_SIG_SIZE], _> =
            signature[4..mldsa_sig_end].try_into()
        else {
            return false;
        };
        if !mldsa_pub.verify(message, &mldsa_sig_arr, &[]) {
            return false;
        }

        let Ok(ed_pub_arr): Result<[u8; ED25519_PUB_SIZE], _> =
            pub_key[mldsa_pub_end..].try_into()
        else {
            return false;
        };
        let Ok(ed_pub) = VerifyingKey::from_bytes(&ed_pub_arr) else {
            return false;
        };
        let Ok(ed_sig_arr): Result<[u8; ED25519_SIG_SIZE], _> =
            signature[mldsa_sig_end..].try_into()
        else {
            return false;
        };
        let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
        ed_pub.verify_strict(message, &ed_sig).is_ok()
    }
}

impl Ed25519Verify for ConcreteCrypto {
    fn verify_ed25519(&self, pub_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(pub_arr): Result<[u8; ED25519_PUB_SIZE], _> = pub_key.try_into() else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; ED25519_SIG_SIZE], _> = signature.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pub_arr) else {
            return false;
        };
        let sig = EdSignature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig).is_ok()
    }
}

impl Ed25519Sign for ConcreteCrypto {
    fn sign_ed25519(
        &self,
        priv_seed: &[u8],
        message: &[u8],
    ) -> Result<[u8; ED25519_SIG_SIZE], ProtoError> {
        let seed_arr: [u8; ED25519_SEED_SIZE] =
            priv_seed.try_into().map_err(|_| ProtoError::InvalidKey)?;
        let sk = SigningKey::from_bytes(&seed_arr);
        let sig = sk.sign(message);
        Ok(sig.to_bytes())
    }
}

impl HkdfSha256 for ConcreteCrypto {
    fn hkdf_sha256(
        &self,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>, ProtoError> {
        let salt_opt = if salt.is_empty() { None } else { Some(salt) };
        let hk = Hkdf::<Sha256>::new(salt_opt, ikm);
        let mut out = vec![0u8; out_len];
        hk.expand(info, &mut out)
            .map_err(|_| ProtoError::InvalidKey)?;
        Ok(out)
    }
}

impl Aead for ConcreteCrypto {
    fn seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        if key.len() != 32 || nonce.len() != AEAD_NONCE_SIZE {
            return Err(ProtoError::InvalidKey);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtoError::InvalidKey)?;
        cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| ProtoError::AeadFailed)
    }

    fn open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        if key.len() != 32 || nonce.len() != AEAD_NONCE_SIZE {
            return Err(ProtoError::AeadFailed);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| ProtoError::AeadFailed)?;
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| ProtoError::AeadFailed)
    }
}

impl X25519Dh for ConcreteCrypto {
    fn x25519_dh(
        &self,
        priv_bytes: &[u8],
        pub_bytes: &[u8],
    ) -> Result<[u8; X25519_PUB_SIZE], ProtoError> {
        x25519_dh(priv_bytes, pub_bytes)
    }
}

impl MlKem768 for ConcreteCrypto {
    fn ml_kem_encapsulate(&self, ek_pub: &[u8]) -> Result<(Vec<u8>, [u8; KEY_SIZE]), ProtoError> {
        let m = Zeroizing::new(random_bytes::<32>()?);
        ml_kem_768_encapsulate_deterministic(ek_pub, &*m)
    }

    fn ml_kem_decapsulate(&self, dk_seed: &[u8], ct: &[u8]) -> Result<[u8; KEY_SIZE], ProtoError> {
        ml_kem_768_decapsulate_from_seed(dk_seed, ct)
    }
}

impl ArrayConv for ConcreteCrypto {
    fn slice_to_32(&self, data: &[u8]) -> Result<[u8; KEY_SIZE], ProtoError> {
        slice_to_32(data)
    }

    fn split_two_32(&self, data: &[u8]) -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), ProtoError> {
        if data.len() != KEY_SIZE * 2 {
            return Err(ProtoError::InvalidKey);
        }
        let first = slice_to_32(&data[0..KEY_SIZE])?;
        let second = slice_to_32(&data[KEY_SIZE..KEY_SIZE * 2])?;
        Ok((first, second))
    }
}

pub fn ml_kem_768_pub_from_seed(seed: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if seed.len() != 64 {
        return Err(ProtoError::InvalidKey);
    }
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..64]);
    let (_dk, ek) = MlKem768Alg::generate_deterministic(&(*d).into(), &(*z).into());
    Ok(ek.as_bytes().as_slice().to_vec())
}

pub fn ml_kem_768_encapsulate_deterministic(
    ek_pub: &[u8],
    seed_m: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), ProtoError> {
    if ek_pub.len() != MLKEM768_PUB_SIZE || seed_m.len() != 32 {
        return Err(ProtoError::InvalidKey);
    }
    let ek_bytes = ml_kem::Encoded::<EncapsulationKey<MlKem768Params>>::try_from(ek_pub)
        .map_err(|_| ProtoError::InvalidKey)?;
    let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_bytes);
    if ek.as_bytes().as_slice() != ek_pub {
        return Err(ProtoError::InvalidKey);
    }
    let m_arr: [u8; 32] = seed_m.try_into().map_err(|_| ProtoError::InvalidKey)?;
    let m = B32::from(m_arr);
    let (ct, ss) = ek
        .encapsulate_deterministic(&m)
        .map_err(|_| ProtoError::InvalidKey)?;
    let mut ss_out = [0u8; 32];
    ss_out.copy_from_slice(ss.as_slice());
    Ok((ct.as_slice().to_vec(), ss_out))
}

pub fn ml_kem_768_decapsulate_from_seed(seed: &[u8], ct: &[u8]) -> Result<[u8; 32], ProtoError> {
    if seed.len() != 64 || ct.len() != MLKEM768_CT_SIZE {
        return Err(ProtoError::InvalidKey);
    }
    let mut d = Zeroizing::new([0u8; 32]);
    let mut z = Zeroizing::new([0u8; 32]);
    d.copy_from_slice(&seed[..32]);
    z.copy_from_slice(&seed[32..64]);
    let (dk, _ek): (DecapsulationKey<MlKem768Params>, _) =
        MlKem768Alg::generate_deterministic(&(*d).into(), &(*z).into());
    let ct_arr =
        ml_kem::Ciphertext::<MlKem768Alg>::try_from(ct).map_err(|_| ProtoError::InvalidKey)?;
    let ss = dk.decapsulate(&ct_arr).map_err(|_| ProtoError::AeadFailed)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}

pub fn x25519_pub_from_priv(priv_bytes: &[u8]) -> Result<[u8; X25519_PUB_SIZE], ProtoError> {
    let priv_arr: [u8; X25519_PUB_SIZE] = priv_bytes
        .try_into()
        .map_err(|_| ProtoError::InvalidKey)?;
    let secret = X25519Secret::from(priv_arr);
    let public = X25519PublicKey::from(&secret);
    Ok(public.to_bytes())
}

pub fn x25519_dh(priv_bytes: &[u8], pub_bytes: &[u8]) -> Result<[u8; 32], ProtoError> {
    let priv_arr: [u8; X25519_PUB_SIZE] = priv_bytes
        .try_into()
        .map_err(|_| ProtoError::InvalidKey)?;
    let pub_arr: [u8; X25519_PUB_SIZE] =
        pub_bytes.try_into().map_err(|_| ProtoError::InvalidKey)?;
    let secret = X25519Secret::from(priv_arr);
    let public = X25519PublicKey::from(pub_arr);
    let shared = secret.diffie_hellman(&public);
    let bytes = shared.to_bytes();
    if ConcreteCrypto.is_all_zero(&bytes) {
        return Err(ProtoError::InvalidKey);
    }
    Ok(bytes)
}

fn to_js_err(err: ProtoError) -> JsValue {
    JsValue::from_str(&format!("ProtoError:{err:?}"))
}

#[wasm_bindgen]
pub fn protocol_version() -> u8 {
    crypto_core_proto::protocol_version()
}

#[wasm_bindgen]
pub fn is_supported_version(version: u8) -> bool {
    crypto_core_proto::is_supported_version(version)
}

#[wasm_bindgen]
pub fn compute_server_key_id(suite_id: &str, canonical_pub_key: &[u8]) -> String {
    let bytes = crypto_core_proto::compute_server_key_id(
        &ConcreteCrypto,
        suite_id.as_bytes(),
        canonical_pub_key,
    );
    String::from_utf8(bytes).unwrap_or_default()
}

#[wasm_bindgen]
pub fn compute_owner_identity_id(
    x25519_pub: &[u8],
    mlkem768_pub: &[u8],
    ed25519_pub: &[u8],
) -> Result<String, JsValue> {
    let bytes = crypto_core_proto::compute_owner_identity_id(
        &ConcreteCrypto,
        x25519_pub,
        mlkem768_pub,
        ed25519_pub,
    )
    .map_err(to_js_err)?;
    String::from_utf8(bytes).map_err(|_| JsValue::from_str("utf8 error"))
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_owner_e2ee_binding(
    suite_id: &str,
    server_pub_key: &[u8],
    signing_key_id: &str,
    server_signature: &[u8],
    identity_x25519_pub: &[u8],
    identity_mlkem768_pub: &[u8],
    identity_ed25519_pub: &[u8],
) -> Result<(), JsValue> {
    crypto_core_proto::verify_owner_e2ee_binding(
        &ConcreteCrypto,
        suite_id.as_bytes(),
        server_pub_key,
        signing_key_id.as_bytes(),
        server_signature,
        identity_x25519_pub,
        identity_mlkem768_pub,
        identity_ed25519_pub,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn verify_signed_prekey(
    identity_ed25519_pub: &[u8],
    spk_x25519_pub: &[u8],
    spk_mlkem768_pub: &[u8],
    signature: &[u8],
) -> Result<(), JsValue> {
    crypto_core_proto::verify_signed_prekey(
        &ConcreteCrypto,
        identity_ed25519_pub,
        spk_x25519_pub,
        spk_mlkem768_pub,
        signature,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn sign_onetime_prekey(
    identity_ed25519_seed: &[u8],
    prekey_id: u32,
    opk_x25519_pub: &[u8],
    opk_mlkem768_pub: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let sig = crypto_core_proto::sign_onetime_prekey(
        &ConcreteCrypto,
        identity_ed25519_seed,
        prekey_id,
        opk_x25519_pub,
        opk_mlkem768_pub,
    )
    .map_err(to_js_err)?;
    Ok(sig.to_vec())
}

#[wasm_bindgen]
pub fn verify_onetime_prekey(
    identity_ed25519_pub: &[u8],
    prekey_id: u32,
    opk_x25519_pub: &[u8],
    opk_mlkem768_pub: &[u8],
    signature: &[u8],
) -> Result<(), JsValue> {
    crypto_core_proto::verify_onetime_prekey(
        &ConcreteCrypto,
        identity_ed25519_pub,
        prekey_id,
        opk_x25519_pub,
        opk_mlkem768_pub,
        signature,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_envelope(
    procedure: &str,
    direction: &str,
    suite_id: &str,
    key_id: &str,
    timestamp_unix: i64,
    audience: &str,
    request_hash: &[u8],
    payload: &[u8],
    signature: &[u8],
    expected_pub_key: &[u8],
) -> Result<(), JsValue> {
    crypto_core_proto::verify_signed_envelope(
        &ConcreteCrypto,
        procedure.as_bytes(),
        direction.as_bytes(),
        suite_id.as_bytes(),
        key_id.as_bytes(),
        timestamp_unix,
        audience.as_bytes(),
        request_hash,
        payload,
        signature,
        expected_pub_key,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn build_dr_aad(
    cipher_suite: &str,
    sender_identity_id: &str,
    recipient_identity_id: &str,
    conversation_id: &str,
    message_id: &str,
    header: &[u8],
) -> Vec<u8> {
    crypto_core_proto::build_dr_aad(
        cipher_suite.as_bytes(),
        sender_identity_id.as_bytes(),
        recipient_identity_id.as_bytes(),
        conversation_id.as_bytes(),
        message_id.as_bytes(),
        header,
    )
}

#[wasm_bindgen]
pub fn build_sk_aad(
    sender_identity_id: &str,
    group_id: &str,
    message_id: &str,
    core_header: &[u8],
) -> Vec<u8> {
    crypto_core_proto::build_sk_aad(
        sender_identity_id.as_bytes(),
        group_id.as_bytes(),
        message_id.as_bytes(),
        core_header,
    )
}

#[wasm_bindgen]
pub fn build_sk_sig_transcript(aad: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    crypto_core_proto::build_sk_sig_transcript(aad, nonce, ciphertext)
}

#[wasm_bindgen]
pub fn build_group_name_aad(group_id: &str, version: u32) -> Vec<u8> {
    crypto_core_proto::build_group_name_aad(group_id.as_bytes(), version)
}

#[wasm_bindgen]
pub fn build_vault_aad(conversation_id: &str, message_id: &str) -> Vec<u8> {
    crypto_core_proto::build_vault_aad(conversation_id.as_bytes(), message_id.as_bytes())
}

#[wasm_bindgen]
pub fn build_ratchet_state_aad(session_id: &str, version: i64) -> Vec<u8> {
    crypto_core_proto::build_ratchet_state_aad(session_id.as_bytes(), version)
}

#[wasm_bindgen]
pub fn build_contact_nickname_aad(peer_public_id: &str) -> Vec<u8> {
    crypto_core_proto::build_contact_nickname_aad(peer_public_id.as_bytes())
}

#[wasm_bindgen]
pub fn build_prf_wrap_aad(prf_credential_id: &[u8]) -> Vec<u8> {
    crypto_core_proto::build_prf_wrap_aad(prf_credential_id)
}

#[wasm_bindgen]
pub fn build_pqxdh_ikm(
    dh1: &[u8],
    dh2: &[u8],
    dh3: &[u8],
    dh4: &[u8],
    kem_ss: &[u8],
) -> Vec<u8> {
    crypto_core_proto::build_pqxdh_ikm(dh1, dh2, dh3, dh4, kem_ss)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn build_pqxdh_info(
    alice_signing_key_id: &str,
    bob_signing_key_id: &str,
    alice_id_x25519: &[u8],
    alice_id_mlkem768: &[u8],
    alice_id_ed25519: &[u8],
    bob_id_x25519: &[u8],
    bob_id_mlkem768: &[u8],
    bob_id_ed25519: &[u8],
    bob_spk_x25519: &[u8],
    bob_spk_mlkem768: &[u8],
    onetime_prekey_id: u32,
    bob_opk_x25519: &[u8],
    bob_opk_mlkem768: &[u8],
    ek_a_pub: &[u8],
    kem_ct: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let mode = PqxdhInfoMode::from_wire(onetime_prekey_id, bob_opk_x25519, bob_opk_mlkem768)
        .map_err(to_js_err)?;
    Ok(crypto_core_proto::build_pqxdh_info(
        alice_signing_key_id.as_bytes(),
        bob_signing_key_id.as_bytes(),
        alice_id_x25519,
        alice_id_mlkem768,
        alice_id_ed25519,
        bob_id_x25519,
        bob_id_mlkem768,
        bob_id_ed25519,
        bob_spk_x25519,
        bob_spk_mlkem768,
        mode,
        ek_a_pub,
        kem_ct,
    ))
}

#[wasm_bindgen]
pub fn compute_accepted_init_fingerprint(
    ek_a_pub: &[u8],
    kem_ct: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let fp = crypto_core_proto::compute_accepted_init_fingerprint(
        &ConcreteCrypto,
        ek_a_pub,
        kem_ct,
    )
    .map_err(to_js_err)?;
    Ok(fp.to_vec())
}

#[wasm_bindgen]
pub fn should_keep_initiator_session(
    local_signing_key_id: &str,
    remote_signing_key_id: &str,
) -> bool {
    ratchet::should_keep_initiator_session(local_signing_key_id, remote_signing_key_id)
}

#[wasm_bindgen]
pub fn pad_inner_plaintext(content_type: &str, body: &[u8]) -> Result<Vec<u8>, JsValue> {
    marshal_and_pad_inner(content_type, body).map_err(to_js_err)
}

#[wasm_bindgen]
pub struct WasmInnerPlaintext {
    content_type: String,
    body: Vec<u8>,
}

#[wasm_bindgen]
impl WasmInnerPlaintext {
    #[wasm_bindgen(getter)]
    pub fn content_type(&self) -> String {
        self.content_type.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
}

#[wasm_bindgen]
pub fn unpad_inner_plaintext(padded: &[u8]) -> Result<WasmInnerPlaintext, JsValue> {
    let pt = unpad_and_unmarshal_inner(padded).map_err(to_js_err)?;
    Ok(WasmInnerPlaintext {
        content_type: pt.content_type,
        body: pt.body,
    })
}

#[wasm_bindgen]
pub struct WasmPqxdhInitResult {
    shared_secret: Vec<u8>,
    ephemeral_x25519_pub: Vec<u8>,
    kem_ciphertext: Vec<u8>,
    onetime_prekey_id: u32,
}

#[wasm_bindgen]
impl WasmPqxdhInitResult {
    #[wasm_bindgen(getter)]
    pub fn shared_secret(&self) -> Vec<u8> {
        self.shared_secret.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn ephemeral_x25519_pub(&self) -> Vec<u8> {
        self.ephemeral_x25519_pub.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn kem_ciphertext(&self) -> Vec<u8> {
        self.kem_ciphertext.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn onetime_prekey_id(&self) -> u32 {
        self.onetime_prekey_id
    }
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn pqxdh_initiate(
    suite_id: &str,
    alice_signing_key_id: &str,
    bob_signing_key_id: &str,
    bob_server_pub_key: &[u8],
    bob_binding_signing_key_id: &str,
    bob_binding_signature: &[u8],
    alice_id_x25519_priv: &[u8],
    alice_id_x25519_pub: &[u8],
    alice_id_mlkem768_pub: &[u8],
    alice_id_ed25519_pub: &[u8],
    bob_id_x25519_pub: &[u8],
    bob_id_mlkem768_pub: &[u8],
    bob_id_ed25519_pub: &[u8],
    bob_spk_x25519_pub: &[u8],
    bob_spk_mlkem768_pub: &[u8],
    bob_spk_sig: &[u8],
    onetime_prekey_id: u32,
    bob_opk_x25519_pub: &[u8],
    bob_opk_mlkem768_pub: &[u8],
    bob_opk_sig: &[u8],
    ek_a_priv_opt: &[u8],
) -> Result<WasmPqxdhInitResult, JsValue> {
    let ek_priv = if ek_a_priv_opt.is_empty() {
        random_bytes::<X25519_PUB_SIZE>().map_err(to_js_err)?
    } else {
        slice_to_32(ek_a_priv_opt).map_err(to_js_err)?
    };
    let ek_pub = x25519_pub_from_priv(&ek_priv).map_err(to_js_err)?;
    let mode = PqxdhInitMode::from_wire(
        onetime_prekey_id,
        bob_opk_x25519_pub,
        bob_opk_mlkem768_pub,
        bob_opk_sig,
    )
    .map_err(to_js_err)?;
    let res = crypto_core_proto::pqxdh_initiate(
        &ConcreteCrypto,
        &PqxdhInitParams {
            suite_id: suite_id.as_bytes(),
            alice_signing_key_id: alice_signing_key_id.as_bytes(),
            bob_signing_key_id: bob_signing_key_id.as_bytes(),
            bob_server_pub_key,
            bob_binding_signing_key_id: bob_binding_signing_key_id.as_bytes(),
            bob_binding_signature,
            alice_id_x25519_priv,
            alice_id_x25519_pub,
            alice_id_mlkem768_pub,
            alice_id_ed25519_pub,
            bob_id_x25519_pub,
            bob_id_mlkem768_pub,
            bob_id_ed25519_pub,
            bob_spk_x25519_pub,
            bob_spk_mlkem768_pub,
            bob_spk_sig,
            mode,
            ek_a_priv: &ek_priv,
            ek_a_pub: &ek_pub,
        },
    )
    .map_err(to_js_err)?;
    Ok(WasmPqxdhInitResult {
        shared_secret: res.shared_secret.to_vec(),
        ephemeral_x25519_pub: res.ephemeral_x25519_pub.to_vec(),
        kem_ciphertext: res.kem_ciphertext,
        onetime_prekey_id: res.onetime_prekey_id,
    })
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn pqxdh_respond(
    suite_id: &str,
    alice_signing_key_id: &str,
    bob_signing_key_id: &str,
    alice_server_pub_key: &[u8],
    alice_binding_signing_key_id: &str,
    alice_binding_signature: &[u8],
    alice_id_x25519_pub: &[u8],
    alice_id_mlkem768_pub: &[u8],
    alice_id_ed25519_pub: &[u8],
    bob_id_x25519_priv: &[u8],
    bob_id_x25519_pub: &[u8],
    bob_id_mlkem768_pub: &[u8],
    bob_id_ed25519_pub: &[u8],
    bob_spk_x25519_priv: &[u8],
    bob_spk_x25519_pub: &[u8],
    bob_spk_mlkem768_seed: &[u8],
    bob_spk_mlkem768_pub: &[u8],
    onetime_prekey_id: u32,
    bob_opk_x25519_priv: &[u8],
    bob_opk_x25519_pub: &[u8],
    bob_opk_mlkem768_seed: &[u8],
    bob_opk_mlkem768_pub: &[u8],
    ek_a_pub: &[u8],
    kem_ct: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let mode = PqxdhRespondMode::from_wire(
        onetime_prekey_id,
        bob_opk_x25519_priv,
        bob_opk_x25519_pub,
        bob_opk_mlkem768_seed,
        bob_opk_mlkem768_pub,
    )
    .map_err(to_js_err)?;
    let sk = crypto_core_proto::pqxdh_respond(
        &ConcreteCrypto,
        &PqxdhRespondParams {
            suite_id: suite_id.as_bytes(),
            alice_signing_key_id: alice_signing_key_id.as_bytes(),
            bob_signing_key_id: bob_signing_key_id.as_bytes(),
            alice_server_pub_key,
            alice_binding_signing_key_id: alice_binding_signing_key_id.as_bytes(),
            alice_binding_signature,
            alice_id_x25519_pub,
            alice_id_mlkem768_pub,
            alice_id_ed25519_pub,
            bob_id_x25519_priv,
            bob_id_x25519_pub,
            bob_id_mlkem768_pub,
            bob_id_ed25519_pub,
            bob_spk_x25519_priv,
            bob_spk_x25519_pub,
            bob_spk_mlkem768_seed,
            bob_spk_mlkem768_pub,
            mode,
            ek_a_pub,
            kem_ct,
        },
    )
    .map_err(to_js_err)?;
    Ok(sk.to_vec())
}

#[wasm_bindgen]
pub struct WasmDecodedDrHeader {
    flags: u8,
    dh_pub: Vec<u8>,
    pn: u32,
    n: u32,
    has_init_ext: bool,
    onetime_prekey_id: u32,
    ephemeral_x25519_pub: Vec<u8>,
    kem_ciphertext: Vec<u8>,
    ik_x25519_pub: Vec<u8>,
    ik_mlkem768_pub: Vec<u8>,
    ik_ed25519_pub: Vec<u8>,
    owner_e2ee_binding_proto: Vec<u8>,
}

#[wasm_bindgen]
impl WasmDecodedDrHeader {
    #[wasm_bindgen(getter)]
    pub fn flags(&self) -> u8 {
        self.flags
    }
    #[wasm_bindgen(getter)]
    pub fn dh_pub(&self) -> Vec<u8> {
        self.dh_pub.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn pn(&self) -> u32 {
        self.pn
    }
    #[wasm_bindgen(getter)]
    pub fn n(&self) -> u32 {
        self.n
    }
    #[wasm_bindgen(getter)]
    pub fn has_init_ext(&self) -> bool {
        self.has_init_ext
    }
    #[wasm_bindgen(getter)]
    pub fn onetime_prekey_id(&self) -> u32 {
        self.onetime_prekey_id
    }
    #[wasm_bindgen(getter)]
    pub fn ephemeral_x25519_pub(&self) -> Vec<u8> {
        self.ephemeral_x25519_pub.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn kem_ciphertext(&self) -> Vec<u8> {
        self.kem_ciphertext.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ik_x25519_pub(&self) -> Vec<u8> {
        self.ik_x25519_pub.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ik_mlkem768_pub(&self) -> Vec<u8> {
        self.ik_mlkem768_pub.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ik_ed25519_pub(&self) -> Vec<u8> {
        self.ik_ed25519_pub.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn owner_e2ee_binding_proto(&self) -> Vec<u8> {
        self.owner_e2ee_binding_proto.clone()
    }
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn encode_dr_init_header(
    dh_pub: &[u8],
    pn: u32,
    n: u32,
    onetime_prekey_id: u32,
    ephemeral_x25519_pub: &[u8],
    kem_ciphertext: &[u8],
    ik_x25519_pub: &[u8],
    ik_mlkem768_pub: &[u8],
    ik_ed25519_pub: &[u8],
    owner_e2ee_binding_proto: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let hdr = DrHeader {
        flags: crypto_core_proto::DR_FLAG_INIT,
        dh_pub: slice_to_32(dh_pub).map_err(to_js_err)?,
        pn,
        n,
        init_ext: Some(InitExt {
            onetime_prekey_id,
            ephemeral_x25519_pub: slice_to_32(ephemeral_x25519_pub).map_err(to_js_err)?,
            kem_ciphertext: kem_ciphertext.to_vec(),
            ik_x25519_pub: slice_to_32(ik_x25519_pub).map_err(to_js_err)?,
            ik_mlkem768_pub: ik_mlkem768_pub.to_vec(),
            ik_ed25519_pub: slice_to_32(ik_ed25519_pub).map_err(to_js_err)?,
            owner_e2ee_binding_proto: owner_e2ee_binding_proto.to_vec(),
        }),
    };
    encode_dr_header(&hdr).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_dr_init_header(raw: &[u8]) -> Result<WasmDecodedDrHeader, JsValue> {
    let hdr = decode_dr_header(raw).map_err(to_js_err)?;
    match hdr.init_ext {
        Some(ext) => Ok(WasmDecodedDrHeader {
            flags: hdr.flags,
            dh_pub: hdr.dh_pub.to_vec(),
            pn: hdr.pn,
            n: hdr.n,
            has_init_ext: true,
            onetime_prekey_id: ext.onetime_prekey_id,
            ephemeral_x25519_pub: ext.ephemeral_x25519_pub.to_vec(),
            kem_ciphertext: ext.kem_ciphertext,
            ik_x25519_pub: ext.ik_x25519_pub.to_vec(),
            ik_mlkem768_pub: ext.ik_mlkem768_pub,
            ik_ed25519_pub: ext.ik_ed25519_pub.to_vec(),
            owner_e2ee_binding_proto: ext.owner_e2ee_binding_proto,
        }),
        None => Ok(WasmDecodedDrHeader {
            flags: hdr.flags,
            dh_pub: hdr.dh_pub.to_vec(),
            pn: hdr.pn,
            n: hdr.n,
            has_init_ext: false,
            onetime_prekey_id: 0,
            ephemeral_x25519_pub: Vec::new(),
            kem_ciphertext: Vec::new(),
            ik_x25519_pub: Vec::new(),
            ik_mlkem768_pub: Vec::new(),
            ik_ed25519_pub: Vec::new(),
            owner_e2ee_binding_proto: Vec::new(),
        }),
    }
}

#[wasm_bindgen]
pub struct WasmEncryptedPayload {
    cipher_suite: String,
    header: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

#[wasm_bindgen]
impl WasmEncryptedPayload {
    #[wasm_bindgen(getter)]
    pub fn cipher_suite(&self) -> String {
        self.cipher_suite.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn header(&self) -> Vec<u8> {
        self.header.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
}

#[wasm_bindgen]
pub struct WasmDoubleRatchet {
    inner: DoubleRatchetState,
}

#[wasm_bindgen]
impl WasmDoubleRatchet {
    #[allow(clippy::too_many_arguments)]
    pub fn new_initiator(
        sk: &[u8],
        bob_spk_x25519_pub: &[u8],
        onetime_prekey_id: u32,
        ephemeral_x25519_pub: &[u8],
        kem_ciphertext: &[u8],
        ik_x25519_pub: &[u8],
        ik_mlkem768_pub: &[u8],
        ik_ed25519_pub: &[u8],
        owner_e2ee_binding_proto: &[u8],
        dhs_priv_opt: &[u8],
    ) -> Result<WasmDoubleRatchet, JsValue> {
        let init_ext = InitExt {
            onetime_prekey_id,
            ephemeral_x25519_pub: slice_to_32(ephemeral_x25519_pub).map_err(to_js_err)?,
            kem_ciphertext: kem_ciphertext.to_vec(),
            ik_x25519_pub: slice_to_32(ik_x25519_pub).map_err(to_js_err)?,
            ik_mlkem768_pub: ik_mlkem768_pub.to_vec(),
            ik_ed25519_pub: slice_to_32(ik_ed25519_pub).map_err(to_js_err)?,
            owner_e2ee_binding_proto: owner_e2ee_binding_proto.to_vec(),
        };
        let dhs = if dhs_priv_opt.is_empty() {
            None
        } else {
            Some(dhs_priv_opt)
        };
        let inner = DoubleRatchetState::new_initiator(sk, bob_spk_x25519_pub, init_ext, dhs)
            .map_err(to_js_err)?;
        Ok(Self { inner })
    }

    pub fn new_responder(
        sk: &[u8],
        bob_spk_x25519_priv: &[u8],
        accepted_ek_a_pub: &[u8],
        accepted_kem_ct: &[u8],
        accepted_opk_id: u32,
    ) -> Result<WasmDoubleRatchet, JsValue> {
        let ek = if accepted_ek_a_pub.is_empty() {
            None
        } else {
            Some(accepted_ek_a_pub)
        };
        let ct = if accepted_kem_ct.is_empty() {
            None
        } else {
            Some(accepted_kem_ct)
        };
        let inner =
            DoubleRatchetState::new_responder(sk, bob_spk_x25519_priv, ek, ct, accepted_opk_id)
                .map_err(to_js_err)?;
        Ok(Self { inner })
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
        nonce_opt: &[u8],
    ) -> Result<WasmEncryptedPayload, JsValue> {
        let nonce = if nonce_opt.is_empty() {
            None
        } else {
            Some(nonce_opt)
        };
        let out = self
            .inner
            .encrypt(
                cipher_suite,
                sender_identity_id,
                recipient_identity_id,
                conversation_id,
                message_id,
                content_type,
                body,
                nonce,
            )
            .map_err(to_js_err)?;
        Ok(WasmEncryptedPayload {
            cipher_suite: cipher_suite.to_string(),
            header: out.header,
            nonce: out.nonce.to_vec(),
            ciphertext: out.ciphertext,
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
        header: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
        next_dhs_priv_opt: &[u8],
    ) -> Result<WasmInnerPlaintext, JsValue> {
        let next_dhs = if next_dhs_priv_opt.is_empty() {
            None
        } else {
            Some(next_dhs_priv_opt)
        };
        let pt = self
            .inner
            .decrypt(
                cipher_suite,
                sender_identity_id,
                recipient_identity_id,
                conversation_id,
                message_id,
                header,
                nonce,
                ciphertext,
                next_dhs,
            )
            .map_err(to_js_err)?;
        Ok(WasmInnerPlaintext {
            content_type: pt.content_type,
            body: pt.body,
        })
    }

    pub fn is_init_replay(&self, header: &[u8]) -> Result<bool, JsValue> {
        self.inner.is_init_replay(header).map_err(to_js_err)
    }

    pub fn matches_accepted_init(&self, header: &[u8]) -> Result<bool, JsValue> {
        self.inner.matches_accepted_init(header).map_err(to_js_err)
    }

    pub fn serialize(&self) -> Vec<u8> {
        self.inner.serialize()
    }

    pub fn deserialize(data: &[u8]) -> Result<WasmDoubleRatchet, JsValue> {
        let inner = DoubleRatchetState::deserialize(data).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(getter)]
    pub fn ns(&self) -> u32 {
        self.inner.ns
    }

    #[wasm_bindgen(getter)]
    pub fn nr(&self) -> u32 {
        self.inner.nr
    }

    #[wasm_bindgen(getter)]
    pub fn pn(&self) -> u32 {
        self.inner.pn
    }

    #[wasm_bindgen(getter)]
    pub fn has_pending_init(&self) -> bool {
        self.inner.has_pending_init()
    }

    #[wasm_bindgen(getter)]
    pub fn skipped_count(&self) -> usize {
        self.inner.skipped_count()
    }

    #[wasm_bindgen(getter)]
    pub fn accepted_init_opk_id(&self) -> u32 {
        self.inner.accepted_init_opk_id
    }
}

#[wasm_bindgen]
pub fn should_rotate_sender_key(iteration: u32, created_at_unix_ms: i64, now_unix_ms: i64) -> bool {
    crypto_core_proto::should_rotate_sender_key(iteration, created_at_unix_ms, now_unix_ms)
}

#[wasm_bindgen]
pub fn check_meta_key_version_monotonic(
    current_version: u32,
    incoming_version: u32,
) -> Result<(), JsValue> {
    crypto_core_proto::check_meta_key_version_monotonic(current_version, incoming_version)
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub struct WasmSkDistBody {
    chain_id: Vec<u8>,
    chain_key: Vec<u8>,
    iteration: u32,
    meta_key_version: u32,
    meta_key: Vec<u8>,
}

#[wasm_bindgen]
impl WasmSkDistBody {
    #[wasm_bindgen(getter)]
    pub fn chain_id(&self) -> Vec<u8> {
        self.chain_id.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn chain_key(&self) -> Vec<u8> {
        self.chain_key.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn iteration(&self) -> u32 {
        self.iteration
    }
    #[wasm_bindgen(getter)]
    pub fn meta_key_version(&self) -> u32 {
        self.meta_key_version
    }
    #[wasm_bindgen(getter)]
    pub fn meta_key(&self) -> Vec<u8> {
        self.meta_key.clone()
    }
}

#[wasm_bindgen]
pub fn encode_sk_dist_body_bytes(
    chain_id: &[u8],
    chain_key: &[u8],
    iteration: u32,
    meta_key_version: u32,
    meta_key: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let body = SkDistBody {
        chain_id: crate::codec::slice_to_16(chain_id).map_err(to_js_err)?,
        chain_key: slice_to_32(chain_key).map_err(to_js_err)?,
        iteration,
        meta_key_version,
        meta_key: slice_to_32(meta_key).map_err(to_js_err)?,
    };
    encode_sk_dist_body(&body).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_sk_dist_body_bytes(raw: &[u8]) -> Result<WasmSkDistBody, JsValue> {
    let body = decode_sk_dist_body(raw).map_err(to_js_err)?;
    Ok(WasmSkDistBody {
        chain_id: body.chain_id.to_vec(),
        chain_key: body.chain_key.to_vec(),
        iteration: body.iteration,
        meta_key_version: body.meta_key_version,
        meta_key: body.meta_key.to_vec(),
    })
}

#[wasm_bindgen]
pub struct WasmGroupMetaBody {
    meta_key_version: u32,
    meta_key: Vec<u8>,
}

#[wasm_bindgen]
impl WasmGroupMetaBody {
    #[wasm_bindgen(getter)]
    pub fn meta_key_version(&self) -> u32 {
        self.meta_key_version
    }
    #[wasm_bindgen(getter)]
    pub fn meta_key(&self) -> Vec<u8> {
        self.meta_key.clone()
    }
}

#[wasm_bindgen]
pub fn encode_group_meta_body_bytes(
    meta_key_version: u32,
    meta_key: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let body = GroupMetaBody {
        meta_key_version,
        meta_key: slice_to_32(meta_key).map_err(to_js_err)?,
    };
    encode_group_meta_body(&body).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_group_meta_body_bytes(raw: &[u8]) -> Result<WasmGroupMetaBody, JsValue> {
    let body = decode_group_meta_body(raw).map_err(to_js_err)?;
    Ok(WasmGroupMetaBody {
        meta_key_version: body.meta_key_version,
        meta_key: body.meta_key.to_vec(),
    })
}

#[wasm_bindgen]
pub fn encrypt_group_name(
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &str,
    nfc_utf8_name: &str,
    nonce_opt: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let nonce = if nonce_opt.is_empty() {
        None
    } else {
        Some(nonce_opt)
    };
    sk_encrypt_group_name(meta_key_version, meta_key, group_id, nfc_utf8_name, nonce)
        .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decrypt_group_name(
    meta_key_version: u32,
    meta_key: &[u8],
    group_id: &str,
    blob: &[u8],
) -> Result<String, JsValue> {
    sk_decrypt_group_name(meta_key_version, meta_key, group_id, blob).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn peek_group_name_version(blob: &[u8]) -> Result<u32, JsValue> {
    sk_peek_group_name_version(blob).map_err(to_js_err)
}

#[wasm_bindgen]
pub struct WasmSenderKey {
    inner: SenderKeyState,
}

#[wasm_bindgen]
impl WasmSenderKey {
    pub fn new_random(created_at_unix_ms: i64) -> Result<WasmSenderKey, JsValue> {
        let inner = SenderKeyState::new_random(created_at_unix_ms).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    pub fn from_dist(
        chain_id: &[u8],
        chain_key: &[u8],
        iteration: u32,
        created_at_unix_ms: i64,
    ) -> Result<WasmSenderKey, JsValue> {
        let dist = SkDistBody {
            chain_id: crate::codec::slice_to_16(chain_id).map_err(to_js_err)?,
            chain_key: slice_to_32(chain_key).map_err(to_js_err)?,
            iteration,
            meta_key_version: 1,
            meta_key: [0u8; KEY_SIZE],
        };
        Ok(Self {
            inner: SenderKeyState::from_dist(&dist, created_at_unix_ms),
        })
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
        nonce_opt: &[u8],
    ) -> Result<WasmEncryptedPayload, JsValue> {
        let nonce = if nonce_opt.is_empty() {
            None
        } else {
            Some(nonce_opt)
        };
        let out = self
            .inner
            .encrypt_signed(
                sender_identity_id,
                group_id,
                message_id,
                sender_ed25519_seed,
                content_type,
                body,
                nonce,
            )
            .map_err(to_js_err)?;
        Ok(WasmEncryptedPayload {
            cipher_suite: "sender-key-v1".to_string(),
            header: out.header,
            nonce: out.nonce.to_vec(),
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
    ) -> Result<WasmInnerPlaintext, JsValue> {
        let pt = self
            .inner
            .decrypt_signed(
                sender_identity_id,
                group_id,
                message_id,
                sender_ed25519_pub,
                header,
                nonce,
                ciphertext,
            )
            .map_err(to_js_err)?;
        Ok(WasmInnerPlaintext {
            content_type: pt.content_type,
            body: pt.body,
        })
    }

    pub fn should_rotate(&self, now_unix_ms: i64) -> bool {
        crypto_core_proto::should_rotate_sender_key(
            self.inner.iteration,
            self.inner.created_at_unix_ms,
            now_unix_ms,
        )
    }

    pub fn serialize(&self) -> Vec<u8> {
        self.inner.serialize()
    }

    pub fn deserialize(data: &[u8]) -> Result<WasmSenderKey, JsValue> {
        let inner = SenderKeyState::deserialize(data).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(getter)]
    pub fn chain_id(&self) -> Vec<u8> {
        self.inner.chain_id.to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn chain_key(&self) -> Vec<u8> {
        self.inner.chain_key.to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn iteration(&self) -> u32 {
        self.inner.iteration
    }

    #[wasm_bindgen(getter)]
    pub fn created_at_unix_ms(&self) -> i64 {
        self.inner.created_at_unix_ms
    }

    #[wasm_bindgen(getter)]
    pub fn skipped_count(&self) -> usize {
        self.inner.skipped_count()
    }
}

#[wasm_bindgen]
pub struct WasmSenderKeyReceiverStore {
    inner: SenderKeyReceiverStore,
}

impl Default for WasmSenderKeyReceiverStore {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl WasmSenderKeyReceiverStore {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            inner: SenderKeyReceiverStore::new(),
        }
    }

    pub fn install_distribution(
        &mut self,
        chain_id: &[u8],
        chain_key: &[u8],
        iteration: u32,
        meta_key_version: u32,
        meta_key: &[u8],
        now_ms: i64,
    ) -> Result<(), JsValue> {
        let dist = SkDistBody {
            chain_id: crate::codec::slice_to_16(chain_id).map_err(to_js_err)?,
            chain_key: slice_to_32(chain_key).map_err(to_js_err)?,
            iteration,
            meta_key_version,
            meta_key: slice_to_32(meta_key).map_err(to_js_err)?,
        };
        self.inner
            .install_distribution(&dist, now_ms)
            .map_err(to_js_err)
    }

    pub fn record_meta_key(&mut self, version: u32, key: &[u8]) -> Result<(), JsValue> {
        self.inner.record_meta_key(version, key).map_err(to_js_err)
    }

    pub fn get_meta_key(&self, version: u32) -> Option<Vec<u8>> {
        self.inner.get_meta_key(version).map(|k| k.to_vec())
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
    ) -> Result<WasmInnerPlaintext, JsValue> {
        let pt = self
            .inner
            .decrypt(
                sender_identity_id,
                group_id,
                message_id,
                sender_ed25519_pub,
                header,
                nonce,
                ciphertext,
                now_ms,
            )
            .map_err(to_js_err)?;
        Ok(WasmInnerPlaintext {
            content_type: pt.content_type,
            body: pt.body,
        })
    }

    pub fn prev_chain_count(&mut self, now_ms: i64) -> usize {
        self.inner.prev_chain_count(now_ms)
    }

    #[wasm_bindgen(getter)]
    pub fn highest_meta_key_version(&self) -> u32 {
        self.inner.highest_meta_key_version()
    }

    #[wasm_bindgen(getter)]
    pub fn current_chain_id(&self) -> Option<Vec<u8>> {
        self.inner.current_chain_id().map(|id| id.to_vec())
    }

    pub fn serialize(&self) -> Vec<u8> {
        self.inner.serialize()
    }

    pub fn deserialize(data: &[u8]) -> Result<WasmSenderKeyReceiverStore, JsValue> {
        let inner = SenderKeyReceiverStore::deserialize(data).map_err(to_js_err)?;
        Ok(Self { inner })
    }
}

#[wasm_bindgen]
pub struct WasmPairingKeyPair {
    private_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

#[wasm_bindgen]
impl WasmPairingKeyPair {
    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> Vec<u8> {
        self.private_key.to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
}

#[wasm_bindgen]
pub fn generate_pairing_ephemeral_keypair() -> Result<WasmPairingKeyPair, JsValue> {
    let priv_bytes = Zeroizing::new(random_bytes::<X25519_PUB_SIZE>().map_err(to_js_err)?);
    let sk = X25519Secret::from(*priv_bytes);
    let pk = X25519PublicKey::from(&sk);
    let sk_bytes = Zeroizing::new(sk.to_bytes());
    Ok(WasmPairingKeyPair {
        private_key: Zeroizing::new(sk_bytes.to_vec()),
        public_key: pk.to_bytes().to_vec(),
    })
}

fn format_pairing_sas_code(digest: &[u8; SHA256_SIZE]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut chars = [0u8; 16];
    for (chunk_idx, chunk) in digest[..10].as_chunks::<5>().0.iter().enumerate() {
        let base = chunk_idx * 8;
        chars[base] = ALPHABET[(chunk[0] >> 3) as usize];
        chars[base + 1] = ALPHABET[(((chunk[0] & 0x07) << 2) | (chunk[1] >> 6)) as usize];
        chars[base + 2] = ALPHABET[((chunk[1] >> 1) & 0x1f) as usize];
        chars[base + 3] = ALPHABET[(((chunk[1] & 0x01) << 4) | (chunk[2] >> 4)) as usize];
        chars[base + 4] = ALPHABET[(((chunk[2] & 0x0f) << 1) | (chunk[3] >> 7)) as usize];
        chars[base + 5] = ALPHABET[((chunk[3] >> 2) & 0x1f) as usize];
        chars[base + 6] = ALPHABET[(((chunk[3] & 0x03) << 3) | (chunk[4] >> 5)) as usize];
        chars[base + 7] = ALPHABET[(chunk[4] & 0x1f) as usize];
    }
    let s = core::str::from_utf8(&chars).expect("base32 alphabet is ASCII");
    format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16])
}

#[wasm_bindgen]
pub fn derive_pairing_sas(
    session_id: &str,
    receiver_ephemeral_pub: &[u8],
) -> Result<String, JsValue> {
    let digest = crypto_core_proto::compute_pairing_sas_digest(
        &ConcreteCrypto,
        session_id.as_bytes(),
        receiver_ephemeral_pub,
    )
    .map_err(to_js_err)?;
    Ok(format_pairing_sas_code(&digest))
}

#[wasm_bindgen]
pub fn seal_pairing_master_key(
    receiver_ephemeral_pub: &[u8],
    session_id: &str,
    master_key: &[u8],
    sender_eph_priv_opt: &[u8],
    nonce_opt: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let sender_priv: Zeroizing<Vec<u8>> = if sender_eph_priv_opt.is_empty() {
        Zeroizing::new(random_bytes::<X25519_PUB_SIZE>().map_err(to_js_err)?.to_vec())
    } else {
        Zeroizing::new(sender_eph_priv_opt.to_vec())
    };
    let sender_pub = x25519_pub_from_priv(&sender_priv).map_err(to_js_err)?;
    let nonce: Vec<u8> = if nonce_opt.is_empty() {
        random_bytes::<AEAD_NONCE_SIZE>().map_err(to_js_err)?.to_vec()
    } else {
        nonce_opt.to_vec()
    };
    crypto_core_proto::seal_pairing_master_key(
        &ConcreteCrypto,
        &sender_priv,
        &sender_pub,
        receiver_ephemeral_pub,
        session_id.as_bytes(),
        &nonce,
        master_key,
    )
    .map_err(to_js_err)
}

#[wasm_bindgen]
pub fn unseal_pairing_master_key(
    receiver_eph_priv: &[u8],
    receiver_eph_pub: &[u8],
    session_id: &str,
    sealed_payload: &[u8],
) -> Result<Vec<u8>, JsValue> {
    if sealed_payload.len() != PAIRING_SEALED_SIZE {
        return Err(to_js_err(ProtoError::InvalidEnvelope));
    }
    if sealed_payload[0] != PAIRING_V2_VERSION {
        return Err(to_js_err(ProtoError::InvalidEnvelope));
    }
    let sender_eph_pub = &sealed_payload[1..1 + X25519_PUB_SIZE];
    let nonce_start = 1 + X25519_PUB_SIZE;
    let nonce_end = nonce_start + AEAD_NONCE_SIZE;
    let nonce = &sealed_payload[nonce_start..nonce_end];
    let ct = &sealed_payload[nonce_end..];
    let pt = crypto_core_proto::unseal_pairing_master_key(
        &ConcreteCrypto,
        receiver_eph_priv,
        receiver_eph_pub,
        sender_eph_pub,
        session_id.as_bytes(),
        nonce,
        ct,
    )
    .map_err(to_js_err)?;
    if pt.len() != KEY_SIZE {
        return Err(to_js_err(ProtoError::InvalidKey));
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert_eq!(b.len() % 2, 0, "odd hex length");
        let val = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex char"),
        };
        let mut out = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i < b.len() {
            out.push((val(b[i]) << 4) | val(b[i + 1]));
            i += 2;
        }
        out
    }

    fn json_str(doc: &str, key: &str) -> String {
        let needle = format!("\"{key}\": \"");
        let start = doc.find(&needle).expect("key missing") + needle.len();
        let end = doc[start..].find('"').expect("closing quote missing") + start;
        doc[start..end].to_string()
    }

    fn json_num(doc: &str, key: &str) -> i64 {
        let needle = format!("\"{key}\": ");
        let start = doc.find(&needle).expect("key missing") + needle.len();
        let end = doc[start..]
            .find([',', '\n', '}'])
            .expect("delimiter missing")
            + start;
        doc[start..end].trim().parse().expect("valid int")
    }

    #[test]
    fn delegates_to_proto() {
        assert_eq!(protocol_version(), crypto_core_proto::PROTOCOL_VERSION);
        assert!(is_supported_version(1));
        assert!(!is_supported_version(99));
    }

    #[test]
    fn interop_with_go_vectors() {
        let full_doc = include_str!("../../../../internal/e2ee/testdata/differential_go.json");
        let start = full_doc
            .find("\"interop_check\"")
            .expect("interop_check section missing");
        let doc = &full_doc[start..];

        let suite_id = json_str(doc, "server_suite_id");
        let srv_pub = hex_decode(&json_str(doc, "server_pub_key_hex"));
        let srv_key_id = json_str(doc, "server_key_id");
        assert_eq!(compute_server_key_id(&suite_id, &srv_pub), srv_key_id);

        let id_x = hex_decode(&json_str(doc, "id_x25519_pub_hex"));
        let id_kem_seed = hex_decode(&json_str(doc, "id_mlkem768_seed_hex"));
        let id_kem = hex_decode(&json_str(doc, "id_mlkem768_pub_hex"));
        let id_ed_seed = hex_decode(&json_str(doc, "id_ed25519_seed_hex"));
        let id_ed = hex_decode(&json_str(doc, "id_ed25519_pub_hex"));
        let want_owner_id = json_str(doc, "owner_identity_id");
        assert_eq!(
            compute_owner_identity_id(&id_x, &id_kem, &id_ed).unwrap(),
            want_owner_id
        );

        let binding_sig = hex_decode(&json_str(doc, "binding_sig_hex"));
        assert!(crypto_core_proto::verify_owner_e2ee_binding(
            &ConcreteCrypto,
            suite_id.as_bytes(),
            &srv_pub,
            srv_key_id.as_bytes(),
            &binding_sig,
            &id_x,
            &id_kem,
            &id_ed,
        )
        .is_ok());

        let mut bad_binding_sig = binding_sig.clone();
        bad_binding_sig[10] ^= 0xff;
        assert_eq!(
            crypto_core_proto::verify_owner_e2ee_binding(
                &ConcreteCrypto,
                suite_id.as_bytes(),
                &srv_pub,
                srv_key_id.as_bytes(),
                &bad_binding_sig,
                &id_x,
                &id_kem,
                &id_ed,
            ),
            Err(ProtoError::InvalidSignature)
        );
        assert_eq!(
            crypto_core_proto::verify_owner_e2ee_binding(
                &ConcreteCrypto,
                suite_id.as_bytes(),
                &srv_pub,
                b"",
                &binding_sig,
                &id_x,
                &id_kem,
                &id_ed,
            ),
            Err(ProtoError::MissingBinding)
        );
        assert_eq!(
            crypto_core_proto::verify_owner_e2ee_binding(
                &ConcreteCrypto,
                suite_id.as_bytes(),
                &srv_pub,
                srv_key_id.as_bytes(),
                &binding_sig,
                &[0u8; 32],
                &id_kem,
                &id_ed,
            ),
            Err(ProtoError::InvalidKey)
        );

        let spk_x = hex_decode(&json_str(doc, "spk_x25519_pub_hex"));
        let spk_kem = hex_decode(&json_str(doc, "spk_mlkem768_pub_hex"));
        let spk_sig = hex_decode(&json_str(doc, "spk_sig_hex"));
        assert!(crypto_core_proto::verify_signed_prekey(
            &ConcreteCrypto,
            &id_ed,
            &spk_x,
            &spk_kem,
            &spk_sig
        )
        .is_ok());

        let opk_id = json_num(doc, "opk_id") as u32;
        let opk_x = hex_decode(&json_str(doc, "opk_x25519_pub_hex"));
        let opk_kem = hex_decode(&json_str(doc, "opk_mlkem768_pub_hex"));
        let opk_sig = hex_decode(&json_str(doc, "opk_sig_hex"));
        let rust_opk_sig = crypto_core_proto::sign_onetime_prekey(
            &ConcreteCrypto,
            &id_ed_seed,
            opk_id,
            &opk_x,
            &opk_kem,
        )
        .unwrap();
        assert_eq!(rust_opk_sig.as_slice(), opk_sig.as_slice());
        assert!(crypto_core_proto::verify_onetime_prekey(
            &ConcreteCrypto,
            &id_ed,
            opk_id,
            &opk_x,
            &opk_kem,
            &opk_sig
        )
        .is_ok());
        assert_eq!(
            crypto_core_proto::verify_onetime_prekey(
                &ConcreteCrypto,
                &id_ed,
                opk_id + 1,
                &opk_x,
                &opk_kem,
                &opk_sig
            ),
            Err(ProtoError::InvalidSignature)
        );

        let env_proc = json_str(doc, "env_procedure");
        let env_dir = json_str(doc, "env_direction");
        let env_ts = json_num(doc, "env_timestamp_unix");
        let env_aud = json_str(doc, "env_audience");
        let env_payload = hex_decode(&json_str(doc, "env_payload_hex"));
        let env_sig = hex_decode(&json_str(doc, "env_sig_hex"));
        assert!(crypto_core_proto::verify_signed_envelope(
            &ConcreteCrypto,
            env_proc.as_bytes(),
            env_dir.as_bytes(),
            suite_id.as_bytes(),
            srv_key_id.as_bytes(),
            env_ts,
            env_aud.as_bytes(),
            b"",
            &env_payload,
            &env_sig,
            &srv_pub,
        )
        .is_ok());
        assert_eq!(
            crypto_core_proto::verify_signed_envelope(
                &ConcreteCrypto,
                env_proc.as_bytes(),
                env_dir.as_bytes(),
                suite_id.as_bytes(),
                srv_key_id.as_bytes(),
                env_ts,
                b"https://mallory.example",
                b"",
                &env_payload,
                &env_sig,
                &srv_pub,
            ),
            Err(ProtoError::InvalidSignature)
        );
        // Flip Ed25519 half of hybrid signature to prove AND-combiner rejects it.
        let mut bad_ed_env_sig = env_sig.clone();
        *bad_ed_env_sig.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            crypto_core_proto::verify_signed_envelope(
                &ConcreteCrypto,
                env_proc.as_bytes(),
                env_dir.as_bytes(),
                suite_id.as_bytes(),
                srv_key_id.as_bytes(),
                env_ts,
                env_aud.as_bytes(),
                b"",
                &env_payload,
                &bad_ed_env_sig,
                &srv_pub,
            ),
            Err(ProtoError::InvalidSignature)
        );

        // FIPS 203 ML-KEM-768 interop with Go crypto/mlkem.
        assert_eq!(ml_kem_768_pub_from_seed(&id_kem_seed).unwrap(), id_kem);
        let kem_ct = hex_decode(&json_str(doc, "kem_ct_hex"));
        let want_kem_ss = hex_decode(&json_str(doc, "kem_ss_hex"));
        assert_eq!(
            ml_kem_768_decapsulate_from_seed(&id_kem_seed, &kem_ct)
                .unwrap()
                .as_slice(),
            want_kem_ss.as_slice()
        );

        // X25519 interop with Go crypto/ecdh.
        let x_priv_a = hex_decode(&json_str(doc, "x25519_priv_a_hex"));
        let x_pub_b = hex_decode(&json_str(doc, "x25519_pub_b_hex"));
        let want_x_ss = hex_decode(&json_str(doc, "x25519_ss_hex"));
        assert_eq!(
            x25519_dh(&x_priv_a, &x_pub_b).unwrap().as_slice(),
            want_x_ss.as_slice()
        );

        // HKDF-SHA256 interop with Go crypto/hkdf.
        let want_hkdf = hex_decode(&json_str(doc, "hkdf_out_hex"));
        assert_eq!(
            ConcreteCrypto
                .hkdf_sha256(b"ikm-test", b"salt-test", b"wicket-dr-root-v1", 64)
                .unwrap(),
            want_hkdf
        );

        // AES-256-GCM interop with Go crypto/aes + crypto/cipher.
        let aead_key = hex_decode(&json_str(doc, "aead_key_hex"));
        let aead_nonce = hex_decode(&json_str(doc, "aead_nonce_hex"));
        let aead_aad = hex_decode(&json_str(doc, "aead_aad_hex"));
        let aead_pt = hex_decode(&json_str(doc, "aead_plaintext_hex"));
        let want_aead_ct = hex_decode(&json_str(doc, "aead_ciphertext_hex"));
        assert_eq!(
            ConcreteCrypto
                .seal(&aead_key, &aead_nonce, &aead_aad, &aead_pt)
                .unwrap(),
            want_aead_ct
        );
        assert_eq!(
            ConcreteCrypto
                .open(&aead_key, &aead_nonce, &aead_aad, &want_aead_ct)
                .unwrap(),
            aead_pt
        );
        assert_eq!(
            ConcreteCrypto.open(&aead_key, &aead_nonce, b"wrong-aad", &want_aead_ct),
            Err(ProtoError::AeadFailed)
        );
    }

    #[test]
    fn b12_pairing_sas_seal_unseal_and_tamper_rejection() {
        let recv_sk = X25519Secret::from([0x11u8; 32]);
        let recv_pk = X25519PublicKey::from(&recv_sk).to_bytes();
        let send_sk = X25519Secret::from([0x22u8; 32]);
        let send_pk = X25519PublicKey::from(&send_sk).to_bytes();
        let wrong_sk = X25519Secret::from([0x33u8; 32]);
        let wrong_pk = X25519PublicKey::from(&wrong_sk).to_bytes();
        let mk = [0x42u8; KEY_SIZE];
        let nonce = [0x55u8; AEAD_NONCE_SIZE];
        let sid = b"session-abc-123";

        let sas1 = format_pairing_sas_code(
            &crypto_core_proto::compute_pairing_sas_digest(&ConcreteCrypto, sid, &recv_pk).unwrap(),
        );
        let sas2 = format_pairing_sas_code(
            &crypto_core_proto::compute_pairing_sas_digest(&ConcreteCrypto, sid, &recv_pk).unwrap(),
        );
        let sas_diff_sid = format_pairing_sas_code(
            &crypto_core_proto::compute_pairing_sas_digest(&ConcreteCrypto, b"other-sid", &recv_pk)
                .unwrap(),
        );
        assert_eq!(sas1, sas2);
        assert_eq!(sas1.len(), 19);
        assert_eq!(sas1.as_bytes()[4], b'-');
        assert_eq!(sas1.as_bytes()[9], b'-');
        assert_eq!(sas1.as_bytes()[14], b'-');
        assert!(sas1
            .bytes()
            .enumerate()
            .all(|(i, b)| if i == 4 || i == 9 || i == 14 {
                b == b'-'
            } else {
                b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)
            }));
        assert_ne!(sas1, sas_diff_sid);

        let sealed = crypto_core_proto::seal_pairing_master_key(
            &ConcreteCrypto,
            &send_sk.to_bytes(),
            &send_pk,
            &recv_pk,
            sid,
            &nonce,
            &mk,
        )
        .unwrap();
        assert_eq!(sealed.len(), PAIRING_SEALED_SIZE);
        assert_eq!(sealed[0], PAIRING_V2_VERSION);

        let ct = &sealed[1 + X25519_PUB_SIZE + AEAD_NONCE_SIZE..];
        let opened = crypto_core_proto::unseal_pairing_master_key(
            &ConcreteCrypto,
            &recv_sk.to_bytes(),
            &recv_pk,
            &send_pk,
            sid,
            &nonce,
            ct,
        )
        .unwrap();
        assert_eq!(opened, mk);

        // Wrong session_id rejected.
        assert_eq!(
            crypto_core_proto::unseal_pairing_master_key(
                &ConcreteCrypto,
                &recv_sk.to_bytes(),
                &recv_pk,
                &send_pk,
                b"wrong-session",
                &nonce,
                ct,
            ),
            Err(ProtoError::AeadFailed)
        );
        // Wrong receiver key rejected.
        assert_eq!(
            crypto_core_proto::unseal_pairing_master_key(
                &ConcreteCrypto,
                &wrong_sk.to_bytes(),
                &wrong_pk,
                &send_pk,
                sid,
                &nonce,
                ct,
            ),
            Err(ProtoError::AeadFailed)
        );
        // Tampered ciphertext rejected.
        let mut bad_ct = ct.to_vec();
        bad_ct[0] ^= 0x01;
        assert_eq!(
            crypto_core_proto::unseal_pairing_master_key(
                &ConcreteCrypto,
                &recv_sk.to_bytes(),
                &recv_pk,
                &send_pk,
                sid,
                &nonce,
                &bad_ct,
            ),
            Err(ProtoError::AeadFailed)
        );
    }

    #[test]
    fn ml_kem_768_rejects_non_canonical_encapsulation_key() {
        let seed = [0x42u8; 64];
        let mut ek_pub = ml_kem_768_pub_from_seed(&seed).unwrap();
        let m = [0x11u8; 32];
        assert!(ml_kem_768_encapsulate_deterministic(&ek_pub, &m).is_ok());

        // Set the first 12-bit coefficient to 0xfff (4095 >= q = 3329).
        ek_pub[0] = 0xff;
        ek_pub[1] |= 0x0f;
        assert_eq!(
            ml_kem_768_encapsulate_deterministic(&ek_pub, &m),
            Err(ProtoError::InvalidKey)
        );
    }

    #[test]
    fn pairing_fixed_vectors() {
        let recv_sk = X25519Secret::from([0x11u8; 32]);
        let recv_pk = X25519PublicKey::from(&recv_sk).to_bytes();
        let send_sk = X25519Secret::from([0x22u8; 32]);
        let send_pk = X25519PublicKey::from(&send_sk).to_bytes();
        let mk = [0x42u8; KEY_SIZE];
        let nonce = [0x55u8; AEAD_NONCE_SIZE];
        let sid = b"session-abc-123";

        let sas = format_pairing_sas_code(
            &crypto_core_proto::compute_pairing_sas_digest(&ConcreteCrypto, sid, &recv_pk).unwrap(),
        );
        let sealed = crypto_core_proto::seal_pairing_master_key(
            &ConcreteCrypto,
            &send_sk.to_bytes(),
            &send_pk,
            &recv_pk,
            sid,
            &nonce,
            &mk,
        )
        .unwrap();
        let sealed_hex: String = sealed.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(sas, "GT6K-NRVL-GJJH-MHX7");
        assert_eq!(
            sealed_hex,
            "020faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f205555555555555555555555551c78b101dcc4225d23481c0eb64b5b0e60cf18dafad54cbd8f64dcfa92568a86dac2fcf0f1314cd67af8595a1cb959cf"
        );
    }
}
