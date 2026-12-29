use crypto_core_proto::{ProtoError, PADDING_BUCKET_SIZE};

pub const INNER_MAX_MIN_LEN: usize = 1 << 31;

pub fn read_u8(input: &[u8]) -> Result<(u8, &[u8]), ProtoError> {
    if input.is_empty() {
        return Err(ProtoError::InvalidHeader);
    }
    Ok((input[0], &input[1..]))
}

pub fn read_be32(input: &[u8]) -> Result<(u32, &[u8]), ProtoError> {
    if input.len() < 4 {
        return Err(ProtoError::InvalidHeader);
    }
    let val = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    Ok((val, &input[4..]))
}

pub fn read_exact(input: &[u8], len: usize) -> Result<(&[u8], &[u8]), ProtoError> {
    if input.len() < len {
        return Err(ProtoError::InvalidHeader);
    }
    Ok((&input[..len], &input[len..]))
}

pub fn read_lp(input: &[u8]) -> Result<(&[u8], &[u8]), ProtoError> {
    let (len, rest) = read_be32(input)?;
    read_exact(rest, len as usize)
}

pub fn slice_to_32(data: &[u8]) -> Result<[u8; 32], ProtoError> {
    data.try_into().map_err(|_| ProtoError::InvalidKey)
}

pub fn slice_to_16(data: &[u8]) -> Result<[u8; 16], ProtoError> {
    data.try_into().map_err(|_| ProtoError::InvalidHeader)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], ProtoError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| ProtoError::InvalidKey)?;
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerPlaintext {
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Frames inner plaintext as `lp(content_type) || lp(body)` and pads it to the
/// smallest positive multiple of 256 bytes holding `be32(len(inner)) || inner`.
pub fn marshal_and_pad_inner(content_type: &str, body: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let ct_bytes = content_type.as_bytes();
    let inner_len = 4u64
        .saturating_add(ct_bytes.len() as u64)
        .saturating_add(4)
        .saturating_add(body.len() as u64);
    let min_len = 4u64.saturating_add(inner_len);
    if min_len > INNER_MAX_MIN_LEN as u64 {
        return Err(ProtoError::InvalidPadding);
    }
    let bucket = PADDING_BUCKET_SIZE as u64;
    let padded_len = min_len.div_ceil(bucket) * bucket;
    let mut out = vec![0u8; padded_len as usize];
    out[0..4].copy_from_slice(&(inner_len as u32).to_be_bytes());
    let mut pos = 4;
    out[pos..pos + 4].copy_from_slice(&(ct_bytes.len() as u32).to_be_bytes());
    pos += 4;
    out[pos..pos + ct_bytes.len()].copy_from_slice(ct_bytes);
    pos += ct_bytes.len();
    out[pos..pos + 4].copy_from_slice(&(body.len() as u32).to_be_bytes());
    pos += 4;
    out[pos..pos + body.len()].copy_from_slice(body);
    Ok(out)
}

/// Strictly validates 256-byte bucket padding and inner framing per spec rules 1-5.
pub fn unpad_and_unmarshal_inner(padded: &[u8]) -> Result<InnerPlaintext, ProtoError> {
    if padded.is_empty() || !padded.len().is_multiple_of(PADDING_BUCKET_SIZE) {
        return Err(ProtoError::InvalidPadding);
    }
    let inner_len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as u64;
    let total_used = 4u64.saturating_add(inner_len);
    if total_used > padded.len() as u64 {
        return Err(ProtoError::InvalidPadding);
    }
    let pad_len = (padded.len() as u64) - total_used;
    if pad_len >= PADDING_BUCKET_SIZE as u64 {
        return Err(ProtoError::InvalidPadding);
    }
    let total_used_usize = total_used as usize;
    if padded[total_used_usize..].iter().any(|&b| b != 0) {
        return Err(ProtoError::InvalidPadding);
    }
    let inner = &padded[4..total_used_usize];
    let (ct_bytes, rest) = read_lp(inner).map_err(|_| ProtoError::InvalidPadding)?;
    let (body, rest) = read_lp(rest).map_err(|_| ProtoError::InvalidPadding)?;
    if !rest.is_empty() {
        return Err(ProtoError::InvalidPadding);
    }
    let content_type =
        String::from_utf8(ct_bytes.to_vec()).map_err(|_| ProtoError::InvalidPadding)?;
    Ok(InnerPlaintext {
        content_type,
        body: body.to_vec(),
    })
}
