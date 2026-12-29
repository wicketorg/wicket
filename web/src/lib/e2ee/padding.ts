import {
  be32,
  concat,
  lp,
  PADDING_BUCKET_BYTES,
  readBe32,
  readLp,
  utf8Decode,
} from "./bytes";

export interface InnerPlaintext {
  contentType: string;
  body: Uint8Array;
}

export function encodeInnerPlaintext(plaintext: InnerPlaintext): Uint8Array {
  return concat(lp(plaintext.contentType), lp(plaintext.body));
}

export function decodeInnerPlaintext(inner: Uint8Array): InnerPlaintext {
  const ct = readLp(inner, 0);
  const body = readLp(inner, ct.nextOffset);
  if (body.nextOffset !== inner.byteLength) {
    throw new Error("Trailing bytes in inner plaintext");
  }
  return {
    contentType: utf8Decode(ct.value),
    body: body.value,
  };
}

export function padInnerPlaintext(plaintext: InnerPlaintext): Uint8Array {
  const inner = encodeInnerPlaintext(plaintext);
  const minLen = 4 + inner.byteLength;
  const paddedLen =
    Math.ceil(minLen / PADDING_BUCKET_BYTES) * PADDING_BUCKET_BYTES;
  const out = new Uint8Array(paddedLen);
  out.set(be32(inner.byteLength), 0);
  out.set(inner, 4);
  return out;
}

export function unpadInnerPlaintext(padded: Uint8Array): InnerPlaintext {
  if (
    padded.byteLength === 0 ||
    padded.byteLength % PADDING_BUCKET_BYTES !== 0
  ) {
    throw new Error("Padded plaintext must be a non-empty multiple of 256");
  }
  const innerLen = readBe32(padded, 0);
  const end = 4 + innerLen;
  if (end > padded.byteLength) {
    throw new Error("Inner plaintext length exceeds padded buffer");
  }
  const padLen = padded.byteLength - end;
  if (padLen >= PADDING_BUCKET_BYTES) {
    throw new Error("Padded plaintext does not use minimal 256-byte bucket");
  }
  for (let i = end; i < padded.byteLength; i++) {
    if (padded[i] !== 0) {
      throw new Error("Non-zero padding byte in inner plaintext");
    }
  }
  return decodeInnerPlaintext(padded.subarray(4, end));
}
