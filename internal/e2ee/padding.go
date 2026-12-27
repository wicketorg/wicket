package e2ee

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// InnerPlaintext is the inner message payload framed before 256-byte bucket padding.
type InnerPlaintext struct {
	ContentType string
	Body        []byte
}

// MarshalAndPadInner frames pt as lp(content_type) || lp(body) and pads it to the
// smallest multiple of 256 bytes that holds be32(len(inner)) || inner.
func MarshalAndPadInner(pt InnerPlaintext) ([]byte, error) {
	if !utf8.ValidString(pt.ContentType) {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPadding, ErrInvalidUTF8)
	}
	innerLen := uint64(4) + uint64(len(pt.ContentType)) + uint64(4) + uint64(len(pt.Body))
	minLen := uint64(4) + innerLen
	if minLen > uint64(1<<31) {
		return nil, fmt.Errorf("%w: inner plaintext too large", ErrInvalidPadding)
	}
	paddedLen := ((minLen + PaddingBucketSize - 1) / PaddingBucketSize) * PaddingBucketSize

	out := make([]byte, paddedLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(innerLen))
	pos := 4
	binary.BigEndian.PutUint32(out[pos:pos+4], uint32(len(pt.ContentType))) //nolint:gosec // bounded above
	pos += 4
	pos += copy(out[pos:], pt.ContentType)
	binary.BigEndian.PutUint32(out[pos:pos+4], uint32(len(pt.Body))) //nolint:gosec // bounded above
	pos += 4
	copy(out[pos:], pt.Body)
	return out, nil
}

// UnpadAndUnmarshalInner strictly validates 256-byte bucket padding and inner framing.
func UnpadAndUnmarshalInner(padded []byte) (InnerPlaintext, error) {
	if len(padded) == 0 || len(padded)%PaddingBucketSize != 0 {
		return InnerPlaintext{}, fmt.Errorf("%w: length %d is not a positive multiple of %d", ErrInvalidPadding, len(padded), PaddingBucketSize)
	}
	innerLen := uint64(binary.BigEndian.Uint32(padded[0:4]))
	if 4+innerLen > uint64(len(padded)) {
		return InnerPlaintext{}, fmt.Errorf("%w: inner length %d exceeds padded size %d", ErrInvalidPadding, innerLen, len(padded))
	}
	padLen := uint64(len(padded)) - (4 + innerLen)
	if padLen >= PaddingBucketSize {
		return InnerPlaintext{}, fmt.Errorf("%w: non-minimal bucket padding %d", ErrInvalidPadding, padLen)
	}
	for _, b := range padded[4+innerLen:] {
		if b != 0 {
			return InnerPlaintext{}, fmt.Errorf("%w: non-zero padding byte", ErrInvalidPadding)
		}
	}

	inner := padded[4 : 4+innerLen]
	ctBytes, rest, err := readLP(inner)
	if err != nil {
		return InnerPlaintext{}, fmt.Errorf("%w: content_type: %w", ErrInvalidPadding, err)
	}
	body, rest, err := readLP(rest)
	if err != nil {
		return InnerPlaintext{}, fmt.Errorf("%w: body: %w", ErrInvalidPadding, err)
	}
	if len(rest) != 0 {
		return InnerPlaintext{}, fmt.Errorf("%w: trailing bytes in inner plaintext", ErrInvalidPadding)
	}
	if !utf8.Valid(ctBytes) {
		return InnerPlaintext{}, fmt.Errorf("%w: %w", ErrInvalidPadding, ErrInvalidUTF8)
	}
	return InnerPlaintext{
		ContentType: string(ctBytes),
		Body:        cloneBytes(body),
	}, nil
}
