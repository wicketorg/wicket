// Package e2ee implements the canonical Wicket v0.2.0 end-to-end encryption
// protocol specified in docs/reference/encryption-protocol.md.
package e2ee

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	// CipherSuitePQXDHDR identifies 1-on-1 DM transit encryption.
	CipherSuitePQXDHDR = "pqxdh-dr-v1"
	// CipherSuiteSenderKey identifies group message transit encryption.
	CipherSuiteSenderKey = "sender-key-v1"
	// CipherSuiteSKDist identifies pairwise Sender Key and group Metadata Key distribution.
	CipherSuiteSKDist = "sk-dist-v1"
	// SuiteIDMLDSA65Ed25519V1 identifies the hybrid server signing suite.
	SuiteIDMLDSA65Ed25519V1 = "mldsa65-ed25519-v1"

	// ContentTypeSKDist is the inner content type for Sender Key + Metadata Key distribution.
	ContentTypeSKDist = "application/x-wicket-sk-dist"
	// ContentTypeGroupMeta is the inner content type for group invite Metadata Key delivery.
	ContentTypeGroupMeta = "application/x-wicket-group-meta"

	MasterKeySize           = 32
	RecoveryKitSize         = 35
	RecoveryKitVersion      = 0x01
	NonceSize               = 12
	TagSize                 = 16
	PaddingBucketSize       = 256
	X25519KeySize           = 32
	MLKEM768SeedSize        = 64
	MLKEM768PublicKeySize   = 1184
	MLKEM768CiphertextSize  = 1088
	MLKEM768SharedKeySize   = 32
	Ed25519SeedSize         = 32
	Ed25519PublicKeySize    = 32
	Ed25519SignatureSize    = 64
	SenderKeyChainIDSize    = 16
	SenderKeyCoreHeaderSize = SenderKeyChainIDSize + 4
	SenderKeyHeaderSize     = SenderKeyCoreHeaderSize + Ed25519SignatureSize
	SenderKeyBodySize       = 88
	GroupMetaBodySize       = 36
	MaxEncryptedHeaderBytes = 16384

	// MaxSkip bounds skipped message keys stored per Double Ratchet session or Sender Key chain.
	MaxSkip = 1000
	// SenderKeyMaxMessages is the periodic rotation threshold by sent message count.
	SenderKeyMaxMessages = 100
	// SenderKeyMaxAge is the periodic rotation threshold by key age.
	SenderKeyMaxAge = 7 * 24 * time.Hour

	drHeaderFlagSteady = 0x00
	drHeaderFlagInit   = 0x01

	domainRecoveryKit        = "wicket-recovery-kit-v1"
	domainPRFWrap            = "wicket-prf-wrap-v1"
	domainOwnerKeyVault      = "wicket-owner-key-vault-v1"
	domainIDX25519           = "wicket-id-x25519-v1"
	domainIDMLKEM768         = "wicket-id-mlkem768-v1"
	domainIDEd25519          = "wicket-id-ed25519-v1"
	domainOwnerID            = "wicket-owner-id-v1\x00"
	domainOwnerE2EEBinding   = "wicket-owner-e2ee-binding-v1\x00"
	domainSignedPreKey       = "wicket-signed-prekey-v1\x00"
	domainOneTimePreKey      = "wicket-onetime-prekey-v1\x00"
	domainPQXDH              = "wicket-pqxdh-v1\x00"
	domainDRRoot             = "wicket-dr-root-v1"
	domainDRChain            = "wicket-dr-chain-v1"
	domainDRMsg              = "wicket-dr-msg-v1"
	domainDRAAD              = "wicket-dr-aad-v1\x00"
	domainGroupMeta          = "wicket-group-meta-v1"
	domainGroupName          = "wicket-group-name-v1\x00"
	domainSKChain            = "wicket-sk-chain-v1"
	domainSKMsg              = "wicket-sk-msg-v1"
	domainSKAAD              = "wicket-sk-aad-v1\x00"
	domainSKSig              = "wicket-sk-sig-v1\x00"
	domainVault              = "wicket-vault-v1"
	domainVaultAAD           = "wicket-vault-aad-v1\x00"
	domainRatchetState       = "wicket-ratchet-state-v1"
	domainRatchetStateAAD    = "wicket-ratchet-state-aad-v1\x00"
	domainContactNickname    = "wicket-contact-nickname-v1"
	domainContactNicknameAAD = "wicket-contact-nickname-aad-v1\x00"
)

var (
	// ErrInvalidRecoveryKit is returned when a recovery kit text or URI fails validation.
	ErrInvalidRecoveryKit = errors.New("e2ee: invalid recovery kit")
	// ErrInvalidPadding is returned when 256-byte bucket padding or inner framing is invalid.
	ErrInvalidPadding = errors.New("e2ee: invalid padding or inner plaintext")
	// ErrInvalidKey is returned when a key or seed has an unexpected length or invalid encoding.
	ErrInvalidKey = errors.New("e2ee: invalid key")
	// ErrInvalidSignature is returned when a signed prekey signature fails verification.
	ErrInvalidSignature = errors.New("e2ee: invalid signature")
	// ErrInvalidHeader is returned when a wire header fails parsing or validation.
	ErrInvalidHeader = errors.New("e2ee: invalid header")
	// ErrInvalidCipherSuite is returned when an unexpected cipher suite is supplied.
	ErrInvalidCipherSuite = errors.New("e2ee: invalid cipher suite")
	// ErrDecryptFailed is returned when AEAD authentication or decryption fails.
	ErrDecryptFailed = errors.New("e2ee: decryption failed")
	// ErrMaxSkipExceeded is returned when a message jump or skipped-key cache exceeds MaxSkip.
	ErrMaxSkipExceeded = errors.New("e2ee: max skip exceeded")
	// ErrDuplicateOrStaleMessage is returned when a message key was already consumed or deleted.
	ErrDuplicateOrStaleMessage = errors.New("e2ee: duplicate or stale message")
	// ErrInvalidUTF8 is returned when text expected to be UTF-8 is invalid.
	ErrInvalidUTF8 = errors.New("e2ee: invalid utf-8")
	// ErrAllZeroSharedSecret is returned when an X25519 agreement produces an all-zero output.
	ErrAllZeroSharedSecret = errors.New("e2ee: all-zero x25519 shared secret")
	// ErrChainExhausted is returned when a uint32 message counter would overflow.
	ErrChainExhausted = errors.New("e2ee: chain counter exhausted")
	// ErrInvalidGroupMetaVersion is returned when a group metadata key version is zero or mismatches.
	ErrInvalidGroupMetaVersion = errors.New("e2ee: invalid group metadata key version")
	// ErrStaleGroupMetaVersion is returned when an incoming group metadata key version is lower than the highest stored version.
	ErrStaleGroupMetaVersion = errors.New("e2ee: stale group metadata key version")
	// ErrGroupMetaKeyConflict is returned when an existing group metadata key version is overwritten with different key bytes.
	ErrGroupMetaKeyConflict = errors.New("e2ee: conflicting group metadata key for version")
	// ErrMissingGroupMetaKey is returned when no group metadata key is stored for the requested version.
	ErrMissingGroupMetaKey = errors.New("e2ee: missing group metadata key")
	// ErrSenderKeyMismatch is returned when a Sender Key header chain_id does not match state.
	ErrSenderKeyMismatch = errors.New("e2ee: sender key chain id mismatch")
	// ErrMissingBinding is returned when an OwnerE2EEBinding or its signature is missing or empty.
	ErrMissingBinding = errors.New("e2ee: missing owner e2ee binding")
	// ErrKeyIDMismatch is returned when a binding signing_key_id does not match the server public key.
	ErrKeyIDMismatch = errors.New("e2ee: signing key id mismatch")
	// ErrReplayRejected is returned when an OPK=0 INIT header tries to re-initialize an established session.
	ErrReplayRejected = errors.New("e2ee: init replay rejected")
	// ErrInvalidState is returned when a state transition or deserialized state violates phase invariants.
	ErrInvalidState = errors.New("e2ee: invalid state")
)

// EncryptedPayload mirrors wicket.v1.EncryptedPayload without importing generated protobufs.
type EncryptedPayload struct {
	CipherSuite string
	Header      []byte
	Nonce       []byte
	Ciphertext  []byte
}

func appendLP(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data))) //nolint:gosec // callers bound slice sizes well below 4 GiB
	return append(dst, data...)
}

func appendLPString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // protocol identifiers are short strings
	return append(dst, s...)
}

func readLP(buf []byte) (item, rest []byte, err error) {
	if len(buf) < 4 {
		return nil, nil, fmt.Errorf("%w: truncated length prefix", ErrInvalidHeader)
	}
	n := uint64(binary.BigEndian.Uint32(buf[:4]))
	buf = buf[4:]
	if n > uint64(len(buf)) {
		return nil, nil, fmt.Errorf("%w: length prefix exceeds buffer", ErrInvalidHeader)
	}
	return buf[:n], buf[n:], nil
}

func appendBE32(dst []byte, v uint32) []byte {
	return binary.BigEndian.AppendUint32(dst, v)
}

func readBE32(buf []byte) (uint32, []byte, error) {
	if len(buf) < 4 {
		return 0, nil, fmt.Errorf("%w: truncated uint32", ErrInvalidHeader)
	}
	return binary.BigEndian.Uint32(buf[:4]), buf[4:], nil
}

func appendBE64(dst []byte, v int64) []byte {
	return binary.BigEndian.AppendUint64(dst, uint64(v)) //nolint:gosec // spec defines two's-complement be64 encoding
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func hkdfSHA256(ikm, salt []byte, info string, length int) ([]byte, error) {
	out, err := hkdf.Key(sha256.New, ikm, salt, info, length)
	if err != nil {
		return nil, fmt.Errorf("e2ee: hkdf-sha256: %w", err)
	}
	return out, nil
}

func hkdfSHA256Array32(ikm []byte, info string) ([32]byte, error) {
	out, err := hkdfSHA256(ikm, nil, info, 32)
	if err != nil {
		return [32]byte{}, err
	}
	var key [32]byte
	copy(key[:], out)
	return key, nil
}

func aesGCMEncrypt(key, nonce, aad, pt []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("%w: expected 32-byte AES-256 key, got %d", ErrInvalidKey, len(key))
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: expected %d-byte GCM nonce, got %d", ErrInvalidKey, NonceSize, len(nonce))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("e2ee: new aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("e2ee: new gcm: %w", err)
	}
	return aead.Seal(nil, nonce, pt, aad), nil
}

func aesGCMDecrypt(key, nonce, aad, ct []byte) ([]byte, error) {
	if len(key) != 32 || len(nonce) != NonceSize || len(ct) < TagSize {
		return nil, ErrDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("e2ee: crypto/rand: %w", err)
	}
	return buf, nil
}

func randomArray32() ([32]byte, error) {
	var out [32]byte
	if _, err := rand.Read(out[:]); err != nil {
		return [32]byte{}, fmt.Errorf("e2ee: crypto/rand: %w", err)
	}
	return out, nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return subtle.ConstantTimeByteEq(acc, 0) == 1
}

func x25519PrivFromBytes(raw []byte) (*ecdh.PrivateKey, error) {
	if len(raw) != X25519KeySize {
		return nil, fmt.Errorf("%w: expected %d-byte x25519 private key, got %d", ErrInvalidKey, X25519KeySize, len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return priv, nil
}

func x25519Generate() (*ecdh.PrivateKey, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("e2ee: generate x25519 key: %w", err)
	}
	return priv, nil
}

func x25519DH(priv *ecdh.PrivateKey, pubBytes []byte) ([]byte, error) {
	if priv == nil || len(pubBytes) != X25519KeySize {
		return nil, fmt.Errorf("%w: invalid x25519 key size", ErrInvalidKey)
	}
	pub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	ss, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAllZeroSharedSecret, err)
	}
	if isAllZero(ss) {
		return nil, ErrAllZeroSharedSecret
	}
	return ss, nil
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func zeroBytes(b []byte) {
	clear(b)
}
