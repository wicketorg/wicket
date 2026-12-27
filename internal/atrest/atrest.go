// Package atrest provides operator-managed KEK/DEK envelope encryption and
// HMAC-SHA256 blind indexing for Wicket's SQLite database.
package atrest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	// KEKSize is the required length of a key encryption key in bytes.
	KEKSize = 32
	// DEKSize is the required length of a data encryption key in bytes.
	DEKSize = 32
	// NonceSize is the AES-256-GCM nonce length in bytes.
	NonceSize = 12
	// BlindIndexSize is the HMAC-SHA256 blind index length in bytes.
	BlindIndexSize = 32

	// EnvKEK holds the hex-encoded 32-byte KEK directly.
	EnvKEK = "WICKET_KEY_ENCRYPTION_KEY"
	// EnvKEKFile holds the path to a file containing the hex-encoded 32-byte KEK.
	EnvKEKFile = "WICKET_KEY_ENCRYPTION_KEY_FILE"
	// EnvPreviousKEK optionally holds the previous hex-encoded 32-byte KEK for startup-time re-wrap.
	EnvPreviousKEK = "WICKET_PREVIOUS_KEY_ENCRYPTION_KEY"
	// EnvPreviousKEKFile optionally holds the path to a file containing the previous KEK for startup-time re-wrap.
	EnvPreviousKEKFile = "WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE"

	kekFingerprintDomain = "wicket-kek-fp-v1"
	kekWrapInfo          = "wicket-kek-wrap-v1"
	serverDEKAAD         = "wicket-server-dek-v1"
	rowEncInfo           = "wicket-dek-aead-v1"
	blindIndexInfo       = "wicket-dek-blind-index-v1"
	columnAADDomain      = "wicket-atrest-v1\x00"
	blindIndexDomain     = "wicket-blind-index-v1\x00"
)

var (
	// ErrMissingKEK is returned when neither KEK environment variable is configured.
	ErrMissingKEK = errors.New("missing key encryption key: set WICKET_KEY_ENCRYPTION_KEY or WICKET_KEY_ENCRYPTION_KEY_FILE")
	// ErrConflictingKEK is returned when both KEK environment variables are set.
	ErrConflictingKEK = errors.New("both WICKET_KEY_ENCRYPTION_KEY and WICKET_KEY_ENCRYPTION_KEY_FILE are set; specify only one")
	// ErrConflictingPreviousKEK is returned when both previous-KEK environment variables are set.
	ErrConflictingPreviousKEK = errors.New("both WICKET_PREVIOUS_KEY_ENCRYPTION_KEY and WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE are set; specify only one")
	// ErrInvalidKEK is returned when a KEK is not valid 64-character hex (32 bytes).
	ErrInvalidKEK = errors.New("invalid key encryption key: expected 64 hex characters (32 bytes)")
	// ErrInvalidDEK is returned when a DEK is not 32 bytes.
	ErrInvalidDEK = errors.New("invalid data encryption key: expected 32 bytes")
	// ErrDecryptFailed is returned when AEAD decryption fails or inputs are malformed.
	ErrDecryptFailed = errors.New("at-rest decryption failed")
	// ErrEmptyRowKey is returned when Encrypt or Decrypt is called without a row key.
	ErrEmptyRowKey = errors.New("at-rest encryption row key is required")
)

// ParseKEKHex parses a 64-character hex string (whitespace trimmed) into a 32-byte KEK.
func ParseKEKHex(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != KEKSize*2 {
		return nil, ErrInvalidKEK
	}
	kek, err := hex.DecodeString(trimmed)
	if err != nil || len(kek) != KEKSize {
		return nil, ErrInvalidKEK
	}
	return kek, nil
}

// LoadKEKFromFile reads a hex-encoded 32-byte KEK from path.
func LoadKEKFromFile(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, ErrInvalidKEK
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-configured KEK file path
	if err != nil {
		return nil, fmt.Errorf("read key encryption key file: %w", err)
	}
	kek, err := ParseKEKHex(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse key encryption key file: %w", err)
	}
	return kek, nil
}

// LoadKEKFromEnvOrFile loads the KEK from WICKET_KEY_ENCRYPTION_KEY or
// WICKET_KEY_ENCRYPTION_KEY_FILE. It returns an error if neither or both are set.
func LoadKEKFromEnvOrFile(getenv func(string) string) ([]byte, error) {
	if getenv == nil {
		return nil, ErrMissingKEK
	}
	rawKey := strings.TrimSpace(getenv(EnvKEK))
	rawFile := strings.TrimSpace(getenv(EnvKEKFile))
	switch {
	case rawKey != "" && rawFile != "":
		return nil, ErrConflictingKEK
	case rawKey != "":
		return ParseKEKHex(rawKey)
	case rawFile != "":
		return LoadKEKFromFile(rawFile)
	default:
		return nil, ErrMissingKEK
	}
}

// LoadPreviousKEKFromEnvOrFile loads the optional previous KEK from
// WICKET_PREVIOUS_KEY_ENCRYPTION_KEY or WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE.
// It returns (nil, nil) when neither variable is set.
func LoadPreviousKEKFromEnvOrFile(getenv func(string) string) ([]byte, error) {
	if getenv == nil {
		return nil, nil
	}
	rawKey := strings.TrimSpace(getenv(EnvPreviousKEK))
	rawFile := strings.TrimSpace(getenv(EnvPreviousKEKFile))
	switch {
	case rawKey != "" && rawFile != "":
		return nil, ErrConflictingPreviousKEK
	case rawKey != "":
		return ParseKEKHex(rawKey)
	case rawFile != "":
		return LoadKEKFromFile(rawFile)
	default:
		return nil, nil
	}
}

// GenerateKEKHex generates a random 32-byte KEK encoded as 64 lowercase hex characters.
func GenerateKEKHex() (string, error) {
	buf := make([]byte, KEKSize)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate KEK: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateDEK generates a random 32-byte DEK.
func GenerateDEK() ([]byte, error) {
	buf := make([]byte, DEKSize)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	return buf, nil
}

// KEKFingerprint returns the 64-char lowercase hex SHA-256 fingerprint of kek.
func KEKFingerprint(kek []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(kekFingerprintDomain))
	_, _ = h.Write(kek)
	return hex.EncodeToString(h.Sum(nil))
}

func newHKDFAESGCM(ikm []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, ikm, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}
	return aead, nil
}

// WrapDEK wraps dek using a key derived from kek with AES-256-GCM and a random
// 12-byte nonce.
func WrapDEK(kek, dek []byte) (wrapped, nonce []byte, err error) {
	if len(kek) != KEKSize {
		return nil, nil, ErrInvalidKEK
	}
	if len(dek) != DEKSize {
		return nil, nil, ErrInvalidDEK
	}
	aead, err := newHKDFAESGCM(kek, kekWrapInfo)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate DEK wrap nonce: %w", err)
	}
	wrapped = aead.Seal(nil, nonce, dek, []byte(serverDEKAAD))
	return wrapped, nonce, nil
}

// UnwrapDEK decrypts a wrapped DEK using kek and nonce.
func UnwrapDEK(kek, wrapped, nonce []byte) ([]byte, error) {
	if len(kek) != KEKSize {
		return nil, ErrInvalidKEK
	}
	if len(nonce) != NonceSize || len(wrapped) == 0 {
		return nil, ErrDecryptFailed
	}
	aead, err := newHKDFAESGCM(kek, kekWrapInfo)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, nonce, wrapped, []byte(serverDEKAAD))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(dek) != DEKSize {
		return nil, ErrInvalidDEK
	}
	return dek, nil
}

// Cipher encrypts database column values and computes blind indexes using
// subkeys derived from the server DEK.
type Cipher struct {
	rowAEAD       cipher.AEAD
	blindIndexKey []byte
}

// NewCipher derives the column encryption and blind-index subkeys from dek.
func NewCipher(dek []byte) (*Cipher, error) {
	if len(dek) != DEKSize {
		return nil, ErrInvalidDEK
	}
	rowAEAD, err := newHKDFAESGCM(dek, rowEncInfo)
	if err != nil {
		return nil, err
	}
	blindKey, err := hkdf.Key(sha256.New, dek, nil, blindIndexInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive blind index key: %w", err)
	}
	return &Cipher{
		rowAEAD:       rowAEAD,
		blindIndexKey: blindKey,
	}, nil
}

func appendLPString(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // table/column/row-key/value lengths fit in uint32
	return append(dst, s...)
}

func validateRowKeyParts(table, column string, rowKeyParts []string) error {
	if len(rowKeyParts) == 0 || slices.Contains(rowKeyParts, "") {
		return fmt.Errorf("%w (%s.%s)", ErrEmptyRowKey, table, column)
	}
	return nil
}

func columnAAD(table, column string, rowKeyParts []string) []byte {
	n := len(columnAADDomain) + 4 + len(table) + 4 + len(column)
	for _, part := range rowKeyParts {
		n += 4 + len(part)
	}
	aad := make([]byte, 0, n)
	aad = append(aad, columnAADDomain...)
	aad = appendLPString(aad, table)
	aad = appendLPString(aad, column)
	for _, part := range rowKeyParts {
		aad = appendLPString(aad, part)
	}
	return aad
}

// Encrypt encrypts plaintext for the given table, column, and immutable row key
// parts using AES-256-GCM. Every non-NULL value, including empty plaintext, is
// sealed so blanking or tampering is detected on decryption.
func (c *Cipher) Encrypt(table, column string, plaintext []byte, rowKeyParts ...string) (ciphertext, nonce []byte, err error) {
	if err := validateRowKeyParts(table, column, rowKeyParts); err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce for %s.%s: %w", table, column, err)
	}
	ciphertext = c.rowAEAD.Seal(nil, nonce, plaintext, columnAAD(table, column, rowKeyParts))
	return ciphertext, nonce, nil
}

// Decrypt decrypts ciphertext for the given table, column, and immutable row key parts.
// Empty ciphertext or empty/wrong-length nonce is rejected with ErrDecryptFailed.
func (c *Cipher) Decrypt(table, column string, ciphertext, nonce []byte, rowKeyParts ...string) ([]byte, error) {
	if err := validateRowKeyParts(table, column, rowKeyParts); err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize || len(ciphertext) == 0 {
		return nil, fmt.Errorf("%w (%s.%s)", ErrDecryptFailed, table, column)
	}
	plaintext, err := c.rowAEAD.Open(nil, nonce, ciphertext, columnAAD(table, column, rowKeyParts))
	if err != nil {
		return nil, fmt.Errorf("%w (%s.%s)", ErrDecryptFailed, table, column)
	}
	if plaintext == nil {
		return []byte{}, nil
	}
	return plaintext, nil
}

// EncryptNullable preserves SQL NULL (nil input returns nil, nil, nil).
// A non-nil empty slice is sealed like any other non-NULL value.
func (c *Cipher) EncryptNullable(table, column string, plaintext []byte, rowKeyParts ...string) (ciphertext, nonce []byte, err error) {
	if err := validateRowKeyParts(table, column, rowKeyParts); err != nil {
		return nil, nil, err
	}
	if plaintext == nil {
		return nil, nil, nil
	}
	return c.Encrypt(table, column, plaintext, rowKeyParts...)
}

// DecryptNullable preserves SQL NULL (nil ciphertext and nonce return nil, nil).
// Non-nil empty ciphertext or nonce is rejected with ErrDecryptFailed.
func (c *Cipher) DecryptNullable(table, column string, ciphertext, nonce []byte, rowKeyParts ...string) ([]byte, error) {
	if err := validateRowKeyParts(table, column, rowKeyParts); err != nil {
		return nil, err
	}
	if ciphertext == nil && nonce == nil {
		return nil, nil
	}
	return c.Decrypt(table, column, ciphertext, nonce, rowKeyParts...)
}

// EncryptString encrypts a string column value. Empty strings are sealed with
// AES-256-GCM; use EncryptNullable for nullable columns where unset is SQL NULL.
func (c *Cipher) EncryptString(table, column, plaintext string, rowKeyParts ...string) (ciphertext, nonce []byte, err error) {
	return c.Encrypt(table, column, []byte(plaintext), rowKeyParts...)
}

// DecryptString decrypts a string column value.
func (c *Cipher) DecryptString(table, column string, ciphertext, nonce []byte, rowKeyParts ...string) (string, error) {
	pt, err := c.Decrypt(table, column, ciphertext, nonce, rowKeyParts...)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// BlindIndex returns the 32-byte HMAC-SHA256 blind index for table, column, and value.
func (c *Cipher) BlindIndex(table, column, value string) []byte {
	n := len(blindIndexDomain) + 4 + len(table) + 4 + len(column) + 4 + len(value)
	msg := make([]byte, 0, n)
	msg = append(msg, blindIndexDomain...)
	msg = appendLPString(msg, table)
	msg = appendLPString(msg, column)
	msg = appendLPString(msg, value)
	mac := hmac.New(sha256.New, c.blindIndexKey)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}
