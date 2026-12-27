package atrest

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAndParseKEKHex(t *testing.T) {
	raw, err := GenerateKEKHex()
	if err != nil {
		t.Fatalf("GenerateKEKHex: %v", err)
	}
	if len(raw) != KEKSize*2 {
		t.Fatalf("expected %d hex chars, got %d", KEKSize*2, len(raw))
	}
	kek, err := ParseKEKHex("  " + strings.ToUpper(raw) + "\n")
	if err != nil {
		t.Fatalf("ParseKEKHex: %v", err)
	}
	if len(kek) != KEKSize {
		t.Fatalf("expected %d bytes, got %d", KEKSize, len(kek))
	}
	if got := hex.EncodeToString(kek); got != raw {
		t.Fatalf("round-trip mismatch: got %q, want %q", got, raw)
	}
}

func TestParseKEKHexRejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"short", "abcd"},
		{"long", strings.Repeat("a", 66)},
		{"non-hex", strings.Repeat("z", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseKEKHex(tc.raw); !errors.Is(err, ErrInvalidKEK) {
				t.Fatalf("expected ErrInvalidKEK, got %v", err)
			}
		})
	}
}

func TestLoadKEKFromEnvOrFile(t *testing.T) {
	hexKey, err := GenerateKEKHex()
	if err != nil {
		t.Fatalf("GenerateKEKHex: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "kek.hex")
	if err := os.WriteFile(keyFile, []byte(hexKey+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Run("missing", func(t *testing.T) {
		_, err := LoadKEKFromEnvOrFile(func(string) string { return "" })
		if !errors.Is(err, ErrMissingKEK) {
			t.Fatalf("expected ErrMissingKEK, got %v", err)
		}
	})

	t.Run("both set", func(t *testing.T) {
		_, err := LoadKEKFromEnvOrFile(func(k string) string {
			switch k {
			case EnvKEK:
				return hexKey
			case EnvKEKFile:
				return keyFile
			default:
				return ""
			}
		})
		if !errors.Is(err, ErrConflictingKEK) {
			t.Fatalf("expected ErrConflictingKEK, got %v", err)
		}
	})

	t.Run("from env", func(t *testing.T) {
		kek, err := LoadKEKFromEnvOrFile(func(k string) string {
			if k == EnvKEK {
				return hexKey
			}
			return ""
		})
		if err != nil {
			t.Fatalf("LoadKEKFromEnvOrFile(env): %v", err)
		}
		if hex.EncodeToString(kek) != hexKey {
			t.Fatalf("unexpected KEK")
		}
	})

	t.Run("from file", func(t *testing.T) {
		kek, err := LoadKEKFromEnvOrFile(func(k string) string {
			if k == EnvKEKFile {
				return keyFile
			}
			return ""
		})
		if err != nil {
			t.Fatalf("LoadKEKFromEnvOrFile(file): %v", err)
		}
		if hex.EncodeToString(kek) != hexKey {
			t.Fatalf("unexpected KEK")
		}
	})

	t.Run("malformed file does not leak contents", func(t *testing.T) {
		badFile := filepath.Join(t.TempDir(), "bad.hex")
		secret := "super-secret-not-hex"
		if err := os.WriteFile(badFile, []byte(secret), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err := LoadKEKFromFile(badFile)
		if !errors.Is(err, ErrInvalidKEK) {
			t.Fatalf("expected ErrInvalidKEK, got %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked file contents: %v", err)
		}
	})
}

func TestWrapAndUnwrapDEK(t *testing.T) {
	kek1Hex, err := GenerateKEKHex()
	if err != nil {
		t.Fatalf("GenerateKEKHex: %v", err)
	}
	kek2Hex, err := GenerateKEKHex()
	if err != nil {
		t.Fatalf("GenerateKEKHex: %v", err)
	}
	kek1, _ := ParseKEKHex(kek1Hex)
	kek2, _ := ParseKEKHex(kek2Hex)
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	if fp1, fp2 := KEKFingerprint(kek1), KEKFingerprint(kek2); len(fp1) != 64 || fp1 == fp2 {
		t.Fatalf("unexpected fingerprints: %q vs %q", fp1, fp2)
	}

	wrapped, nonce, err := WrapDEK(kek1, dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Fatalf("expected nonce len %d, got %d", NonceSize, len(nonce))
	}

	unwrapped, err := UnwrapDEK(kek1, wrapped, nonce)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(unwrapped, dek) {
		t.Fatalf("unwrapped DEK mismatch")
	}

	if _, err := UnwrapDEK(kek2, wrapped, nonce); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with wrong KEK, got %v", err)
	}

	tampered := bytes.Clone(wrapped)
	tampered[0] ^= 0xff
	if _, err := UnwrapDEK(kek1, tampered, nonce); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with tampered ciphertext, got %v", err)
	}
}

func TestCipherEncryptDecryptAndAAD(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	c, err := NewCipher(dek)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	ct, nonce, err := c.EncryptString("peers", "base_url", "https://alice.example.com", "row-a")
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}
	if bytes.Contains(ct, []byte("alice.example.com")) {
		t.Fatalf("ciphertext contains plaintext")
	}
	got, err := c.DecryptString("peers", "base_url", ct, nonce, "row-a")
	if err != nil {
		t.Fatalf("DecryptString: %v", err)
	}
	if got != "https://alice.example.com" {
		t.Fatalf("got %q, want https://alice.example.com", got)
	}

	// Cross-table, cross-column, and cross-row AAD mismatches must fail.
	if _, err = c.DecryptString("group_pending_peers", "base_url", ct, nonce, "row-a"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected AAD mismatch across tables, got %v", err)
	}
	if _, err = c.DecryptString("peers", "display_name", ct, nonce, "row-a"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected AAD mismatch across columns, got %v", err)
	}
	if _, err = c.DecryptString("peers", "base_url", ct, nonce, "row-b"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected AAD mismatch across rows, got %v", err)
	}

	// Length-prefixed AAD prevents delimiter/boundary collisions across table, column, and composite row-key parts.
	compCT, compNonce, err := c.EncryptString("control_outbox", "payload", "secret", "a:b", "c")
	if err != nil {
		t.Fatalf("EncryptString composite: %v", err)
	}
	if gotComp, decErr := c.DecryptString("control_outbox", "payload", compCT, compNonce, "a:b", "c"); decErr != nil || gotComp != "secret" {
		t.Fatalf("DecryptString composite: got %q err %v", gotComp, decErr)
	}
	if _, err = c.DecryptString("control_outbox", "payload", compCT, compNonce, "a", "b:c"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected composite row-key boundary mismatch, got %v", err)
	}
	if _, err = c.DecryptString("control_outbox", "payload", compCT, compNonce, "a:b:c"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected single vs multi-part row-key mismatch, got %v", err)
	}
	tableColCT, tableColNonce, err := c.EncryptString("a.b", "c", "val", "row")
	if err != nil {
		t.Fatalf("EncryptString table/col boundary: %v", err)
	}
	if _, err = c.DecryptString("a", "b.c", tableColCT, tableColNonce, "row"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected table/column boundary mismatch, got %v", err)
	}

	// Empty plaintext is sealed with AES-256-GCM (non-empty ciphertext + 12-byte nonce)
	// and round-trips to a non-nil empty slice / empty string.
	emptyCT, emptyNonce, err := c.EncryptString("group_events", "target_base_url", "", "ev-1")
	if err != nil {
		t.Fatalf("EncryptString empty: %v", err)
	}
	if len(emptyCT) == 0 || len(emptyNonce) != NonceSize {
		t.Fatalf("expected sealed empty plaintext, got ct len=%d nonce len=%d", len(emptyCT), len(emptyNonce))
	}
	emptyBytes, err := c.Decrypt("group_events", "target_base_url", emptyCT, emptyNonce, "ev-1")
	if err != nil || emptyBytes == nil || len(emptyBytes) != 0 {
		t.Fatalf("Decrypt empty: got %#v err %v", emptyBytes, err)
	}
	emptyGot, err := c.DecryptString("group_events", "target_base_url", emptyCT, emptyNonce, "ev-1")
	if err != nil || emptyGot != "" {
		t.Fatalf("DecryptString empty: got %q err %v", emptyGot, err)
	}
	// Sealed empty plaintext is still bound to its AAD.
	if _, err = c.DecryptString("group_events", "target_base_url", emptyCT, emptyNonce, "ev-2"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected AAD mismatch for sealed empty plaintext, got %v", err)
	}

	// Empty ciphertext and/or empty/wrong-length nonce are rejected by Decrypt and DecryptString.
	if _, err = c.Decrypt("group_events", "target_base_url", []byte{}, []byte{}, "ev-1"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for empty ciphertext+nonce, got %v", err)
	}
	if _, err = c.Decrypt("group_events", "target_base_url", nil, nil, "ev-1"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for nil ciphertext+nonce, got %v", err)
	}
	if _, err = c.Decrypt("group_events", "target_base_url", []byte{}, make([]byte, NonceSize), "ev-1"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for empty ciphertext with nonce, got %v", err)
	}
	if _, err = c.DecryptString("group_events", "target_base_url", []byte{}, []byte{}, "ev-1"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed from DecryptString for empty slices, got %v", err)
	}

	// Nullable nil stays nil; non-nil empty slices are sealed on EncryptNullable and rejected on DecryptNullable.
	nilCT, nilNonce, err := c.EncryptNullable("conversations", "base_snapshot", nil, "conv-1")
	if err != nil || nilCT != nil || nilNonce != nil {
		t.Fatalf("EncryptNullable nil: got %v, %v, %v", nilCT, nilNonce, err)
	}
	nilGot, err := c.DecryptNullable("conversations", "base_snapshot", nil, nil, "conv-1")
	if err != nil || nilGot != nil {
		t.Fatalf("DecryptNullable nil: got %v, %v", nilGot, err)
	}
	if _, err = c.DecryptNullable("conversations", "base_snapshot", []byte{}, []byte{}, "conv-1"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed from DecryptNullable for non-nil empty slices, got %v", err)
	}
	nonNilEmptyCT, nonNilEmptyNonce, err := c.EncryptNullable("conversations", "base_snapshot", []byte{}, "conv-1")
	if err != nil || len(nonNilEmptyCT) == 0 || len(nonNilEmptyNonce) != NonceSize {
		t.Fatalf("EncryptNullable non-nil empty: ct len=%d nonce len=%d err=%v", len(nonNilEmptyCT), len(nonNilEmptyNonce), err)
	}
	nonNilEmptyGot, err := c.DecryptNullable("conversations", "base_snapshot", nonNilEmptyCT, nonNilEmptyNonce, "conv-1")
	if err != nil || nonNilEmptyGot == nil || len(nonNilEmptyGot) != 0 {
		t.Fatalf("DecryptNullable sealed empty: got %#v err=%v", nonNilEmptyGot, err)
	}

	// Non-empty ciphertext with missing or wrong-length nonce fails.
	if _, err := c.Decrypt("peers", "base_url", ct, nil, "row-a"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with missing nonce, got %v", err)
	}
	if _, err := c.Decrypt("peers", "base_url", ct, []byte("short"), "row-a"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with short nonce, got %v", err)
	}

	// Missing or empty row-key parts are rejected with ErrEmptyRowKey.
	if _, _, err := c.Encrypt("peers", "base_url", nil); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("Encrypt zero rowKeyParts = %v, want ErrEmptyRowKey", err)
	}
	if _, _, err := c.Encrypt("peers", "base_url", []byte("x"), ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("Encrypt empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, _, err := c.Encrypt("peers", "base_url", []byte("x"), "ok", ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("Encrypt empty second rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, err := c.Decrypt("peers", "base_url", ct, nonce); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("Decrypt zero rowKeyParts = %v, want ErrEmptyRowKey", err)
	}
	if _, err := c.Decrypt("peers", "base_url", ct, nonce, ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("Decrypt empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, _, err := c.EncryptString("peers", "base_url", "", ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("EncryptString empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, err := c.DecryptString("peers", "base_url", ct, nonce, ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("DecryptString empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, _, err := c.EncryptNullable("conversations", "base_snapshot", nil); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("EncryptNullable zero rowKeyParts = %v, want ErrEmptyRowKey", err)
	}
	if _, _, err := c.EncryptNullable("conversations", "base_snapshot", nil, ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("EncryptNullable empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}
	if _, err := c.DecryptNullable("conversations", "base_snapshot", nil, nil); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("DecryptNullable zero rowKeyParts = %v, want ErrEmptyRowKey", err)
	}
	if _, err := c.DecryptNullable("conversations", "base_snapshot", nil, nil, ""); !errors.Is(err, ErrEmptyRowKey) {
		t.Fatalf("DecryptNullable empty rowKeyPart = %v, want ErrEmptyRowKey", err)
	}

	// Blind index determinism, table/column separation, and length-prefixed boundary separation.
	idx1 := c.BlindIndex("peers", "base_url", "https://alice.example.com")
	idx2 := c.BlindIndex("peers", "base_url", "https://alice.example.com")
	idxOtherTable := c.BlindIndex("group_pending_peers", "base_url", "https://alice.example.com")
	idxOtherCol := c.BlindIndex("peers", "display_name", "https://alice.example.com")
	idxOtherVal := c.BlindIndex("peers", "base_url", "https://bob.example.com")
	idxBoundary1 := c.BlindIndex("a.b", "c", "d")
	idxBoundary2 := c.BlindIndex("a", "b.c", "d")
	idxBoundary3 := c.BlindIndex("a", "b:c", "d")
	idxBoundary4 := c.BlindIndex("a", "b", "c:d")
	if len(idx1) != BlindIndexSize {
		t.Fatalf("expected blind index len %d, got %d", BlindIndexSize, len(idx1))
	}
	if !bytes.Equal(idx1, idx2) {
		t.Fatalf("blind index not deterministic")
	}
	if bytes.Equal(idx1, idxOtherTable) {
		t.Fatalf("blind index collided across tables")
	}
	if bytes.Equal(idx1, idxOtherCol) {
		t.Fatalf("blind index collided across columns")
	}
	if bytes.Equal(idx1, idxOtherVal) {
		t.Fatalf("blind index collided across values")
	}
	if bytes.Equal(idxBoundary1, idxBoundary2) {
		t.Fatalf("blind index collided across table/column boundary")
	}
	if bytes.Equal(idxBoundary3, idxBoundary4) {
		t.Fatalf("blind index collided across column/value boundary")
	}
}
