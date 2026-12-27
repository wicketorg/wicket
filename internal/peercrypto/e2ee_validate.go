package peercrypto

import (
	"errors"
	"fmt"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
)

const (
	// CipherSuitePQXDHDR is the 1-on-1 PQXDH + Double Ratchet wire cipher suite.
	CipherSuitePQXDHDR = "pqxdh-dr-v1"
	// CipherSuiteSenderKey is the group Sender Key wire cipher suite.
	CipherSuiteSenderKey = "sender-key-v1"
	// CipherSuiteSKDist is the pairwise sender-key/metadata-key distribution suite.
	CipherSuiteSKDist = "sk-dist-v1"

	// AEADNonceSize is the AES-256-GCM nonce length in bytes.
	AEADNonceSize = 12
	// AEADTagSize is the AES-256-GCM authentication tag length in bytes.
	AEADTagSize = 16
	// PaddingBucketSize is the inner plaintext padding bucket size in bytes.
	PaddingBucketSize = 256
	// MaxEncryptedPayloadBytes caps EncryptedPayload.ciphertext size.
	MaxEncryptedPayloadBytes = 96 * 1024
	// MaxEncryptedHeaderBytes caps EncryptedPayload.header for pqxdh-dr-v1 and sk-dist-v1.
	// INIT headers include Alice's serialized OwnerE2EEBinding (~5.7-6.9 KiB).
	MaxEncryptedHeaderBytes = 16384
	// SenderKeyHeaderBytes is the fixed size of chain_id[16] || be32(iteration) || ed25519_sig[64].
	SenderKeyHeaderBytes = 84
	// MinEncryptedNameBytes is the minimum encrypted group name size (epoch[4] + nonce[12] + tag[16]).
	MinEncryptedNameBytes = 4 + AEADNonceSize + AEADTagSize
	// MaxEncryptedNameBytes caps encrypted group name size.
	MaxEncryptedNameBytes = 1024
	// MaxVaultCiphertextBytes caps History Vault ciphertext size for messages.
	MaxVaultCiphertextBytes = 128 * 1024
)

// ValidateEncryptedPayload checks suite, header, nonce, and ciphertext bounds
// for an opaque E2EE EncryptedPayload. When expectedSuite is non-empty,
// p.GetCipherSuite() must match it.
func ValidateEncryptedPayload(p *wicketv1.EncryptedPayload, expectedSuite string) error {
	if p == nil {
		return errors.New("payload is required")
	}
	suite := p.GetCipherSuite()
	if expectedSuite != "" && suite != expectedSuite {
		return fmt.Errorf("cipher_suite must be %q", expectedSuite)
	}
	switch suite {
	case CipherSuitePQXDHDR, CipherSuiteSKDist:
		if len(p.GetHeader()) == 0 || len(p.GetHeader()) > MaxEncryptedHeaderBytes {
			return fmt.Errorf("payload header must be 1..%d bytes", MaxEncryptedHeaderBytes)
		}
	case CipherSuiteSenderKey:
		if len(p.GetHeader()) != SenderKeyHeaderBytes {
			return fmt.Errorf("payload header must be %d bytes", SenderKeyHeaderBytes)
		}
	default:
		return fmt.Errorf("unsupported cipher_suite %q", suite)
	}
	if len(p.GetNonce()) != AEADNonceSize {
		return fmt.Errorf("payload nonce must be %d bytes", AEADNonceSize)
	}
	ctLen := len(p.GetCiphertext())
	if ctLen < AEADTagSize || ctLen > MaxEncryptedPayloadBytes {
		return fmt.Errorf("payload ciphertext must be %d..%d bytes", AEADTagSize, MaxEncryptedPayloadBytes)
	}
	if ctLen == AEADTagSize || (ctLen-AEADTagSize)%PaddingBucketSize != 0 {
		return fmt.Errorf("payload ciphertext must be a positive multiple of %d bytes plus %d-byte tag", PaddingBucketSize, AEADTagSize)
	}
	return nil
}

// ValidateEncryptedName checks byte bounds for a required encrypted group name.
func ValidateEncryptedName(b []byte) error {
	if len(b) < MinEncryptedNameBytes || len(b) > MaxEncryptedNameBytes {
		return fmt.Errorf("encrypted_name must be %d..%d bytes", MinEncryptedNameBytes, MaxEncryptedNameBytes)
	}
	return nil
}

// ValidateOptionalEncryptedName checks byte bounds for an optional encrypted group name.
func ValidateOptionalEncryptedName(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return ValidateEncryptedName(b)
}
