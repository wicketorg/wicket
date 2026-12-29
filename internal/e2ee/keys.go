package e2ee

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	recoveryKitURIPrefix = "wicket-recovery:v1:"
	recoveryKitBase32Len = 56
)

var recoveryKitEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateMasterKey generates a random 32-byte Owner Master Key.
func GenerateMasterKey() ([MasterKeySize]byte, error) {
	return randomArray32()
}

func recoveryKitPayload(mk [MasterKeySize]byte) [RecoveryKitSize]byte {
	var kit [RecoveryKitSize]byte
	kit[0] = RecoveryKitVersion
	copy(kit[1:33], mk[:])
	sum := recoveryKitChecksum(kit[:33])
	copy(kit[33:35], sum[:])
	return kit
}

func recoveryKitChecksum(body []byte) [2]byte {
	h := sha256.New()
	h.Write([]byte(domainRecoveryKit))
	h.Write(body)
	var sum [32]byte
	h.Sum(sum[:0])
	return [2]byte{sum[0], sum[1]}
}

func encodeRecoveryKitRawBase32(mk [MasterKeySize]byte) string {
	kit := recoveryKitPayload(mk)
	return recoveryKitEncoding.EncodeToString(kit[:])
}

// EncodeRecoveryKit encodes mk as 14 hyphen-separated groups of 4 uppercase RFC 4648 base32 chars.
func EncodeRecoveryKit(mk [MasterKeySize]byte) string {
	raw := encodeRecoveryKitRawBase32(mk)
	var b strings.Builder
	b.Grow(recoveryKitBase32Len + 13)
	for i := 0; i < len(raw); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(raw[i : i+4])
	}
	return b.String()
}

// EncodeRecoveryKitURI encodes mk as a wicket-recovery:v1:<base32_no_pad> QR URI.
func EncodeRecoveryKitURI(mk [MasterKeySize]byte) string {
	return recoveryKitURIPrefix + encodeRecoveryKitRawBase32(mk)
}

// DecodeRecoveryKit decodes and strictly validates a Recovery Kit string or QR URI.
// Inputs starting with "wicket-recovery:v1:" must contain exactly 56 uppercase
// RFC 4648 base32 characters with no hyphens or whitespace; plain text inputs
// ignore hyphens and ASCII whitespace before checking the 56-character payload.
func DecodeRecoveryKit(input string) ([MasterKeySize]byte, error) {
	trimmed := strings.TrimSpace(input)
	var rawB32 string
	if rest, isURI := strings.CutPrefix(trimmed, recoveryKitURIPrefix); isURI {
		for i := range len(rest) {
			ch := rest[i]
			if (ch < 'A' || ch > 'Z') && (ch < '2' || ch > '7') {
				return [MasterKeySize]byte{}, fmt.Errorf("%w: invalid character in URI payload", ErrInvalidRecoveryKit)
			}
		}
		rawB32 = rest
	} else {
		var stripped strings.Builder
		stripped.Grow(len(trimmed))
		for i := range len(trimmed) {
			ch := trimmed[i]
			if ch == '-' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
				continue
			}
			if (ch < 'A' || ch > 'Z') && (ch < '2' || ch > '7') {
				return [MasterKeySize]byte{}, fmt.Errorf("%w: invalid character", ErrInvalidRecoveryKit)
			}
			stripped.WriteByte(ch)
		}
		rawB32 = stripped.String()
	}
	if len(rawB32) != recoveryKitBase32Len {
		return [MasterKeySize]byte{}, fmt.Errorf("%w: expected %d base32 characters, got %d", ErrInvalidRecoveryKit, recoveryKitBase32Len, len(rawB32))
	}

	kit, err := recoveryKitEncoding.DecodeString(rawB32)
	if err != nil || len(kit) != RecoveryKitSize || recoveryKitEncoding.EncodeToString(kit) != rawB32 {
		return [MasterKeySize]byte{}, fmt.Errorf("%w: invalid base32 encoding", ErrInvalidRecoveryKit)
	}
	if kit[0] != RecoveryKitVersion {
		return [MasterKeySize]byte{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidRecoveryKit, kit[0])
	}
	wantSum := recoveryKitChecksum(kit[:33])
	if subtle.ConstantTimeCompare(kit[33:35], wantSum[:]) != 1 {
		return [MasterKeySize]byte{}, fmt.Errorf("%w: checksum mismatch", ErrInvalidRecoveryKit)
	}

	var mk [MasterKeySize]byte
	copy(mk[:], kit[1:33])
	return mk, nil
}

func prfWrapAAD(prfCredentialID []byte) []byte {
	aad := make([]byte, 0, len(domainOwnerKeyVault)+4+len(prfCredentialID))
	aad = append(aad, domainOwnerKeyVault...)
	aad = appendLP(aad, prfCredentialID)
	return aad
}

func validatePRFInputs(prfOut, prfSalt, prfCredentialID []byte) error {
	if len(prfOut) != MasterKeySize {
		return fmt.Errorf("%w: expected %d-byte prf output, got %d", ErrInvalidKey, MasterKeySize, len(prfOut))
	}
	if len(prfSalt) != MasterKeySize {
		return fmt.Errorf("%w: expected %d-byte prf salt, got %d", ErrInvalidKey, MasterKeySize, len(prfSalt))
	}
	if len(prfCredentialID) == 0 {
		return fmt.Errorf("%w: empty prf credential id", ErrInvalidKey)
	}
	return nil
}

// WrapMasterKeyPRF wraps mk using a WebAuthn PRF output, salt, and credential ID.
// The returned blob is nonce[12] || ct.
func WrapMasterKeyPRF(prfOut, prfSalt, prfCredentialID []byte, mk [MasterKeySize]byte) ([]byte, error) {
	if err := validatePRFInputs(prfOut, prfSalt, prfCredentialID); err != nil {
		return nil, err
	}
	nonce, err := randomBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	return wrapMasterKeyPRFWithNonce(prfOut, prfSalt, prfCredentialID, nonce, mk)
}

func wrapMasterKeyPRFWithNonce(prfOut, prfSalt, prfCredentialID, nonce []byte, mk [MasterKeySize]byte) ([]byte, error) {
	if err := validatePRFInputs(prfOut, prfSalt, prfCredentialID); err != nil {
		return nil, err
	}
	wrapKey, err := hkdfSHA256(prfOut, prfSalt, domainPRFWrap, 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(wrapKey)
	ct, err := aesGCMEncrypt(wrapKey, nonce, prfWrapAAD(prfCredentialID), mk[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, NonceSize+len(ct))
	copy(out[:NonceSize], nonce)
	copy(out[NonceSize:], ct)
	return out, nil
}

// UnwrapMasterKeyPRF unwraps a nonce[12] || ct blob created by WrapMasterKeyPRF.
func UnwrapMasterKeyPRF(prfOut, prfSalt, prfCredentialID, wrapped []byte) ([MasterKeySize]byte, error) {
	if err := validatePRFInputs(prfOut, prfSalt, prfCredentialID); err != nil {
		return [MasterKeySize]byte{}, err
	}
	if len(wrapped) != NonceSize+MasterKeySize+TagSize {
		return [MasterKeySize]byte{}, ErrDecryptFailed
	}
	wrapKey, err := hkdfSHA256(prfOut, prfSalt, domainPRFWrap, 32)
	if err != nil {
		return [MasterKeySize]byte{}, err
	}
	defer zeroBytes(wrapKey)
	pt, err := aesGCMDecrypt(wrapKey, wrapped[:NonceSize], prfWrapAAD(prfCredentialID), wrapped[NonceSize:])
	if err != nil || len(pt) != MasterKeySize {
		return [MasterKeySize]byte{}, ErrDecryptFailed
	}
	var mk [MasterKeySize]byte
	copy(mk[:], pt)
	zeroBytes(pt)
	return mk, nil
}

// OwnerIdentityPublic holds the public half of an owner's E2EE identity.
type OwnerIdentityPublic struct {
	X25519Pub   []byte
	MLKEM768Pub []byte
	Ed25519Pub  []byte
}

// Validate checks exact public-key byte lengths and rejects all-zero public keys.
func (p OwnerIdentityPublic) Validate() error {
	if len(p.X25519Pub) != X25519KeySize {
		return fmt.Errorf("%w: expected %d-byte identity x25519 pub, got %d", ErrInvalidKey, X25519KeySize, len(p.X25519Pub))
	}
	if len(p.MLKEM768Pub) != MLKEM768PublicKeySize {
		return fmt.Errorf("%w: expected %d-byte identity ml-kem-768 pub, got %d", ErrInvalidKey, MLKEM768PublicKeySize, len(p.MLKEM768Pub))
	}
	if len(p.Ed25519Pub) != Ed25519PublicKeySize {
		return fmt.Errorf("%w: expected %d-byte identity ed25519 pub, got %d", ErrInvalidKey, Ed25519PublicKeySize, len(p.Ed25519Pub))
	}
	if isAllZero(p.X25519Pub) || isAllZero(p.MLKEM768Pub) || isAllZero(p.Ed25519Pub) {
		return fmt.Errorf("%w: all-zero identity public key", ErrInvalidKey)
	}
	return nil
}

// OwnerIdentity holds an owner's deterministically derived E2EE identity key pairs.
type OwnerIdentity struct {
	X25519Priv   *ecdh.PrivateKey
	X25519Pub    []byte
	MLKEM768DK   *mlkem.DecapsulationKey768
	MLKEM768Seed []byte
	MLKEM768Pub  []byte
	Ed25519Priv  ed25519.PrivateKey
	Ed25519Pub   ed25519.PublicKey
	ID           string
}

// Public returns a copy of the public identity keys.
func (id *OwnerIdentity) Public() OwnerIdentityPublic {
	return OwnerIdentityPublic{
		X25519Pub:   cloneBytes(id.X25519Pub),
		MLKEM768Pub: cloneBytes(id.MLKEM768Pub),
		Ed25519Pub:  cloneBytes(id.Ed25519Pub),
	}
}

// DeriveOwnerIdentity deterministically derives all three owner E2EE identity key pairs from mk.
func DeriveOwnerIdentity(mk [MasterKeySize]byte) (*OwnerIdentity, error) {
	xSeed, err := hkdfSHA256(mk[:], nil, domainIDX25519, X25519KeySize)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(xSeed)
	xPriv, err := x25519PrivFromBytes(xSeed)
	if err != nil {
		return nil, err
	}
	xPub := xPriv.PublicKey().Bytes()

	kemSeed, err := hkdfSHA256(mk[:], nil, domainIDMLKEM768, MLKEM768SeedSize)
	if err != nil {
		return nil, err
	}
	kemDK, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		zeroBytes(kemSeed)
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	kemPub := kemDK.EncapsulationKey().Bytes()

	edSeed, err := hkdfSHA256(mk[:], nil, domainIDEd25519, Ed25519SeedSize)
	if err != nil {
		zeroBytes(kemSeed)
		return nil, err
	}
	defer zeroBytes(edSeed)
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	id, err := OwnerIdentityID(OwnerIdentityPublic{
		X25519Pub:   xPub,
		MLKEM768Pub: kemPub,
		Ed25519Pub:  edPub,
	})
	if err != nil {
		zeroBytes(kemSeed)
		return nil, err
	}

	return &OwnerIdentity{
		X25519Priv:   xPriv,
		X25519Pub:    xPub,
		MLKEM768DK:   kemDK,
		MLKEM768Seed: kemSeed,
		MLKEM768Pub:  kemPub,
		Ed25519Priv:  edPriv,
		Ed25519Pub:   edPub,
		ID:           id,
	}, nil
}

// OwnerIdentityID computes the canonical owner_identity_id from the three identity public keys.
func OwnerIdentityID(pub OwnerIdentityPublic) (string, error) {
	if err := pub.Validate(); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(domainOwnerID))
	buf := make([]byte, 0, 12+len(pub.X25519Pub)+len(pub.MLKEM768Pub)+len(pub.Ed25519Pub))
	buf = appendLP(buf, pub.X25519Pub)
	buf = appendLP(buf, pub.MLKEM768Pub)
	buf = appendLP(buf, pub.Ed25519Pub)
	h.Write(buf)
	return b64u(h.Sum(nil)), nil
}

func signedPreKeyTranscript(spkX25519Pub, spkMLKEM768Pub []byte) ([]byte, error) {
	if len(spkX25519Pub) != X25519KeySize {
		return nil, fmt.Errorf("%w: expected %d-byte spk x25519 pub, got %d", ErrInvalidKey, X25519KeySize, len(spkX25519Pub))
	}
	if len(spkMLKEM768Pub) != MLKEM768PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte spk ml-kem-768 pub, got %d", ErrInvalidKey, MLKEM768PublicKeySize, len(spkMLKEM768Pub))
	}
	if isAllZero(spkX25519Pub) || isAllZero(spkMLKEM768Pub) {
		return nil, fmt.Errorf("%w: all-zero spk public key", ErrInvalidKey)
	}
	buf := make([]byte, 0, len(domainSignedPreKey)+8+len(spkX25519Pub)+len(spkMLKEM768Pub))
	buf = append(buf, domainSignedPreKey...)
	buf = appendLP(buf, spkX25519Pub)
	buf = appendLP(buf, spkMLKEM768Pub)
	return buf, nil
}

// SignPreKeyTranscript signs PreKeyBundle.signed_prekey_sig with the owner's Ed25519 identity key.
func SignPreKeyTranscript(ed25519Priv ed25519.PrivateKey, spkX25519Pub, spkMLKEM768Pub []byte) ([]byte, error) {
	if len(ed25519Priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key", ErrInvalidKey)
	}
	transcript, err := signedPreKeyTranscript(spkX25519Pub, spkMLKEM768Pub)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519Priv, transcript), nil
}

// VerifyPreKeyTranscript verifies PreKeyBundle.signed_prekey_sig against the owner's Ed25519 public key.
func VerifyPreKeyTranscript(ed25519Pub, spkX25519Pub, spkMLKEM768Pub, sig []byte) error {
	if len(ed25519Pub) != Ed25519PublicKeySize || isAllZero(ed25519Pub) {
		return fmt.Errorf("%w: invalid ed25519 public key", ErrInvalidKey)
	}
	if len(sig) != Ed25519SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature length", ErrInvalidSignature)
	}
	transcript, err := signedPreKeyTranscript(spkX25519Pub, spkMLKEM768Pub)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(ed25519Pub), transcript, sig) {
		return ErrInvalidSignature
	}
	return nil
}

func oneTimePreKeyTranscript(preKeyID uint32, opkX25519Pub, opkMLKEM768Pub []byte) ([]byte, error) {
	if preKeyID == 0 {
		return nil, fmt.Errorf("%w: onetime prekey id must be non-zero", ErrInvalidKey)
	}
	if len(opkX25519Pub) != X25519KeySize {
		return nil, fmt.Errorf("%w: expected %d-byte opk x25519 pub, got %d", ErrInvalidKey, X25519KeySize, len(opkX25519Pub))
	}
	if len(opkMLKEM768Pub) != MLKEM768PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte opk ml-kem-768 pub, got %d", ErrInvalidKey, MLKEM768PublicKeySize, len(opkMLKEM768Pub))
	}
	if isAllZero(opkX25519Pub) || isAllZero(opkMLKEM768Pub) {
		return nil, fmt.Errorf("%w: all-zero opk public key", ErrInvalidKey)
	}
	buf := make([]byte, 0, len(domainOneTimePreKey)+12+len(opkX25519Pub)+len(opkMLKEM768Pub))
	buf = append(buf, domainOneTimePreKey...)
	buf = appendBE32(buf, preKeyID)
	buf = appendLP(buf, opkX25519Pub)
	buf = appendLP(buf, opkMLKEM768Pub)
	return buf, nil
}

// SignOneTimePreKey signs a one-time prekey with the owner's Ed25519 identity key.
func SignOneTimePreKey(ed25519Priv ed25519.PrivateKey, preKeyID uint32, opkX25519Pub, opkMLKEM768Pub []byte) ([]byte, error) {
	if len(ed25519Priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid ed25519 private key", ErrInvalidKey)
	}
	transcript, err := oneTimePreKeyTranscript(preKeyID, opkX25519Pub, opkMLKEM768Pub)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519Priv, transcript), nil
}

// VerifyOneTimePreKey verifies a one-time prekey signature against the owner's Ed25519 public key.
func VerifyOneTimePreKey(ed25519Pub []byte, preKeyID uint32, opkX25519Pub, opkMLKEM768Pub, sig []byte) error {
	if len(ed25519Pub) != Ed25519PublicKeySize || isAllZero(ed25519Pub) {
		return fmt.Errorf("%w: invalid ed25519 public key", ErrInvalidKey)
	}
	if len(sig) != Ed25519SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature length", ErrInvalidSignature)
	}
	transcript, err := oneTimePreKeyTranscript(preKeyID, opkX25519Pub, opkMLKEM768Pub)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(ed25519Pub), transcript, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// ComputeServerKeyID computes b64u(SHA-256(suite_id || 0x00 || canonical_pub_key)).
func ComputeServerKeyID(suiteID string, canonicalPubKey []byte) string {
	h := sha256.New()
	h.Write([]byte(suiteID))
	h.Write([]byte{0x00})
	h.Write(canonicalPubKey)
	return b64u(h.Sum(nil))
}

func ownerE2EEBindingTranscript(signingKeyID string, idPub OwnerIdentityPublic) ([]byte, error) {
	if signingKeyID == "" {
		return nil, ErrMissingBinding
	}
	if err := idPub.Validate(); err != nil {
		return nil, err
	}
	if isAllZero(idPub.X25519Pub) || isAllZero(idPub.MLKEM768Pub) || isAllZero(idPub.Ed25519Pub) {
		return nil, fmt.Errorf("%w: all-zero identity public key", ErrInvalidKey)
	}
	buf := make([]byte, 0, len(domainOwnerE2EEBinding)+16+len(signingKeyID)+len(idPub.X25519Pub)+len(idPub.MLKEM768Pub)+len(idPub.Ed25519Pub))
	buf = append(buf, domainOwnerE2EEBinding...)
	buf = appendLPString(buf, signingKeyID)
	buf = appendLP(buf, idPub.X25519Pub)
	buf = appendLP(buf, idPub.MLKEM768Pub)
	buf = appendLP(buf, idPub.Ed25519Pub)
	return buf, nil
}

// VerifyOwnerE2EEBinding verifies an OwnerE2EEBinding hybrid ML-DSA-65 + Ed25519 signature
// against the server's canonical public key.
func VerifyOwnerE2EEBinding(suiteID string, serverPubKey []byte, signingKeyID string, serverSig []byte, idPub OwnerIdentityPublic) error {
	if signingKeyID == "" || len(serverSig) == 0 {
		return ErrMissingBinding
	}
	if len(serverPubKey) == 0 || isAllZero(serverPubKey) {
		return fmt.Errorf("%w: empty or all-zero server public key", ErrInvalidKey)
	}
	if suiteID != SuiteIDMLDSA65Ed25519V1 {
		return fmt.Errorf("%w: unsupported server suite %q", ErrInvalidCipherSuite, suiteID)
	}
	expectedKeyID := ComputeServerKeyID(suiteID, serverPubKey)
	if subtle.ConstantTimeCompare([]byte(signingKeyID), []byte(expectedKeyID)) != 1 {
		return ErrKeyIDMismatch
	}
	transcript, err := ownerE2EEBindingTranscript(signingKeyID, idPub)
	if err != nil {
		return err
	}
	const (
		pubLen = 4 + mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
		sigLen = 4 + mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
	)
	if len(serverPubKey) != pubLen || binary.BigEndian.Uint32(serverPubKey[:4]) != mldsa.MLDSA65PublicKeySize {
		return fmt.Errorf("%w: invalid canonical mldsa65-ed25519-v1 public key", ErrInvalidKey)
	}
	if len(serverSig) != sigLen || binary.BigEndian.Uint32(serverSig[:4]) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("%w: invalid canonical mldsa65-ed25519-v1 signature", ErrInvalidSignature)
	}
	mldsaPubEnd := 4 + mldsa.MLDSA65PublicKeySize
	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), serverPubKey[4:mldsaPubEnd])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	mldsaSigEnd := 4 + mldsa.MLDSA65SignatureSize
	if verifyErr := mldsa.Verify(mldsaPub, transcript, serverSig[4:mldsaSigEnd], nil); verifyErr != nil {
		return fmt.Errorf("%w: mldsa65: %w", ErrInvalidSignature, verifyErr)
	}
	if !ed25519.Verify(ed25519.PublicKey(serverPubKey[mldsaPubEnd:]), transcript, serverSig[mldsaSigEnd:]) {
		return fmt.Errorf("%w: ed25519", ErrInvalidSignature)
	}
	return nil
}
