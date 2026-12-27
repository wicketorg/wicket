package peercrypto

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
)

const (
	// KeyRotationGracePeriod is how long a superseded server signing key remains
	// accepted after a verified rotation.
	KeyRotationGracePeriod = 7 * 24 * time.Hour

	// MaxRotationChainLen bounds GetServerKeyResponse.rotation_chain length to
	// prevent unbounded verification work.
	MaxRotationChainLen = 64

	keyRotationDomainSeparator = "wicket-key-rotation-v1\x00"
	ownerE2EEBindingDomainSep  = "wicket-owner-e2ee-binding-v1\x00"
)

var (
	// ErrInvalidKeyRotation is returned when a KeyRotationStatement or rotation
	// chain is malformed, unlinked, exceeds MaxRotationChainLen, or fails verification.
	ErrInvalidKeyRotation = errors.New("invalid key rotation")

	// ErrInvalidOwnerE2EEBinding is returned when an OwnerE2EEBinding is malformed
	// or fails verification.
	ErrInvalidOwnerE2EEBinding = errors.New("invalid owner E2EE binding")
)

// VerifiedRotation describes one verified K1 -> K2 hop in a rotation chain.
type VerifiedRotation struct {
	SuiteID         string
	OldKeyID        string
	NewKeyID        string
	NewPublicKey    []byte
	RotatedAtUnixMs int64
}

// SignKeyRotationStatement creates and dual-signs a KeyRotationStatement over:
// "wicket-key-rotation-v1\x00" || lp(suite_id) || lp(old_key_id) || lp(new_public_key) || be64(rotated_at_unix_ms).
func SignKeyRotationStatement(
	reg *Registry,
	suiteID string,
	oldKeyID string,
	oldPrivKey []byte,
	newPubKey []byte,
	newPrivKey []byte,
	rotatedAtUnixMs int64,
) (*wicketv1.KeyRotationStatement, error) {
	if suiteID == "" {
		return nil, fmt.Errorf("%w: empty suite_id", ErrInvalidKeyRotation)
	}
	if oldKeyID == "" {
		return nil, fmt.Errorf("%w: empty old_key_id", ErrInvalidKeyRotation)
	}
	if len(oldPrivKey) == 0 {
		return nil, fmt.Errorf("%w: empty old private key", ErrInvalidKey)
	}
	if len(newPubKey) == 0 {
		return nil, fmt.Errorf("%w: empty new public key", ErrInvalidKey)
	}
	if len(newPrivKey) == 0 {
		return nil, fmt.Errorf("%w: empty new private key", ErrInvalidKey)
	}
	if rotatedAtUnixMs <= 0 {
		return nil, fmt.Errorf("%w: non-positive rotated_at_unix_ms", ErrInvalidKeyRotation)
	}
	newKeyID := KeyID(suiteID, newPubKey)
	if subtle.ConstantTimeCompare([]byte(newKeyID), []byte(oldKeyID)) == 1 {
		return nil, fmt.Errorf("%w: new key matches old key", ErrInvalidKeyRotation)
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return nil, err
	}

	transcript, err := canonicalKeyRotationBytes(suiteID, oldKeyID, newPubKey, rotatedAtUnixMs)
	if err != nil {
		return nil, err
	}
	oldSig, err := suite.Sign(oldPrivKey, transcript)
	if err != nil {
		return nil, fmt.Errorf("sign old key rotation proof: %w", err)
	}
	newSig, err := suite.Sign(newPrivKey, transcript)
	if err != nil {
		return nil, fmt.Errorf("sign new key rotation proof: %w", err)
	}

	return &wicketv1.KeyRotationStatement{
		SuiteId:         suiteID,
		OldKeyId:        oldKeyID,
		NewPublicKey:    append([]byte(nil), newPubKey...),
		RotatedAtUnixMs: rotatedAtUnixMs,
		OldSignature:    oldSig,
		NewSignature:    newSig,
	}, nil
}

// VerifyKeyRotationStatement verifies stmt against oldSuiteID and oldPubKey and
// returns the derived new key ID on success.
func VerifyKeyRotationStatement(
	reg *Registry,
	stmt *wicketv1.KeyRotationStatement,
	oldSuiteID string,
	oldPubKey []byte,
) (string, error) {
	if stmt == nil {
		return "", fmt.Errorf("%w: nil statement", ErrInvalidKeyRotation)
	}
	if stmt.GetSuiteId() == "" || stmt.GetOldKeyId() == "" || len(stmt.GetNewPublicKey()) == 0 {
		return "", fmt.Errorf("%w: missing required statement fields", ErrInvalidKeyRotation)
	}
	if stmt.GetRotatedAtUnixMs() <= 0 {
		return "", fmt.Errorf("%w: non-positive rotated_at_unix_ms", ErrInvalidKeyRotation)
	}
	if len(stmt.GetOldSignature()) == 0 || len(stmt.GetNewSignature()) == 0 {
		return "", fmt.Errorf("%w: missing old or new signature", ErrInvalidKeyRotation)
	}
	if len(oldPubKey) == 0 {
		return "", fmt.Errorf("%w: empty old public key", ErrInvalidKey)
	}
	if stmt.GetSuiteId() != oldSuiteID {
		return "", fmt.Errorf("%w: suite mismatch: got %q, want %q", ErrInvalidKeyRotation, stmt.GetSuiteId(), oldSuiteID)
	}
	expectedOldKeyID := KeyID(oldSuiteID, oldPubKey)
	if subtle.ConstantTimeCompare([]byte(stmt.GetOldKeyId()), []byte(expectedOldKeyID)) != 1 {
		return "", fmt.Errorf("%w: old_key_id does not match pinned key", ErrInvalidKeyRotation)
	}
	newKeyID := KeyID(stmt.GetSuiteId(), stmt.GetNewPublicKey())
	if subtle.ConstantTimeCompare([]byte(newKeyID), []byte(expectedOldKeyID)) == 1 {
		return "", fmt.Errorf("%w: self-rotation is not allowed", ErrInvalidKeyRotation)
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(stmt.GetSuiteId())
	if err != nil {
		return "", err
	}

	transcript, err := canonicalKeyRotationBytes(
		stmt.GetSuiteId(),
		stmt.GetOldKeyId(),
		stmt.GetNewPublicKey(),
		stmt.GetRotatedAtUnixMs(),
	)
	if err != nil {
		return "", err
	}
	if err = suite.Verify(oldPubKey, transcript, stmt.GetOldSignature()); err != nil {
		return "", fmt.Errorf("%w: old_signature invalid: %w", ErrInvalidKeyRotation, err)
	}
	if err = suite.Verify(stmt.GetNewPublicKey(), transcript, stmt.GetNewSignature()); err != nil {
		return "", fmt.Errorf("%w: new_signature invalid: %w", ErrInvalidKeyRotation, err)
	}
	return newKeyID, nil
}

// VerifyRotationChain validates an ordered (oldest -> newest) chain of
// KeyRotationStatements linking the pinned key to targetKeyID.
// The pinned key may appear at any index in chain; verification starts there
// and returns the verified hops from pinned key through targetKeyID.
func VerifyRotationChain(
	reg *Registry,
	pinnedSuiteID string,
	pinnedPubKey []byte,
	chain []*wicketv1.KeyRotationStatement,
	targetKeyID string,
) ([]VerifiedRotation, error) {
	if len(pinnedPubKey) == 0 {
		return nil, fmt.Errorf("%w: empty pinned public key", ErrInvalidKey)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: empty rotation chain", ErrInvalidKeyRotation)
	}
	if len(chain) > MaxRotationChainLen {
		return nil, fmt.Errorf("%w: chain length %d exceeds limit %d", ErrInvalidKeyRotation, len(chain), MaxRotationChainLen)
	}

	pinnedKeyID := KeyID(pinnedSuiteID, pinnedPubKey)
	startIdx := -1
	for i, stmt := range chain {
		if stmt != nil && subtle.ConstantTimeCompare([]byte(stmt.GetOldKeyId()), []byte(pinnedKeyID)) == 1 {
			startIdx = i
			break
		}
	}
	if startIdx < 0 {
		return nil, fmt.Errorf("%w: pinned key not linked in rotation chain", ErrInvalidKeyRotation)
	}

	curSuiteID := pinnedSuiteID
	curKeyID := pinnedKeyID
	curPubKey := pinnedPubKey
	seen := map[string]struct{}{pinnedKeyID: {}}
	hops := make([]VerifiedRotation, 0, len(chain)-startIdx)

	for _, stmt := range chain[startIdx:] {
		if stmt == nil {
			return nil, fmt.Errorf("%w: nil statement in chain", ErrInvalidKeyRotation)
		}
		if subtle.ConstantTimeCompare([]byte(stmt.GetOldKeyId()), []byte(curKeyID)) != 1 {
			return nil, fmt.Errorf("%w: disjoint rotation chain", ErrInvalidKeyRotation)
		}
		newKeyID, err := VerifyKeyRotationStatement(reg, stmt, curSuiteID, curPubKey)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[newKeyID]; dup {
			return nil, fmt.Errorf("%w: rotation chain contains cycle", ErrInvalidKeyRotation)
		}
		seen[newKeyID] = struct{}{}
		hops = append(hops, VerifiedRotation{
			SuiteID:         stmt.GetSuiteId(),
			OldKeyID:        curKeyID,
			NewKeyID:        newKeyID,
			NewPublicKey:    append([]byte(nil), stmt.GetNewPublicKey()...),
			RotatedAtUnixMs: stmt.GetRotatedAtUnixMs(),
		})
		curSuiteID = stmt.GetSuiteId()
		curKeyID = newKeyID
		curPubKey = stmt.GetNewPublicKey()
		if targetKeyID != "" && subtle.ConstantTimeCompare([]byte(curKeyID), []byte(targetKeyID)) == 1 {
			return hops, nil
		}
	}

	if targetKeyID != "" && subtle.ConstantTimeCompare([]byte(curKeyID), []byte(targetKeyID)) != 1 {
		return nil, fmt.Errorf("%w: chain does not reach target key", ErrInvalidKeyRotation)
	}
	return hops, nil
}

// SignOwnerE2EEBinding clones binding, sets signing_key_id, and signs:
// "wicket-owner-e2ee-binding-v1\x00" || lp(signing_key_id) ||
// lp(identity_x25519_pub) || lp(identity_mlkem768_pub) || lp(identity_ed25519_pub).
func SignOwnerE2EEBinding(
	reg *Registry,
	suiteID string,
	signingKeyID string,
	privKey []byte,
	binding *wicketv1.OwnerE2EEBinding,
) (*wicketv1.OwnerE2EEBinding, error) {
	if err := validateOwnerE2EEBindingPubs(binding); err != nil {
		return nil, err
	}
	if signingKeyID == "" {
		return nil, fmt.Errorf("%w: empty signing_key_id", ErrInvalidOwnerE2EEBinding)
	}
	if len(privKey) == 0 {
		return nil, fmt.Errorf("%w: empty private key", ErrInvalidKey)
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return nil, err
	}

	transcript, err := canonicalOwnerE2EEBindingBytes(signingKeyID, binding)
	if err != nil {
		return nil, err
	}
	sig, err := suite.Sign(privKey, transcript)
	if err != nil {
		return nil, fmt.Errorf("sign owner E2EE binding: %w", err)
	}

	signed := proto.CloneOf(binding)
	signed.SigningKeyId = signingKeyID
	signed.ServerSignature = sig
	return signed, nil
}

// VerifyOwnerE2EEBinding validates binding's fields, checks that signing_key_id
// matches KeyID(suiteID, serverPubKey), and verifies server_signature.
func VerifyOwnerE2EEBinding(
	reg *Registry,
	suiteID string,
	serverPubKey []byte,
	binding *wicketv1.OwnerE2EEBinding,
) error {
	if err := validateOwnerE2EEBindingPubs(binding); err != nil {
		return err
	}
	if binding.GetSigningKeyId() == "" || len(binding.GetServerSignature()) == 0 {
		return fmt.Errorf("%w: missing signing_key_id or server_signature", ErrInvalidOwnerE2EEBinding)
	}
	if len(serverPubKey) == 0 {
		return fmt.Errorf("%w: empty server public key", ErrInvalidKey)
	}
	expectedKeyID := KeyID(suiteID, serverPubKey)
	if subtle.ConstantTimeCompare([]byte(binding.GetSigningKeyId()), []byte(expectedKeyID)) != 1 {
		return fmt.Errorf("%w: signing_key_id does not match server key", ErrInvalidOwnerE2EEBinding)
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return err
	}

	transcript, err := canonicalOwnerE2EEBindingBytes(binding.GetSigningKeyId(), binding)
	if err != nil {
		return err
	}
	if err = suite.Verify(serverPubKey, transcript, binding.GetServerSignature()); err != nil {
		return fmt.Errorf("%w: server_signature invalid: %w", ErrInvalidOwnerE2EEBinding, err)
	}
	return nil
}

func validateOwnerE2EEBindingPubs(binding *wicketv1.OwnerE2EEBinding) error {
	if binding == nil {
		return fmt.Errorf("%w: nil binding", ErrInvalidOwnerE2EEBinding)
	}
	if len(binding.GetIdentityX25519Pub()) == 0 ||
		len(binding.GetIdentityMlkem768Pub()) == 0 ||
		len(binding.GetIdentityEd25519Pub()) == 0 {
		return fmt.Errorf("%w: missing identity public keys", ErrInvalidOwnerE2EEBinding)
	}
	return nil
}

func canonicalKeyRotationBytes(suiteID, oldKeyID string, newPubKey []byte, rotatedAtUnixMs int64) ([]byte, error) {
	buf := make([]byte, 0, len(keyRotationDomainSeparator)+3*lengthPrefixSize+len(suiteID)+len(oldKeyID)+len(newPubKey)+8)
	buf = append(buf, keyRotationDomainSeparator...)

	var err error
	if buf, err = appendLengthPrefixedString(buf, suiteID); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, oldKeyID); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, newPubKey); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(rotatedAtUnixMs)) //nolint:gosec // canonical big-endian two's-complement wire encoding of int64 timestamp
	return buf, nil
}

func canonicalOwnerE2EEBindingBytes(signingKeyID string, binding *wicketv1.OwnerE2EEBinding) ([]byte, error) {
	buf := make([]byte, 0, len(ownerE2EEBindingDomainSep)+4*lengthPrefixSize+len(signingKeyID)+
		len(binding.GetIdentityX25519Pub())+len(binding.GetIdentityMlkem768Pub())+len(binding.GetIdentityEd25519Pub()))
	buf = append(buf, ownerE2EEBindingDomainSep...)

	var err error
	if buf, err = appendLengthPrefixedString(buf, signingKeyID); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, binding.GetIdentityX25519Pub()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, binding.GetIdentityMlkem768Pub()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, binding.GetIdentityEd25519Pub()); err != nil {
		return nil, err
	}
	return buf, nil
}
