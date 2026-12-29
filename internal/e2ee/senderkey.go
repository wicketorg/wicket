package e2ee

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// GroupMetadataKey holds a versioned per-group symmetric key for encrypting group names.
type GroupMetadataKey struct {
	Version uint32
	Key     [32]byte
}

// GroupMetaKeyStore tracks per-group Metadata Keys while enforcing the protocol's
// two invariants: versions are monotonic (never decrease) and an existing version
// is never overwritten with different key bytes.
type GroupMetaKeyStore struct {
	highestVersion uint32
	keys           map[uint32]GroupMetadataKey
}

// NewGroupMetaKeyStore creates an empty GroupMetaKeyStore.
func NewGroupMetaKeyStore() *GroupMetaKeyStore {
	return &GroupMetaKeyStore{
		keys: make(map[uint32]GroupMetadataKey),
	}
}

// Install validates and stores mk. Re-installing the exact same version and key
// bytes is idempotent; a version lower than HighestVersion returns
// ErrStaleGroupMetaVersion, and a different key for an existing version returns
// ErrGroupMetaKeyConflict.
func (s *GroupMetaKeyStore) Install(mk GroupMetadataKey) error {
	if mk.Version == 0 {
		return ErrInvalidGroupMetaVersion
	}
	if mk.Version < s.highestVersion {
		return ErrStaleGroupMetaVersion
	}
	if existing, ok := s.keys[mk.Version]; ok {
		if subtle.ConstantTimeCompare(existing.Key[:], mk.Key[:]) != 1 {
			return ErrGroupMetaKeyConflict
		}
		return nil
	}
	if s.keys == nil {
		s.keys = make(map[uint32]GroupMetadataKey)
	}
	s.keys[mk.Version] = mk
	if mk.Version > s.highestVersion {
		s.highestVersion = mk.Version
	}
	return nil
}

// Get returns the stored GroupMetadataKey for version, or ErrMissingGroupMetaKey.
func (s *GroupMetaKeyStore) Get(version uint32) (GroupMetadataKey, error) {
	if version == 0 {
		return GroupMetadataKey{}, ErrInvalidGroupMetaVersion
	}
	mk, ok := s.keys[version]
	if !ok {
		return GroupMetadataKey{}, ErrMissingGroupMetaKey
	}
	return mk, nil
}

// HighestVersion returns the highest installed Metadata Key version (0 if empty).
func (s *GroupMetaKeyStore) HighestVersion() uint32 {
	return s.highestVersion
}

// DecryptGroupName looks up the key version prefixed in blob and decrypts the group name.
func (s *GroupMetaKeyStore) DecryptGroupName(groupID string, blob []byte) (string, error) {
	v, err := PeekGroupNameVersion(blob)
	if err != nil {
		return "", err
	}
	mk, err := s.Get(v)
	if err != nil {
		return "", err
	}
	return DecryptGroupName(mk, groupID, blob)
}

// NewGroupMetadataKey generates a fresh 32-byte GroupMetadataKey at version (must be >= 1).
func NewGroupMetadataKey(version uint32) (GroupMetadataKey, error) {
	if version == 0 {
		return GroupMetadataKey{}, ErrInvalidGroupMetaVersion
	}
	k, err := randomArray32()
	if err != nil {
		return GroupMetadataKey{}, err
	}
	return GroupMetadataKey{Version: version, Key: k}, nil
}

func groupMetaAEADKey(mk GroupMetadataKey) ([]byte, error) {
	if mk.Version == 0 {
		return nil, ErrInvalidGroupMetaVersion
	}
	return hkdfSHA256(mk.Key[:], nil, domainGroupMeta, 32)
}

func groupNameAAD(groupID string, version uint32) []byte {
	aad := make([]byte, 0, len(domainGroupName)+8+len(groupID))
	aad = append(aad, domainGroupName...)
	aad = appendLPString(aad, groupID)
	aad = appendBE32(aad, version)
	return aad
}

// EncryptGroupName NFC-normalizes and encrypts name under mk as be32(meta_key_version) || nonce[12] || ct.
func EncryptGroupName(mk GroupMetadataKey, groupID, name string) ([]byte, error) {
	nonce, err := randomBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	return encryptGroupNameWithNonce(mk, groupID, name, nonce)
}

func encryptGroupNameWithNonce(mk GroupMetadataKey, groupID, name string, nonce []byte) ([]byte, error) {
	if !utf8.ValidString(name) {
		return nil, ErrInvalidUTF8
	}
	key, err := groupMetaAEADKey(mk)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	normalized := norm.NFC.String(name)
	ct, err := aesGCMEncrypt(key, nonce, groupNameAAD(groupID, mk.Version), []byte(normalized))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 4+NonceSize+len(ct))
	binary.BigEndian.PutUint32(out[:4], mk.Version)
	copy(out[4:4+NonceSize], nonce)
	copy(out[4+NonceSize:], ct)
	return out, nil
}

// PeekGroupNameVersion returns the meta_key_version prefix from an encrypted group name blob.
func PeekGroupNameVersion(blob []byte) (uint32, error) {
	if len(blob) < 4+NonceSize+TagSize {
		return 0, ErrDecryptFailed
	}
	v := binary.BigEndian.Uint32(blob[:4])
	if v == 0 {
		return 0, ErrInvalidGroupMetaVersion
	}
	return v, nil
}

// DecryptGroupName verifies the version prefix, decrypts blob, and returns the UTF-8 group name.
func DecryptGroupName(mk GroupMetadataKey, groupID string, blob []byte) (string, error) {
	v, err := PeekGroupNameVersion(blob)
	if err != nil {
		return "", err
	}
	if v != mk.Version {
		return "", ErrInvalidGroupMetaVersion
	}
	key, err := groupMetaAEADKey(mk)
	if err != nil {
		return "", err
	}
	defer zeroBytes(key)
	pt, err := aesGCMDecrypt(key, blob[4:4+NonceSize], groupNameAAD(groupID, v), blob[4+NonceSize:])
	if err != nil {
		return "", err
	}
	if !utf8.Valid(pt) {
		return "", ErrInvalidUTF8
	}
	return norm.NFC.String(string(pt)), nil
}

// SKDistMessage is the 88-byte application/x-wicket-sk-dist body.
type SKDistMessage struct {
	ChainID        [SenderKeyChainIDSize]byte
	ChainKey       [32]byte
	Iteration      uint32
	MetaKeyVersion uint32
	MetaKey        [32]byte
}

// MarshalSKDistBody encodes m into exactly 88 bytes.
func MarshalSKDistBody(m SKDistMessage) ([]byte, error) {
	if m.MetaKeyVersion == 0 {
		return nil, ErrInvalidGroupMetaVersion
	}
	out := make([]byte, SenderKeyBodySize)
	copy(out[0:16], m.ChainID[:])
	copy(out[16:48], m.ChainKey[:])
	binary.BigEndian.PutUint32(out[48:52], m.Iteration)
	binary.BigEndian.PutUint32(out[52:56], m.MetaKeyVersion)
	copy(out[56:88], m.MetaKey[:])
	return out, nil
}

// UnmarshalSKDistBody decodes an exact 88-byte application/x-wicket-sk-dist body.
func UnmarshalSKDistBody(body []byte) (SKDistMessage, error) {
	if len(body) != SenderKeyBodySize {
		return SKDistMessage{}, fmt.Errorf("%w: expected %d-byte sk-dist body, got %d", ErrInvalidHeader, SenderKeyBodySize, len(body))
	}
	var m SKDistMessage
	copy(m.ChainID[:], body[0:16])
	copy(m.ChainKey[:], body[16:48])
	m.Iteration = binary.BigEndian.Uint32(body[48:52])
	m.MetaKeyVersion = binary.BigEndian.Uint32(body[52:56])
	if m.MetaKeyVersion == 0 {
		return SKDistMessage{}, ErrInvalidGroupMetaVersion
	}
	copy(m.MetaKey[:], body[56:88])
	return m, nil
}

// MarshalGroupMetaBody encodes a group Metadata Key into the 36-byte application/x-wicket-group-meta body.
func MarshalGroupMetaBody(mk GroupMetadataKey) ([]byte, error) {
	if mk.Version == 0 {
		return nil, ErrInvalidGroupMetaVersion
	}
	out := make([]byte, GroupMetaBodySize)
	binary.BigEndian.PutUint32(out[0:4], mk.Version)
	copy(out[4:36], mk.Key[:])
	return out, nil
}

// UnmarshalGroupMetaBody decodes an exact 36-byte application/x-wicket-group-meta body.
func UnmarshalGroupMetaBody(body []byte) (GroupMetadataKey, error) {
	if len(body) != GroupMetaBodySize {
		return GroupMetadataKey{}, fmt.Errorf("%w: expected %d-byte group-meta body, got %d", ErrInvalidHeader, GroupMetaBodySize, len(body))
	}
	v := binary.BigEndian.Uint32(body[0:4])
	if v == 0 {
		return GroupMetadataKey{}, ErrInvalidGroupMetaVersion
	}
	var mk GroupMetadataKey
	mk.Version = v
	copy(mk.Key[:], body[4:36])
	return mk, nil
}

// SenderKeyState holds the sender or receiver ratchet state for one (group_id, sender_identity_id).
// The Go reference oracle intentionally models a single active Sender Key chain;
// multi-chain retention (up to 3 previous chains for 7 days) is a browser storage
// policy tested in Rust and TypeScript.
type SenderKeyState struct {
	ChainID         [SenderKeyChainIDSize]byte
	ChainKey        [32]byte
	Iteration       uint32
	CreatedAtUnixMs int64
	Skipped         map[uint32][32]byte
	SkippedOrder    []uint32
}

// NewSenderKey generates a fresh Sender Key starting at iteration 0.
func NewSenderKey(createdAtUnixMs int64) (*SenderKeyState, error) {
	id, err := randomBytes(SenderKeyChainIDSize)
	if err != nil {
		return nil, err
	}
	ck, err := randomArray32()
	if err != nil {
		return nil, err
	}
	s := &SenderKeyState{
		ChainKey:        ck,
		CreatedAtUnixMs: createdAtUnixMs,
		Skipped:         make(map[uint32][32]byte),
	}
	copy(s.ChainID[:], id)
	return s, nil
}

// NewSenderKeyFromDist initializes a receiver SenderKeyState from a distributed Sender Key.
func NewSenderKeyFromDist(dist SKDistMessage, createdAtUnixMs int64) *SenderKeyState {
	return &SenderKeyState{
		ChainID:         dist.ChainID,
		ChainKey:        dist.ChainKey,
		Iteration:       dist.Iteration,
		CreatedAtUnixMs: createdAtUnixMs,
		Skipped:         make(map[uint32][32]byte),
	}
}

// Clone returns a deep copy of s.
func (s *SenderKeyState) Clone() *SenderKeyState {
	if s == nil {
		return nil
	}
	cp := *s
	cp.Skipped = make(map[uint32][32]byte, len(s.Skipped))
	maps.Copy(cp.Skipped, s.Skipped)
	cp.SkippedOrder = slices.Clone(s.SkippedOrder)
	return &cp
}

// ShouldRotateSenderKey reports whether the Sender Key reached the 100-message or 7-day rotation threshold.
func ShouldRotateSenderKey(iteration uint32, createdAtUnixMs, nowUnixMs int64) bool {
	if iteration >= SenderKeyMaxMessages {
		return true
	}
	return nowUnixMs-createdAtUnixMs >= SenderKeyMaxAge.Milliseconds()
}

// SenderKeyKDF advances a Sender Key chain (wicket-sk-chain-v1, wicket-sk-msg-v1).
func SenderKeyKDF(chainKey []byte) (newChainKey, msgKey [32]byte, err error) {
	newChainKey, err = hkdfSHA256Array32(chainKey, domainSKChain)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	msgKey, err = hkdfSHA256Array32(chainKey, domainSKMsg)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	return newChainKey, msgKey, nil
}

// MarshalSenderKeyCoreHeader encodes chain_id[16] || be32(iteration).
func MarshalSenderKeyCoreHeader(chainID [SenderKeyChainIDSize]byte, iteration uint32) []byte {
	out := make([]byte, SenderKeyCoreHeaderSize)
	copy(out[:SenderKeyChainIDSize], chainID[:])
	binary.BigEndian.PutUint32(out[SenderKeyChainIDSize:], iteration)
	return out
}

// MarshalSenderKeyHeader encodes chain_id[16] || be32(iteration) || ed25519_sig[64].
func MarshalSenderKeyHeader(chainID [SenderKeyChainIDSize]byte, iteration uint32, sig []byte) ([]byte, error) {
	if len(sig) != Ed25519SignatureSize {
		return nil, fmt.Errorf("%w: expected %d-byte sender-key signature, got %d", ErrInvalidSignature, Ed25519SignatureSize, len(sig))
	}
	out := make([]byte, SenderKeyHeaderSize)
	copy(out[:SenderKeyChainIDSize], chainID[:])
	binary.BigEndian.PutUint32(out[SenderKeyChainIDSize:SenderKeyCoreHeaderSize], iteration)
	copy(out[SenderKeyCoreHeaderSize:], sig)
	return out, nil
}

// UnmarshalSenderKeyHeader decodes chain_id[16] || be32(iteration) || ed25519_sig[64].
func UnmarshalSenderKeyHeader(raw []byte) (chainID [SenderKeyChainIDSize]byte, iteration uint32, sig []byte, err error) {
	if len(raw) != SenderKeyHeaderSize {
		return chainID, 0, nil, fmt.Errorf("%w: expected %d-byte sender-key header, got %d", ErrInvalidHeader, SenderKeyHeaderSize, len(raw))
	}
	copy(chainID[:], raw[:SenderKeyChainIDSize])
	iteration = binary.BigEndian.Uint32(raw[SenderKeyChainIDSize:SenderKeyCoreHeaderSize])
	sig = cloneBytes(raw[SenderKeyCoreHeaderSize:])
	return chainID, iteration, sig, nil
}

// SenderKeyAAD builds the canonical AES-256-GCM AAD for sender-key-v1 using
// the stable owner E2EE identity ID and 20-byte core header.
func SenderKeyAAD(senderIdentityID, groupID, messageID string, coreHeader []byte) []byte {
	aad := make([]byte, 0, len(domainSKAAD)+20+len(CipherSuiteSenderKey)+len(senderIdentityID)+len(groupID)+len(messageID)+len(coreHeader))
	aad = append(aad, domainSKAAD...)
	aad = appendLPString(aad, CipherSuiteSenderKey)
	aad = appendLPString(aad, senderIdentityID)
	aad = appendLPString(aad, groupID)
	aad = appendLPString(aad, messageID)
	aad = appendLP(aad, coreHeader)
	return aad
}

// SenderKeySignatureTranscript builds the canonical Ed25519 signing transcript
// for a group Sender Key message: "wicket-sk-sig-v1\x00" || lp(aad) || lp(nonce) || lp(ct).
func SenderKeySignatureTranscript(aad, nonce, ciphertext []byte) []byte {
	buf := make([]byte, 0, len(domainSKSig)+12+len(aad)+len(nonce)+len(ciphertext))
	buf = append(buf, domainSKSig...)
	buf = appendLP(buf, aad)
	buf = appendLP(buf, nonce)
	buf = appendLP(buf, ciphertext)
	return buf
}

// Encrypt encrypts, pads, and Ed25519-signs pt under the Sender Key chain and advances iteration.
func (s *SenderKeyState) Encrypt(senderIdentityID, groupID, messageID string, senderEd25519Priv ed25519.PrivateKey, pt InnerPlaintext) (EncryptedPayload, error) {
	nonce, err := randomBytes(NonceSize)
	if err != nil {
		return EncryptedPayload{}, err
	}
	return s.encryptWithNonce(senderIdentityID, groupID, messageID, senderEd25519Priv, pt, nonce)
}

func (s *SenderKeyState) encryptWithNonce(senderIdentityID, groupID, messageID string, senderEd25519Priv ed25519.PrivateKey, pt InnerPlaintext, nonce []byte) (EncryptedPayload, error) {
	if len(senderEd25519Priv) != ed25519.PrivateKeySize {
		return EncryptedPayload{}, fmt.Errorf("%w: invalid sender ed25519 private key", ErrInvalidKey)
	}
	if s.Iteration == math.MaxUint32 {
		return EncryptedPayload{}, ErrChainExhausted
	}
	padded, err := MarshalAndPadInner(pt)
	if err != nil {
		return EncryptedPayload{}, err
	}
	defer zeroBytes(padded)

	coreHeader := MarshalSenderKeyCoreHeader(s.ChainID, s.Iteration)
	nextCK, mk, err := SenderKeyKDF(s.ChainKey[:])
	if err != nil {
		return EncryptedPayload{}, err
	}
	defer zeroBytes(mk[:])

	aad := SenderKeyAAD(senderIdentityID, groupID, messageID, coreHeader)
	ct, err := aesGCMEncrypt(mk[:], nonce, aad, padded)
	if err != nil {
		return EncryptedPayload{}, err
	}
	sig := ed25519.Sign(senderEd25519Priv, SenderKeySignatureTranscript(aad, nonce, ct))
	header, err := MarshalSenderKeyHeader(s.ChainID, s.Iteration, sig)
	if err != nil {
		return EncryptedPayload{}, err
	}
	s.ChainKey = nextCK
	s.Iteration++
	return EncryptedPayload{
		CipherSuite: CipherSuiteSenderKey,
		Header:      header,
		Nonce:       cloneBytes(nonce),
		Ciphertext:  ct,
	}, nil
}

// Decrypt verifies the sender's Ed25519 device signature and decrypts payload using s,
// deleting the consumed message key immediately on success. On any error, s is not mutated.
func (s *SenderKeyState) Decrypt(senderIdentityID, groupID, messageID string, senderEd25519Pub []byte, payload EncryptedPayload) (InnerPlaintext, error) {
	if payload.CipherSuite != CipherSuiteSenderKey {
		return InnerPlaintext{}, fmt.Errorf("%w: %q", ErrInvalidCipherSuite, payload.CipherSuite)
	}
	if len(senderEd25519Pub) != Ed25519PublicKeySize || isAllZero(senderEd25519Pub) {
		return InnerPlaintext{}, fmt.Errorf("%w: invalid sender ed25519 public key", ErrInvalidKey)
	}
	chainID, iter, sig, err := UnmarshalSenderKeyHeader(payload.Header)
	if err != nil {
		return InnerPlaintext{}, err
	}
	if subtle.ConstantTimeCompare(chainID[:], s.ChainID[:]) != 1 {
		return InnerPlaintext{}, ErrSenderKeyMismatch
	}
	coreHeader := payload.Header[:SenderKeyCoreHeaderSize]
	aad := SenderKeyAAD(senderIdentityID, groupID, messageID, coreHeader)
	if !ed25519.Verify(ed25519.PublicKey(senderEd25519Pub), SenderKeySignatureTranscript(aad, payload.Nonce, payload.Ciphertext), sig) {
		return InnerPlaintext{}, ErrInvalidSignature
	}

	next := s.Clone()
	if mk, ok := next.Skipped[iter]; ok {
		pt, decErr := openAndUnpad(mk, payload.Nonce, aad, payload.Ciphertext)
		zeroBytes(mk[:])
		if decErr != nil {
			return InnerPlaintext{}, decErr
		}
		delete(next.Skipped, iter)
		next.SkippedOrder = slices.DeleteFunc(next.SkippedOrder, func(v uint32) bool {
			return v == iter
		})
		*s = *next
		return pt, nil
	}

	if iter < next.Iteration {
		return InnerPlaintext{}, ErrDuplicateOrStaleMessage
	}
	skipCount := uint64(iter) - uint64(next.Iteration)
	if skipCount > MaxSkip {
		return InnerPlaintext{}, ErrMaxSkipExceeded
	}
	for next.Iteration < iter {
		nextCK, mk, kdfErr := SenderKeyKDF(next.ChainKey[:])
		if kdfErr != nil {
			return InnerPlaintext{}, kdfErr
		}
		if len(next.Skipped) >= MaxSkip && len(next.SkippedOrder) > 0 {
			oldest := next.SkippedOrder[0]
			next.SkippedOrder = next.SkippedOrder[1:]
			if oldMK, exists := next.Skipped[oldest]; exists {
				zeroBytes(oldMK[:])
				delete(next.Skipped, oldest)
			}
		}
		next.Skipped[next.Iteration] = mk
		next.SkippedOrder = append(next.SkippedOrder, next.Iteration)
		next.ChainKey = nextCK
		next.Iteration++
	}
	nextCK, mk, err := SenderKeyKDF(next.ChainKey[:])
	if err != nil {
		return InnerPlaintext{}, err
	}
	pt, err := openAndUnpad(mk, payload.Nonce, aad, payload.Ciphertext)
	zeroBytes(mk[:])
	if err != nil {
		return InnerPlaintext{}, err
	}
	next.ChainKey = nextCK
	if next.Iteration == math.MaxUint32 {
		return InnerPlaintext{}, ErrChainExhausted
	}
	next.Iteration++
	*s = *next
	return pt, nil
}

type senderKeyJSON struct {
	ChainID         string               `json:"chain_id"`
	ChainKey        string               `json:"chain_key"`
	Iteration       uint32               `json:"iteration"`
	CreatedAtUnixMs int64                `json:"created_at_unix_ms"`
	Skipped         []senderKeySkippedJS `json:"skipped,omitempty"`
}

type senderKeySkippedJS struct {
	Iteration uint32 `json:"iteration"`
	Key       string `json:"key"`
}

// MarshalState serializes s to deterministic JSON bytes.
func (s *SenderKeyState) MarshalState() ([]byte, error) {
	dto := senderKeyJSON{
		ChainID:         hex.EncodeToString(s.ChainID[:]),
		ChainKey:        hex.EncodeToString(s.ChainKey[:]),
		Iteration:       s.Iteration,
		CreatedAtUnixMs: s.CreatedAtUnixMs,
	}
	if len(s.Skipped) > 0 {
		dto.Skipped = make([]senderKeySkippedJS, 0, len(s.Skipped))
		order := s.SkippedOrder
		if len(order) != len(s.Skipped) {
			order = make([]uint32, 0, len(s.Skipped))
			for k := range s.Skipped {
				order = append(order, k)
			}
		}
		for _, k := range order {
			v, ok := s.Skipped[k]
			if !ok {
				continue
			}
			dto.Skipped = append(dto.Skipped, senderKeySkippedJS{
				Iteration: k,
				Key:       hex.EncodeToString(v[:]),
			})
		}
	}
	return json.Marshal(dto)
}

// UnmarshalSenderKeyState deserializes a state produced by MarshalState.
func UnmarshalSenderKeyState(data []byte) (*SenderKeyState, error) {
	var dto senderKeyJSON
	if err := json.Unmarshal(data, &dto); err != nil {
		return nil, fmt.Errorf("%w: unmarshal sender key state: %w", ErrInvalidKey, err)
	}
	if len(dto.Skipped) > MaxSkip {
		return nil, ErrMaxSkipExceeded
	}
	s := &SenderKeyState{
		Iteration:       dto.Iteration,
		CreatedAtUnixMs: dto.CreatedAtUnixMs,
		Skipped:         make(map[uint32][32]byte, len(dto.Skipped)),
	}
	if err := decodeHexInto(dto.ChainID, s.ChainID[:]); err != nil {
		return nil, err
	}
	if err := decodeHexInto(dto.ChainKey, s.ChainKey[:]); err != nil {
		return nil, err
	}
	for _, entry := range dto.Skipped {
		var v [32]byte
		if err := decodeHexInto(entry.Key, v[:]); err != nil {
			return nil, err
		}
		s.Skipped[entry.Iteration] = v
		s.SkippedOrder = append(s.SkippedOrder, entry.Iteration)
	}
	return s, nil
}
