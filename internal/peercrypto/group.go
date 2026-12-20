package peercrypto

import (
	"cmp"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
)

const (
	groupInviteProofDomainSeparator = "wicket-group-invite-proof-v1\x00"
	groupSnapshotDomainSeparator    = "wicket-group-snapshot-v1\x00"
)

var (
	// ErrInvalidGroupInviteProof is returned when a GroupInviteProof is malformed.
	ErrInvalidGroupInviteProof = errors.New("invalid group invite proof")

	// ErrInvalidGroupSnapshot is returned when a GroupSnapshot is malformed.
	ErrInvalidGroupSnapshot = errors.New("invalid group snapshot")
)

// SignGroupInviteProof clones proof, computes its domain-separated canonical
// signature using the suite named by proof.SuiteId, and returns the signed copy.
func SignGroupInviteProof(reg *Registry, proof *wicketv1.GroupInviteProof, privKey []byte) (*wicketv1.GroupInviteProof, error) {
	if err := validateGroupInviteProofFields(proof); err != nil {
		return nil, err
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(proof.GetSuiteId())
	if err != nil {
		return nil, err
	}

	canonical, err := canonicalGroupInviteProofBytes(proof)
	if err != nil {
		return nil, err
	}
	sig, err := suite.Sign(privKey, canonical)
	if err != nil {
		return nil, err
	}

	signed := proto.CloneOf(proof)
	signed.Signature = sig
	return signed, nil
}

// VerifyGroupInviteProof validates proof's fields, checks that inviter_key_id
// matches KeyID(suite_id, inviterPubKey), and verifies the domain-separated
// signature using proof.SuiteId.
func VerifyGroupInviteProof(reg *Registry, proof *wicketv1.GroupInviteProof, inviterPubKey []byte) error {
	if err := validateGroupInviteProofFields(proof); err != nil {
		return err
	}
	if len(proof.GetSignature()) == 0 {
		return fmt.Errorf("%w: empty signature", ErrInvalidGroupInviteProof)
	}
	if len(inviterPubKey) == 0 {
		return fmt.Errorf("%w: empty inviter public key", ErrInvalidKey)
	}
	if subtle.ConstantTimeCompare([]byte(proof.GetInviterKeyId()), []byte(KeyID(proof.GetSuiteId(), inviterPubKey))) != 1 {
		return fmt.Errorf("%w: proof inviter_key_id %q does not match public key", ErrKeyIDMismatch, proof.GetInviterKeyId())
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(proof.GetSuiteId())
	if err != nil {
		return err
	}

	canonical, err := canonicalGroupInviteProofBytes(proof)
	if err != nil {
		return err
	}
	return suite.Verify(inviterPubKey, canonical, proof.GetSignature())
}

// SignGroupSnapshot clones snap, sorts its roster, included_event_ids, and
// consumed_invite_ids deterministically, computes its domain-separated
// canonical signature using snap.SuiteId, and returns the signed copy.
//
// Invites ship one admin-signed snapshot (~10 KB for 50 members) carrying
// ~43-byte key_id fingerprints instead of raw ~2 KB ML-DSA-65 public keys or
// the full signed event log, where ~3.3 KB signatures would exceed
// peerclient.MaxBodyBytes (128 KB) at ~40 events.
func SignGroupSnapshot(reg *Registry, snap *wicketv1.GroupSnapshot, privKey []byte) (*wicketv1.GroupSnapshot, error) {
	if err := validateGroupSnapshotFields(snap); err != nil {
		return nil, err
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(snap.GetSuiteId())
	if err != nil {
		return nil, err
	}

	signed := proto.CloneOf(snap)
	sortGroupMemberRefs(signed.Roster)
	slices.Sort(signed.IncludedEventIds)
	signed.IncludedEventIds = slices.Compact(signed.IncludedEventIds)
	slices.Sort(signed.ConsumedInviteIds)
	signed.ConsumedInviteIds = slices.Compact(signed.ConsumedInviteIds)

	canonical, err := canonicalGroupSnapshotBytes(signed)
	if err != nil {
		return nil, err
	}
	sig, err := suite.Sign(privKey, canonical)
	if err != nil {
		return nil, err
	}
	signed.Signature = sig
	return signed, nil
}

// VerifyGroupSnapshot validates snap's fields, checks that signer_key_id
// matches KeyID(suite_id, signerPubKey), and verifies the domain-separated
// signature over deterministic canonical bytes using snap.SuiteId.
func VerifyGroupSnapshot(reg *Registry, snap *wicketv1.GroupSnapshot, signerPubKey []byte) error {
	if err := validateGroupSnapshotFields(snap); err != nil {
		return err
	}
	if len(snap.GetSignature()) == 0 {
		return fmt.Errorf("%w: empty signature", ErrInvalidGroupSnapshot)
	}
	if len(signerPubKey) == 0 {
		return fmt.Errorf("%w: empty signer public key", ErrInvalidKey)
	}
	if subtle.ConstantTimeCompare([]byte(snap.GetSignerKeyId()), []byte(KeyID(snap.GetSuiteId(), signerPubKey))) != 1 {
		return fmt.Errorf("%w: snapshot signer_key_id %q does not match public key", ErrKeyIDMismatch, snap.GetSignerKeyId())
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(snap.GetSuiteId())
	if err != nil {
		return err
	}

	canonical, err := canonicalGroupSnapshotBytes(snap)
	if err != nil {
		return err
	}
	return suite.Verify(signerPubKey, canonical, snap.GetSignature())
}

func validateGroupInviteProofFields(proof *wicketv1.GroupInviteProof) error {
	if proof == nil {
		return fmt.Errorf("%w: nil proof", ErrInvalidGroupInviteProof)
	}
	if proof.GetInviteId() == "" {
		return fmt.Errorf("%w: empty invite_id", ErrInvalidGroupInviteProof)
	}
	if proof.GetGroupId() == "" {
		return fmt.Errorf("%w: empty group_id", ErrInvalidGroupInviteProof)
	}
	if proof.GetSuiteId() == "" {
		return fmt.Errorf("%w: empty suite_id", ErrInvalidGroupInviteProof)
	}
	if proof.GetInviterKeyId() == "" {
		return fmt.Errorf("%w: empty inviter_key_id", ErrInvalidGroupInviteProof)
	}
	if proof.GetInviteeBaseUrl() == "" {
		return fmt.Errorf("%w: empty invitee_base_url", ErrInvalidGroupInviteProof)
	}
	if proof.GetInviteeKeyId() == "" {
		return fmt.Errorf("%w: empty invitee_key_id", ErrInvalidGroupInviteProof)
	}
	if proof.GetExpiresAtUnixMs() <= 0 {
		return fmt.Errorf("%w: non-positive expires_at_unix_ms", ErrInvalidGroupInviteProof)
	}
	return nil
}

func validateGroupSnapshotFields(snap *wicketv1.GroupSnapshot) error {
	if snap == nil {
		return fmt.Errorf("%w: nil snapshot", ErrInvalidGroupSnapshot)
	}
	if snap.GetGroupId() == "" {
		return fmt.Errorf("%w: empty group_id", ErrInvalidGroupSnapshot)
	}
	if snap.GetSnapshotAtUnixMs() <= 0 {
		return fmt.Errorf("%w: non-positive snapshot_at_unix_ms", ErrInvalidGroupSnapshot)
	}
	if snap.GetSuiteId() == "" {
		return fmt.Errorf("%w: empty suite_id", ErrInvalidGroupSnapshot)
	}
	if snap.GetSignerKeyId() == "" {
		return fmt.Errorf("%w: empty signer_key_id", ErrInvalidGroupSnapshot)
	}
	if len(snap.GetRoster()) == 0 {
		return fmt.Errorf("%w: empty roster", ErrInvalidGroupSnapshot)
	}
	for _, m := range snap.GetRoster() {
		if m == nil {
			return fmt.Errorf("%w: nil roster member", ErrInvalidGroupSnapshot)
		}
		if m.GetKeyId() == "" || m.GetBaseUrl() == "" {
			return fmt.Errorf("%w: roster member missing key_id or base_url", ErrInvalidGroupSnapshot)
		}
		if m.GetRole() != "admin" && m.GetRole() != "member" {
			return fmt.Errorf("%w: invalid roster member role %q", ErrInvalidGroupSnapshot, m.GetRole())
		}
	}
	return nil
}

func canonicalGroupInviteProofBytes(proof *wicketv1.GroupInviteProof) ([]byte, error) {
	buf := make([]byte, 0, len(groupInviteProofDomainSeparator)+256)
	buf = append(buf, groupInviteProofDomainSeparator...)

	var err error
	for _, field := range []string{
		proof.GetInviteId(),
		proof.GetGroupId(),
		proof.GetSuiteId(),
		proof.GetInviterKeyId(),
		proof.GetInviteeBaseUrl(),
		proof.GetInviteeKeyId(),
	} {
		if buf, err = appendLengthPrefixedString(buf, field); err != nil {
			return nil, err
		}
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(proof.GetExpiresAtUnixMs())) //nolint:gosec // canonical wire encoding of int64 timestamp
	return buf, nil
}

func canonicalGroupSnapshotBytes(snap *wicketv1.GroupSnapshot) ([]byte, error) {
	roster := slices.Clone(snap.GetRoster())
	sortGroupMemberRefs(roster)

	includedEvents := slices.Clone(snap.GetIncludedEventIds())
	slices.Sort(includedEvents)

	consumedInvites := slices.Clone(snap.GetConsumedInviteIds())
	slices.Sort(consumedInvites)

	buf := make([]byte, 0, len(groupSnapshotDomainSeparator)+512)
	buf = append(buf, groupSnapshotDomainSeparator...)

	var err error
	if buf, err = appendLengthPrefixedString(buf, snap.GetGroupId()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, snap.GetGroupName()); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(snap.GetSnapshotAtUnixMs())) //nolint:gosec // canonical wire encoding of int64 timestamp
	if buf, err = appendLengthPrefixedString(buf, snap.GetSuiteId()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, snap.GetSignerKeyId()); err != nil {
		return nil, err
	}

	if buf, err = appendCountPrefix(buf, len(roster)); err != nil {
		return nil, err
	}
	for _, m := range roster {
		for _, field := range []string{
			m.GetBaseUrl(),
			m.GetDisplayName(),
			m.GetKeyId(),
			m.GetRole(),
		} {
			if buf, err = appendLengthPrefixedString(buf, field); err != nil {
				return nil, err
			}
		}
	}

	if buf, err = appendCountPrefix(buf, len(includedEvents)); err != nil {
		return nil, err
	}
	for _, id := range includedEvents {
		if buf, err = appendLengthPrefixedString(buf, id); err != nil {
			return nil, err
		}
	}

	if buf, err = appendCountPrefix(buf, len(consumedInvites)); err != nil {
		return nil, err
	}
	for _, id := range consumedInvites {
		if buf, err = appendLengthPrefixedString(buf, id); err != nil {
			return nil, err
		}
	}

	return buf, nil
}

func appendCountPrefix(dst []byte, n int) ([]byte, error) {
	if n < 0 || n > math.MaxUint32 {
		return nil, fmt.Errorf("%w: slice count exceeds uint32", ErrInvalidGroupSnapshot)
	}
	return binary.BigEndian.AppendUint32(dst, uint32(n)), nil
}

func sortGroupMemberRefs(roster []*wicketv1.GroupMemberRef) {
	slices.SortFunc(roster, func(a, b *wicketv1.GroupMemberRef) int {
		return cmp.Or(
			cmp.Compare(a.GetKeyId(), b.GetKeyId()),
			cmp.Compare(a.GetBaseUrl(), b.GetBaseUrl()),
			cmp.Compare(a.GetRole(), b.GetRole()),
			cmp.Compare(a.GetDisplayName(), b.GetDisplayName()),
		)
	})
}
