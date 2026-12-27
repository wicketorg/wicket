package peercrypto

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
)

const (
	// MaxSnapshotIncludedEventIDs caps GroupSnapshot.included_event_ids to bound
	// snapshot wire size and fold work.
	MaxSnapshotIncludedEventIDs = 200

	groupInviteProofDomainSeparator = "wicket-group-invite-proof-v1\x00"
	groupSnapshotDomainSeparator    = "wicket-group-snapshot-v1\x00"
	groupEventDomainSeparator       = "wicket-group-event-v1\x00"
)

var (
	// ErrInvalidGroupInviteProof is returned when a GroupInviteProof is malformed.
	ErrInvalidGroupInviteProof = errors.New("invalid group invite proof")

	// ErrInvalidGroupSnapshot is returned when a GroupSnapshot is malformed.
	ErrInvalidGroupSnapshot = errors.New("invalid group snapshot")

	// ErrInvalidGroupEvent is returned when a DeliverGroupEventRequest is malformed
	// or its content-addressed event_id does not match the signed event.
	ErrInvalidGroupEvent = errors.New("invalid group event")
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

// SnapshotHash returns base64url(SHA-256(canonical snapshot content excluding
// snapshot_hash and signature)).
func SnapshotHash(snap *wicketv1.GroupSnapshot) (string, error) {
	if err := validateGroupSnapshotFields(snap); err != nil {
		return "", err
	}
	canonical, err := canonicalGroupSnapshotBytes(snap)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// SignGroupSnapshot clones snap, sorts its roster, included_event_ids, and
// consumed_invite_ids deterministically, computes snapshot_hash and its
// domain-separated canonical signature using snap.SuiteId, and returns the
// signed copy.
//
// Invites ship one admin-signed snapshot (~10 KB for 50 members) carrying
// ~43-byte key_id fingerprints instead of raw ~2 KB ML-DSA-65 public keys or
// the full signed event log, where ~3.3 KB signatures would exceed
// peerclient.MaxBodyBytes (128 KB) at ~40 events.
func SignGroupSnapshot(reg *Registry, snap *wicketv1.GroupSnapshot, privKey []byte) (*wicketv1.GroupSnapshot, error) {
	if snap == nil {
		return nil, fmt.Errorf("%w: nil snapshot", ErrInvalidGroupSnapshot)
	}
	signed := proto.CloneOf(snap)
	sortGroupMemberRefs(signed.Roster)
	slices.Sort(signed.IncludedEventIds)
	signed.IncludedEventIds = slices.Compact(signed.IncludedEventIds)
	slices.Sort(signed.ConsumedInviteIds)
	signed.ConsumedInviteIds = slices.Compact(signed.ConsumedInviteIds)
	signed.SnapshotHash = ""
	signed.Signature = nil

	if err := validateGroupSnapshotFields(signed); err != nil {
		return nil, err
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(signed.GetSuiteId())
	if err != nil {
		return nil, err
	}

	canonical, err := canonicalGroupSnapshotBytes(signed)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	signed.SnapshotHash = base64.RawURLEncoding.EncodeToString(sum[:])

	sig, err := suite.Sign(privKey, canonical)
	if err != nil {
		return nil, err
	}
	signed.Signature = sig
	return signed, nil
}

// VerifyGroupSnapshot validates snap's fields, checks that signer_key_id
// matches KeyID(suite_id, signerPubKey), verifies snapshot_hash matches the
// canonical snapshot content, and verifies the domain-separated signature
// using snap.SuiteId.
func VerifyGroupSnapshot(reg *Registry, snap *wicketv1.GroupSnapshot, signerPubKey []byte) error {
	if err := validateGroupSnapshotFields(snap); err != nil {
		return err
	}
	if snap.GetSnapshotHash() == "" {
		return fmt.Errorf("%w: empty snapshot_hash", ErrInvalidGroupSnapshot)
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
	sum := sha256.Sum256(canonical)
	expectedHash := base64.RawURLEncoding.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(snap.GetSnapshotHash()), []byte(expectedHash)) != 1 {
		return fmt.Errorf("%w: snapshot_hash mismatch", ErrInvalidGroupSnapshot)
	}
	return suite.Verify(signerPubKey, canonical, snap.GetSignature())
}

// GroupEventID returns base64url(SHA-256(canonical signed event)) for ev.
// ev.EventSignature must be populated.
func GroupEventID(ev *wicketv1.DeliverGroupEventRequest) (string, error) {
	if err := validateGroupEventFields(ev); err != nil {
		return "", err
	}
	if len(ev.GetEventSignature()) == 0 {
		return "", fmt.Errorf("%w: empty event_signature", ErrInvalidGroupEvent)
	}
	canonical, err := canonicalGroupEventBytes(ev)
	if err != nil {
		return "", err
	}
	signedBytes, err := appendLengthPrefixedBytes(canonical, ev.GetEventSignature())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(signedBytes)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// SignGroupEvent clones ev, signs its canonical event fields with suiteID and
// privKey, sets event_signature, computes the content-addressed event_id, and
// returns the signed copy.
func SignGroupEvent(
	reg *Registry,
	suiteID string,
	privKey []byte,
	ev *wicketv1.DeliverGroupEventRequest,
) (*wicketv1.DeliverGroupEventRequest, error) {
	if err := validateGroupEventFields(ev); err != nil {
		return nil, err
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return nil, err
	}

	canonical, err := canonicalGroupEventBytes(ev)
	if err != nil {
		return nil, err
	}
	sig, err := suite.Sign(privKey, canonical)
	if err != nil {
		return nil, err
	}

	signed := proto.CloneOf(ev)
	signed.EventSignature = sig
	eventID, err := GroupEventID(signed)
	if err != nil {
		return nil, err
	}
	signed.EventId = eventID
	return signed, nil
}

// VerifyGroupEvent validates ev's required fields, checks that actor_key_id
// matches KeyID(suiteID, actorPubKey), recomputes and checks event_id, and
// verifies event_signature over canonical event bytes.
func VerifyGroupEvent(
	reg *Registry,
	suiteID string,
	ev *wicketv1.DeliverGroupEventRequest,
	actorPubKey []byte,
) error {
	if err := validateGroupEventFields(ev); err != nil {
		return err
	}
	if ev.GetEventId() == "" {
		return fmt.Errorf("%w: empty event_id", ErrInvalidGroupEvent)
	}
	if len(ev.GetEventSignature()) == 0 {
		return fmt.Errorf("%w: empty event_signature", ErrInvalidGroupEvent)
	}
	if len(actorPubKey) == 0 {
		return fmt.Errorf("%w: empty actor public key", ErrInvalidKey)
	}
	if subtle.ConstantTimeCompare([]byte(ev.GetActorKeyId()), []byte(KeyID(suiteID, actorPubKey))) != 1 {
		return fmt.Errorf("%w: event actor_key_id %q does not match public key", ErrKeyIDMismatch, ev.GetActorKeyId())
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return err
	}

	expectedID, err := GroupEventID(ev)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(ev.GetEventId()), []byte(expectedID)) != 1 {
		return fmt.Errorf("%w: event_id does not match canonical signed event", ErrInvalidGroupEvent)
	}

	canonical, err := canonicalGroupEventBytes(ev)
	if err != nil {
		return err
	}
	return suite.Verify(actorPubKey, canonical, ev.GetEventSignature())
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
	if proof.GetIssuedAtUnixMs() <= 0 {
		return fmt.Errorf("%w: non-positive issued_at_unix_ms", ErrInvalidGroupInviteProof)
	}
	if proof.GetExpiresAtUnixMs() <= 0 {
		return fmt.Errorf("%w: non-positive expires_at_unix_ms", ErrInvalidGroupInviteProof)
	}
	if proof.GetIssuedAtUnixMs() >= proof.GetExpiresAtUnixMs() {
		return fmt.Errorf("%w: issued_at_unix_ms must be before expires_at_unix_ms", ErrInvalidGroupInviteProof)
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
	if len(snap.GetIncludedEventIds()) > MaxSnapshotIncludedEventIDs {
		return fmt.Errorf("%w: included_event_ids exceeds %d limit", ErrInvalidGroupSnapshot, MaxSnapshotIncludedEventIDs)
	}
	if err := ValidateEncryptedName(snap.GetEncryptedName()); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidGroupSnapshot, err)
	}
	for _, m := range snap.GetRoster() {
		if m == nil {
			return fmt.Errorf("%w: nil roster member", ErrInvalidGroupSnapshot)
		}
		if m.GetKeyId() == "" || m.GetBaseUrl() == "" {
			return fmt.Errorf("%w: roster member missing key_id or base_url", ErrInvalidGroupSnapshot)
		}
		switch m.GetRole() {
		case "owner", "admin", "member":
		default:
			return fmt.Errorf("%w: invalid roster member role %q", ErrInvalidGroupSnapshot, m.GetRole())
		}
	}
	return nil
}

func validateGroupEventFields(ev *wicketv1.DeliverGroupEventRequest) error {
	if ev == nil {
		return fmt.Errorf("%w: nil event", ErrInvalidGroupEvent)
	}
	if ev.GetGroupId() == "" {
		return fmt.Errorf("%w: empty group_id", ErrInvalidGroupEvent)
	}
	if ev.GetEventType() == "" {
		return fmt.Errorf("%w: empty event_type", ErrInvalidGroupEvent)
	}
	if ev.GetActorKeyId() == "" {
		return fmt.Errorf("%w: empty actor_key_id", ErrInvalidGroupEvent)
	}
	if ev.GetTimestampUnixMs() <= 0 {
		return fmt.Errorf("%w: non-positive timestamp_unix_ms", ErrInvalidGroupEvent)
	}
	if ev.GetEventType() == "GROUP_RENAMED" {
		if err := ValidateEncryptedName(ev.GetEncryptedName()); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidGroupEvent, err)
		}
	} else if err := ValidateOptionalEncryptedName(ev.GetEncryptedName()); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidGroupEvent, err)
	}
	return nil
}

func canonicalGroupEventBytes(ev *wicketv1.DeliverGroupEventRequest) ([]byte, error) {
	buf := make([]byte, 0, len(groupEventDomainSeparator)+512)
	buf = append(buf, groupEventDomainSeparator...)

	var err error
	for _, field := range []string{
		ev.GetGroupId(),
		ev.GetEventType(),
		ev.GetActorKeyId(),
		ev.GetTargetKeyId(),
		ev.GetTargetBaseUrl(),
		ev.GetTargetDisplayName(),
		ev.GetSuccessorKeyId(),
		ev.GetInviteId(),
	} {
		if buf, err = appendLengthPrefixedString(buf, field); err != nil {
			return nil, err
		}
	}
	if buf, err = appendLengthPrefixedBytes(buf, ev.GetEncryptedName()); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(ev.GetTimestampUnixMs())) //nolint:gosec // canonical wire encoding of int64 timestamp

	proof := ev.GetInviteProof()
	if proof == nil {
		buf = append(buf, 0)
	} else {
		buf = append(buf, 1)
		var proofCanonical []byte
		proofCanonical, err = canonicalGroupInviteProofBytes(proof)
		if err != nil {
			return nil, err
		}
		if buf, err = appendLengthPrefixedBytes(buf, proofCanonical); err != nil {
			return nil, err
		}
		if buf, err = appendLengthPrefixedBytes(buf, proof.GetSignature()); err != nil {
			return nil, err
		}
	}
	return buf, nil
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
	buf = binary.BigEndian.AppendUint64(buf, uint64(proof.GetIssuedAtUnixMs()))  //nolint:gosec // canonical wire encoding of int64 timestamp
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
	if buf, err = appendLengthPrefixedBytes(buf, snap.GetEncryptedName()); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(snap.GetSnapshotAtUnixMs())) //nolint:gosec // canonical wire encoding of int64 timestamp
	if buf, err = appendLengthPrefixedString(buf, snap.GetSuiteId()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, snap.GetSignerKeyId()); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, snap.GetPrevSnapshotHash()); err != nil {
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
