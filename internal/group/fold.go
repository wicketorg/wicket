// Package group implements the signed group membership engine, deterministic
// event fold, PeerService group RPCs, and ClientService group membership RPCs.
package group

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

const (
	// MaxGroupMembers is the hard cap on total members (including self) in a group.
	MaxGroupMembers = 50

	// MaxGroupNameLen is the maximum allowed length of a group name in runes.
	MaxGroupNameLen = nameutil.MaxLen

	// CompactionEventThreshold triggers snapshot compaction when post-snapshot
	// group_events reach this count.
	CompactionEventThreshold = peercrypto.MaxSnapshotIncludedEventIDs

	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleMember = "member"

	EventMemberJoined     = "MEMBER_JOINED"
	EventMemberRemoved    = "MEMBER_REMOVED"
	EventMemberLeft       = "MEMBER_LEFT"
	EventMemberPromoted   = "MEMBER_PROMOTED"
	EventAdminDemoted     = "ADMIN_DEMOTED"
	EventAdminSteppedDown = "ADMIN_STEPPED_DOWN"
	EventGroupRenamed     = "GROUP_RENAMED"
	EventInviteRevoked    = "INVITE_REVOKED"

	InviteStatusPending  = "pending"
	InviteStatusAccepted = "accepted"
	InviteStatusDeclined = "declined"
	InviteStatusExpired  = "expired"
	InviteStatusRevoked  = "revoked"
	InviteStatusFailed   = "failed"
)

// CanTransitionGroupInvite reports whether a group_invites row with direction
// may transition from fromStatus to toStatus.
func CanTransitionGroupInvite(direction, fromStatus, toStatus string) bool {
	if fromStatus != InviteStatusPending {
		return false
	}
	switch direction {
	case inviteDirectionOutgoing:
		switch toStatus {
		case InviteStatusAccepted, InviteStatusExpired, InviteStatusRevoked, InviteStatusFailed:
			return true
		}
	case inviteDirectionIncoming:
		switch toStatus {
		case InviteStatusAccepted, InviteStatusDeclined, InviteStatusExpired, InviteStatusRevoked:
			return true
		}
	}
	return false
}

func unmarshalDiscardUnknown(data []byte, dst proto.Message) error {
	return (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, dst)
}

func isAdminOrOwner(role string) bool {
	return role == RoleOwner || role == RoleAdmin
}

// IsValidActiveRole reports whether role is one of the active group roles
// (owner, admin, or member).
func IsValidActiveRole(role string) bool {
	return role == RoleOwner || role == RoleAdmin || role == RoleMember
}

// LocalMembershipState distinguishes active group membership from a left/removed group.
type LocalMembershipState uint8

const (
	LocalMemberActive LocalMembershipState = iota
	LocalMemberLeft
)

// LocalMembership represents the validated local membership invariants for a group:
//   - LocalMemberActive: Role is owner|admin|member and LeftAtUnixMs == 0.
//   - LocalMemberLeft:   Role == "" and LeftAtUnixMs > 0 (or fallback timestamp).
type LocalMembership struct {
	State        LocalMembershipState
	Role         string
	LeftAtUnixMs int64
}

// Membership returns the explicit local membership state derived from FoldedState.
func (s *FoldedState) Membership() LocalMembership {
	if s != nil && IsValidActiveRole(s.OwnRole) && s.LeftAtUnixMs == 0 {
		return LocalMembership{
			State: LocalMemberActive,
			Role:  s.OwnRole,
		}
	}
	var leftAt int64
	if s != nil {
		leftAt = s.LeftAtUnixMs
	}
	return LocalMembership{
		State:        LocalMemberLeft,
		Role:         "",
		LeftAtUnixMs: leftAt,
	}
}

// FoldedMember represents one active member in the deterministically folded group roster.
type FoldedMember struct {
	KeyID       string
	BaseURL     string
	DisplayName string
	Role        string
	JoinedAt    int64
}

// FoldedState is the deterministic result of folding base_snapshot + group_events.
type FoldedState struct {
	GroupID         string
	EncryptedName   []byte
	Roster          map[string]*FoldedMember
	KeyAliases      map[string]string
	OwnRole         string
	LeftAtUnixMs    int64
	IncludedEvents  map[string]struct{}
	ConsumedInvites map[string]struct{}
	AppliedEvents   map[string]bool
	latestRemovedAt map[string]int64
}

func canonicalKey(aliases map[string]string, keyID string) string {
	if aliases != nil {
		if mapped, ok := aliases[keyID]; ok && mapped != "" {
			return mapped
		}
	}
	return keyID
}

func rosterLookup(state *FoldedState, keyID string) (*FoldedMember, string, bool) {
	if m, ok := state.Roster[keyID]; ok {
		return m, keyID, true
	}
	canon := canonicalKey(state.KeyAliases, keyID)
	if canon != keyID {
		if m, ok := state.Roster[canon]; ok {
			return m, canon, true
		}
	}
	return nil, "", false
}

func sameRosterKey(state *FoldedState, a, b string) bool {
	return canonicalKey(state.KeyAliases, a) == canonicalKey(state.KeyAliases, b)
}

// GroupEvent is the decrypted representation of a group_events row passed to Fold.
type GroupEvent struct {
	ID                int64
	EventID           string
	GroupID           string
	EventType         string
	ActorKeyID        string
	TargetKeyID       string
	TargetBaseUrl     string
	TargetDisplayName string
	EncryptedName     []byte
	SuccessorKeyID    string
	InviteID          string
	InviteProof       []byte
	EventSignature    []byte
	TimestampUnixMs   int64
	ReceivedAt        int64
}

// Fold deterministically computes group state from baseSnap and events ordered
// by (timestamp_unix_ms, event_id), excluding any event already in
// baseSnap.IncludedEventIds or older than baseSnap.SnapshotAtUnixMs.
//
// Conflict rules: GROUP_RENAMED is last-writer-wins; MEMBER_LEFT removes the
// actor so later concurrent role edits are ignored; role hierarchy is
// owner > admin > member (only owner can remove or demote admins; nobody can
// remove or demote the owner; step-down is admin-only when another admin or
// owner remains); and invite_id values are single-use via ConsumedInvites so
// removed members or revoked invites cannot be replayed.
func Fold(
	baseSnap *wicketv1.GroupSnapshot,
	events []GroupEvent,
	ownKeyID string,
	fallbackLeftAtMs int64,
) (*FoldedState, error) {
	return FoldWithAliases(baseSnap, events, ownKeyID, fallbackLeftAtMs, nil)
}

// FoldWithAliases behaves like Fold while resolving rotated server/peer key IDs
// through keyAliases so events and proofs signed with rotated keys match the
// member's roster entry even if baseSnap recorded an earlier key ID.
func FoldWithAliases(
	baseSnap *wicketv1.GroupSnapshot,
	events []GroupEvent,
	ownKeyID string,
	fallbackLeftAtMs int64,
	keyAliases map[string]string,
) (*FoldedState, error) {
	if baseSnap == nil {
		return nil, errors.New("base snapshot is required")
	}

	state := &FoldedState{
		GroupID:         baseSnap.GetGroupId(),
		EncryptedName:   slices.Clone(baseSnap.GetEncryptedName()),
		Roster:          make(map[string]*FoldedMember, len(baseSnap.GetRoster())),
		KeyAliases:      keyAliases,
		IncludedEvents:  make(map[string]struct{}, len(baseSnap.GetIncludedEventIds())+len(events)),
		ConsumedInvites: make(map[string]struct{}, len(baseSnap.GetConsumedInviteIds())),
		AppliedEvents:   make(map[string]bool, len(events)),
		latestRemovedAt: make(map[string]int64),
	}

	for _, m := range baseSnap.GetRoster() {
		if m == nil || m.GetKeyId() == "" {
			continue
		}
		role := m.GetRole()
		if role != RoleOwner && role != RoleAdmin && role != RoleMember {
			continue
		}
		if len(state.Roster) >= MaxGroupMembers {
			break
		}
		state.Roster[m.GetKeyId()] = &FoldedMember{
			KeyID:       m.GetKeyId(),
			BaseURL:     m.GetBaseUrl(),
			DisplayName: nameutil.SanitizeTruncate(m.GetDisplayName()),
			Role:        role,
			JoinedAt:    0,
		}
	}

	for _, id := range baseSnap.GetIncludedEventIds() {
		if id != "" {
			state.IncludedEvents[id] = struct{}{}
		}
	}
	for _, id := range baseSnap.GetConsumedInviteIds() {
		if id != "" {
			state.ConsumedInvites[id] = struct{}{}
		}
	}

	ordered := slices.Clone(events)
	slices.SortFunc(ordered, func(a, b GroupEvent) int {
		return cmp.Or(
			cmp.Compare(a.TimestampUnixMs, b.TimestampUnixMs),
			cmp.Compare(a.EventID, b.EventID),
		)
	})

	snapshotCutoff := baseSnap.GetSnapshotAtUnixMs()
	var leftAt int64
	for _, ev := range ordered {
		if ev.EventID == "" {
			continue
		}
		if _, alreadyIncluded := state.IncludedEvents[ev.EventID]; alreadyIncluded {
			continue
		}
		if snapshotCutoff > 0 && ev.TimestampUnixMs < snapshotCutoff {
			state.AppliedEvents[ev.EventID] = false
			continue
		}
		state.IncludedEvents[ev.EventID] = struct{}{}

		var applied bool
		switch ev.EventType {
		case EventMemberJoined:
			applied = applyMemberJoined(state, ev)
			if applied && sameRosterKey(state, ev.ActorKeyID, ownKeyID) {
				leftAt = 0
			}
		case EventMemberRemoved:
			applied = applyMemberRemoved(state, ev)
			if applied && sameRosterKey(state, ev.TargetKeyID, ownKeyID) {
				leftAt = ev.TimestampUnixMs
			}
		case EventMemberLeft:
			applied = applyMemberLeft(state, ev)
			if applied && sameRosterKey(state, ev.ActorKeyID, ownKeyID) {
				leftAt = ev.TimestampUnixMs
			}
		case EventMemberPromoted:
			applied = applyMemberPromoted(state, ev)
		case EventAdminDemoted:
			applied = applyAdminDemoted(state, ev)
		case EventAdminSteppedDown:
			applied = applyAdminSteppedDown(state, ev)
		case EventGroupRenamed:
			applied = applyGroupRenamed(state, ev)
		case EventInviteRevoked:
			applied = applyInviteRevoked(state, ev)
		}
		state.AppliedEvents[ev.EventID] = applied
	}

	if self, _, ok := rosterLookup(state, ownKeyID); ok && IsValidActiveRole(self.Role) {
		state.OwnRole = self.Role
		state.LeftAtUnixMs = 0
	} else {
		state.OwnRole = ""
		state.LeftAtUnixMs = cmp.Or(leftAt, fallbackLeftAtMs, baseSnap.GetSnapshotAtUnixMs())
	}

	return state, nil
}

// authorizeEvent checks whether evReq is permitted against the current folded
// group state using the owner > admin > member hierarchy.
func authorizeEvent(state *FoldedState, evReq *wicketv1.DeliverGroupEventRequest) error {
	switch evReq.GetEventType() {
	case EventMemberJoined:
		proof := evReq.GetInviteProof()
		if proof == nil {
			return errors.New("MEMBER_JOINED requires invite_proof")
		}
		inviter, _, ok := rosterLookup(state, proof.GetInviterKeyId())
		if !ok || !isAdminOrOwner(inviter.Role) {
			return errors.New("inviter is not an owner or admin of this group")
		}
		if removedAt := state.latestRemovedAt[canonicalKey(state.KeyAliases, evReq.GetActorKeyId())]; removedAt > 0 && proof.GetIssuedAtUnixMs() <= removedAt {
			return errors.New("invite was issued before the member was removed")
		}
		return nil

	case EventMemberRemoved:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can remove members")
		}
		target, _, ok := rosterLookup(state, evReq.GetTargetKeyId())
		if !ok {
			return errors.New("target is not an active member of this group")
		}
		if target.Role == RoleOwner {
			return errors.New("group owner cannot be removed")
		}
		if target.Role == RoleAdmin && actor.Role != RoleOwner {
			return errors.New("only the group owner can remove an admin")
		}
		return nil

	case EventMemberLeft:
		if _, _, ok := rosterLookup(state, evReq.GetActorKeyId()); !ok {
			return errors.New("actor is not an active member of this group")
		}
		return nil

	case EventMemberPromoted:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can promote members")
		}
		target, _, ok := rosterLookup(state, evReq.GetTargetKeyId())
		if !ok {
			return errors.New("target is not an active member of this group")
		}
		if target.Role != RoleMember {
			return errors.New("target is already an owner or admin")
		}
		return nil

	case EventAdminDemoted:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || actor.Role != RoleOwner {
			return errors.New("only the group owner can demote admins")
		}
		target, _, ok := rosterLookup(state, evReq.GetTargetKeyId())
		if !ok {
			return errors.New("target is not an active member of this group")
		}
		if target.Role != RoleAdmin {
			return errors.New("target is not an admin")
		}
		return nil

	case EventAdminSteppedDown:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || actor.Role != RoleAdmin {
			return errors.New("only group admins can step down")
		}
		if countAdminsOrOwners(state.Roster) < 2 {
			return errors.New("cannot step down as the last admin or owner")
		}
		return nil

	case EventGroupRenamed:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can rename the group")
		}
		return nil

	case EventInviteRevoked:
		actor, _, ok := rosterLookup(state, evReq.GetActorKeyId())
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can revoke invites")
		}
		if evReq.GetInviteId() == "" {
			return errors.New("invite_id is required for INVITE_REVOKED")
		}
		return nil

	default:
		return fmt.Errorf("unsupported event_type %q", evReq.GetEventType())
	}
}

func applyMemberJoined(state *FoldedState, ev GroupEvent) bool {
	if len(ev.InviteProof) == 0 {
		return false
	}
	var proof wicketv1.GroupInviteProof
	if err := unmarshalDiscardUnknown(ev.InviteProof, &proof); err != nil {
		return false
	}
	if proof.GetGroupId() != state.GroupID {
		return false
	}
	inviteID := proof.GetInviteId()
	if inviteID == "" {
		return false
	}
	if _, used := state.ConsumedInvites[inviteID]; used {
		return false
	}
	actorCanon := canonicalKey(state.KeyAliases, ev.ActorKeyID)
	if removedAt := state.latestRemovedAt[actorCanon]; removedAt > 0 && proof.GetIssuedAtUnixMs() <= removedAt {
		return false
	}
	if !sameRosterKey(state, proof.GetInviteeKeyId(), ev.ActorKeyID) {
		return false
	}
	inviter, _, ok := rosterLookup(state, proof.GetInviterKeyId())
	if !ok || !isAdminOrOwner(inviter.Role) {
		return false
	}

	if _, _, already := rosterLookup(state, ev.ActorKeyID); already {
		state.ConsumedInvites[inviteID] = struct{}{}
		return false
	}
	if len(state.Roster) >= MaxGroupMembers {
		return false
	}

	state.Roster[actorCanon] = &FoldedMember{
		KeyID:       actorCanon,
		BaseURL:     cmp.Or(proof.GetInviteeBaseUrl(), ev.TargetBaseUrl),
		DisplayName: nameutil.SanitizeTruncate(ev.TargetDisplayName),
		Role:        RoleMember,
		JoinedAt:    ev.TimestampUnixMs,
	}
	state.ConsumedInvites[inviteID] = struct{}{}
	return true
}

func applyMemberRemoved(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	target, targetCanon, ok := rosterLookup(state, ev.TargetKeyID)
	if !ok || target.Role == RoleOwner {
		return false
	}
	if target.Role == RoleAdmin && actor.Role != RoleOwner {
		return false
	}
	delete(state.Roster, targetCanon)
	if ev.TimestampUnixMs > state.latestRemovedAt[targetCanon] {
		state.latestRemovedAt[targetCanon] = ev.TimestampUnixMs
	}
	return true
}

func applyMemberLeft(state *FoldedState, ev GroupEvent) bool {
	actor, actorCanon, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok {
		return false
	}
	actorRole := actor.Role
	delete(state.Roster, actorCanon)

	if len(state.Roster) == 0 {
		return true
	}

	needOwner := actorRole == RoleOwner && countOwners(state.Roster) == 0
	needAdmin := !needOwner && actorRole == RoleAdmin && countAdminsOrOwners(state.Roster) == 0
	if needOwner || needAdmin {
		promoRole := RoleAdmin
		if needOwner {
			promoRole = RoleOwner
		}
		succ, _, succOK := rosterLookup(state, ev.SuccessorKeyID)
		if !succOK {
			succ = selectFallbackSuccessor(state.Roster)
		}
		if succ != nil {
			succ.Role = promoRole
		}
	}
	return true
}

func selectFallbackSuccessor(roster map[string]*FoldedMember) *FoldedMember {
	var best *FoldedMember
	for _, m := range roster {
		if best == nil ||
			m.JoinedAt < best.JoinedAt ||
			(m.JoinedAt == best.JoinedAt && m.KeyID < best.KeyID) {
			best = m
		}
	}
	return best
}

func applyMemberPromoted(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	target, _, ok := rosterLookup(state, ev.TargetKeyID)
	if !ok || target.Role != RoleMember {
		return false
	}
	target.Role = RoleAdmin
	return true
}

func applyAdminDemoted(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || actor.Role != RoleOwner {
		return false
	}
	target, _, ok := rosterLookup(state, ev.TargetKeyID)
	if !ok || target.Role != RoleAdmin {
		return false
	}
	target.Role = RoleMember
	return true
}

func applyAdminSteppedDown(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	if countAdminsOrOwners(state.Roster) < 2 {
		return false
	}
	actor.Role = RoleMember
	return true
}

func applyGroupRenamed(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	if len(ev.EncryptedName) == 0 || bytes.Equal(state.EncryptedName, ev.EncryptedName) {
		return false
	}
	state.EncryptedName = slices.Clone(ev.EncryptedName)
	return true
}

func applyInviteRevoked(state *FoldedState, ev GroupEvent) bool {
	actor, _, ok := rosterLookup(state, ev.ActorKeyID)
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	if ev.InviteID == "" {
		return false
	}
	if _, already := state.ConsumedInvites[ev.InviteID]; already {
		return false
	}
	state.ConsumedInvites[ev.InviteID] = struct{}{}
	return true
}

func countOwners(roster map[string]*FoldedMember) int {
	n := 0
	for _, m := range roster {
		if m.Role == RoleOwner {
			n++
		}
	}
	return n
}

func countAdminsOrOwners(roster map[string]*FoldedMember) int {
	n := 0
	for _, m := range roster {
		if isAdminOrOwner(m.Role) {
			n++
		}
	}
	return n
}
