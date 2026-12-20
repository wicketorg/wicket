// Package group implements the signed group membership engine, deterministic
// event fold, PeerService group RPCs, and ClientService group membership RPCs.
package group

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// MaxGroupMembers is the hard cap on total members (including self) in a group.
	MaxGroupMembers = 50

	// MaxGroupNameLen is the maximum allowed UTF-8 byte length of a group name.
	MaxGroupNameLen = 120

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
)

func unmarshalDiscardUnknown(data []byte, dst proto.Message) error {
	return (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, dst)
}

func isAdminOrOwner(role string) bool {
	return role == RoleOwner || role == RoleAdmin
}

// FoldedMember represents one active member in the deterministically folded group roster.
type FoldedMember struct {
	KeyID       string
	BaseURL     string
	DisplayName string
	Role        string
}

// FoldedState is the deterministic result of folding base_snapshot + group_events.
type FoldedState struct {
	GroupID         string
	Name            string
	Roster          map[string]*FoldedMember
	OwnRole         string
	LeftAtUnixMs    int64
	IncludedEvents  map[string]struct{}
	ConsumedInvites map[string]struct{}
	AppliedEvents   map[string]bool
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
	events []sqlcgen.GroupEvent,
	ownKeyID string,
	fallbackLeftAtMs int64,
) (*FoldedState, error) {
	if baseSnap == nil {
		return nil, errors.New("base snapshot is required")
	}

	state := &FoldedState{
		GroupID:         baseSnap.GetGroupId(),
		Name:            baseSnap.GetGroupName(),
		Roster:          make(map[string]*FoldedMember, len(baseSnap.GetRoster())),
		IncludedEvents:  make(map[string]struct{}, len(baseSnap.GetIncludedEventIds())+len(events)),
		ConsumedInvites: make(map[string]struct{}, len(baseSnap.GetConsumedInviteIds())),
		AppliedEvents:   make(map[string]bool, len(events)),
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
			DisplayName: m.GetDisplayName(),
			Role:        role,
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
	slices.SortFunc(ordered, func(a, b sqlcgen.GroupEvent) int {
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
			if applied && ev.ActorKeyID == ownKeyID {
				leftAt = 0
			}
		case EventMemberRemoved:
			applied = applyMemberRemoved(state, ev)
			if applied && ev.TargetKeyID == ownKeyID {
				leftAt = ev.TimestampUnixMs
			}
		case EventMemberLeft:
			applied = applyMemberLeft(state, ev)
			if applied && ev.ActorKeyID == ownKeyID {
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

	if self, ok := state.Roster[ownKeyID]; ok {
		state.OwnRole = self.Role
		state.LeftAtUnixMs = 0
	} else {
		state.OwnRole = ""
		if leftAt > 0 {
			state.LeftAtUnixMs = leftAt
		} else {
			state.LeftAtUnixMs = fallbackLeftAtMs
		}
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
		inviter, ok := state.Roster[proof.GetInviterKeyId()]
		if !ok || !isAdminOrOwner(inviter.Role) {
			return errors.New("inviter is not an owner or admin of this group")
		}
		return nil

	case EventMemberRemoved:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can remove members")
		}
		target, ok := state.Roster[evReq.GetTargetKeyId()]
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
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok {
			return errors.New("actor is not an active member of this group")
		}
		if len(state.Roster) > 1 {
			if actor.Role == RoleOwner && countOwners(state.Roster) == 1 {
				if err := validateSuccessor(state.Roster, evReq.GetActorKeyId(), evReq.GetSuccessorKeyId()); err != nil {
					return err
				}
			} else if actor.Role == RoleAdmin && countAdminsOrOwners(state.Roster) == 1 {
				if err := validateSuccessor(state.Roster, evReq.GetActorKeyId(), evReq.GetSuccessorKeyId()); err != nil {
					return err
				}
			}
		}
		return nil

	case EventMemberPromoted:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can promote members")
		}
		target, ok := state.Roster[evReq.GetTargetKeyId()]
		if !ok {
			return errors.New("target is not an active member of this group")
		}
		if target.Role != RoleMember {
			return errors.New("target is already an owner or admin")
		}
		return nil

	case EventAdminDemoted:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok || actor.Role != RoleOwner {
			return errors.New("only the group owner can demote admins")
		}
		target, ok := state.Roster[evReq.GetTargetKeyId()]
		if !ok {
			return errors.New("target is not an active member of this group")
		}
		if target.Role != RoleAdmin {
			return errors.New("target is not an admin")
		}
		return nil

	case EventAdminSteppedDown:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok || actor.Role != RoleAdmin {
			return errors.New("only group admins can step down")
		}
		if countAdminsOrOwners(state.Roster) < 2 {
			return errors.New("cannot step down as the last admin or owner")
		}
		return nil

	case EventGroupRenamed:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
		if !ok || !isAdminOrOwner(actor.Role) {
			return errors.New("only group owners or admins can rename the group")
		}
		return nil

	case EventInviteRevoked:
		actor, ok := state.Roster[evReq.GetActorKeyId()]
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

func validateSuccessor(roster map[string]*FoldedMember, actorKeyID, successorKeyID string) error {
	if successorKeyID == "" || successorKeyID == actorKeyID {
		return errors.New("departing owner or last admin must name a valid successor")
	}
	if _, ok := roster[successorKeyID]; !ok {
		return errors.New("successor is not an active member of this group")
	}
	return nil
}

func applyMemberJoined(state *FoldedState, ev sqlcgen.GroupEvent) bool {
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
	if proof.GetInviteeKeyId() != ev.ActorKeyID {
		return false
	}
	inviter, ok := state.Roster[proof.GetInviterKeyId()]
	if !ok || !isAdminOrOwner(inviter.Role) {
		return false
	}

	if _, already := state.Roster[ev.ActorKeyID]; already {
		state.ConsumedInvites[inviteID] = struct{}{}
		return false
	}
	if len(state.Roster) >= MaxGroupMembers {
		return false
	}

	state.Roster[ev.ActorKeyID] = &FoldedMember{
		KeyID:       ev.ActorKeyID,
		BaseURL:     cmp.Or(proof.GetInviteeBaseUrl(), ev.TargetBaseUrl),
		DisplayName: ev.TargetDisplayName,
		Role:        RoleMember,
	}
	state.ConsumedInvites[inviteID] = struct{}{}
	return true
}

func applyMemberRemoved(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	target, ok := state.Roster[ev.TargetKeyID]
	if !ok || target.Role == RoleOwner {
		return false
	}
	if target.Role == RoleAdmin && actor.Role != RoleOwner {
		return false
	}
	delete(state.Roster, ev.TargetKeyID)
	return true
}

func applyMemberLeft(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok {
		return false
	}
	if len(state.Roster) > 1 {
		if actor.Role == RoleOwner && countOwners(state.Roster) == 1 {
			if validateSuccessor(state.Roster, ev.ActorKeyID, ev.SuccessorKeyID) != nil {
				return false
			}
			state.Roster[ev.SuccessorKeyID].Role = RoleOwner
		} else if actor.Role == RoleAdmin && countAdminsOrOwners(state.Roster) == 1 {
			if validateSuccessor(state.Roster, ev.ActorKeyID, ev.SuccessorKeyID) != nil {
				return false
			}
			state.Roster[ev.SuccessorKeyID].Role = RoleAdmin
		}
	}
	delete(state.Roster, ev.ActorKeyID)
	return true
}

func applyMemberPromoted(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	target, ok := state.Roster[ev.TargetKeyID]
	if !ok || target.Role != RoleMember {
		return false
	}
	target.Role = RoleAdmin
	return true
}

func applyAdminDemoted(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || actor.Role != RoleOwner {
		return false
	}
	target, ok := state.Roster[ev.TargetKeyID]
	if !ok || target.Role != RoleAdmin {
		return false
	}
	target.Role = RoleMember
	return true
}

func applyAdminSteppedDown(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	if countAdminsOrOwners(state.Roster) < 2 {
		return false
	}
	actor.Role = RoleMember
	return true
}

func applyGroupRenamed(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || !isAdminOrOwner(actor.Role) {
		return false
	}
	name := strings.TrimSpace(ev.GroupName)
	if name == "" || len(name) > MaxGroupNameLen || state.Name == name {
		return false
	}
	state.Name = name
	return true
}

func applyInviteRevoked(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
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

func validateGroupName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("group name is required")
	}
	if len(name) > MaxGroupNameLen {
		return "", fmt.Errorf("group name must be at most %d bytes", MaxGroupNameLen)
	}
	return name, nil
}
