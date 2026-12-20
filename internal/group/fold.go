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
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	// MaxGroupMembers is the hard cap on total members (including self) in a group.
	MaxGroupMembers = 50

	// MaxGroupNameLen is the maximum allowed UTF-8 byte length of a group name.
	MaxGroupNameLen = 120

	RoleAdmin  = "admin"
	RoleMember = "member"

	EventMemberJoined     = "MEMBER_JOINED"
	EventMemberRemoved    = "MEMBER_REMOVED"
	EventMemberLeft       = "MEMBER_LEFT"
	EventMemberPromoted   = "MEMBER_PROMOTED"
	EventAdminSteppedDown = "ADMIN_STEPPED_DOWN"
	EventGroupRenamed     = "GROUP_RENAMED"

	InviteStatusPending  = "pending"
	InviteStatusAccepted = "accepted"
	InviteStatusDeclined = "declined"
	InviteStatusExpired  = "expired"
)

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
// baseSnap.IncludedEventIds.
//
// No timestamp cutoff is applied so clock skew and delayed events (up to the
// 7-day control_outbox window) do not cause split-brain. Conflict rules:
// GROUP_RENAMED is last-writer-wins; MEMBER_LEFT removes the actor so later
// concurrent role edits are ignored; admins cannot remove or demote other
// admins (step-down is self-only when another admin remains); and invite_id
// values are single-use via ConsumedInvites so removed members cannot replay
// unexpired invites.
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
		if role != RoleAdmin && role != RoleMember {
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

	var leftAt int64
	for _, ev := range ordered {
		if ev.EventID == "" {
			continue
		}
		if _, alreadyIncluded := state.IncludedEvents[ev.EventID]; alreadyIncluded {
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
		case EventAdminSteppedDown:
			applied = applyAdminSteppedDown(state, ev)
		case EventGroupRenamed:
			applied = applyGroupRenamed(state, ev)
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

func applyMemberJoined(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	if len(ev.InviteProof) == 0 {
		return false
	}
	var proof wicketv1.GroupInviteProof
	if err := proto.Unmarshal(ev.InviteProof, &proof); err != nil {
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
	if !ok || inviter.Role != RoleAdmin {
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
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	target, ok := state.Roster[ev.TargetKeyID]
	if !ok || target.Role == RoleAdmin {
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
	if actor.Role == RoleAdmin && countAdmins(state.Roster) == 1 && len(state.Roster) > 1 {
		if ev.SuccessorKeyID == "" || ev.SuccessorKeyID == ev.ActorKeyID {
			return false
		}
		successor, succOK := state.Roster[ev.SuccessorKeyID]
		if !succOK {
			return false
		}
		successor.Role = RoleAdmin
	}
	delete(state.Roster, ev.ActorKeyID)
	return true
}

func applyMemberPromoted(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	target, ok := state.Roster[ev.TargetKeyID]
	if !ok || target.Role == RoleAdmin {
		return false
	}
	target.Role = RoleAdmin
	return true
}

func applyAdminSteppedDown(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	if countAdmins(state.Roster) < 2 {
		return false
	}
	actor.Role = RoleMember
	return true
}

func applyGroupRenamed(state *FoldedState, ev sqlcgen.GroupEvent) bool {
	actor, ok := state.Roster[ev.ActorKeyID]
	if !ok || actor.Role != RoleAdmin {
		return false
	}
	name := strings.TrimSpace(ev.GroupName)
	if name == "" || len(name) > MaxGroupNameLen || state.Name == name {
		return false
	}
	state.Name = name
	return true
}

func countAdmins(roster map[string]*FoldedMember) int {
	n := 0
	for _, m := range roster {
		if m.Role == RoleAdmin {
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
