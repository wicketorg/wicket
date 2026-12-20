package group_test

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/group"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

func mustMarshalProof(t *testing.T, proof *wicketv1.GroupInviteProof) []byte {
	t.Helper()
	b, err := proto.Marshal(proof)
	if err != nil {
		t.Fatalf("marshal proof: %v", err)
	}
	return b
}

func baseSnap(groupID, name string, roster []*wicketv1.GroupMemberRef, included, consumed []string) *wicketv1.GroupSnapshot {
	return &wicketv1.GroupSnapshot{
		GroupId:           groupID,
		GroupName:         name,
		SnapshotAtUnixMs:  1000,
		SuiteId:           "mldsa65-ed25519-v1",
		SignerKeyId:       "alice-key",
		Roster:            roster,
		IncludedEventIds:  included,
		ConsumedInviteIds: consumed,
	}
}

func TestFoldOutOfOrderClockSkewAndIncludedEvents(t *testing.T) {
	t.Parallel()

	snap := baseSnap("grp-1", "Initial", []*wicketv1.GroupMemberRef{
		{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: "alice-key", Role: group.RoleAdmin},
	}, []string{"ev-already-in-snap"}, nil)

	bobProof := mustMarshalProof(t, &wicketv1.GroupInviteProof{
		InviteId:       "inv-bob",
		GroupId:        "grp-1",
		InviterKeyId:   "alice-key",
		InviteeBaseUrl: "https://bob.example.com",
		InviteeKeyId:   "bob-key",
	})

	// Deliberately provide events out of timestamp order, including an event with
	// a timestamp earlier than snapshot_at_unix_ms (must be skipped) and
	// a duplicate of ev-already-in-snap that must be skipped.
	evs := []sqlcgen.GroupEvent{
		{
			EventID:         "ev-rename-late",
			GroupID:         "grp-1",
			EventType:       group.EventGroupRenamed,
			ActorKeyID:      "alice-key",
			GroupName:       "Final Name",
			TimestampUnixMs: 2000,
		},
		{
			EventID:         "ev-already-in-snap",
			GroupID:         "grp-1",
			EventType:       group.EventGroupRenamed,
			ActorKeyID:      "alice-key",
			GroupName:       "Should Be Skipped",
			TimestampUnixMs: 9999,
		},
		{
			EventID:         "ev-rename-before-snap",
			GroupID:         "grp-1",
			EventType:       group.EventGroupRenamed,
			ActorKeyID:      "alice-key",
			GroupName:       "Pre-Snapshot Name",
			TimestampUnixMs: 500, // earlier than snapshot_at_unix_ms=1000
		},
		{
			EventID:           "ev-bob-join",
			GroupID:           "grp-1",
			EventType:         group.EventMemberJoined,
			ActorKeyID:        "bob-key",
			TargetKeyID:       "bob-key",
			TargetBaseUrl:     "https://bob.example.com",
			TargetDisplayName: "Bob",
			InviteID:          "inv-bob",
			InviteProof:       bobProof,
			TimestampUnixMs:   1200,
		},
	}

	got, err := group.Fold(snap, evs, "alice-key", 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	if got.AppliedEvents["ev-rename-before-snap"] {
		t.Fatal("event before snapshot_at_unix_ms must not be applied")
	}
	if got.Name != "Final Name" {
		t.Fatalf("Name = %q, want %q", got.Name, "Final Name")
	}
	if len(got.Roster) != 2 {
		t.Fatalf("len(Roster) = %d, want 2", len(got.Roster))
	}
	if got.Roster["bob-key"] == nil || got.Roster["bob-key"].Role != group.RoleMember {
		t.Fatalf("bob roster entry = %+v, want member", got.Roster["bob-key"])
	}
}

func TestFoldAdminNonRemovalStepDownAndSelfRemovalRejoin(t *testing.T) {
	t.Parallel()

	snap := baseSnap("grp-1", "Team", []*wicketv1.GroupMemberRef{
		{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: "alice-key", Role: group.RoleAdmin},
		{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: "bob-key", Role: group.RoleMember},
	}, nil, []string{"inv-old"})

	rejoinOldProof := mustMarshalProof(t, &wicketv1.GroupInviteProof{
		InviteId:       "inv-old", // already consumed in base_snapshot
		GroupId:        "grp-1",
		InviterKeyId:   "alice-key",
		InviteeBaseUrl: "https://bob.example.com",
		InviteeKeyId:   "bob-key",
	})
	rejoinFreshProof := mustMarshalProof(t, &wicketv1.GroupInviteProof{
		InviteId:       "inv-fresh",
		GroupId:        "grp-1",
		InviterKeyId:   "alice-key",
		InviteeBaseUrl: "https://bob.example.com",
		InviteeKeyId:   "bob-key",
	})

	evs := make([]sqlcgen.GroupEvent, 0, 7)
	evs = append(evs,
		// Last admin cannot step down.
		sqlcgen.GroupEvent{
			EventID:         "ev-1",
			GroupID:         "grp-1",
			EventType:       group.EventAdminSteppedDown,
			ActorKeyID:      "alice-key",
			TimestampUnixMs: 1100,
		},
		// Promote Bob -> now 2 admins.
		sqlcgen.GroupEvent{
			EventID:         "ev-2",
			GroupID:         "grp-1",
			EventType:       group.EventMemberPromoted,
			ActorKeyID:      "alice-key",
			TargetKeyID:     "bob-key",
			TimestampUnixMs: 1200,
		},
		// Alice tries to remove admin Bob -> must be ignored!
		sqlcgen.GroupEvent{
			EventID:         "ev-3",
			GroupID:         "grp-1",
			EventType:       group.EventMemberRemoved,
			ActorKeyID:      "alice-key",
			TargetKeyID:     "bob-key",
			TimestampUnixMs: 1300,
		},
		// Bob steps down (allowed because Alice is still admin).
		sqlcgen.GroupEvent{
			EventID:         "ev-4",
			GroupID:         "grp-1",
			EventType:       group.EventAdminSteppedDown,
			ActorKeyID:      "bob-key",
			TimestampUnixMs: 1400,
		},
		// Alice removes non-admin Bob -> Bob is removed and his left_at is set.
		sqlcgen.GroupEvent{
			EventID:         "ev-5",
			GroupID:         "grp-1",
			EventType:       group.EventMemberRemoved,
			ActorKeyID:      "alice-key",
			TargetKeyID:     "bob-key",
			TimestampUnixMs: 1500,
		},
		// Bob tries to replay consumed invite_id "inv-old" -> must be rejected!
		sqlcgen.GroupEvent{
			EventID:         "ev-6",
			GroupID:         "grp-1",
			EventType:       group.EventMemberJoined,
			ActorKeyID:      "bob-key",
			TargetKeyID:     "bob-key",
			TargetBaseUrl:   "https://bob.example.com",
			InviteID:        "inv-old",
			InviteProof:     rejoinOldProof,
			TimestampUnixMs: 1600,
		},
	)

	// Fold from Bob's perspective before fresh rejoin: Bob is removed, LeftAtUnixMs == 1500.
	bobAfterRemove, err := group.Fold(snap, evs, "bob-key", 0)
	if err != nil {
		t.Fatalf("Fold bob removed: %v", err)
	}
	if bobAfterRemove.OwnRole != "" || bobAfterRemove.LeftAtUnixMs != 1500 {
		t.Fatalf("bob removed state = (role=%q, leftAt=%d), want (\"\", 1500)", bobAfterRemove.OwnRole, bobAfterRemove.LeftAtUnixMs)
	}
	if bobAfterRemove.Roster["alice-key"].Role != group.RoleAdmin {
		t.Fatalf("alice role = %q, want admin", bobAfterRemove.Roster["alice-key"].Role)
	}

	// Now add Bob rejoining with fresh invite_id -> Bob is back as member, LeftAtUnixMs == 0.
	evs = append(evs, sqlcgen.GroupEvent{
		EventID:         "ev-7",
		GroupID:         "grp-1",
		EventType:       group.EventMemberJoined,
		ActorKeyID:      "bob-key",
		TargetKeyID:     "bob-key",
		TargetBaseUrl:   "https://bob.example.com",
		InviteID:        "inv-fresh",
		InviteProof:     rejoinFreshProof,
		TimestampUnixMs: 1700,
	})
	bobRejoined, err := group.Fold(snap, evs, "bob-key", 0)
	if err != nil {
		t.Fatalf("Fold bob rejoined: %v", err)
	}
	if bobRejoined.OwnRole != group.RoleMember || bobRejoined.LeftAtUnixMs != 0 {
		t.Fatalf("bob rejoined state = (role=%q, leftAt=%d), want (member, 0)", bobRejoined.OwnRole, bobRejoined.LeftAtUnixMs)
	}
}

func TestFoldLastAdminLeaveSuccessorHandoffAndLeaveWinsOverRoleEdit(t *testing.T) {
	t.Parallel()

	snap := baseSnap("grp-1", "Team", []*wicketv1.GroupMemberRef{
		{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: "alice-key", Role: group.RoleAdmin},
		{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: "bob-key", Role: group.RoleMember},
		{BaseUrl: "https://charlie.example.com", DisplayName: "Charlie", KeyId: "charlie-key", Role: group.RoleMember},
	}, nil, nil)

	evs := []sqlcgen.GroupEvent{
		// Last admin leaving WITHOUT a successor must be ignored.
		{
			EventID:         "ev-1",
			GroupID:         "grp-1",
			EventType:       group.EventMemberLeft,
			ActorKeyID:      "alice-key",
			TimestampUnixMs: 1100,
		},
		// Charlie leaves concurrently with a role promotion targeting Charlie.
		{
			EventID:         "ev-2",
			GroupID:         "grp-1",
			EventType:       group.EventMemberLeft,
			ActorKeyID:      "charlie-key",
			TimestampUnixMs: 1200,
		},
		{
			EventID:         "ev-3",
			GroupID:         "grp-1",
			EventType:       group.EventMemberPromoted,
			ActorKeyID:      "alice-key",
			TargetKeyID:     "charlie-key",
			TimestampUnixMs: 1250,
		},
		// Alice (last admin) leaves nominating Bob as successor.
		{
			EventID:         "ev-4",
			GroupID:         "grp-1",
			EventType:       group.EventMemberLeft,
			ActorKeyID:      "alice-key",
			SuccessorKeyID:  "bob-key",
			TimestampUnixMs: 1300,
		},
	}

	got, err := group.Fold(snap, evs, "bob-key", 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	if len(got.Roster) != 1 {
		t.Fatalf("len(Roster) = %d, want 1 (only Bob)", len(got.Roster))
	}
	if got.OwnRole != group.RoleAdmin {
		t.Fatalf("Bob OwnRole = %q, want admin", got.OwnRole)
	}
	if _, exists := got.Roster["charlie-key"]; exists {
		t.Fatal("Charlie should remain departed despite concurrent MEMBER_PROMOTED")
	}
}

func TestFold50MemberCap(t *testing.T) {
	t.Parallel()

	roster := make([]*wicketv1.GroupMemberRef, 0, group.MaxGroupMembers)
	for i := range group.MaxGroupMembers {
		role := group.RoleMember
		keyID := fmt.Sprintf("key-%02d", i)
		if i == 0 {
			role = group.RoleAdmin
			keyID = "alice-key"
		}
		roster = append(roster, &wicketv1.GroupMemberRef{
			BaseUrl:     fmt.Sprintf("https://m%02d.example.com", i),
			DisplayName: fmt.Sprintf("M%02d", i),
			KeyId:       keyID,
			Role:        role,
		})
	}
	snap := baseSnap("grp-cap", "Full", roster, nil, nil)

	proof51 := mustMarshalProof(t, &wicketv1.GroupInviteProof{
		InviteId:       "inv-51",
		GroupId:        "grp-cap",
		InviterKeyId:   "alice-key",
		InviteeBaseUrl: "https://m51.example.com",
		InviteeKeyId:   "key-51",
	})
	got, err := group.Fold(snap, []sqlcgen.GroupEvent{
		{
			EventID:         "ev-51",
			GroupID:         "grp-cap",
			EventType:       group.EventMemberJoined,
			ActorKeyID:      "key-51",
			TargetKeyID:     "key-51",
			TargetBaseUrl:   "https://m51.example.com",
			InviteID:        "inv-51",
			InviteProof:     proof51,
			TimestampUnixMs: 2000,
		},
	}, "alice-key", 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	if len(got.Roster) != group.MaxGroupMembers {
		t.Fatalf("len(Roster) = %d, want %d", len(got.Roster), group.MaxGroupMembers)
	}
	if _, added := got.Roster["key-51"]; added {
		t.Fatal("51st member should not have been added")
	}
}

func TestFoldOwnerAdminMemberHierarchyDemoteAndInviteRevoked(t *testing.T) {
	t.Parallel()

	snap := baseSnap("grp-hier", "Hierarchy", []*wicketv1.GroupMemberRef{
		{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: "owner-key", Role: group.RoleOwner},
		{BaseUrl: "https://admin1.example.com", DisplayName: "Admin1", KeyId: "admin1-key", Role: group.RoleAdmin},
		{BaseUrl: "https://admin2.example.com", DisplayName: "Admin2", KeyId: "admin2-key", Role: group.RoleAdmin},
		{BaseUrl: "https://member.example.com", DisplayName: "Member", KeyId: "member-key", Role: group.RoleMember},
	}, nil, nil)

	revokedProof := mustMarshalProof(t, &wicketv1.GroupInviteProof{
		InviteId:       "inv-revoked",
		GroupId:        "grp-hier",
		InviterKeyId:   "owner-key",
		InviteeBaseUrl: "https://new.example.com",
		InviteeKeyId:   "new-key",
	})

	evs := []sqlcgen.GroupEvent{
		// Admin cannot remove owner.
		{EventID: "ev-1", GroupID: "grp-hier", EventType: group.EventMemberRemoved, ActorKeyID: "admin1-key", TargetKeyID: "owner-key", TimestampUnixMs: 1001},
		// Admin cannot remove another admin.
		{EventID: "ev-2", GroupID: "grp-hier", EventType: group.EventMemberRemoved, ActorKeyID: "admin1-key", TargetKeyID: "admin2-key", TimestampUnixMs: 1002},
		// Admin cannot demote owner or another admin.
		{EventID: "ev-3", GroupID: "grp-hier", EventType: group.EventAdminDemoted, ActorKeyID: "admin1-key", TargetKeyID: "owner-key", TimestampUnixMs: 1003},
		{EventID: "ev-4", GroupID: "grp-hier", EventType: group.EventAdminDemoted, ActorKeyID: "admin1-key", TargetKeyID: "admin2-key", TimestampUnixMs: 1004},
		// Owner cannot step down via ADMIN_STEPPED_DOWN.
		{EventID: "ev-5", GroupID: "grp-hier", EventType: group.EventAdminSteppedDown, ActorKeyID: "owner-key", TimestampUnixMs: 1005},
		// Owner demotes admin2 -> member.
		{EventID: "ev-6", GroupID: "grp-hier", EventType: group.EventAdminDemoted, ActorKeyID: "owner-key", TargetKeyID: "admin2-key", TimestampUnixMs: 1006},
		// Owner removes admin1 directly (owner > admin).
		{EventID: "ev-7", GroupID: "grp-hier", EventType: group.EventMemberRemoved, ActorKeyID: "owner-key", TargetKeyID: "admin1-key", TimestampUnixMs: 1007},
		// Owner revokes invite; subsequent MEMBER_JOINED using that invite is rejected.
		{EventID: "ev-8", GroupID: "grp-hier", EventType: group.EventInviteRevoked, ActorKeyID: "owner-key", InviteID: "inv-revoked", TimestampUnixMs: 1008},
		{EventID: "ev-9", GroupID: "grp-hier", EventType: group.EventMemberJoined, ActorKeyID: "new-key", TargetKeyID: "new-key", TargetBaseUrl: "https://new.example.com", InviteID: "inv-revoked", InviteProof: revokedProof, TimestampUnixMs: 1009},
		// Owner leaves nominating member-key as successor -> member-key becomes owner.
		{EventID: "ev-10", GroupID: "grp-hier", EventType: group.EventMemberLeft, ActorKeyID: "owner-key", SuccessorKeyID: "member-key", TimestampUnixMs: 1010},
	}

	got, err := group.Fold(snap, evs, "member-key", 0)
	if err != nil {
		t.Fatalf("Fold: %v", err)
	}
	for _, rejected := range []string{"ev-1", "ev-2", "ev-3", "ev-4", "ev-5", "ev-9"} {
		if got.AppliedEvents[rejected] {
			t.Fatalf("expected %s to be rejected, but it was applied", rejected)
		}
	}
	for _, accepted := range []string{"ev-6", "ev-7", "ev-8", "ev-10"} {
		if !got.AppliedEvents[accepted] {
			t.Fatalf("expected %s to be applied, but it was rejected", accepted)
		}
	}
	if got.OwnRole != group.RoleOwner {
		t.Fatalf("member-key OwnRole = %q, want owner", got.OwnRole)
	}
	if got.Roster["admin2-key"] == nil || got.Roster["admin2-key"].Role != group.RoleMember {
		t.Fatalf("admin2 = %+v, want member", got.Roster["admin2-key"])
	}
	if _, exists := got.Roster["admin1-key"]; exists {
		t.Fatal("admin1 should have been removed by owner")
	}
	if _, exists := got.Roster["new-key"]; exists {
		t.Fatal("new-key should not have joined with revoked invite")
	}
}
