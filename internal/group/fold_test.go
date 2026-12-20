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
	// a timestamp earlier than snapshot_at_unix_ms (clock skew, no cutoff) and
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
			EventID:         "ev-rename-skewed-early",
			GroupID:         "grp-1",
			EventType:       group.EventGroupRenamed,
			ActorKeyID:      "alice-key",
			GroupName:       "Early Name",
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
