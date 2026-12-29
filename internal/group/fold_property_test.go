package group_test

import (
	"bytes"
	"cmp"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"testing"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/group"
)

func assertFoldedStatesEqual(t *testing.T, label string, want, got *group.FoldedState) {
	t.Helper()
	if got.GroupID != want.GroupID {
		t.Fatalf("%s: GroupID = %q, want %q", label, got.GroupID, want.GroupID)
	}
	if !bytes.Equal(got.EncryptedName, want.EncryptedName) {
		t.Fatalf("%s: EncryptedName = %x, want %x", label, got.EncryptedName, want.EncryptedName)
	}
	if got.OwnRole != want.OwnRole {
		t.Fatalf("%s: OwnRole = %q, want %q", label, got.OwnRole, want.OwnRole)
	}
	if got.LeftAtUnixMs != want.LeftAtUnixMs {
		t.Fatalf("%s: LeftAtUnixMs = %d, want %d", label, got.LeftAtUnixMs, want.LeftAtUnixMs)
	}
	if len(got.Roster) != len(want.Roster) {
		t.Fatalf("%s: len(Roster) = %d, want %d", label, len(got.Roster), len(want.Roster))
	}
	for k, wm := range want.Roster {
		gm, ok := got.Roster[k]
		if !ok {
			t.Fatalf("%s: missing roster member %q", label, k)
		}
		if *gm != *wm {
			t.Fatalf("%s: roster[%q] = %+v, want %+v", label, k, *gm, *wm)
		}
	}
	if len(got.IncludedEvents) != len(want.IncludedEvents) {
		t.Fatalf("%s: len(IncludedEvents) = %d, want %d", label, len(got.IncludedEvents), len(want.IncludedEvents))
	}
	for id := range want.IncludedEvents {
		if _, ok := got.IncludedEvents[id]; !ok {
			t.Fatalf("%s: missing IncludedEvents[%q]", label, id)
		}
	}
	if len(got.ConsumedInvites) != len(want.ConsumedInvites) {
		t.Fatalf("%s: len(ConsumedInvites) = %d, want %d", label, len(got.ConsumedInvites), len(want.ConsumedInvites))
	}
	for id := range want.ConsumedInvites {
		if _, ok := got.ConsumedInvites[id]; !ok {
			t.Fatalf("%s: missing ConsumedInvites[%q]", label, id)
		}
	}
	if len(got.AppliedEvents) != len(want.AppliedEvents) {
		t.Fatalf("%s: len(AppliedEvents) = %d, want %d", label, len(got.AppliedEvents), len(want.AppliedEvents))
	}
	for id, wApp := range want.AppliedEvents {
		if gApp, ok := got.AppliedEvents[id]; !ok || gApp != wApp {
			t.Fatalf("%s: AppliedEvents[%q] = (%v, %v), want (%v, true)", label, id, gApp, ok, wApp)
		}
	}
}

func assertFoldedInvariants(
	t *testing.T,
	label string,
	snap *wicketv1.GroupSnapshot,
	events []group.GroupEvent,
	ownKeyID string,
	st *group.FoldedState,
) {
	t.Helper()
	if len(st.Roster) > group.MaxGroupMembers {
		t.Fatalf("%s: roster size %d exceeds MaxGroupMembers %d", label, len(st.Roster), group.MaxGroupMembers)
	}
	ownerCount := 0
	for k, m := range st.Roster {
		if m.KeyID != k {
			t.Fatalf("%s: roster key %q mismatches member.KeyID %q", label, k, m.KeyID)
		}
		if m.Role != group.RoleOwner && m.Role != group.RoleAdmin && m.Role != group.RoleMember {
			t.Fatalf("%s: member %q has invalid role %q", label, k, m.Role)
		}
		if m.Role == group.RoleOwner {
			ownerCount++
		}
	}
	if len(st.Roster) > 0 && ownerCount == 0 {
		t.Fatalf("%s: non-empty roster (%d members) has no owner", label, len(st.Roster))
	}
	if self, ok := st.Roster[ownKeyID]; ok {
		if st.OwnRole != self.Role || st.LeftAtUnixMs != 0 {
			t.Fatalf("%s: active self has OwnRole=%q LeftAt=%d, want (%q, 0)", label, st.OwnRole, st.LeftAtUnixMs, self.Role)
		}
	} else if st.OwnRole != "" {
		t.Fatalf("%s: absent self has non-empty OwnRole %q", label, st.OwnRole)
	}

	snapIncluded := make(map[string]struct{}, len(snap.GetIncludedEventIds()))
	for _, id := range snap.GetIncludedEventIds() {
		snapIncluded[id] = struct{}{}
	}
	cutoff := snap.GetSnapshotAtUnixMs()
	for _, ev := range events {
		if _, inSnap := snapIncluded[ev.EventID]; inSnap {
			continue
		}
		if cutoff > 0 && ev.TimestampUnixMs < cutoff && st.AppliedEvents[ev.EventID] {
			t.Fatalf("%s: pre-snapshot event %q (ts=%d < cutoff=%d) was applied", label, ev.EventID, ev.TimestampUnixMs, cutoff)
		}
	}
}

func generateConflictingScenario(
	t *testing.T,
	rng *mrand.Rand,
	scenarioIdx int,
	initialMembers int,
	eventCount int,
	capBoundary bool,
) (*wicketv1.GroupSnapshot, []group.GroupEvent, []string, []string) {
	t.Helper()

	groupID := fmt.Sprintf("grp-prop-%02d", scenarioIdx)
	poolSize := max(initialMembers+12, 14)
	actors := make([]string, poolSize)
	for i := range poolSize {
		actors[i] = fmt.Sprintf("actor-%02d", i)
	}
	authorizedActors := actors[:min(3, initialMembers)]
	outsiderActors := actors[initialMembers:]

	pickAuthorizedBiased := func(pct int) string {
		if rng.IntN(100) < pct {
			return authorizedActors[rng.IntN(len(authorizedActors))]
		}
		return actors[rng.IntN(len(actors))]
	}

	roster := make([]*wicketv1.GroupMemberRef, 0, initialMembers)
	for i := range initialMembers {
		role := group.RoleMember
		switch {
		case i == 0:
			role = group.RoleOwner
		case i <= 2:
			role = group.RoleAdmin
		}
		roster = append(roster, &wicketv1.GroupMemberRef{
			KeyId:       actors[i],
			BaseUrl:     fmt.Sprintf("https://%s.example.com", actors[i]),
			DisplayName: fmt.Sprintf("User %02d", i),
			Role:        role,
		})
	}

	preIncludedID := fmt.Sprintf("ev-snap-inc-%02d", scenarioIdx)
	preConsumedInv := fmt.Sprintf("inv-snap-used-%02d", scenarioIdx)
	snap := &wicketv1.GroupSnapshot{
		GroupId:           groupID,
		EncryptedName:     testEncName(fmt.Sprintf("Init-%02d", scenarioIdx)),
		SnapshotAtUnixMs:  2000,
		SuiteId:           "mldsa65-ed25519-v1",
		SignerKeyId:       actors[0],
		Roster:            roster,
		IncludedEventIds:  []string{preIncludedID},
		ConsumedInviteIds: []string{preConsumedInv},
	}

	// Shared timestamps intentionally cause tie-breaks on EventID.
	timestamps := []int64{1500, 1999, 2000, 2050, 2050, 2100, 2100, 2150, 2200, 2250, 2300, 2400}
	invitePool := []string{preConsumedInv}
	events := make([]group.GroupEvent, 0, eventCount+6)
	var capCandidateJoinIDs []string

	// Include an event whose EventID is already in baseSnap.IncludedEventIds.
	events = append(events, group.GroupEvent{
		EventID:         preIncludedID,
		GroupID:         groupID,
		EventType:       group.EventGroupRenamed,
		ActorKeyID:      actors[0],
		EncryptedName:   testEncName("Must-Be-Skipped"),
		TimestampUnixMs: 2500,
	})
	// Include a pre-snapshot event below snapshot_at_unix_ms.
	events = append(events, group.GroupEvent{
		EventID:         fmt.Sprintf("ev-pre-snap-%02d", scenarioIdx),
		GroupID:         groupID,
		EventType:       group.EventGroupRenamed,
		ActorKeyID:      actors[0],
		EncryptedName:   testEncName("Pre-Snapshot"),
		TimestampUnixMs: 1800,
	})

	eventTypes := []string{
		group.EventMemberJoined,
		group.EventMemberRemoved,
		group.EventMemberLeft,
		group.EventMemberPromoted,
		group.EventAdminDemoted,
		group.EventAdminSteppedDown,
		group.EventGroupRenamed,
		group.EventInviteRevoked,
	}

	for i := range eventCount {
		evID := fmt.Sprintf("ev-%02d-%03d", scenarioIdx, i)
		ts := timestamps[rng.IntN(len(timestamps))]

		var evType string
		if capBoundary && rng.IntN(100) < 55 {
			evType = group.EventMemberJoined
		} else {
			evType = eventTypes[rng.IntN(len(eventTypes))]
		}

		var actor, target string
		switch evType {
		case group.EventMemberJoined:
			switch {
			case capBoundary && len(outsiderActors) > 0 && rng.IntN(100) < 85:
				actor = outsiderActors[rng.IntN(len(outsiderActors))]
			case len(outsiderActors) > 0 && rng.IntN(100) < 65:
				actor = outsiderActors[rng.IntN(len(outsiderActors))]
			default:
				actor = actors[rng.IntN(len(actors))]
			}
			target = actor
		case group.EventMemberLeft:
			switch {
			case capBoundary && initialMembers > 1:
				// Keep actors[0] (owner) present in capBoundary so authorized-inviter joins at cap are guaranteed.
				actor = actors[1+rng.IntN(poolSize-1)]
			case rng.IntN(100) < 70:
				actor = actors[rng.IntN(initialMembers)]
			default:
				actor = actors[rng.IntN(len(actors))]
			}
			target = actors[rng.IntN(len(actors))]
		default:
			// Bias administrative/role actions ~70% toward authorized roles and ~30% random/unauthorized.
			actor = pickAuthorizedBiased(70)
			if rng.IntN(100) < 70 {
				target = actors[rng.IntN(initialMembers)]
			} else {
				target = actors[rng.IntN(len(actors))]
			}
		}

		ev := group.GroupEvent{
			EventID:         evID,
			GroupID:         groupID,
			EventType:       evType,
			ActorKeyID:      actor,
			TargetKeyID:     target,
			TimestampUnixMs: ts,
		}

		switch evType {
		case group.EventMemberJoined:
			var invID string
			reuseChance := 30
			if capBoundary {
				reuseChance = 15
			}
			if len(invitePool) > 0 && rng.IntN(100) < reuseChance {
				// Reuse a previously seen/consumed/revoked invite ID.
				invID = invitePool[rng.IntN(len(invitePool))]
			} else {
				invID = fmt.Sprintf("inv-%02d-%03d", scenarioIdx, i)
				invitePool = append(invitePool, invID)
			}
			inviter := pickAuthorizedBiased(70)
			if capBoundary {
				inviter = pickAuthorizedBiased(85)
			}
			issuedAt := ts - int64(rng.IntN(300))
			ev.TargetBaseUrl = fmt.Sprintf("https://%s.example.com", actor)
			ev.TargetDisplayName = fmt.Sprintf("User %s", actor)
			ev.InviteID = invID
			ev.InviteProof = mustMarshalProof(t, &wicketv1.GroupInviteProof{
				InviteId:       invID,
				GroupId:        groupID,
				InviterKeyId:   inviter,
				InviteeBaseUrl: ev.TargetBaseUrl,
				InviteeKeyId:   actor,
				IssuedAtUnixMs: issuedAt,
			})
		case group.EventMemberLeft:
			if rng.IntN(2) == 0 {
				ev.SuccessorKeyID = target
			}
		case group.EventGroupRenamed:
			ev.EncryptedName = testEncName(fmt.Sprintf("Name-%d", rng.IntN(5)))
		case group.EventInviteRevoked:
			if len(invitePool) > 0 && rng.IntN(2) == 0 {
				ev.InviteID = invitePool[rng.IntN(len(invitePool))]
			} else {
				invID := fmt.Sprintf("inv-rev-%02d-%03d", scenarioIdx, i)
				invitePool = append(invitePool, invID)
				ev.InviteID = invID
			}
		}

		events = append(events, ev)
	}

	if capBoundary {
		// Normalize the prefix roster to 47..48 members before appending the 4 cap probes
		// so the probes always exercise both the 49->50 transition and rejection at 50.
		prefixState, preErr := group.Fold(snap, events, actors[0], 1900)
		if preErr != nil {
			t.Fatalf("capBoundary prefix Fold: %v", preErr)
		}
		adjIdx := 0
		if len(prefixState.Roster) > group.MaxGroupMembers-2 {
			removable := make([]string, 0, len(prefixState.Roster))
			for k, m := range prefixState.Roster {
				if m.Role != group.RoleOwner {
					removable = append(removable, k)
				}
			}
			slices.Sort(removable)
			needRemove := len(prefixState.Roster) - (group.MaxGroupMembers - 2)
			for i := 0; i < needRemove && i < len(removable); i++ {
				events = append(events, group.GroupEvent{
					EventID:         fmt.Sprintf("ev-cap-trim-%02d", adjIdx),
					GroupID:         groupID,
					EventType:       group.EventMemberRemoved,
					ActorKeyID:      actors[0],
					TargetKeyID:     removable[i],
					TimestampUnixMs: int64(2510 + adjIdx),
				})
				adjIdx++
			}
		} else if len(prefixState.Roster) < group.MaxGroupMembers-3 {
			needAdd := (group.MaxGroupMembers - 2) - len(prefixState.Roster)
			for i := range needAdd {
				joiner := fmt.Sprintf("cap-pad-%02d", i)
				invID := fmt.Sprintf("inv-cap-pad-%02d", i)
				ts := int64(2510 + adjIdx)
				events = append(events, group.GroupEvent{
					EventID:           fmt.Sprintf("ev-cap-pad-%02d", i),
					GroupID:           groupID,
					EventType:         group.EventMemberJoined,
					ActorKeyID:        joiner,
					TargetKeyID:       joiner,
					TargetBaseUrl:     fmt.Sprintf("https://%s.example.com", joiner),
					TargetDisplayName: fmt.Sprintf("Pad %02d", i),
					InviteID:          invID,
					InviteProof: mustMarshalProof(t, &wicketv1.GroupInviteProof{
						InviteId:       invID,
						GroupId:        groupID,
						InviterKeyId:   actors[0],
						InviteeBaseUrl: fmt.Sprintf("https://%s.example.com", joiner),
						InviteeKeyId:   joiner,
						IssuedAtUnixMs: ts,
					}),
					TimestampUnixMs: ts,
				})
				adjIdx++
			}
		}

		// Append fresh valid-inviter joins at the end so the group is guaranteed to reach
		// MaxGroupMembers (50) and reject at least one valid join at the cap.
		for j := range 4 {
			joiner := fmt.Sprintf("cap-overflow-%02d", j)
			invID := fmt.Sprintf("inv-cap-overflow-%02d", j)
			evID := fmt.Sprintf("ev-cap-overflow-%02d", j)
			ts := int64(2600 + j)
			events = append(events, group.GroupEvent{
				EventID:           evID,
				GroupID:           groupID,
				EventType:         group.EventMemberJoined,
				ActorKeyID:        joiner,
				TargetKeyID:       joiner,
				TargetBaseUrl:     fmt.Sprintf("https://%s.example.com", joiner),
				TargetDisplayName: fmt.Sprintf("Cap %02d", j),
				InviteID:          invID,
				InviteProof: mustMarshalProof(t, &wicketv1.GroupInviteProof{
					InviteId:       invID,
					GroupId:        groupID,
					InviterKeyId:   actors[0],
					InviteeBaseUrl: fmt.Sprintf("https://%s.example.com", joiner),
					InviteeKeyId:   joiner,
					IssuedAtUnixMs: ts,
				}),
				TimestampUnixMs: ts,
			})
			capCandidateJoinIDs = append(capCandidateJoinIDs, evID)
		}
	}

	perspectives := []string{actors[0], actors[min(1, len(actors)-1)], actors[len(actors)-1]}
	return snap, events, perspectives, capCandidateJoinIDs
}

func TestFold_OrderIndependentConvergenceProperty(t *testing.T) {
	t.Parallel()

	const (
		numPermutations = 60
		fallbackLeftAt  = int64(1900)
	)

	type scenarioSpec struct {
		name           string
		seed1, seed2   uint64
		initialMembers int
		eventCount     int
		capBoundary    bool
	}

	specs := make([]scenarioSpec, 0, 11)
	for i := range 10 {
		specs = append(specs, scenarioSpec{
			name:           fmt.Sprintf("conflicting_seed_%02d", i),
			seed1:          uint64(0xF01D0001 + i),
			seed2:          uint64(0xC0FFEE01 + i*7),
			initialMembers: 5 + (i % 4),
			eventCount:     45,
		})
	}
	// Dedicated scenario at the 50-member cap boundary with concurrent joins, removes, and leaves.
	specs = append(specs, scenarioSpec{
		name:           "member_cap_boundary",
		seed1:          0xCA950050,
		seed2:          0x50505050,
		initialMembers: group.MaxGroupMembers - 2,
		eventCount:     60,
		capBoundary:    true,
	})

	for idx, spec := range specs {
		t.Run(spec.name, func(t *testing.T) {
			t.Parallel()
			rng := mrand.New(mrand.NewPCG(spec.seed1, spec.seed2))
			snap, baseEvents, perspectives, capCandidateJoinIDs := generateConflictingScenario(
				t, rng, idx, spec.initialMembers, spec.eventCount, spec.capBoundary,
			)

			canonical := slices.Clone(baseEvents)
			slices.SortFunc(canonical, func(a, b group.GroupEvent) int {
				return cmp.Or(
					cmp.Compare(a.TimestampUnixMs, b.TimestampUnixMs),
					cmp.Compare(a.EventID, b.EventID),
				)
			})

			expectedByPeer := make(map[string]*group.FoldedState, len(perspectives))
			for _, ownKeyID := range perspectives {
				exp, err := group.Fold(snap, canonical, ownKeyID, fallbackLeftAt)
				if err != nil {
					t.Fatalf("canonical Fold(%s): %v", ownKeyID, err)
				}
				assertFoldedInvariants(t, "canonical/"+ownKeyID, snap, canonical, ownKeyID, exp)
				expectedByPeer[ownKeyID] = exp
			}

			// Non-vacuity assertions: verify events actually mutated state and some were rejected.
			primaryExp := expectedByPeer[perspectives[0]]
			appliedCount := 0
			rejectedCount := 0
			for _, applied := range primaryExp.AppliedEvents {
				if applied {
					appliedCount++
				} else {
					rejectedCount++
				}
			}
			if appliedCount == 0 {
				t.Fatalf("non-vacuity failed: 0 events were applied in scenario %s", spec.name)
			}
			if rejectedCount == 0 {
				t.Fatalf("non-vacuity failed: 0 events were rejected in scenario %s", spec.name)
			}
			if spec.capBoundary {
				// Fold the prefix before the 4 cap probes and assert the roster sits at
				// 47..49 so the probes genuinely exercise both the 49->50 transition and
				// rejection at the 50-member cap.
				probeSet := make(map[string]struct{}, len(capCandidateJoinIDs))
				for _, id := range capCandidateJoinIDs {
					probeSet[id] = struct{}{}
				}
				prefixEvents := make([]group.GroupEvent, 0, len(canonical)-len(capCandidateJoinIDs))
				for _, ev := range canonical {
					if _, isProbe := probeSet[ev.EventID]; !isProbe {
						prefixEvents = append(prefixEvents, ev)
					}
				}
				prefixExp, preErr := group.Fold(snap, prefixEvents, perspectives[0], fallbackLeftAt)
				if preErr != nil {
					t.Fatalf("member_cap_boundary prefix Fold: %v", preErr)
				}
				if got := len(prefixExp.Roster); got < group.MaxGroupMembers-3 || got > group.MaxGroupMembers-1 {
					t.Fatalf("member_cap_boundary: prefix len(Roster) = %d, want in [%d, %d]",
						got, group.MaxGroupMembers-3, group.MaxGroupMembers-1)
				}
				if len(primaryExp.Roster) != group.MaxGroupMembers {
					t.Fatalf("member_cap_boundary: len(Roster) = %d, want %d", len(primaryExp.Roster), group.MaxGroupMembers)
				}
				acceptedAtCap := 0
				rejectedAtCap := 0
				for _, evID := range capCandidateJoinIDs {
					if primaryExp.AppliedEvents[evID] {
						acceptedAtCap++
					} else {
						rejectedAtCap++
					}
				}
				if acceptedAtCap == 0 {
					t.Fatal("member_cap_boundary: expected at least one cap probe join to be accepted up to 50")
				}
				if rejectedAtCap == 0 {
					t.Fatal("member_cap_boundary: expected at least one valid-inviter join to be rejected at 50-member cap")
				}
			}

			for perm := range numPermutations {
				permuted := slices.Clone(baseEvents)
				// Inject 1..5 duplicate events to verify idempotency across duplicate EventIDs.
				dupCount := 1 + rng.IntN(5)
				for range dupCount {
					permuted = append(permuted, baseEvents[rng.IntN(len(baseEvents))])
				}
				rng.Shuffle(len(permuted), func(i, j int) {
					permuted[i], permuted[j] = permuted[j], permuted[i]
				})

				for _, ownKeyID := range perspectives {
					got, err := group.Fold(snap, permuted, ownKeyID, fallbackLeftAt)
					if err != nil {
						t.Fatalf("perm %d Fold(%s): %v", perm, ownKeyID, err)
					}
					label := fmt.Sprintf("perm=%d own=%s", perm, ownKeyID)
					assertFoldedInvariants(t, label, snap, permuted, ownKeyID, got)
					assertFoldedStatesEqual(t, label, expectedByPeer[ownKeyID], got)
				}
			}
		})
	}
}
