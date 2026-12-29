package e2eeserver_test

import (
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const pendingSKCapPerSenderGroup = 64

type senderGroupKey struct {
	senderIdx int
	groupID   string
}

type pendingSKModel struct {
	unacked   map[senderGroupKey]map[string]struct{}
	seenOwner map[string]senderGroupKey
	seenList  []string
}

func newPendingSKModel() *pendingSKModel {
	return &pendingSKModel{
		unacked:   make(map[senderGroupKey]map[string]struct{}),
		seenOwner: make(map[string]senderGroupKey),
	}
}

func (m *pendingSKModel) unackedSet(k senderGroupKey) map[string]struct{} {
	s, ok := m.unacked[k]
	if !ok {
		s = make(map[string]struct{})
		m.unacked[k] = s
	}
	return s
}

func (m *pendingSKModel) totalUnacked() int {
	total := 0
	for _, s := range m.unacked {
		total += len(s)
	}
	return total
}

func collectAllPendingSK(t *testing.T, bob *testNode) ([]*wicketv1.PendingSenderKeyDistribution, int) {
	t.Helper()
	var (
		all        []*wicketv1.PendingSenderKeyDistribution
		afterTS    int64
		afterID    string
		prev       *wicketv1.PendingSenderKeyDistribution
		seenInWalk = make(map[string]struct{})
	)
	for page := range 32 {
		resp, err := bob.app.E2EE.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{
			AfterCreatedAtUnixMs: afterTS,
			AfterDistributionId:  afterID,
		})
		if err != nil {
			t.Fatalf("ListPendingSenderKeyDistributions page %d: %v", page, err)
		}
		batch := resp.GetDistributions()
		for _, d := range batch {
			id := d.GetDistributionId()
			if _, dup := seenInWalk[id]; dup {
				t.Fatalf("cursor pagination returned duplicate distribution_id %q on page %d", id, page)
			}
			seenInWalk[id] = struct{}{}
			if prev != nil {
				if d.GetCreatedAtUnixMs() < prev.GetCreatedAtUnixMs() ||
					(d.GetCreatedAtUnixMs() == prev.GetCreatedAtUnixMs() && id <= prev.GetDistributionId()) {
					t.Fatalf("pagination order violation on page %d: (%d,%q) after (%d,%q)",
						page, d.GetCreatedAtUnixMs(), id, prev.GetCreatedAtUnixMs(), prev.GetDistributionId())
				}
			}
			prev = d
		}
		all = append(all, batch...)
		if !resp.GetHasMore() {
			return all, page + 1
		}
		if len(batch) != pendingSKCapPerSenderGroup {
			t.Fatalf("ListPendingSenderKeyDistributions page %d reported has_more=true with %d rows, want %d",
				page, len(batch), pendingSKCapPerSenderGroup)
		}
		last := batch[len(batch)-1]
		afterTS = last.GetCreatedAtUnixMs()
		afterID = last.GetDistributionId()
	}
	t.Fatal("ListPendingSenderKeyDistributions did not terminate within 32 pages")
	return nil, 0
}

func checkPendingSKInvariants(
	t *testing.T,
	label string,
	m *pendingSKModel,
	bob *testNode,
	senderPeerIDs []int64,
	senderPublicIDs []string,
	groups []string,
) {
	t.Helper()

	// 1. Every (sender, group) has <= 64 unacked rows in both model and SQLite.
	seenUnackedGlobal := make(map[string]senderGroupKey, m.totalUnacked())
	for sIdx, peerID := range senderPeerIDs {
		for _, gID := range groups {
			key := senderGroupKey{senderIdx: sIdx, groupID: gID}
			modelSet := m.unacked[key]
			if len(modelSet) > pendingSKCapPerSenderGroup {
				t.Fatalf("%s: model unacked(%d,%s) = %d > %d", label, sIdx, gID, len(modelSet), pendingSKCapPerSenderGroup)
			}
			for id := range modelSet {
				if prev, dup := seenUnackedGlobal[id]; dup {
					t.Fatalf("%s: global uniqueness violated: %q in both %+v and %+v", label, id, prev, key)
				}
				seenUnackedGlobal[id] = key
				if owner, ok := m.seenOwner[id]; !ok || owner != key {
					t.Fatalf("%s: seenOwner[%q] = (%+v, %v), want (%+v, true)", label, id, owner, ok, key)
				}
			}
			dbCount, err := bob.app.Store.Reader().CountUnackedPendingSenderKeyDistributionsBySenderGroup(
				t.Context(),
				sqlcgen.CountUnackedPendingSenderKeyDistributionsBySenderGroupParams{
					SenderPeerID: peerID,
					GroupID:      gID,
				},
			)
			if err != nil {
				t.Fatalf("%s: CountUnackedPendingSenderKeyDistributionsBySenderGroup: %v", label, err)
			}
			if int(dbCount) != len(modelSet) {
				t.Fatalf("%s: db unacked(%d,%s) = %d, want %d", label, sIdx, gID, dbCount, len(modelSet))
			}
			if dbCount > pendingSKCapPerSenderGroup {
				t.Fatalf("%s: db unacked(%d,%s) = %d exceeds cap %d", label, sIdx, gID, dbCount, pendingSKCapPerSenderGroup)
			}
		}
	}

	// 2. Full cursor-paginated ListPendingSenderKeyDistributions matches model's unacked set exactly.
	got, pages := collectAllPendingSK(t, bob)
	if len(got) != len(seenUnackedGlobal) {
		t.Fatalf("%s: paginated count = %d, want %d", label, len(got), len(seenUnackedGlobal))
	}
	wantPages := 1
	if len(seenUnackedGlobal) > pendingSKCapPerSenderGroup {
		wantPages = (len(seenUnackedGlobal) + pendingSKCapPerSenderGroup - 1) / pendingSKCapPerSenderGroup
	}
	if pages != wantPages {
		t.Fatalf("%s: paginated pages = %d, want %d (total rows=%d)", label, pages, wantPages, len(seenUnackedGlobal))
	}
	for _, row := range got {
		owner, ok := seenUnackedGlobal[row.GetDistributionId()]
		if !ok {
			t.Fatalf("%s: unexpected unacked distribution %q in paginated list", label, row.GetDistributionId())
		}
		if row.GetGroupId() != owner.groupID {
			t.Fatalf("%s: distribution %q group = %q, want %q", label, row.GetDistributionId(), row.GetGroupId(), owner.groupID)
		}
		if wantSender := senderPublicIDs[owner.senderIdx]; row.GetSenderPeerId() != wantSender {
			t.Fatalf("%s: distribution %q sender_peer_id = %q, want %q", label, row.GetDistributionId(), row.GetSenderPeerId(), wantSender)
		}
	}
}

func TestPendingSenderKeyDistributions_StatefulModelProperty(t *testing.T) {
	t.Parallel()

	seeds := [][2]uint64{
		{0x5EED0001, 0xA11CE001},
		{0x5EED0002, 0xCA401002},
	}

	for seedIdx, seed := range seeds {
		t.Run(fmt.Sprintf("seed_%02d", seedIdx), func(t *testing.T) {
			t.Parallel()
			rng := mrand.New(mrand.NewPCG(seed[0], seed[1]))

			now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
			nowFn := func() time.Time { return now }
			rt := &handlerTransport{handlers: make(map[string]http.Handler)}

			bob := newTestNode(t, rt, "https://bob.example", nowFn)
			alice := newTestNode(t, rt, "https://alice.example", nowFn)
			carol := newTestNode(t, rt, "https://carol.example", nowFn)

			aliceIDOnBob, _ := linkPeers(t, alice, bob, now.UnixMilli())
			carolIDOnBob, _ := linkPeers(t, carol, bob, now.UnixMilli())

			aliceRow, err := bob.app.Store.Reader().GetPeerByPublicID(t.Context(), aliceIDOnBob)
			if err != nil {
				t.Fatal(err)
			}
			carolRow, err := bob.app.Store.Reader().GetPeerByPublicID(t.Context(), carolIDOnBob)
			if err != nil {
				t.Fatal(err)
			}

			groups := []string{
				fmt.Sprintf("grp-a-%02d", seedIdx),
				fmt.Sprintf("grp-b-%02d", seedIdx),
			}
			for _, gID := range groups {
				if err = bob.app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
					c, cErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
						PublicID:  gID,
						OwnRole:   "member",
						CreatedAt: now.UnixMilli(),
						UpdatedAt: now.UnixMilli(),
					})
					if cErr != nil {
						return cErr
					}
					for _, pid := range []int64{aliceRow.ID, carolRow.ID} {
						if mErr := q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
							ConversationID: c.ID,
							PeerID:         pid,
							Role:           "member",
							CreatedAt:      now.UnixMilli(),
						}); mErr != nil {
							return mErr
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}

			senders := []struct {
				node   *testNode
				peerID int64
				key    store.ServerKey
				coder  *peercrypto.EnvelopeCoder
			}{
				{
					node:   alice,
					peerID: aliceRow.ID,
					key:    activeKey(t, alice.app.Store),
					coder:  peercrypto.NewEnvelopeCoder(peercrypto.WithClock(nowFn), peercrypto.WithSenderBaseURL(alice.baseURL)),
				},
				{
					node:   carol,
					peerID: carolRow.ID,
					key:    activeKey(t, carol.app.Store),
					coder:  peercrypto.NewEnvelopeCoder(peercrypto.WithClock(nowFn), peercrypto.WithSenderBaseURL(carol.baseURL)),
				},
			}
			senderPeerIDs := []int64{aliceRow.ID, carolRow.ID}
			senderPublicIDs := []string{aliceIDOnBob, carolIDOnBob}

			deliver := func(senderIdx int, groupID, distID string, advanceClock bool) error {
				t.Helper()
				if advanceClock {
					now = now.Add(10 * time.Second)
				}
				s := senders[senderIdx]
				env, signErr := s.coder.SignMessage(
					wicketv1connect.PeerServiceDeliverSenderKeyDistributionProcedure,
					peercrypto.DirectionRequest,
					s.key.SuiteID,
					s.key.KeyID,
					s.key.PrivateKey,
					bob.baseURL,
					nil,
					&wicketv1.DeliverSenderKeyDistributionRequest{
						GroupId:        groupID,
						DistributionId: distID,
						Payload:        makeEncryptedPayload(peercrypto.CipherSuiteSKDist, 1),
						SentAtUnixMs:   now.UnixMilli(),
					},
				)
				if signErr != nil {
					t.Fatalf("sign DeliverSenderKeyDistribution: %v", signErr)
				}
				_, dErr := bob.app.E2EE.DeliverSenderKeyDistribution(t.Context(), env)
				return dErr
			}

			m := newPendingSKModel()
			nextSeq := 0
			freshDistID := func() string {
				nextSeq++
				return fmt.Sprintf("dist-%02d-%04d", seedIdx, nextSeq)
			}

			applyDeliver := func(label string, senderIdx int, groupID, distID string, advanceClock bool) {
				t.Helper()
				key := senderGroupKey{senderIdx: senderIdx, groupID: groupID}
				dErr := deliver(senderIdx, groupID, distID, advanceClock)

				if owner, seen := m.seenOwner[distID]; seen {
					if owner != key {
						if connect.CodeOf(dErr) != connect.CodePermissionDenied {
							t.Fatalf("%s: cross-owner reuse of %q err = %v, want PermissionDenied", label, distID, dErr)
						}
						return
					}
					// Same (sender, group): idempotent whether still unacked or already acked.
					if dErr != nil {
						t.Fatalf("%s: idempotent replay of %q err = %v, want nil", label, distID, dErr)
					}
					return
				}

				if len(m.unackedSet(key)) >= pendingSKCapPerSenderGroup {
					if connect.CodeOf(dErr) != connect.CodeResourceExhausted {
						t.Fatalf("%s: enqueue at cap (%d) err = %v, want ResourceExhausted", label, pendingSKCapPerSenderGroup, dErr)
					}
					return
				}

				if dErr != nil {
					t.Fatalf("%s: fresh deliver %q err = %v, want nil", label, distID, dErr)
				}
				m.unackedSet(key)[distID] = struct{}{}
				m.seenOwner[distID] = key
				m.seenList = append(m.seenList, distID)
			}

			applyAck := func(label, distID string) {
				t.Helper()
				_, ackErr := bob.app.E2EE.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
					DistributionId: distID,
				})
				owner, seen := m.seenOwner[distID]
				if !seen {
					if connect.CodeOf(ackErr) != connect.CodeNotFound {
						t.Fatalf("%s: ack unknown %q err = %v, want NotFound", label, distID, ackErr)
					}
					return
				}
				if ackErr != nil {
					t.Fatalf("%s: ack %q err = %v, want nil", label, distID, ackErr)
				}
				delete(m.unackedSet(owner), distID)
			}

			// Phase 1: Explicitly fill (sender 0, group 0) to 64, reject 65th with ResourceExhausted,
			// ack one, and enqueue a fresh ID. Insert the 64th and 65th rows at the exact same
			// timestamp with out-of-order IDs (tie-b before tie-a) so pagination spans 2 pages and
			// exercises the equal-timestamp distribution_id tie-break across the page boundary.
			var firstCapID string
			for i := range pendingSKCapPerSenderGroup - 1 {
				id := freshDistID()
				if i == 0 {
					firstCapID = id
				}
				// Occasionally hold clock steady to exercise same-timestamp cursor tie-breaking.
				applyDeliver(fmt.Sprintf("fill_%02d", i), 0, groups[0], id, i%4 != 0)
			}
			tieIDB := fmt.Sprintf("dist-%02d-tie-b", seedIdx)
			tieIDA := fmt.Sprintf("dist-%02d-tie-a", seedIdx)
			applyDeliver("fill_63_tie_b", 0, groups[0], tieIDB, true)
			// 65th fresh ID must fail with ResourceExhausted (hold clock steady for boundary tie).
			overflowID := freshDistID()
			applyDeliver("overflow_65th", 0, groups[0], overflowID, false)
			// Enqueue tie-a at the same timestamp as tie-b in a different (sender, group) so row 64
			// (last of page 1) is tie-a and row 65 (first of page 2) is tie-b.
			applyDeliver("other_queue_tie_a", 1, groups[1], tieIDA, false)
			checkPendingSKInvariants(t, "at_cap_and_multipage", m, bob, senderPeerIDs, senderPublicIDs, groups)
			atCapRows, atCapPages := collectAllPendingSK(t, bob)
			if atCapPages != 2 {
				t.Fatalf("at_cap_and_multipage: pages = %d, want 2", atCapPages)
			}
			if atCapRows[63].GetDistributionId() != tieIDA || atCapRows[64].GetDistributionId() != tieIDB {
				t.Fatalf("at_cap_and_multipage: boundary IDs = (%q, %q), want (%q, %q)",
					atCapRows[63].GetDistributionId(), atCapRows[64].GetDistributionId(), tieIDA, tieIDB)
			}
			if atCapRows[63].GetCreatedAtUnixMs() != atCapRows[64].GetCreatedAtUnixMs() {
				t.Fatalf("at_cap_and_multipage: boundary timestamps differ (%d vs %d)",
					atCapRows[63].GetCreatedAtUnixMs(), atCapRows[64].GetCreatedAtUnixMs())
			}

			// While (sender 0, group 0) is full at 64, prove the cap is keyed per (sender, group)
			// rather than per-sender or per-group.
			applyDeliver("same_sender_other_group", 0, groups[1], freshDistID(), true)
			applyDeliver("other_sender_same_group", 1, groups[0], freshDistID(), true)
			checkPendingSKInvariants(t, "at_cap_per_sender_group", m, bob, senderPeerIDs, senderPublicIDs, groups)

			// Ack one from full queue, verify re-enqueue of acked ID is idempotent (stays absent),
			// cross-owner delivery of acked ID is rejected with PermissionDenied, and enqueue a fresh
			// ID into the freed slot.
			applyAck("ack_first_cap", firstCapID)
			applyDeliver("re_enqueue_acked", 0, groups[0], firstCapID, true)
			applyDeliver("cross_owner_acked", 1, groups[0], firstCapID, true)
			applyDeliver("enqueue_after_ack", 0, groups[0], overflowID, true)
			checkPendingSKInvariants(t, "after_ack_and_refill", m, bob, senderPeerIDs, senderPublicIDs, groups)

			// Phase 2: Seeded stateful command loop exercising fresh enqueues, active duplicates,
			// post-ack replays, cross-sender/cross-group reuse, acks, unknown acks, and pagination.
			const steps = 50
			for step := range steps {
				label := fmt.Sprintf("step=%d", step)
				op := rng.IntN(100)

				switch {
				case op < 35:
					// Enqueue fresh ID into random (sender, group).
					sIdx := rng.IntN(len(senders))
					gID := groups[rng.IntN(len(groups))]
					applyDeliver(label+"/fresh", sIdx, gID, freshDistID(), rng.IntN(3) != 0)

				case op < 50:
					// Replay an existing ID with its original owner (active or post-ack).
					id := m.seenList[rng.IntN(len(m.seenList))]
					owner := m.seenOwner[id]
					applyDeliver(label+"/replay_same_owner", owner.senderIdx, owner.groupID, id, true)

				case op < 65:
					// Cross-sender or cross-group reuse of an existing ID (must fail PermissionDenied).
					id := m.seenList[rng.IntN(len(m.seenList))]
					owner := m.seenOwner[id]
					otherSender := owner.senderIdx
					otherGroup := owner.groupID
					if rng.IntN(2) == 0 {
						otherSender = (owner.senderIdx + 1) % len(senders)
					} else {
						otherGroup = groups[(slices.Index(groups, owner.groupID)+1)%len(groups)]
					}
					applyDeliver(label+"/cross_owner", otherSender, otherGroup, id, true)

				case op < 90:
					// Ack a random seen ID (unacked or already acked).
					id := m.seenList[rng.IntN(len(m.seenList))]
					applyAck(label+"/ack_seen", id)

				default:
					// Ack an unknown ID (must fail NotFound).
					applyAck(label+"/ack_unknown", fmt.Sprintf("unknown-%d-%d", seedIdx, step))
				}

				checkPendingSKInvariants(t, label, m, bob, senderPeerIDs, senderPublicIDs, groups)
			}
		})
	}
}
