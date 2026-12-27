//go:build e2e

package e2e_test

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

func TestServerKeyRotationFanoutOfflineCatchupAndGroups(t *testing.T) {
	t.Parallel()

	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.rot.example")
	bob := mesh.addNode(t, "bob.rot.example")
	charlie := mesh.addNode(t, "charlie.rot.example")
	dave := mesh.addNode(t, "dave.rot.example")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")
	dave.completeInitialSetup(t, "Dave", "Dave Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)
	daveEvents := startEventCollector(t, dave)

	bobContactOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieContactOnBob := linkContacts(t, bob, charlie, bobEvents, charlieEvents)
	daveContactOnAlice := linkContacts(t, alice, dave, aliceEvents, daveEvents)
	_ = daveContactOnAlice

	// Create group with Alice + Bob, then Bob invites Charlie so Charlie is a
	// group-only peer (is_contact = 0) on Alice.
	groupID := e2eeCreateGroup(t, alice, "Rotation Squad", []*e2eNode{bob}, []string{bobContactOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, "Rotation Squad")
	bobMembersOnAlice := waitForGroupMembers(t, alice, groupID, 2, nil)
	bobMemberOnAlice := findMemberByBaseURL(t, bobMembersOnAlice, bob.baseURL)
	if _, err := alice.clientCli.PromoteGroupMember(t.Context(), &wicketv1.PromoteGroupMemberRequest{
		ConversationId: groupID,
		PeerId:         bobMemberOnAlice.GetPeerId(),
	}); err != nil {
		t.Fatalf("alice PromoteGroupMember bob: %v", err)
	}
	waitForGroupMembers(t, bob, groupID, 2, func(members []*wicketv1.GroupMember) bool {
		return findMemberByBaseURL(t, members, bob.baseURL).GetRole() == "admin"
	})

	e2eeInviteToGroup(t, bob, charlie, groupID, charlieContactOnBob)
	e2eeAcceptGroupInvite(t, charlie, charlieEvents, bob, "Rotation Squad")

	waitForGroupMembers(t, alice, groupID, 3, nil)
	waitForGroupMembers(t, bob, groupID, 3, nil)
	waitForGroupMembers(t, charlie, groupID, 3, nil)

	aliceK1 := activeServerKey(t, alice)

	// Take Dave offline before rotation so Dave misses the push notification.
	mesh.SetOffline(dave.host, true)

	// Alice rotates her server signing key (step-up passkey session from setupOwner).
	rotResp, err := alice.clientCli.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{})
	if err != nil {
		t.Fatalf("alice RotateServerKey: %v", err)
	}
	aliceK2ID := rotResp.GetKeyId()
	if aliceK2ID == "" || aliceK2ID == aliceK1.KeyID {
		t.Fatalf("unexpected rotated key ID: %q (old %q)", aliceK2ID, aliceK1.KeyID)
	}

	// Online contact Bob receives RotateKey, pins K2, sets K1.valid_until, and emits quiet DM notice.
	waitUntil(t, "bob pins alice K2", func() bool {
		pk, lookupErr := bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2ID)
		return lookupErr == nil && pk.KeyID == aliceK2ID
	})
	bobK1Row, err := bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK1.KeyID)
	if err != nil || !bobK1Row.ValidUntil.Valid {
		t.Fatalf("bob K1 valid_until not set: row=%+v err=%v", bobK1Row, err)
	}
	bobEvents.waitFor(t, "bob peer_key_rotated system event", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		if mc == nil || !mc.GetMessage().GetIsSystem() {
			return false
		}
		return mc.GetMessage().GetSystemEvent().GetType() == events.SystemEventPeerKeyRotated
	})

	// Online group-only peer Charlie (is_contact = 0) also receives RotateKey and pins K2.
	waitUntil(t, "charlie pins alice K2", func() bool {
		pk, lookupErr := charlie.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2ID)
		return lookupErr == nil && pk.KeyID == aliceK2ID
	})
	charlieK1Row, err := charlie.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK1.KeyID)
	if err != nil || !charlieK1Row.ValidUntil.Valid {
		t.Fatalf("charlie K1 valid_until not set: row=%+v err=%v", charlieK1Row, err)
	}

	// Forged RotateKey claiming to rotate Alice's K2 to a bogus key is rejected by Bob.
	suite, err := peercrypto.DefaultRegistry().Get(aliceK1.SuiteID)
	if err != nil {
		t.Fatal(err)
	}
	_, fakeOldPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bogusPub, bogusPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	bogusKeyID := peercrypto.KeyID(suite.ID(), bogusPub)
	forgedStmt, err := peercrypto.SignKeyRotationStatement(
		peercrypto.DefaultRegistry(),
		aliceK1.SuiteID,
		aliceK2ID,
		fakeOldPriv,
		bogusPub,
		bogusPriv,
		rotResp.GetRotatedAtUnixMs()+1000,
	)
	if err != nil {
		t.Fatal(err)
	}
	forgedCoder := peercrypto.NewEnvelopeCoder(peercrypto.WithSenderBaseURL(alice.baseURL))
	forgedEnv, err := forgedCoder.SignMessage(
		wicketv1connect.PeerServiceRotateKeyProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		bogusKeyID,
		bogusPriv,
		bob.baseURL,
		nil,
		&wicketv1.RotateKeyRequest{Statement: forgedStmt},
	)
	if err != nil {
		t.Fatal(err)
	}
	alicePC := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		Transport:         mesh.newBaseTransport(),
	})
	bobPeerCli, err := alicePC.PeerServiceClient(bob.baseURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bobPeerCli.RotateKey(t.Context(), forgedEnv); err == nil {
		t.Fatal("expected bob to reject forged RotateKey")
	} else if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
		t.Fatalf("forged RotateKey code = %v, want %v (err: %v)", got, connect.CodeInvalidArgument, err)
	}
	if _, err = bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), bogusKeyID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetPeerKeyByKeyID(bogus) err = %v, want sql.ErrNoRows", err)
	}

	// Simulate Dave completely missing the RotateKey push by pausing Alice's
	// worker on the offline attempt and deleting Dave's queued rotate_key task.
	releaseWorker := deleteQueuedRotateKeyTask(t, alice, dave)
	if _, lookupErr := dave.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2ID); lookupErr == nil {
		t.Fatalf("dave unexpectedly already pinned alice K2 before offline catch-up")
	}

	// Bring Dave back online and send a DM from Alice (signed with K2).
	// Dave must catch up via GetServerKey rotation_chain and accept the message.
	mesh.SetOffline(dave.host, false)
	releaseWorker()
	daveConvResp, err := alice.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var daveDMID string
	for _, c := range daveConvResp.GetConversations() {
		if c.GetKind() == "dm" && c.GetPeer().GetBaseUrl() == dave.baseURL {
			daveDMID = c.GetId()
			break
		}
	}
	if daveDMID == "" {
		t.Fatal("alice missing DM conversation with dave")
	}
	daveDMIDOnDave := ""
	daveConvsOnDave, err := dave.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range daveConvsOnDave.GetConversations() {
		if c.GetKind() == "dm" && c.GetPeer().GetBaseUrl() == alice.baseURL {
			daveDMIDOnDave = c.GetId()
			break
		}
	}
	if daveDMIDOnDave == "" {
		t.Fatal("dave missing DM conversation with alice")
	}
	const catchupMsg = "hello after rotation"
	e2eeSendDMTo(t, alice, dave, daveDMID, catchupMsg)
	daveEvents.waitFor(t, "dave peer_key_rotated system event", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		if mc == nil || !mc.GetMessage().GetIsSystem() {
			return false
		}
		return mc.GetMessage().GetSystemEvent().GetType() == events.SystemEventPeerKeyRotated
	})
	e2eeWaitForDMMessage(t, dave, alice, daveEvents, daveDMIDOnDave, catchupMsg)
	daveK2Row, err := dave.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2ID)
	if err != nil || daveK2Row.KeyID != aliceK2ID {
		t.Fatalf("dave did not pin alice K2 via catch-up: %v", err)
	}

	// Group rename and group message from Alice's rotated key K2 succeed on Bob and Charlie.
	const newGroupName = "Rotation Squad v2"
	e2eeRenameGroup(t, alice, groupID, newGroupName)
	for _, tc := range []struct {
		name   string
		node   *e2eNode
		events *eventCollector
	}{
		{"bob", bob, bobEvents},
		{"charlie", charlie, charlieEvents},
	} {
		tc.events.waitFor(t, fmt.Sprintf("%s sees renamed group", tc.name), func(ev *wicketv1.SubscribeEventsResponse) bool {
			gu := ev.GetGroupUpdated()
			if gu == nil || gu.GetConversation().GetId() != groupID || len(gu.GetConversation().GetEncryptedName()) == 0 {
				return false
			}
			return e2eeDecryptGroupName(t, tc.node, groupID, gu.GetConversation().GetEncryptedName()) == newGroupName
		})
	}

	const groupMsg = "group msg after rotation"
	peers := e2eeNodeMap(alice, bob, charlie)
	e2eeSendGroup(t, alice, groupID, groupMsg, []*e2eNode{bob, charlie})
	for _, tc := range []struct {
		name   string
		node   *e2eNode
		events *eventCollector
	}{
		{"bob", bob, bobEvents},
		{"charlie", charlie, charlieEvents},
	} {
		e2eeWaitForGroupMessage(t, tc.node, alice, tc.events, groupID, groupMsg, peers)
	}
}
