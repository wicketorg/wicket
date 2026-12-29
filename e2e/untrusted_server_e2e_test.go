//go:build e2e

package e2e_test

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/e2ee"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/server"
)

func readSQLiteFiles(t *testing.T, dataDir string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte, 3)
	for _, name := range []string{"wicket.db", "wicket.db-wal", "wicket.db-shm"} {
		path := filepath.Join(dataDir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			t.Fatalf("ReadFile(%s): %v", path, err)
		}
		files[name] = raw
	}
	if _, ok := files["wicket.db"]; !ok {
		t.Fatalf("expected wicket.db in %s", dataDir)
	}
	return files
}

func findDMConversationID(t *testing.T, node *e2eNode, peerBaseURL string) string {
	t.Helper()
	resp, err := node.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("%s ListConversations: %v", node.host, err)
	}
	for _, c := range resp.GetConversations() {
		if c.GetKind() == "dm" && c.GetPeer().GetBaseUrl() == peerBaseURL {
			return c.GetId()
		}
	}
	t.Fatalf("%s missing DM conversation with %s", node.host, peerBaseURL)
	return ""
}

func filesContainBytes(files map[string][]byte, needle []byte) (string, bool) {
	if len(needle) == 0 {
		return "", false
	}
	for name, raw := range files {
		if bytes.Contains(raw, needle) {
			return name, true
		}
	}
	return "", false
}

func assertNoBytesInFiles(t *testing.T, nodeHost, stage string, files map[string][]byte, label string, needle []byte) {
	t.Helper()
	if name, found := filesContainBytes(files, needle); found {
		t.Errorf("%s (%s) leaked %s in raw SQLite file %s", nodeHost, stage, label, name)
	}
}

func assertBytesInFiles(t *testing.T, nodeHost, stage string, files map[string][]byte, label string, needle []byte) {
	t.Helper()
	if _, found := filesContainBytes(files, needle); !found {
		t.Fatalf("%s (%s) positive control failed: expected %s in raw SQLite files", nodeHost, stage, label)
	}
}

func gunzipBytes(t *testing.T, label string, raw []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip.NewReader(%s): %v", label, err)
	}
	defer func() { _ = gr.Close() }()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gunzip wire body(%s): %v", label, err)
	}
	return out
}

func decodeConnectStreamBody(t *testing.T, b capturedWireBody) []byte {
	t.Helper()
	const connectFlagCompressed = 0x01
	var out bytes.Buffer
	rem := b.Body
	for len(rem) >= 5 {
		flags := rem[0]
		frameLen := int(binary.BigEndian.Uint32(rem[1:5]))
		if len(rem) < 5+frameLen {
			out.Write(rem)
			return out.Bytes()
		}
		payload := rem[5 : 5+frameLen]
		rem = rem[5+frameLen:]
		if flags&connectFlagCompressed != 0 {
			if !strings.EqualFold(strings.TrimSpace(b.ConnectContentEncoding), "gzip") {
				t.Fatalf("unsupported Connect-Content-Encoding %q for %s", b.ConnectContentEncoding, b.URL)
			}
			payload = gunzipBytes(t, b.URL, payload)
		}
		out.Write(payload)
	}
	if len(rem) > 0 {
		out.Write(rem)
	}
	return out.Bytes()
}

func decodeWireBody(t *testing.T, b capturedWireBody) []byte {
	t.Helper()
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.ContentType)), "application/connect+") {
		return decodeConnectStreamBody(t, b)
	}
	if !strings.EqualFold(strings.TrimSpace(b.ContentEncoding), "gzip") {
		return b.Body
	}
	return gunzipBytes(t, b.URL, b.Body)
}

func wireBodiesContainBytes(bodies []capturedWireBody, decoded [][]byte, needle []byte) (int, bool) {
	if len(needle) == 0 {
		return -1, false
	}
	for i := range bodies {
		if bytes.Contains(decoded[i], needle) {
			return i, true
		}
	}
	return -1, false
}

func assertNoBytesInWire(t *testing.T, bodies []capturedWireBody, decoded [][]byte, label string, needle []byte) {
	t.Helper()
	if idx, found := wireBodiesContainBytes(bodies, decoded, needle); found {
		t.Fatalf("captured HTTP/Connect wire body %d (%s) leaked %s", idx, bodies[idx].URL, label)
	}
	for _, enc := range []struct {
		name string
		val  string
	}{
		{"base64-std", base64.StdEncoding.EncodeToString(needle)},
		{"base64-raw", base64.RawStdEncoding.EncodeToString(needle)},
	} {
		if idx, found := wireBodiesContainBytes(bodies, decoded, []byte(enc.val)); found {
			t.Fatalf("captured HTTP/Connect wire body %d (%s) leaked %s (%s)", idx, bodies[idx].URL, label, enc.name)
		}
	}
}

func assertBytesInWire(t *testing.T, bodies []capturedWireBody, decoded [][]byte, label string, needle []byte) {
	t.Helper()
	if _, found := wireBodiesContainBytes(bodies, decoded, needle); !found {
		t.Fatalf("wire positive control failed: expected %s in decoded HTTP/Connect wire bodies", label)
	}
}

func persistGroupMetaState(t *testing.T, node *e2eNode, groupID string, mk e2ee.GroupMetadataKey) {
	t.Helper()
	metaBytes, err := e2ee.MarshalGroupMetaBody(mk)
	if err != nil {
		t.Fatalf("MarshalGroupMetaBody(%s): %v", groupID, err)
	}
	sessionID := "group-meta:" + groupID
	cur, err := node.clientCli.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{
		SessionId: sessionID,
	})
	if err != nil {
		t.Fatalf("GetRatchetState(%s): %v", sessionID, err)
	}
	nextVer := cur.GetVersion() + 1
	nonce, ct, err := e2ee.EncryptRatchetState(node.e2ee.masterKey, sessionID, nextVer, metaBytes)
	if err != nil {
		t.Fatalf("EncryptRatchetState(%s): %v", sessionID, err)
	}
	if _, err = node.clientCli.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: cur.GetVersion(),
		Ciphertext:      ct,
		Nonce:           nonce,
	}); err != nil {
		t.Fatalf("PutRatchetState(%s): %v", sessionID, err)
	}
}

func persistDRState(t *testing.T, node *e2eNode, peerID string, sess *e2ee.DoubleRatchetSession) {
	t.Helper()
	stateBytes, err := sess.MarshalState()
	if err != nil {
		t.Fatalf("DR MarshalState(%s): %v", peerID, err)
	}
	sessionID := "dm:" + peerID
	nonce, ct, err := e2ee.EncryptRatchetState(node.e2ee.masterKey, sessionID, 1, stateBytes)
	if err != nil {
		t.Fatalf("EncryptRatchetState(%s): %v", sessionID, err)
	}
	if _, err = node.clientCli.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: 0,
		Ciphertext:      ct,
		Nonce:           nonce,
	}); err != nil {
		t.Fatalf("PutRatchetState(%s): %v", sessionID, err)
	}
}

func persistSenderKeyState(t *testing.T, node *e2eNode, groupID string, sk *e2ee.SenderKeyState) {
	t.Helper()
	stateBytes, err := sk.MarshalState()
	if err != nil {
		t.Fatalf("SenderKey MarshalState(%s): %v", groupID, err)
	}
	sessionID := "group-sk-self:" + groupID
	nonce, ct, err := e2ee.EncryptRatchetState(node.e2ee.masterKey, sessionID, 1, stateBytes)
	if err != nil {
		t.Fatalf("EncryptRatchetState(%s): %v", sessionID, err)
	}
	if _, err = node.clientCli.PutRatchetState(t.Context(), &wicketv1.PutRatchetStateRequest{
		SessionId:       sessionID,
		ExpectedVersion: 0,
		Ciphertext:      ct,
		Nonce:           nonce,
	}); err != nil {
		t.Fatalf("PutRatchetState(%s): %v", sessionID, err)
	}
}

func newOracleFromMasterKey(t *testing.T, mk [e2ee.MasterKeySize]byte) *e2eeOracle {
	t.Helper()
	id, err := e2ee.DeriveOwnerIdentity(mk)
	if err != nil {
		t.Fatalf("DeriveOwnerIdentity: %v", err)
	}
	return &e2eeOracle{
		masterKey:        mk,
		identity:         id,
		dmSessions:       make(map[string]*e2ee.DoubleRatchetSession),
		localSenderKeys:  make(map[string]*e2ee.SenderKeyState),
		remoteSenderKeys: make(map[string]map[string]*e2ee.SenderKeyState),
		sentSKTo:         make(map[string]map[string]bool),
		groupMetaKeys:    make(map[string]e2ee.GroupMetadataKey),
		decryptedMsgs:    make(map[string]string),
		peerHostByKeyID:  make(map[string]string),
	}
}

func assertBindingSignedBy(t *testing.T, label string, binding *wicketv1.OwnerE2EEBinding, keyID, suiteID string, pubKey []byte, wantID *e2ee.OwnerIdentity) {
	t.Helper()
	if binding == nil {
		t.Fatalf("%s: nil OwnerE2EEBinding", label)
	}
	if binding.GetSigningKeyId() != keyID {
		t.Fatalf("%s: signing_key_id = %q, want %q", label, binding.GetSigningKeyId(), keyID)
	}
	if err := peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), suiteID, pubKey, binding); err != nil {
		t.Fatalf("%s: VerifyOwnerE2EEBinding failed: %v", label, err)
	}
	if wantID != nil {
		if !bytes.Equal(binding.GetIdentityX25519Pub(), wantID.X25519Pub) ||
			!bytes.Equal(binding.GetIdentityMlkem768Pub(), wantID.MLKEM768Pub) ||
			!bytes.Equal(binding.GetIdentityEd25519Pub(), wantID.Ed25519Pub) {
			t.Fatalf("%s: OwnerE2EEBinding identity public keys changed", label)
		}
	}
}

func TestE2E_UntrustedServerZeroPlaintextWireAndSQLite(t *testing.T) {
	const (
		sentinelDM               = "SENTINEL_DM_SECRET_9f2a1c8e"
		sentinelGroupMsg         = "SENTINEL_GROUP_MSG_4b7e2d1a"
		sentinelGroupNameInit    = "SENTINEL_GROUP_NAME_INIT_3c8f"
		sentinelGroupNameRenamed = "SENTINEL_GROUP_NAME_RENAMED_7d4a"
		sentinelNicknameBob      = "SENTINEL_NICKNAME_BOB_6e1b"
		displayAlice             = "Alice-Unique-Display-7919"
		displayBob               = "Bob-Unique-Display-8423"
		displayCharlie           = "Charlie-Unique-Display-9157"
	)

	mesh := newTestMesh(t)
	capture := mesh.enableWireCapture()

	alice := mesh.addNode(t, "alice.wicket.test")
	bob := mesh.addNode(t, "bob.wicket.test")
	charlie := mesh.addNode(t, "charlie.wicket.test")

	alice.completeInitialSetup(t, displayAlice, "Alice Key")
	bob.completeInitialSetup(t, displayBob, "Bob Key")
	charlie.completeInitialSetup(t, displayCharlie, "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	// Local encrypted contact nickname.
	encNick, err := e2ee.EncryptContactNickname(alice.e2ee.masterKey, bobOnAlice, sentinelNicknameBob)
	if err != nil {
		t.Fatalf("EncryptContactNickname: %v", err)
	}
	if _, err = alice.clientCli.UpdateEncryptedContactName(t.Context(), &wicketv1.UpdateEncryptedContactNameRequest{
		ContactId:         bobOnAlice,
		EncryptedNickname: encNick,
	}); err != nil {
		t.Fatalf("UpdateEncryptedContactName: %v", err)
	}

	// DM exchange with sentinel body.
	aliceDMID := findDMConversationID(t, alice, bob.baseURL)
	bobDMID := findDMConversationID(t, bob, alice.baseURL)
	sentDM := e2eeSendDMTo(t, alice, bob, aliceDMID, sentinelDM)
	aliceEvents.waitFor(t, "Alice DM SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == sentDM.GetId() && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, sentinelDM)

	// Group create, invite, accept, message, and rename with sentinel strings.
	groupID := e2eeCreateGroup(t, alice, sentinelGroupNameInit, []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, sentinelGroupNameInit)
	e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, sentinelGroupNameInit)

	allVerified := func(members []*wicketv1.GroupMember) bool {
		for _, m := range members {
			if !m.GetKeyVerified() {
				return false
			}
		}
		return true
	}
	waitForGroupMembers(t, alice, groupID, 3, allVerified)
	waitForGroupMembers(t, bob, groupID, 3, allVerified)
	waitForGroupMembers(t, charlie, groupID, 3, allVerified)

	peers := e2eeNodeMap(alice, bob, charlie)
	sentGrp := e2eeSendGroup(t, alice, groupID, sentinelGroupMsg, []*e2eNode{bob, charlie})
	aliceEvents.waitFor(t, "Alice group msg SENT to 2", func(ev *wicketv1.SubscribeEventsResponse) bool {
		dc := ev.GetMessageDeliveryChanged()
		return dc != nil &&
			dc.GetMessageId() == sentGrp.GetId() &&
			dc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT &&
			dc.GetDeliveredCount() == 2
	})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, sentinelGroupMsg, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, sentinelGroupMsg, peers)

	e2eeRenameGroup(t, alice, groupID, sentinelGroupNameRenamed)
	for _, n := range []*e2eNode{alice, bob, charlie} {
		waitUntil(t, n.host+" sees renamed group sentinel", func() bool {
			return e2eeDecryptGroupName(t, n, groupID, getConversation(t, n, groupID).GetEncryptedName()) == sentinelGroupNameRenamed
		})
	}

	// Capture decrypted server signing private keys before stopping nodes.
	nodes := []*e2eNode{alice, bob, charlie}
	serverKeys := make(map[string][]byte, len(nodes))
	for _, n := range nodes {
		serverKeys[n.host] = activeServerKey(t, n).PrivateKey
	}

	// Verify zero plaintext sentinels in captured HTTP/Connect wire payloads.
	wireEntries := capture.snapshot()
	wireBodies := capture.snapshotBodies()
	if len(wireEntries) == 0 || len(wireBodies) == 0 {
		t.Fatal("expected captured HTTP/Connect wire entries and bodies")
	}
	decodedBodies := make([][]byte, len(wireBodies))
	for i, b := range wireBodies {
		decodedBodies[i] = decodeWireBody(t, b)
	}
	expectedProcedures := []string{
		wicketv1connect.ClientServiceSendMessageProcedure,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		wicketv1connect.PeerServiceDeliverGroupMessageProcedure,
		wicketv1connect.PeerServiceDeliverGroupInviteProcedure,
		wicketv1connect.PeerServiceDeliverGroupEventProcedure,
		wicketv1connect.ClientServiceUpdateEncryptedContactNameProcedure,
	}
	for _, proc := range expectedProcedures {
		found := false
		needle := []byte(proc)
		for _, entry := range wireEntries {
			if bytes.Contains(entry, needle) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("captured HTTP/Connect wire entries missing expected RPC procedure %s", proc)
		}
	}
	// Wire positive controls: confirm gzip/body decoder sees real plaintext protocol fields.
	assertBytesInWire(t, wireBodies, decodedBodies, "aliceDMID", []byte(aliceDMID))
	assertBytesInWire(t, wireBodies, decodedBodies, "groupID", []byte(groupID))
	assertBytesInWire(t, wireBodies, decodedBodies, "cipher suite pqxdh-dr-v1", []byte(e2ee.CipherSuitePQXDHDR))
	// Stream positive control: confirm Connect streaming envelopes (including gzip frames) are decoded.
	streamBodies := make([]capturedWireBody, 0)
	streamDecoded := make([][]byte, 0)
	for i, b := range wireBodies {
		if strings.Contains(b.URL, wicketv1connect.ClientServiceSubscribeEventsProcedure) {
			streamBodies = append(streamBodies, b)
			streamDecoded = append(streamDecoded, decodedBodies[i])
		}
	}
	if len(streamBodies) == 0 {
		t.Fatal("expected captured SubscribeEvents wire bodies")
	}
	assertBytesInWire(t, streamBodies, streamDecoded, "sentDM.Id in SubscribeEvents stream", []byte(sentDM.GetId()))
	assertBytesInWire(t, streamBodies, streamDecoded, "sentGrp.Id in SubscribeEvents stream", []byte(sentGrp.GetId()))
	// Confirm unique display names appear in setup/invite wire traffic (positive control),
	// but never in encrypted message delivery or nickname update bodies.
	for _, dn := range []struct {
		label string
		value string
	}{
		{"display name Alice", displayAlice},
		{"display name Bob", displayBob},
		{"display name Charlie", displayCharlie},
	} {
		assertBytesInWire(t, wireBodies, decodedBodies, dn.label, []byte(dn.value))
	}

	wireSentinels := []struct {
		label string
		value string
	}{
		{"DM body", sentinelDM},
		{"group message body", sentinelGroupMsg},
		{"initial group name", sentinelGroupNameInit},
		{"renamed group name", sentinelGroupNameRenamed},
		{"contact nickname", sentinelNicknameBob},
	}
	for _, s := range wireSentinels {
		assertNoBytesInWire(t, wireBodies, decodedBodies, s.label, []byte(s.value))
	}
	for _, n := range nodes {
		priv := serverKeys[n.host]
		assertNoBytesInWire(t, wireBodies, decodedBodies, n.host+" server private key (full)", priv)
		assertNoBytesInWire(t, wireBodies, decodedBodies, n.host+" server private key (mldsa65 slice)", priv[4:36])
		assertNoBytesInWire(t, wireBodies, decodedBodies, n.host+" server private key (ed25519 seed)", priv[len(priv)-64:len(priv)-32])
	}
	msgBodies := make([]capturedWireBody, 0)
	msgDecoded := make([][]byte, 0)
	for i, b := range wireBodies {
		if strings.Contains(b.URL, wicketv1connect.ClientServiceSendMessageProcedure) ||
			strings.Contains(b.URL, wicketv1connect.PeerServiceDeliverMessageProcedure) ||
			strings.Contains(b.URL, wicketv1connect.PeerServiceDeliverGroupMessageProcedure) ||
			strings.Contains(b.URL, wicketv1connect.ClientServiceUpdateEncryptedContactNameProcedure) {
			msgBodies = append(msgBodies, b)
			msgDecoded = append(msgDecoded, decodedBodies[i])
		}
	}
	for _, dn := range []struct {
		label string
		value string
	}{
		{"display name Alice", displayAlice},
		{"display name Bob", displayBob},
		{"display name Charlie", displayCharlie},
	} {
		assertNoBytesInWire(t, msgBodies, msgDecoded, dn.label+" in message RPC", []byte(dn.value))
	}

	peerURLSentinels := []string{
		"alice.wicket.test",
		"bob.wicket.test",
		"charlie.wicket.test",
	}
	displayByHost := map[string]string{
		alice.host:   displayAlice,
		bob.host:     displayBob,
		charlie.host: displayCharlie,
	}

	checkNodeSQLite := func(stage string, n *e2eNode) {
		t.Helper()
		files := readSQLiteFiles(t, n.dataDir)
		// SQLite positive controls: confirm scanner reads both schema and row data.
		assertBytesInFiles(t, n.host, stage, files, "SQLite header", []byte("SQLite format 3"))
		assertBytesInFiles(t, n.host, stage, files, "owner_key_vault table", []byte("owner_key_vault"))
		assertBytesInFiles(t, n.host, stage, files, "groupID", []byte(groupID))
		for _, s := range wireSentinels {
			assertNoBytesInFiles(t, n.host, stage, files, s.label, []byte(s.value))
		}
		for _, urlHost := range peerURLSentinels {
			assertNoBytesInFiles(t, n.host, stage, files, "peer URL "+urlHost, []byte(urlHost))
		}
		for host, dn := range displayByHost {
			if host == n.host {
				// Own display name lives in server_identity.display_name.
				continue
			}
			assertNoBytesInFiles(t, n.host, stage, files, "peer display name "+host, []byte(dn))
		}
		priv := serverKeys[n.host]
		assertNoBytesInFiles(t, n.host, stage, files, "server private key (full)", priv)
		// Check ML-DSA-65 private seed/material prefix (after 4-byte length prefix).
		assertNoBytesInFiles(t, n.host, stage, files, "server private key (mldsa65 slice)", priv[4:36])
		// Check Ed25519 private seed (bytes -64..-32; last 32 bytes are the public key).
		assertNoBytesInFiles(t, n.host, stage, files, "server private key (ed25519 seed)", priv[len(priv)-64:len(priv)-32])
	}

	// Scan live DB + WAL + SHM before stopping.
	for _, n := range nodes {
		checkNodeSQLite("live", n)
	}

	// Stop all nodes cleanly so SQLite checkpoints WAL into wicket.db, then re-scan.
	for _, n := range nodes {
		mesh.stopNode(t, n)
	}
	for _, n := range nodes {
		checkNodeSQLite("closed", n)
	}
}

func TestE2E_KEKEnforcementAndRotateKEK(t *testing.T) {
	kek1 := bytes.Repeat([]byte{0x11}, atrest.KEKSize)
	kek2 := bytes.Repeat([]byte{0x22}, atrest.KEKSize)

	mesh := newTestMesh(t)
	alice := mesh.startNode(t, "alice.kek.test", t.TempDir(), kek1, nil)
	bob := mesh.startNode(t, "bob.kek.test", t.TempDir(), kek1, nil)

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)

	const nickname = "Bobby KEK"
	encNick, err := e2ee.EncryptContactNickname(alice.e2ee.masterKey, bobOnAlice, nickname)
	if err != nil {
		t.Fatalf("EncryptContactNickname: %v", err)
	}
	if _, err = alice.clientCli.UpdateEncryptedContactName(t.Context(), &wicketv1.UpdateEncryptedContactNameRequest{
		ContactId:         bobOnAlice,
		EncryptedNickname: encNick,
	}); err != nil {
		t.Fatalf("UpdateEncryptedContactName: %v", err)
	}

	aliceDMID := findDMConversationID(t, alice, bob.baseURL)
	bobDMID := findDMConversationID(t, bob, alice.baseURL)
	const dmBefore = "before KEK rotation"
	dmSent := e2eeSendDMTo(t, alice, bob, aliceDMID, dmBefore)
	aliceEvents.waitFor(t, "Alice pre-rotation DM SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == dmSent.GetId() && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, dmBefore)

	const groupName = "KEK Vault Crew"
	groupID := e2eeCreateGroup(t, alice, groupName, []*e2eNode{bob}, []string{bobOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, groupName)
	waitForGroupMembers(t, alice, groupID, 2, nil)
	waitForGroupMembers(t, bob, groupID, 2, nil)

	const grpBefore = "group msg before KEK rotation"
	peers := e2eeNodeMap(alice, bob)
	e2eeSendGroup(t, alice, groupID, grpBefore, []*e2eNode{bob})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, grpBefore, peers)

	// Stop Alice to enforce KEK checks and run rotate-kek offline.
	aliceEvents.cancel()
	<-aliceEvents.done
	mesh.stopNode(t, alice)

	dbPath := filepath.Join(alice.dataDir, "wicket.db")

	// Missing KEK must fail fast.
	if _, err = server.NewApp(t.Context(), server.AppConfig{
		DataDir:   alice.dataDir,
		PublicURL: alice.baseURL,
	}); !errors.Is(err, atrest.ErrMissingKEK) {
		t.Fatalf("NewApp(missing KEK) err = %v, want ErrMissingKEK", err)
	}

	// Malformed KEK (wrong length) must fail fast.
	if _, err = server.NewApp(t.Context(), server.AppConfig{
		DataDir:   alice.dataDir,
		KEK:       bytes.Repeat([]byte{0x11}, 16),
		PublicURL: alice.baseURL,
	}); !errors.Is(err, atrest.ErrInvalidKEK) {
		t.Fatalf("NewApp(malformed KEK) err = %v, want ErrInvalidKEK", err)
	}

	// Wrong KEK must fail fast.
	if _, err = server.NewApp(t.Context(), server.AppConfig{
		DataDir:   alice.dataDir,
		KEK:       kek2,
		PublicURL: alice.baseURL,
	}); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("NewApp(wrong KEK) err = %v, want ErrDecryptFailed", err)
	}

	// Rotate KEK1 -> KEK2 via CLI.
	kekDir := t.TempDir()
	oldFile := filepath.Join(kekDir, "old.kek")
	newFile := filepath.Join(kekDir, "new.kek")
	if err = os.WriteFile(oldFile, []byte(hex.EncodeToString(kek1)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(newFile, []byte(hex.EncodeToString(kek2)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = server.RunCLI(t.Context(), []string{
		"rotate-kek",
		"--db", dbPath,
		"--old-key-file", oldFile,
		"--new-key-file", newFile,
	}, server.CLIOptions{Stdout: io.Discard}); err != nil {
		t.Fatalf("RunCLI rotate-kek: %v", err)
	}

	// Old KEK1 must now be rejected.
	if _, err = server.NewApp(t.Context(), server.AppConfig{
		DataDir:   alice.dataDir,
		KEK:       kek1,
		PublicURL: alice.baseURL,
	}); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("NewApp(old KEK1 after rotate) err = %v, want ErrDecryptFailed", err)
	}

	// Restart Alice with KEK2 and verify all encrypted history remains readable.
	mesh.restartNodeWithKEK(t, alice, kek2)
	aliceEventsAfter := startEventCollector(t, alice)

	contactsResp, err := alice.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("Alice ListContacts after rotate-kek: %v", err)
	}
	if len(contactsResp.GetContacts()) != 1 {
		t.Fatalf("expected 1 contact after rotate-kek, got %d", len(contactsResp.GetContacts()))
	}
	gotNick, err := e2ee.DecryptContactNickname(alice.e2ee.masterKey, contactsResp.GetContacts()[0].GetId(), contactsResp.GetContacts()[0].GetEncryptedNickname())
	if err != nil || gotNick != nickname {
		t.Fatalf("DecryptContactNickname after rotate-kek = %q (err=%v), want %q", gotNick, err, nickname)
	}

	convsResp, err := alice.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("Alice ListConversations after rotate-kek: %v", err)
	}
	if len(convsResp.GetConversations()) != 2 {
		t.Fatalf("expected 2 conversations after rotate-kek, got %d", len(convsResp.GetConversations()))
	}

	dmMsgs, err := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: aliceDMID, Limit: 10})
	if err != nil {
		t.Fatalf("Alice ListMessages DM after rotate-kek: %v", err)
	}
	if len(dmMsgs.GetMessages()) != 1 || e2eeDecryptDM(t, alice, bob, dmMsgs.GetMessages()[0]) != dmBefore {
		t.Fatalf("Alice DM history mismatch after rotate-kek: %+v", dmMsgs.GetMessages())
	}

	grpMsgs, err := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: groupID, Limit: 10})
	if err != nil {
		t.Fatalf("Alice ListMessages group after rotate-kek: %v", err)
	}
	foundGrp := false
	for _, m := range grpMsgs.GetMessages() {
		if !m.GetIsSystem() && e2eeDecryptGroup(t, alice, bob, m, peers) == grpBefore {
			foundGrp = true
		}
	}
	if !foundGrp {
		t.Fatalf("Alice group history missing %q after rotate-kek", grpBefore)
	}

	// Continue chatting with Bob in both directions after KEK rotation.
	const dmAfterFromAlice = "after KEK rotation from Alice"
	sentAfter := e2eeSendDMTo(t, alice, bob, aliceDMID, dmAfterFromAlice)
	aliceEventsAfter.waitFor(t, "Alice post-KEK DM SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == sentAfter.GetId() && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, dmAfterFromAlice)

	const dmAfterFromBob = "after KEK rotation from Bob"
	e2eeSendDMTo(t, bob, alice, bobDMID, dmAfterFromBob)
	e2eeWaitForDMMessage(t, alice, bob, aliceEventsAfter, aliceDMID, dmAfterFromBob)
}

func TestE2E_RecoveryKitFullHistoryRestore(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.restore.test")
	bob := mesh.addNode(t, "bob.restore.test")
	charlie := mesh.addNode(t, "charlie.restore.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)

	// Encrypted local contact nickname.
	const wantNick = "Bob (Recovered Nick)"
	encNick, err := e2ee.EncryptContactNickname(alice.e2ee.masterKey, bobOnAlice, wantNick)
	if err != nil {
		t.Fatalf("EncryptContactNickname: %v", err)
	}
	if _, err = alice.clientCli.UpdateEncryptedContactName(t.Context(), &wicketv1.UpdateEncryptedContactNameRequest{
		ContactId:         bobOnAlice,
		EncryptedNickname: encNick,
	}); err != nil {
		t.Fatalf("UpdateEncryptedContactName: %v", err)
	}

	// Bidirectional DM history.
	aliceDMID := findDMConversationID(t, alice, bob.baseURL)
	bobDMID := findDMConversationID(t, bob, alice.baseURL)
	const dm1 = "dm one from alice"
	const dm2 = "dm two from bob"
	e2eeSendDMTo(t, alice, bob, aliceDMID, dm1)
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, dm1)
	e2eeSendDMTo(t, bob, alice, bobDMID, dm2)
	e2eeWaitForDMMessage(t, alice, bob, aliceEvents, aliceDMID, dm2)

	// Group history and rename.
	const initGroupName = "Initial Recovery Room"
	const renamedGroupName = "Renamed Recovery Room"
	groupID := e2eeCreateGroup(t, alice, initGroupName, []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, initGroupName)
	e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, initGroupName)
	waitForGroupMembers(t, alice, groupID, 3, nil)
	waitForGroupMembers(t, bob, groupID, 3, nil)
	waitForGroupMembers(t, charlie, groupID, 3, nil)

	peers := e2eeNodeMap(alice, bob, charlie)
	const grp1 = "group msg from alice"
	const grp2 = "group msg from bob"
	e2eeSendGroup(t, alice, groupID, grp1, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, grp1, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, grp1, peers)
	e2eeSendGroup(t, bob, groupID, grp2, []*e2eNode{alice, charlie})
	e2eeWaitForGroupMessage(t, alice, bob, aliceEvents, groupID, grp2, peers)

	e2eeRenameGroup(t, alice, groupID, renamedGroupName)
	waitUntil(t, "Alice sees renamed group", func() bool {
		return e2eeDecryptGroupName(t, alice, groupID, getConversation(t, alice, groupID).GetEncryptedName()) == renamedGroupName
	})

	// Persist encrypted ratchet states (GroupMetadataKey, DR session, Sender Key) under Alice's Master Key.
	persistGroupMetaState(t, alice, groupID, alice.e2ee.groupMetaKeys[groupID])
	persistDRState(t, alice, bobOnAlice, alice.e2ee.dmSessions[bob.host])
	persistSenderKeyState(t, alice, groupID, alice.e2ee.localSenderKeys[groupID])

	// Export printable Recovery Kit text and QR URI.
	origMK := alice.e2ee.masterKey
	kitText := e2ee.EncodeRecoveryKit(origMK)
	kitURI := e2ee.EncodeRecoveryKitURI(origMK)

	// Simulate complete device loss: drop all in-memory E2EE state on Alice.
	alice.e2ee = nil

	restoredMK, err := e2ee.DecodeRecoveryKit(kitText)
	if err != nil {
		t.Fatalf("DecodeRecoveryKit(text): %v", err)
	}
	restoredFromURI, err := e2ee.DecodeRecoveryKit(kitURI)
	if err != nil {
		t.Fatalf("DecodeRecoveryKit(uri): %v", err)
	}
	if restoredMK != origMK || restoredFromURI != origMK {
		t.Fatalf("decoded Recovery Kit master key mismatch")
	}

	// Build a fresh device client initialized ONLY from the decoded Recovery Kit Master Key.
	alice.e2ee = newOracleFromMasterKey(t, restoredMK)

	// Restore encrypted contact nickname.
	contactsResp, err := alice.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("restored ListContacts: %v", err)
	}
	var gotNick string
	for _, c := range contactsResp.GetContacts() {
		if c.GetId() == bobOnAlice {
			gotNick, err = e2ee.DecryptContactNickname(alice.e2ee.masterKey, c.GetId(), c.GetEncryptedNickname())
			if err != nil {
				t.Fatalf("restored DecryptContactNickname: %v", err)
			}
		}
	}
	if gotNick != wantNick {
		t.Fatalf("restored contact nickname = %q, want %q", gotNick, wantNick)
	}

	// Restore GroupMetadataKey, DR session, and Sender Key from server ratchet_states.
	metaResp, err := alice.clientCli.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{
		SessionId: "group-meta:" + groupID,
	})
	if err != nil || !metaResp.GetExists() {
		t.Fatalf("restored GetRatchetState(group-meta): exists=%v err=%v", metaResp.GetExists(), err)
	}
	metaBytes, err := e2ee.DecryptRatchetState(alice.e2ee.masterKey, "group-meta:"+groupID, metaResp.GetVersion(), metaResp.GetNonce(), metaResp.GetCiphertext())
	if err != nil {
		t.Fatalf("restored DecryptRatchetState(group-meta): %v", err)
	}
	restoredGMK, err := e2ee.UnmarshalGroupMetaBody(metaBytes)
	if err != nil {
		t.Fatalf("restored UnmarshalGroupMetaBody: %v", err)
	}
	alice.e2ee.groupMetaKeys[groupID] = restoredGMK

	drResp, err := alice.clientCli.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{
		SessionId: "dm:" + bobOnAlice,
	})
	if err != nil || !drResp.GetExists() {
		t.Fatalf("restored GetRatchetState(dm): exists=%v err=%v", drResp.GetExists(), err)
	}
	drBytes, err := e2ee.DecryptRatchetState(alice.e2ee.masterKey, "dm:"+bobOnAlice, drResp.GetVersion(), drResp.GetNonce(), drResp.GetCiphertext())
	if err != nil {
		t.Fatalf("restored DecryptRatchetState(dm): %v", err)
	}
	restoredDR, err := e2ee.UnmarshalDoubleRatchetState(drBytes)
	if err != nil {
		t.Fatalf("restored UnmarshalDoubleRatchetState: %v", err)
	}
	alice.e2ee.dmSessions[bob.host] = restoredDR

	skResp, err := alice.clientCli.GetRatchetState(t.Context(), &wicketv1.GetRatchetStateRequest{
		SessionId: "group-sk-self:" + groupID,
	})
	if err != nil || !skResp.GetExists() {
		t.Fatalf("restored GetRatchetState(sk): exists=%v err=%v", skResp.GetExists(), err)
	}
	skBytes, err := e2ee.DecryptRatchetState(alice.e2ee.masterKey, "group-sk-self:"+groupID, skResp.GetVersion(), skResp.GetNonce(), skResp.GetCiphertext())
	if err != nil {
		t.Fatalf("restored DecryptRatchetState(sk): %v", err)
	}
	restoredSK, err := e2ee.UnmarshalSenderKeyState(skBytes)
	if err != nil {
		t.Fatalf("restored UnmarshalSenderKeyState: %v", err)
	}
	alice.e2ee.localSenderKeys[groupID] = restoredSK
	alice.e2ee.sentSKTo[groupID] = map[string]bool{
		bob.host:     true,
		charlie.host: true,
	}

	// Verify restored conversations decrypt the renamed group name and system rename event.
	grpConv := getConversation(t, alice, groupID)
	if gotName := e2eeDecryptGroupName(t, alice, groupID, grpConv.GetEncryptedName()); gotName != renamedGroupName {
		t.Fatalf("restored group name = %q, want %q", gotName, renamedGroupName)
	}
	if !e2eeHasGroupRenamedEvent(t, alice, groupID, renamedGroupName) {
		t.Fatalf("restored device failed to decrypt GROUP_RENAMED event for %q", renamedGroupName)
	}

	// Verify all prior DM messages decrypt via History Vault under the recovered Master Key.
	dmMsgs, err := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: aliceDMID, Limit: 20})
	if err != nil {
		t.Fatalf("restored ListMessages(DM): %v", err)
	}
	gotDMs := make(map[string]bool)
	for _, m := range dmMsgs.GetMessages() {
		if m.GetIsSystem() {
			continue
		}
		pt, decErr := e2ee.DecryptVaultMessage(alice.e2ee.masterKey, m.GetConversationId(), m.GetId(), m.GetVaultNonce(), m.GetVaultCiphertext())
		if decErr != nil {
			t.Fatalf("restored DecryptVaultMessage(DM %s): %v", m.GetId(), decErr)
		}
		gotDMs[string(pt.Body)] = true
	}
	if !gotDMs[dm1] || !gotDMs[dm2] {
		t.Fatalf("restored DM messages = %v, want %q and %q", gotDMs, dm1, dm2)
	}

	// Verify all prior group messages decrypt via History Vault under the recovered Master Key.
	grpMsgs, err := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: groupID, Limit: 20})
	if err != nil {
		t.Fatalf("restored ListMessages(group): %v", err)
	}
	gotGrps := make(map[string]bool)
	for _, m := range grpMsgs.GetMessages() {
		if m.GetIsSystem() {
			continue
		}
		pt, decErr := e2ee.DecryptVaultMessage(alice.e2ee.masterKey, m.GetConversationId(), m.GetId(), m.GetVaultNonce(), m.GetVaultCiphertext())
		if decErr != nil {
			t.Fatalf("restored DecryptVaultMessage(group %s): %v", m.GetId(), decErr)
		}
		gotGrps[string(pt.Body)] = true
	}
	if !gotGrps[grp1] || !gotGrps[grp2] {
		t.Fatalf("restored group messages = %v, want %q and %q", gotGrps, grp1, grp2)
	}

	// Continue sending and receiving new DM and group messages using the restored DR and Sender Key states.
	const dmAfterFromAlice = "post-recovery dm from alice"
	const dmAfterFromBob = "post-recovery dm from bob"
	e2eeSendDMTo(t, alice, bob, aliceDMID, dmAfterFromAlice)
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobDMID, dmAfterFromAlice)
	e2eeSendDMTo(t, bob, alice, bobDMID, dmAfterFromBob)
	e2eeWaitForDMMessage(t, alice, bob, aliceEvents, aliceDMID, dmAfterFromBob)

	const grpAfterFromAlice = "post-recovery group msg from alice"
	e2eeSendGroup(t, alice, groupID, grpAfterFromAlice, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, grpAfterFromAlice, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, grpAfterFromAlice, peers)
}

func TestE2E_ServerKeyRotationContinuityWithE2EE(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.rote2ee.test")
	bob := mesh.addNode(t, "bob.rote2ee.test")
	charlie := mesh.addNode(t, "charlie.rote2ee.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")
	charlie.completeInitialSetup(t, "Charlie", "Charlie Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)
	charlieEvents := startEventCollector(t, charlie)

	bobOnAlice := linkContacts(t, alice, bob, aliceEvents, bobEvents)
	charlieOnAlice := linkContacts(t, alice, charlie, aliceEvents, charlieEvents)
	aliceOnBob := findPeerIDOnNode(t, bob, alice, "")
	aliceOnCharlie := findPeerIDOnNode(t, charlie, alice, "")

	aliceK1 := activeServerKey(t, alice)
	alicePubID := alice.e2ee.identity

	// Confirm initial OwnerE2EEBinding is signed by K1 on both GetServerKey and FetchPeerPreKeyBundle.
	alicePeerCli := newMeshPeerClient(t, mesh, alice.baseURL)
	gsk1, err := alicePeerCli.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{
		Nonce: bytes.Repeat([]byte{0x01}, peercrypto.ServerKeyNonceSize),
	})
	if err != nil {
		t.Fatalf("GetServerKey(K1): %v", err)
	}
	assertBindingSignedBy(t, "GetServerKey before rotation", gsk1.GetOwnerE2EeBinding(), aliceK1.KeyID, aliceK1.SuiteID, aliceK1.PublicKey, alicePubID)

	bobPreBundle1, err := bob.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: aliceOnBob})
	if err != nil {
		t.Fatalf("bob FetchPeerPreKeyBundle(Alice K1): %v", err)
	}
	assertBindingSignedBy(t, "bob FetchPeerPreKeyBundle before rotation", bobPreBundle1.GetBundle().GetIdentityBinding(), aliceK1.KeyID, aliceK1.SuiteID, aliceK1.PublicKey, alicePubID)

	// Create group with Bob and Charlie before rotation; leave Alice->Charlie DM untouched so
	// the first DM after rotation starts fresh with K2 while Charlie catches up offline.
	const groupName = "E2EE Rotation Crew"
	groupID := e2eeCreateGroup(t, alice, groupName, []*e2eNode{bob, charlie}, []string{bobOnAlice, charlieOnAlice})
	e2eeAcceptGroupInvite(t, bob, bobEvents, alice, groupName)
	e2eeAcceptGroupInvite(t, charlie, charlieEvents, alice, groupName)
	waitForGroupMembers(t, alice, groupID, 3, nil)
	waitForGroupMembers(t, bob, groupID, 3, nil)
	waitForGroupMembers(t, charlie, groupID, 3, nil)

	// Take Charlie offline and rotate Alice's server signing key K1 -> K2.
	mesh.SetOffline(charlie.host, true)
	rotResp, err := alice.clientCli.RotateServerKey(t.Context(), &wicketv1.RotateServerKeyRequest{})
	if err != nil {
		t.Fatalf("alice RotateServerKey: %v", err)
	}
	aliceK2 := activeServerKey(t, alice)
	if rotResp.GetKeyId() != aliceK2.KeyID || aliceK2.KeyID == aliceK1.KeyID {
		t.Fatalf("unexpected rotated key: resp=%q active=%q old=%q", rotResp.GetKeyId(), aliceK2.KeyID, aliceK1.KeyID)
	}

	// GetServerKey must now serve OwnerE2EEBinding re-signed with K2 (and no longer matching K1).
	gsk2, err := alicePeerCli.GetServerKey(t.Context(), &wicketv1.GetServerKeyRequest{
		Nonce: bytes.Repeat([]byte{0x02}, peercrypto.ServerKeyNonceSize),
	})
	if err != nil {
		t.Fatalf("GetServerKey(K2): %v", err)
	}
	assertBindingSignedBy(t, "GetServerKey after rotation", gsk2.GetOwnerE2EeBinding(), aliceK2.KeyID, aliceK2.SuiteID, aliceK2.PublicKey, alicePubID)
	if err = peercrypto.VerifyOwnerE2EEBinding(peercrypto.DefaultRegistry(), aliceK1.SuiteID, aliceK1.PublicKey, gsk2.GetOwnerE2EeBinding()); err == nil {
		t.Fatal("expected re-signed K2 OwnerE2EEBinding not to verify under K1")
	}

	// Bob receives K2 via online RotateKey fan-out and fetches Alice's K2-signed prekey bundle.
	waitUntil(t, "bob pins alice K2", func() bool {
		pk, lookupErr := bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2.KeyID)
		return lookupErr == nil && pk.KeyID == aliceK2.KeyID
	})
	bobK1Row, err := bob.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK1.KeyID)
	if err != nil || !bobK1Row.ValidUntil.Valid {
		t.Fatalf("bob K1 valid_until not set: row=%+v err=%v", bobK1Row, err)
	}
	bobBundle2, err := bob.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: aliceOnBob})
	if err != nil {
		t.Fatalf("bob FetchPeerPreKeyBundle(Alice K2): %v", err)
	}
	assertBindingSignedBy(t, "bob FetchPeerPreKeyBundle after rotation", bobBundle2.GetBundle().GetIdentityBinding(), aliceK2.KeyID, aliceK2.SuiteID, aliceK2.PublicKey, alicePubID)

	// Force Charlie to catch up via GetServerKey rotation chain by pausing
	// Alice's worker on the offline attempt and removing Charlie's queued
	// rotate_key task.
	releaseWorker := deleteQueuedRotateKeyTask(t, alice, charlie)
	if _, lookupErr := charlie.app.Store.Reader().GetPeerKeyByKeyID(t.Context(), aliceK2.KeyID); lookupErr == nil {
		t.Fatalf("charlie unexpectedly already pinned alice K2 before offline catch-up")
	}

	// Bring Charlie back online; Alice sends a K2-signed DM so Charlie catches up offline.
	mesh.SetOffline(charlie.host, false)
	releaseWorker()
	aliceCharlieDM := findDMConversationID(t, alice, charlie.baseURL)
	charlieAliceDM := findDMConversationID(t, charlie, alice.baseURL)
	const catchupDM = "post-rotation E2EE catchup DM"
	// Reset Alice's cached DR session with Charlie so the fresh DM initializes under K2.
	alice.e2ee.mu.Lock()
	delete(alice.e2ee.dmSessions, charlie.host)
	alice.e2ee.mu.Unlock()
	charlie.e2ee.mu.Lock()
	delete(charlie.e2ee.dmSessions, alice.host)
	charlie.e2ee.mu.Unlock()

	e2eeSendDMTo(t, alice, charlie, aliceCharlieDM, catchupDM)
	charlieEvents.waitFor(t, "charlie peer_key_rotated system event", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetIsSystem() && mc.GetMessage().GetSystemEvent().GetType() == events.SystemEventPeerKeyRotated
	})
	e2eeWaitForDMMessage(t, charlie, alice, charlieEvents, charlieAliceDM, catchupDM)

	// Charlie verifies the re-signed K2 OwnerE2EEBinding via FetchPeerPreKeyBundle.
	charlieBundle2, err := charlie.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: aliceOnCharlie})
	if err != nil {
		t.Fatalf("charlie FetchPeerPreKeyBundle(Alice K2): %v", err)
	}
	assertBindingSignedBy(t, "charlie FetchPeerPreKeyBundle after catch-up", charlieBundle2.GetBundle().GetIdentityBinding(), aliceK2.KeyID, aliceK2.SuiteID, aliceK2.PublicKey, alicePubID)

	// Fresh peer Dave links after rotation, verifies Alice's K2 OwnerE2EEBinding, and exchanges an E2EE DM.
	dave := mesh.addNode(t, "dave.rote2ee.test")
	dave.completeInitialSetup(t, "Dave", "Dave Key")
	daveEvents := startEventCollector(t, dave)
	linkContacts(t, alice, dave, aliceEvents, daveEvents)
	aliceOnDave := findPeerIDOnNode(t, dave, alice, "")
	daveBundle, err := dave.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{PeerId: aliceOnDave})
	if err != nil {
		t.Fatalf("dave FetchPeerPreKeyBundle(Alice K2): %v", err)
	}
	assertBindingSignedBy(t, "dave FetchPeerPreKeyBundle after rotation", daveBundle.GetBundle().GetIdentityBinding(), aliceK2.KeyID, aliceK2.SuiteID, aliceK2.PublicKey, alicePubID)

	aliceDaveDM := findDMConversationID(t, alice, dave.baseURL)
	daveAliceDM := findDMConversationID(t, dave, alice.baseURL)
	const daveDM = "fresh peer post-rotation DM"
	e2eeSendDMTo(t, dave, alice, daveAliceDM, daveDM)
	e2eeWaitForDMMessage(t, alice, dave, aliceEvents, aliceDaveDM, daveDM)

	// Group messaging continues seamlessly across Alice, Bob, and Charlie under K2.
	peers := e2eeNodeMap(alice, bob, charlie)
	const postRotGrpMsg = "post-rotation E2EE group message"
	e2eeSendGroup(t, alice, groupID, postRotGrpMsg, []*e2eNode{bob, charlie})
	e2eeWaitForGroupMessage(t, bob, alice, bobEvents, groupID, postRotGrpMsg, peers)
	e2eeWaitForGroupMessage(t, charlie, alice, charlieEvents, groupID, postRotGrpMsg, peers)

	// Verify a hand-built K1-signed FetchPreKeyBundle is accepted while K1 is still in its grace period.
	k1Coder := peercrypto.NewEnvelopeCoder(peercrypto.WithSenderBaseURL(alice.baseURL))
	k1GraceEnv, err := k1Coder.SignMessage(
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.FetchPreKeyBundleRequest{},
	)
	if err != nil {
		t.Fatalf("sign FetchPreKeyBundle with grace-period K1: %v", err)
	}
	bobPeerCli := newMeshPeerClient(t, mesh, bob.baseURL)
	if _, err = bobPeerCli.FetchPreKeyBundle(t.Context(), k1GraceEnv); err != nil {
		t.Fatalf("expected bob to accept FetchPreKeyBundle signed by grace-period K1: %v", err)
	}

	// Deterministically expire Bob's grace period on Alice's retired K1 and verify
	// that K1-signed PeerService envelopes are rejected as expired.
	bobDBPath := filepath.Join(bob.dataDir, "wicket.db")
	bobDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(bobDBPath)+"?_busy_timeout=5000&_txlock=immediate")
	if err != nil {
		t.Fatalf("open bob db: %v", err)
	}
	t.Cleanup(func() { _ = bobDB.Close() })
	expiredAt := time.Now().Add(-time.Minute).UnixMilli()
	res, err := bobDB.ExecContext(t.Context(), `UPDATE peer_keys SET valid_until = ? WHERE key_id = ?`, expiredAt, aliceK1.KeyID)
	if err != nil {
		t.Fatalf("backdate bob K1 valid_until: %v", err)
	}
	if affected, affErr := res.RowsAffected(); affErr != nil || affected != 1 {
		t.Fatalf("backdate bob K1 rows affected = %d (err=%v), want 1", affected, affErr)
	}
	if err = bobDB.Close(); err != nil {
		t.Fatalf("close bob db: %v", err)
	}

	k1Env, err := k1Coder.SignMessage(
		wicketv1connect.PeerServiceFetchPreKeyBundleProcedure,
		peercrypto.DirectionRequest,
		aliceK1.SuiteID,
		aliceK1.KeyID,
		aliceK1.PrivateKey,
		bob.baseURL,
		nil,
		&wicketv1.FetchPreKeyBundleRequest{},
	)
	if err != nil {
		t.Fatalf("sign FetchPreKeyBundle with expired K1: %v", err)
	}
	if _, err = bobPeerCli.FetchPreKeyBundle(t.Context(), k1Env); err == nil {
		t.Fatal("expected bob to reject FetchPreKeyBundle signed by expired K1")
	} else if got := connect.CodeOf(err); got != connect.CodeUnauthenticated || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired K1 error = %v (code %v), want CodeUnauthenticated containing \"expired\"", err, got)
	}
}
