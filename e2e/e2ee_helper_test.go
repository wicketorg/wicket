//go:build e2e

package e2e_test

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"
	"uuid"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/e2ee"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

type opkSecret struct {
	xPriv *ecdh.PrivateKey
	kemDK *mlkem.DecapsulationKey768
}

type e2eeOracle struct {
	mu               sync.Mutex
	masterKey        [e2ee.MasterKeySize]byte
	identity         *e2ee.OwnerIdentity
	bindingProto     []byte
	spkXPriv         *ecdh.PrivateKey
	spkKEMDK         *mlkem.DecapsulationKey768
	opks             map[uint32]opkSecret
	dmSessions       map[string]*e2ee.DoubleRatchetSession // keyed by peer host
	localSenderKeys  map[string]*e2ee.SenderKeyState       // keyed by groupID
	remoteSenderKeys map[string]map[string]*e2ee.SenderKeyState
	sentSKTo         map[string]map[string]bool // groupID -> peerHost
	groupMetaKeys    map[string]e2ee.GroupMetadataKey
	decryptedMsgs    map[string]string // messageID -> plaintext body
	peerHostByKeyID  map[string]string
}

func (n *e2eNode) initE2EE(t *testing.T) {
	t.Helper()

	mk, err := e2ee.GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey(%s): %v", n.host, err)
	}
	id, err := e2ee.DeriveOwnerIdentity(mk)
	if err != nil {
		t.Fatalf("DeriveOwnerIdentity(%s): %v", n.host, err)
	}
	kvResp, err := n.clientCli.PutKeyVault(t.Context(), &wicketv1.PutKeyVaultRequest{
		IdentityX25519Pub:   id.X25519Pub,
		IdentityMlkem768Pub: id.MLKEM768Pub,
		IdentityEd25519Pub:  id.Ed25519Pub,
	})
	if err != nil {
		t.Fatalf("PutKeyVault(%s): %v", n.host, err)
	}
	bindingProto, err := proto.Marshal(kvResp.GetIdentityBinding())
	if err != nil {
		t.Fatalf("marshal OwnerE2EEBinding(%s): %v", n.host, err)
	}

	spkXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SPK X25519(%s): %v", n.host, err)
	}
	spkKEMDK, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate SPK MLKEM(%s): %v", n.host, err)
	}
	spkSig, err := e2ee.SignPreKeyTranscript(
		id.Ed25519Priv,
		spkXPriv.PublicKey().Bytes(),
		spkKEMDK.EncapsulationKey().Bytes(),
	)
	if err != nil {
		t.Fatalf("SignPreKeyTranscript(%s): %v", n.host, err)
	}

	const numOPKs = 20
	opks := make(map[uint32]opkSecret, numOPKs)
	opkProtos := make([]*wicketv1.OneTimePreKey, 0, numOPKs)
	for i := range numOPKs {
		pid := uint32(i + 1)
		xPriv, xErr := ecdh.X25519().GenerateKey(rand.Reader)
		if xErr != nil {
			t.Fatalf("generate OPK X25519(%s): %v", n.host, xErr)
		}
		kemDK, kErr := mlkem.GenerateKey768()
		if kErr != nil {
			t.Fatalf("generate OPK MLKEM(%s): %v", n.host, kErr)
		}
		opkXPub := xPriv.PublicKey().Bytes()
		opkKEMPub := kemDK.EncapsulationKey().Bytes()
		opkSig, sigErr := e2ee.SignOneTimePreKey(id.Ed25519Priv, pid, opkXPub, opkKEMPub)
		if sigErr != nil {
			t.Fatalf("SignOneTimePreKey(%s, %d): %v", n.host, pid, sigErr)
		}
		opks[pid] = opkSecret{xPriv: xPriv, kemDK: kemDK}
		opkProtos = append(opkProtos, &wicketv1.OneTimePreKey{
			PrekeyId:    pid,
			X25519Pub:   opkXPub,
			Mlkem768Pub: opkKEMPub,
			OpkSig:      opkSig,
		})
	}

	if _, err = n.clientCli.UploadPreKeyBundle(t.Context(), &wicketv1.UploadPreKeyBundleRequest{
		SignedPrekeyX25519Pub:   spkXPriv.PublicKey().Bytes(),
		SignedPrekeyMlkem768Pub: spkKEMDK.EncapsulationKey().Bytes(),
		SignedPrekeySig:         spkSig,
		OnetimePrekeys:          opkProtos,
	}); err != nil {
		t.Fatalf("UploadPreKeyBundle(%s): %v", n.host, err)
	}

	n.e2ee = &e2eeOracle{
		masterKey:        mk,
		identity:         id,
		bindingProto:     bindingProto,
		spkXPriv:         spkXPriv,
		spkKEMDK:         spkKEMDK,
		opks:             opks,
		dmSessions:       make(map[string]*e2ee.DoubleRatchetSession),
		localSenderKeys:  make(map[string]*e2ee.SenderKeyState),
		remoteSenderKeys: make(map[string]map[string]*e2ee.SenderKeyState),
		sentSKTo:         make(map[string]map[string]bool),
		groupMetaKeys:    make(map[string]e2ee.GroupMetadataKey),
		decryptedMsgs:    make(map[string]string),
		peerHostByKeyID:  make(map[string]string),
	}
}

func payloadToProto(p e2ee.EncryptedPayload) *wicketv1.EncryptedPayload {
	return &wicketv1.EncryptedPayload{
		CipherSuite: p.CipherSuite,
		Header:      p.Header,
		Nonce:       p.Nonce,
		Ciphertext:  p.Ciphertext,
	}
}

func payloadFromProto(p *wicketv1.EncryptedPayload) e2ee.EncryptedPayload {
	return e2ee.EncryptedPayload{
		CipherSuite: p.GetCipherSuite(),
		Header:      p.GetHeader(),
		Nonce:       p.GetNonce(),
		Ciphertext:  p.GetCiphertext(),
	}
}

func findPeerIDOnNode(t *testing.T, node *e2eNode, target *e2eNode, groupID string) string {
	t.Helper()

	contactsResp, err := node.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("%s ListContacts: %v", node.host, err)
	}
	for _, c := range contactsResp.GetContacts() {
		if c.GetBaseUrl() == target.baseURL {
			return c.GetId()
		}
	}
	if groupID != "" {
		memResp, mErr := node.clientCli.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
			ConversationId: groupID,
		})
		if mErr != nil {
			t.Fatalf("%s ListGroupMembers(%s): %v", node.host, groupID, mErr)
		}
		for _, m := range memResp.GetMembers() {
			if m.GetBaseUrl() == target.baseURL {
				return m.GetPeerId()
			}
		}
	}
	t.Fatalf("peer %s not found on %s (groupID=%q)", target.host, node.host, groupID)
	return ""
}

func e2eeEncryptPairwise(
	t *testing.T,
	sender *e2eNode,
	receiver *e2eNode,
	groupID string,
	cipherSuite string,
	aadConvID string,
	msgID string,
	pt e2ee.InnerPlaintext,
) *wicketv1.EncryptedPayload {
	t.Helper()

	sender.e2ee.mu.Lock()
	defer sender.e2ee.mu.Unlock()

	senderKeyID := activeServerKey(t, sender).KeyID
	sess := sender.e2ee.dmSessions[receiver.host]
	if sess == nil {
		peerID := findPeerIDOnNode(t, sender, receiver, groupID)
		bundleResp, err := sender.clientCli.FetchPeerPreKeyBundle(t.Context(), &wicketv1.FetchPeerPreKeyBundleRequest{
			PeerId: peerID,
		})
		if err != nil {
			t.Fatalf("%s FetchPeerPreKeyBundle(%s): %v", sender.host, receiver.host, err)
		}
		b := bundleResp.GetBundle()
		bind := b.GetIdentityBinding()
		bobPub := e2ee.OwnerIdentityPublic{
			X25519Pub:   bind.GetIdentityX25519Pub(),
			MLKEM768Pub: bind.GetIdentityMlkem768Pub(),
			Ed25519Pub:  bind.GetIdentityEd25519Pub(),
		}
		recvServerKey := activeServerKey(t, receiver)
		var initMode e2ee.PQXDHInitMode = &e2ee.PQXDHInitSignedPreKeyOnly{}
		if b.GetOnetimePrekeyId() != 0 {
			initMode = &e2ee.PQXDHInitWithOneTimePreKey{
				ID:          b.GetOnetimePrekeyId(),
				X25519Pub:   b.GetOnetimePrekeyX25519Pub(),
				MLKEM768Pub: b.GetOnetimePrekeyMlkem768Pub(),
				Sig:         b.GetOnetimePrekeySig(),
			}
		}
		initRes, err := e2ee.PQXDHInitiate(e2ee.PQXDHInitParams{
			SuiteID:              recvServerKey.SuiteID,
			AliceSigningKeyID:    senderKeyID,
			BobSigningKeyID:      recvServerKey.KeyID,
			BobServerPubKey:      recvServerKey.PublicKey,
			BobBindingSigningKey: bind.GetSigningKeyId(),
			BobBindingSignature:  bind.GetServerSignature(),
			AliceIdentity:        sender.e2ee.identity,
			BobIdentityPub:       bobPub,
			BobSPKX25519Pub:      b.GetSignedPrekeyX25519Pub(),
			BobSPKMLKEM768Pub:    b.GetSignedPrekeyMlkem768Pub(),
			BobSPKSig:            b.GetSignedPrekeySig(),
			Mode:                 initMode,
		})
		if err != nil {
			t.Fatalf("PQXDHInitiate(%s -> %s): %v", sender.host, receiver.host, err)
		}
		bindingProto := sender.e2ee.bindingProto
		var cachedBind wicketv1.OwnerE2EEBinding
		if len(bindingProto) == 0 || proto.Unmarshal(bindingProto, &cachedBind) != nil || cachedBind.GetSigningKeyId() != senderKeyID {
			kvResp, kvErr := sender.clientCli.GetKeyVault(t.Context(), &wicketv1.GetKeyVaultRequest{})
			if kvErr != nil {
				t.Fatalf("GetKeyVault(%s): %v", sender.host, kvErr)
			}
			bindingProto, kvErr = proto.Marshal(kvResp.GetIdentityBinding())
			if kvErr != nil {
				t.Fatalf("marshal OwnerE2EEBinding(%s): %v", sender.host, kvErr)
			}
			sender.e2ee.bindingProto = bindingProto
		}
		sess, err = e2ee.NewInitiatorSession(initRes.SharedSecret, b.GetSignedPrekeyX25519Pub(), &e2ee.InitExt{
			OneTimePreKeyID:       initRes.OneTimePreKeyID,
			EphemeralX25519Pub:    initRes.EphemeralX25519Pub,
			KEMCiphertext:         initRes.KEMCiphertext,
			IdentityPub:           sender.e2ee.identity.Public(),
			OwnerE2EEBindingProto: bindingProto,
		})
		if err != nil {
			t.Fatalf("NewInitiatorSession(%s -> %s): %v", sender.host, receiver.host, err)
		}
		sender.e2ee.dmSessions[receiver.host] = sess
	}

	payload, err := sess.Encrypt(cipherSuite, sender.e2ee.identity.ID, receiver.e2ee.identity.ID, aadConvID, msgID, pt)
	if err != nil {
		t.Fatalf("DR Encrypt(%s -> %s, %s): %v", sender.host, receiver.host, msgID, err)
	}
	return payloadToProto(payload)
}

func e2eeDecryptPairwise(
	t *testing.T,
	receiver *e2eNode,
	sender *e2eNode,
	senderKeyID string,
	aadConvID string,
	msgID string,
	payload *wicketv1.EncryptedPayload,
) e2ee.InnerPlaintext {
	t.Helper()

	receiver.e2ee.mu.Lock()
	defer receiver.e2ee.mu.Unlock()

	p := payloadFromProto(payload)
	recipientKeyID := activeServerKey(t, receiver).KeyID
	sess := receiver.e2ee.dmSessions[sender.host]
	if sess == nil {
		hdr, err := e2ee.UnmarshalHeader(p.Header)
		if err != nil {
			t.Fatalf("UnmarshalHeader(%s -> %s): %v", sender.host, receiver.host, err)
		}
		if hdr.InitExt == nil {
			t.Fatalf("missing InitExt on initial DR message %s -> %s", sender.host, receiver.host)
		}
		var aliceBind wicketv1.OwnerE2EEBinding
		if err = proto.Unmarshal(hdr.InitExt.OwnerE2EEBindingProto, &aliceBind); err != nil {
			t.Fatalf("unmarshal InitExt OwnerE2EEBinding(%s -> %s): %v", sender.host, receiver.host, err)
		}
		senderServerKey := activeServerKey(t, sender)
		if senderServerKey.KeyID != senderKeyID {
			if row, kErr := sender.app.Store.Reader().GetServerKeyByKeyID(t.Context(), senderKeyID); kErr == nil {
				senderServerKey.SuiteID = row.SuiteID
				senderServerKey.KeyID = row.KeyID
				senderServerKey.PublicKey = row.PublicKey
			}
		}
		var respMode e2ee.PQXDHRespondMode = &e2ee.PQXDHRespondSignedPreKeyOnly{}
		if hdr.InitExt.OneTimePreKeyID != 0 {
			sec, ok := receiver.e2ee.opks[hdr.InitExt.OneTimePreKeyID]
			if !ok {
				t.Fatalf("unknown OPK ID %d on %s", hdr.InitExt.OneTimePreKeyID, receiver.host)
			}
			respMode = &e2ee.PQXDHRespondWithOneTimePreKey{
				ID:         hdr.InitExt.OneTimePreKeyID,
				X25519Priv: sec.xPriv,
				MLKEM768DK: sec.kemDK,
			}
		}
		sk, err := e2ee.PQXDHRespond(e2ee.PQXDHRespondParams{
			SuiteID:                senderServerKey.SuiteID,
			AliceSigningKeyID:      senderKeyID,
			BobSigningKeyID:        recipientKeyID,
			AliceServerPubKey:      senderServerKey.PublicKey,
			AliceBindingSigningKey: aliceBind.GetSigningKeyId(),
			AliceBindingSignature:  aliceBind.GetServerSignature(),
			AliceIdentityPub:       hdr.InitExt.IdentityPub,
			BobIdentity:            receiver.e2ee.identity,
			BobSPKX25519Priv:       receiver.e2ee.spkXPriv,
			BobSPKMLKEM768DK:       receiver.e2ee.spkKEMDK,
			Mode:                   respMode,
			EphemeralX25519Pub:     hdr.InitExt.EphemeralX25519Pub,
			KEMCiphertext:          hdr.InitExt.KEMCiphertext,
		})
		if err != nil {
			t.Fatalf("PQXDHRespond(%s -> %s): %v", sender.host, receiver.host, err)
		}
		sess, err = e2ee.NewResponderSession(sk, receiver.e2ee.spkXPriv)
		if err != nil {
			t.Fatalf("NewResponderSession(%s -> %s): %v", sender.host, receiver.host, err)
		}
		receiver.e2ee.dmSessions[sender.host] = sess
	}

	pt, err := sess.Decrypt(sender.e2ee.identity.ID, receiver.e2ee.identity.ID, aadConvID, msgID, p)
	if err != nil {
		t.Fatalf("DR Decrypt(%s -> %s, conv=%s, msg=%s): %v", sender.host, receiver.host, aadConvID, msgID, err)
	}
	return pt
}

func e2eeDecryptDM(t *testing.T, receiver, sender *e2eNode, msg *wicketv1.Message) string {
	t.Helper()

	receiver.e2ee.mu.Lock()
	if cached, ok := receiver.e2ee.decryptedMsgs[msg.GetId()]; ok {
		receiver.e2ee.mu.Unlock()
		return cached
	}
	receiver.e2ee.mu.Unlock()

	if len(msg.GetVaultNonce()) > 0 && len(msg.GetVaultCiphertext()) > 0 {
		pt, err := e2ee.DecryptVaultMessage(receiver.e2ee.masterKey, msg.GetConversationId(), msg.GetId(), msg.GetVaultNonce(), msg.GetVaultCiphertext())
		if err != nil {
			t.Fatalf("DecryptVaultMessage(%s, %s): %v", receiver.host, msg.GetId(), err)
		}
		receiver.e2ee.mu.Lock()
		receiver.e2ee.decryptedMsgs[msg.GetId()] = string(pt.Body)
		receiver.e2ee.mu.Unlock()
		return string(pt.Body)
	}

	// Sender's own DM message: fall back to sender vault cache if not yet populated.
	if msg.GetDirection() == wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING {
		t.Fatalf("outgoing DM %s missing vault ciphertext on %s", msg.GetId(), receiver.host)
	}

	pt := e2eeDecryptPairwise(t, receiver, sender, msg.GetSenderKeyId(), "", msg.GetId(), msg.GetTransitPayload())
	vNonce, vCT, err := e2ee.EncryptVaultMessage(receiver.e2ee.masterKey, msg.GetConversationId(), msg.GetId(), pt)
	if err != nil {
		t.Fatalf("EncryptVaultMessage on receive: %v", err)
	}
	if _, err = receiver.clientCli.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  msg.GetConversationId(),
		MessageId:       msg.GetId(),
		VaultNonce:      vNonce,
		VaultCiphertext: vCT,
	}); err != nil {
		t.Fatalf("SaveMessageVaultCiphertext(%s): %v", receiver.host, err)
	}
	receiver.e2ee.mu.Lock()
	receiver.e2ee.decryptedMsgs[msg.GetId()] = string(pt.Body)
	receiver.e2ee.mu.Unlock()
	return string(pt.Body)
}

// e2eeSendDMTo sends a DM encrypted with conversation_id="" in the pqxdh-dr-v1
// transit AAD (matching web/src/lib/e2ee/manager.ts), while the local History
// Vault binds senderConvID.
func e2eeSendDMTo(t *testing.T, sender, receiver *e2eNode, senderConvID, body string) *wicketv1.Message {
	t.Helper()

	msgID := uuid.NewV7().String()
	pt := e2ee.InnerPlaintext{
		ContentType: "text/plain",
		Body:        []byte(body),
	}
	transit := e2eeEncryptPairwise(t, sender, receiver, "", e2ee.CipherSuitePQXDHDR, "", msgID, pt)
	vNonce, vCT, err := e2ee.EncryptVaultMessage(sender.e2ee.masterKey, senderConvID, msgID, pt)
	if err != nil {
		t.Fatalf("EncryptVaultMessage: %v", err)
	}
	resp, err := sender.clientCli.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId:  senderConvID,
		MessageId:       msgID,
		TransitPayload:  transit,
		VaultNonce:      vNonce,
		VaultCiphertext: vCT,
	})
	if err != nil {
		t.Fatalf("%s SendMessage DM(%q): %v", sender.host, body, err)
	}
	sender.e2ee.mu.Lock()
	sender.e2ee.decryptedMsgs[msgID] = body
	sender.e2ee.mu.Unlock()
	return resp.GetMessage()
}

func e2eeCreateGroup(t *testing.T, creator *e2eNode, groupName string, invitees []*e2eNode, contactIDs []string) string {
	t.Helper()

	groupID := uuid.NewV7().String()
	mk, err := e2ee.NewGroupMetadataKey(1)
	if err != nil {
		t.Fatalf("NewGroupMetadataKey: %v", err)
	}
	encName, err := e2ee.EncryptGroupName(mk, groupID, groupName)
	if err != nil {
		t.Fatalf("EncryptGroupName(%q): %v", groupName, err)
	}
	metaBody, err := e2ee.MarshalGroupMetaBody(mk)
	if err != nil {
		t.Fatalf("MarshalGroupMetaBody: %v", err)
	}

	metaKeys := make([]*wicketv1.InviteeMetadataKey, 0, len(invitees))
	for i, inv := range invitees {
		invID := uuid.NewV7().String()
		encMK := e2eeEncryptPairwise(t, creator, inv, "", e2ee.CipherSuiteSKDist, groupID, invID, e2ee.InnerPlaintext{
			ContentType: e2ee.ContentTypeGroupMeta,
			Body:        metaBody,
		})
		metaKeys = append(metaKeys, &wicketv1.InviteeMetadataKey{
			ContactId:            contactIDs[i],
			InviteId:             invID,
			EncryptedMetadataKey: encMK,
		})
	}

	resp, err := creator.clientCli.CreateGroup(t.Context(), &wicketv1.CreateGroupRequest{
		GroupId:               groupID,
		ContactIds:            contactIDs,
		EncryptedName:         encName,
		EncryptedMetadataKeys: metaKeys,
	})
	if err != nil {
		t.Fatalf("%s CreateGroup(%q): %v", creator.host, groupName, err)
	}
	gotGroupID := resp.GetConversation().GetId()
	sk, err := e2ee.NewSenderKey(time.Now().UnixMilli())
	if err != nil {
		t.Fatalf("NewSenderKey: %v", err)
	}
	creator.e2ee.mu.Lock()
	creator.e2ee.groupMetaKeys[gotGroupID] = mk
	creator.e2ee.localSenderKeys[gotGroupID] = sk
	creator.e2ee.mu.Unlock()
	return gotGroupID
}

func e2eeInviteToGroup(t *testing.T, inviter, invitee *e2eNode, groupID, contactID string) string {
	t.Helper()

	inviter.e2ee.mu.Lock()
	mk, ok := inviter.e2ee.groupMetaKeys[groupID]
	inviter.e2ee.mu.Unlock()
	if !ok {
		t.Fatalf("%s missing GroupMetadataKey for %s", inviter.host, groupID)
	}
	metaBody, err := e2ee.MarshalGroupMetaBody(mk)
	if err != nil {
		t.Fatalf("MarshalGroupMetaBody: %v", err)
	}
	invID := uuid.NewV7().String()
	encMK := e2eeEncryptPairwise(t, inviter, invitee, groupID, e2ee.CipherSuiteSKDist, groupID, invID, e2ee.InnerPlaintext{
		ContentType: e2ee.ContentTypeGroupMeta,
		Body:        metaBody,
	})
	resp, err := inviter.clientCli.InviteToGroup(t.Context(), &wicketv1.InviteToGroupRequest{
		ConversationId:       groupID,
		ContactId:            contactID,
		InviteId:             invID,
		EncryptedMetadataKey: encMK,
	})
	if err != nil {
		t.Fatalf("%s InviteToGroup(%s): %v", inviter.host, invitee.host, err)
	}
	return resp.GetInvite().GetInviteId()
}

func e2eeEncryptGroupName(t *testing.T, node *e2eNode, groupID, name string) []byte {
	t.Helper()

	node.e2ee.mu.Lock()
	mk, ok := node.e2ee.groupMetaKeys[groupID]
	node.e2ee.mu.Unlock()
	if !ok {
		t.Fatalf("%s missing GroupMetadataKey for %s", node.host, groupID)
	}
	enc, err := e2ee.EncryptGroupName(mk, groupID, name)
	if err != nil {
		t.Fatalf("EncryptGroupName(%q): %v", name, err)
	}
	return enc
}

func e2eeDecryptGroupName(t *testing.T, node *e2eNode, groupID string, blob []byte) string {
	t.Helper()
	if len(blob) == 0 {
		return ""
	}
	node.e2ee.mu.Lock()
	mk, ok := node.e2ee.groupMetaKeys[groupID]
	node.e2ee.mu.Unlock()
	if !ok {
		return ""
	}
	name, err := e2ee.DecryptGroupName(mk, groupID, blob)
	if err != nil {
		t.Fatalf("%s DecryptGroupName(%s): %v", node.host, groupID, err)
	}
	return name
}

func e2eeRenameGroup(t *testing.T, actor *e2eNode, groupID, newName string) {
	t.Helper()

	encName := e2eeEncryptGroupName(t, actor, groupID, newName)
	if _, err := actor.clientCli.RenameGroup(t.Context(), &wicketv1.RenameGroupRequest{
		ConversationId: groupID,
		EncryptedName:  encName,
	}); err != nil {
		t.Fatalf("%s RenameGroup(%q): %v", actor.host, newName, err)
	}
}

func e2eeAcceptGroupInvite(
	t *testing.T,
	invitee *e2eNode,
	inviteeEvents *eventCollector,
	inviter *e2eNode,
	groupName string,
) string {
	t.Helper()

	var acceptedInvite *wicketv1.GroupInvite
	inviteeEvents.waitFor(t, fmt.Sprintf("%s GroupInviteReceived %s", invitee.host, groupName), func(ev *wicketv1.SubscribeEventsResponse) bool {
		gi := ev.GetGroupInviteReceived()
		if gi == nil {
			return false
		}
		inv := gi.GetInvite()
		if inv.GetEncryptedMetadataKey() == nil || len(inv.GetEncryptedName()) == 0 {
			return false
		}
		acceptedInvite = inv
		return true
	})

	invRow, err := invitee.app.Store.Reader().GetGroupInviteByInviteID(t.Context(), acceptedInvite.GetInviteId())
	if err != nil {
		t.Fatalf("%s lookup invite %s: %v", invitee.host, acceptedInvite.GetInviteId(), err)
	}
	pt := e2eeDecryptPairwise(
		t,
		invitee,
		inviter,
		invRow.InviterKeyID,
		acceptedInvite.GetGroupId(),
		acceptedInvite.GetInviteId(),
		acceptedInvite.GetEncryptedMetadataKey(),
	)
	mk, err := e2ee.UnmarshalGroupMetaBody(pt.Body)
	if err != nil {
		t.Fatalf("UnmarshalGroupMetaBody(%s): %v", invitee.host, err)
	}
	gotName, err := e2ee.DecryptGroupName(mk, acceptedInvite.GetGroupId(), acceptedInvite.GetEncryptedName())
	if err != nil {
		t.Fatalf("DecryptGroupName(%s): %v", invitee.host, err)
	}
	if gotName != groupName {
		t.Fatalf("%s decrypted invite group name = %q, want %q", invitee.host, gotName, groupName)
	}

	invitee.e2ee.mu.Lock()
	invitee.e2ee.groupMetaKeys[acceptedInvite.GetGroupId()] = mk
	if _, hasSK := invitee.e2ee.localSenderKeys[acceptedInvite.GetGroupId()]; !hasSK {
		sk, skErr := e2ee.NewSenderKey(time.Now().UnixMilli())
		if skErr != nil {
			invitee.e2ee.mu.Unlock()
			t.Fatalf("NewSenderKey(%s): %v", invitee.host, skErr)
		}
		invitee.e2ee.localSenderKeys[acceptedInvite.GetGroupId()] = sk
	}
	invitee.e2ee.mu.Unlock()

	resp, err := invitee.clientCli.RespondGroupInvite(t.Context(), &wicketv1.RespondGroupInviteRequest{
		InviteId: acceptedInvite.GetInviteId(),
		Accept:   true,
	})
	if err != nil {
		t.Fatalf("%s RespondGroupInvite(accept=true): %v", invitee.host, err)
	}
	convID := resp.GetConversation().GetId()
	if convID == "" {
		t.Fatalf("%s RespondGroupInvite returned empty conversation ID", invitee.host)
	}
	return convID
}

func e2eeEnsureSenderKeySent(t *testing.T, sender *e2eNode, groupID string, receivers []*e2eNode) {
	t.Helper()

	sender.e2ee.mu.Lock()
	sk, ok := sender.e2ee.localSenderKeys[groupID]
	if !ok {
		var err error
		sk, err = e2ee.NewSenderKey(time.Now().UnixMilli())
		if err != nil {
			sender.e2ee.mu.Unlock()
			t.Fatalf("NewSenderKey(%s, %s): %v", sender.host, groupID, err)
		}
		sender.e2ee.localSenderKeys[groupID] = sk
	}
	mk := sender.e2ee.groupMetaKeys[groupID]
	if sender.e2ee.sentSKTo[groupID] == nil {
		sender.e2ee.sentSKTo[groupID] = make(map[string]bool)
	}
	sender.e2ee.mu.Unlock()

	body, err := e2ee.MarshalSKDistBody(e2ee.SKDistMessage{
		ChainID:        sk.ChainID,
		ChainKey:       sk.ChainKey,
		Iteration:      sk.Iteration,
		MetaKeyVersion: mk.Version,
		MetaKey:        mk.Key,
	})
	if err != nil {
		t.Fatalf("MarshalSKDistBody: %v", err)
	}

	for _, r := range receivers {
		sender.e2ee.mu.Lock()
		already := sender.e2ee.sentSKTo[groupID][r.host]
		sender.e2ee.mu.Unlock()
		if already {
			continue
		}
		distID := uuid.NewV7().String()
		payload := e2eeEncryptPairwise(t, sender, r, groupID, e2ee.CipherSuiteSKDist, groupID, distID, e2ee.InnerPlaintext{
			ContentType: e2ee.ContentTypeSKDist,
			Body:        body,
		})
		peerID := findPeerIDOnNode(t, sender, r, groupID)
		if _, err = sender.clientCli.SendSenderKeyDistribution(t.Context(), &wicketv1.SendSenderKeyDistributionRequest{
			GroupId:        groupID,
			PeerId:         peerID,
			DistributionId: distID,
			Payload:        payload,
		}); err != nil {
			t.Fatalf("%s SendSenderKeyDistribution(%s): %v", sender.host, r.host, err)
		}
		sender.e2ee.mu.Lock()
		sender.e2ee.sentSKTo[groupID][r.host] = true
		sender.e2ee.mu.Unlock()
	}
}

func e2eeConsumePendingSKDist(t *testing.T, receiver *e2eNode, peersByBaseURL map[string]*e2eNode) {
	t.Helper()

	resp, err := receiver.clientCli.ListPendingSenderKeyDistributions(t.Context(), &wicketv1.ListPendingSenderKeyDistributionsRequest{})
	if err != nil {
		t.Fatalf("%s ListPendingSenderKeyDistributions: %v", receiver.host, err)
	}
	for _, dist := range resp.GetDistributions() {
		sender := peersByBaseURL[dist.GetSenderPeerId()]
		if sender == nil {
			// Match by peer ID via ListGroupMembers.
			memResp, mErr := receiver.clientCli.ListGroupMembers(t.Context(), &wicketv1.ListGroupMembersRequest{
				ConversationId: dist.GetGroupId(),
			})
			if mErr == nil {
				for _, m := range memResp.GetMembers() {
					if m.GetPeerId() == dist.GetSenderPeerId() {
						sender = peersByBaseURL[m.GetBaseUrl()]
						break
					}
				}
			}
		}
		if sender == nil {
			continue
		}
		pt := e2eeDecryptPairwise(t, receiver, sender, dist.GetSenderKeyId(), dist.GetGroupId(), dist.GetDistributionId(), dist.GetPayload())
		skMsg, umErr := e2ee.UnmarshalSKDistBody(pt.Body)
		if umErr != nil {
			t.Fatalf("UnmarshalSKDistBody(%s): %v", receiver.host, umErr)
		}
		receiver.e2ee.mu.Lock()
		if receiver.e2ee.remoteSenderKeys[dist.GetGroupId()] == nil {
			receiver.e2ee.remoteSenderKeys[dist.GetGroupId()] = make(map[string]*e2ee.SenderKeyState)
		}
		receiver.e2ee.remoteSenderKeys[dist.GetGroupId()][sender.host] = e2ee.NewSenderKeyFromDist(skMsg, dist.GetCreatedAtUnixMs())
		receiver.e2ee.mu.Unlock()
		if _, ackErr := receiver.clientCli.AckSenderKeyDistribution(t.Context(), &wicketv1.AckSenderKeyDistributionRequest{
			DistributionId: dist.GetDistributionId(),
		}); ackErr != nil {
			t.Fatalf("%s AckSenderKeyDistribution: %v", receiver.host, ackErr)
		}
	}
}

func e2eeSendGroup(t *testing.T, sender *e2eNode, groupID, body string, receivers []*e2eNode) *wicketv1.Message {
	t.Helper()

	e2eeEnsureSenderKeySent(t, sender, groupID, receivers)

	msgID := uuid.NewV7().String()
	pt := e2ee.InnerPlaintext{
		ContentType: "text/plain",
		Body:        []byte(body),
	}
	sender.e2ee.mu.Lock()
	sk := sender.e2ee.localSenderKeys[groupID]
	transit, err := sk.Encrypt(sender.e2ee.identity.ID, groupID, msgID, sender.e2ee.identity.Ed25519Priv, pt)
	sender.e2ee.mu.Unlock()
	if err != nil {
		t.Fatalf("%s SenderKey Encrypt(%q): %v", sender.host, body, err)
	}
	vNonce, vCT, err := e2ee.EncryptVaultMessage(sender.e2ee.masterKey, groupID, msgID, pt)
	if err != nil {
		t.Fatalf("EncryptVaultMessage(group): %v", err)
	}
	resp, err := sender.clientCli.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId:  groupID,
		MessageId:       msgID,
		TransitPayload:  payloadToProto(transit),
		VaultNonce:      vNonce,
		VaultCiphertext: vCT,
	})
	if err != nil {
		t.Fatalf("%s SendMessage group(%q): %v", sender.host, body, err)
	}
	sender.e2ee.mu.Lock()
	sender.e2ee.decryptedMsgs[msgID] = body
	sender.e2ee.mu.Unlock()
	return resp.GetMessage()
}

func e2eeWaitForSenderKey(t *testing.T, receiver, sender *e2eNode, groupID string, peersByBaseURL map[string]*e2eNode) {
	t.Helper()
	waitUntil(t, fmt.Sprintf("%s receives SenderKey from %s", receiver.host, sender.host), func() bool {
		e2eeConsumePendingSKDist(t, receiver, peersByBaseURL)
		receiver.e2ee.mu.Lock()
		defer receiver.e2ee.mu.Unlock()
		return receiver.e2ee.remoteSenderKeys[groupID][sender.host] != nil
	})
}

func e2eeDecryptGroup(t *testing.T, receiver *e2eNode, sender *e2eNode, msg *wicketv1.Message, peersByBaseURL map[string]*e2eNode) string {
	t.Helper()

	receiver.e2ee.mu.Lock()
	if cached, ok := receiver.e2ee.decryptedMsgs[msg.GetId()]; ok {
		receiver.e2ee.mu.Unlock()
		return cached
	}
	receiver.e2ee.mu.Unlock()

	if len(msg.GetVaultNonce()) > 0 && len(msg.GetVaultCiphertext()) > 0 {
		pt, err := e2ee.DecryptVaultMessage(receiver.e2ee.masterKey, msg.GetConversationId(), msg.GetId(), msg.GetVaultNonce(), msg.GetVaultCiphertext())
		if err != nil {
			t.Fatalf("DecryptVaultMessage(group %s): %v", msg.GetId(), err)
		}
		receiver.e2ee.mu.Lock()
		receiver.e2ee.decryptedMsgs[msg.GetId()] = string(pt.Body)
		receiver.e2ee.mu.Unlock()
		return string(pt.Body)
	}

	e2eeWaitForSenderKey(t, receiver, sender, msg.GetConversationId(), peersByBaseURL)

	receiver.e2ee.mu.Lock()
	sk := receiver.e2ee.remoteSenderKeys[msg.GetConversationId()][sender.host]
	pt, err := sk.Decrypt(sender.e2ee.identity.ID, msg.GetConversationId(), msg.GetId(), sender.e2ee.identity.Ed25519Pub, payloadFromProto(msg.GetTransitPayload()))
	receiver.e2ee.mu.Unlock()
	if err != nil {
		t.Fatalf("%s SenderKey Decrypt(%s -> %s, msg=%s): %v", receiver.host, sender.host, receiver.host, msg.GetId(), err)
	}

	vNonce, vCT, err := e2ee.EncryptVaultMessage(receiver.e2ee.masterKey, msg.GetConversationId(), msg.GetId(), pt)
	if err != nil {
		t.Fatalf("EncryptVaultMessage on group receive: %v", err)
	}
	if _, err = receiver.clientCli.SaveMessageVaultCiphertext(t.Context(), &wicketv1.SaveMessageVaultCiphertextRequest{
		ConversationId:  msg.GetConversationId(),
		MessageId:       msg.GetId(),
		VaultNonce:      vNonce,
		VaultCiphertext: vCT,
	}); err != nil {
		t.Fatalf("SaveMessageVaultCiphertext(group): %v", err)
	}
	receiver.e2ee.mu.Lock()
	receiver.e2ee.decryptedMsgs[msg.GetId()] = string(pt.Body)
	receiver.e2ee.mu.Unlock()
	return string(pt.Body)
}

func e2eeFakeEncryptedName(label string) []byte {
	out := make([]byte, peercrypto.MinEncryptedNameBytes+8)
	binary.BigEndian.PutUint32(out[0:4], 1)
	copy(out[4:], label)
	return out
}

func e2eeNodeMap(nodes ...*e2eNode) map[string]*e2eNode {
	m := make(map[string]*e2eNode, len(nodes))
	for _, n := range nodes {
		m[n.baseURL] = n
	}
	return m
}

func e2eeWaitForDMMessage(t *testing.T, receiver, sender *e2eNode, events *eventCollector, convID, wantBody string) {
	t.Helper()
	events.waitFor(t, fmt.Sprintf("%s receives DM %q", receiver.host, wantBody), func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		if mc == nil || mc.GetMessage().GetIsSystem() || mc.GetMessage().GetConversationId() != convID {
			return false
		}
		if mc.GetMessage().GetDirection() != wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING {
			return false
		}
		return e2eeDecryptDM(t, receiver, sender, mc.GetMessage()) == wantBody
	})
}

func e2eeWaitForGroupMessage(t *testing.T, receiver, sender *e2eNode, events *eventCollector, convID, wantBody string, peers map[string]*e2eNode) *wicketv1.Message {
	t.Helper()
	var found *wicketv1.Message
	events.waitFor(t, fmt.Sprintf("%s receives group msg %q", receiver.host, wantBody), func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		if mc == nil || mc.GetMessage().GetIsSystem() || mc.GetMessage().GetConversationId() != convID {
			return false
		}
		if mc.GetMessage().GetDirection() != wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING {
			return false
		}
		if mc.GetMessage().GetSenderBaseUrl() != sender.baseURL {
			return false
		}
		got := e2eeDecryptGroup(t, receiver, sender, mc.GetMessage(), peers)
		if got == wantBody {
			found = mc.GetMessage()
			return true
		}
		return false
	})
	return found
}

func e2eeHasGroupRenamedEvent(t *testing.T, node *e2eNode, groupID, wantName string) bool {
	t.Helper()
	resp, err := node.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: groupID,
		Limit:          50,
	})
	if err != nil {
		return false
	}
	for _, m := range resp.GetMessages() {
		se := m.GetSystemEvent()
		if m.GetIsSystem() && se != nil && se.GetType() == "GROUP_RENAMED" && len(se.GetEncryptedNewName()) > 0 {
			if e2eeDecryptGroupName(t, node, groupID, se.GetEncryptedNewName()) == wantName {
				return true
			}
		}
	}
	return false
}
