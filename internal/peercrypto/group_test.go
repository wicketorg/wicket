package peercrypto_test

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

func TestGroupInviteProofSignAndVerify(t *testing.T) {
	t.Parallel()

	reg := peercrypto.DefaultRegistry()
	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	proof := &wicketv1.GroupInviteProof{
		InviteId:        "inv-1",
		GroupId:         "grp-1",
		SuiteId:         suite.ID(),
		InviterKeyId:    peercrypto.KeyID(suite.ID(), pub),
		InviteeBaseUrl:  "https://bob.example.com",
		InviteeKeyId:    peercrypto.KeyID(suite.ID(), otherPub),
		IssuedAtUnixMs:  1699999000000,
		ExpiresAtUnixMs: 1700000000000,
	}

	signed, err := peercrypto.SignGroupInviteProof(reg, proof, priv)
	if err != nil {
		t.Fatalf("SignGroupInviteProof: %v", err)
	}
	if len(proof.GetSignature()) != 0 {
		t.Fatal("SignGroupInviteProof mutated input proof")
	}

	if err := peercrypto.VerifyGroupInviteProof(reg, signed, pub); err != nil {
		t.Fatalf("VerifyGroupInviteProof: %v", err)
	}

	// Wrong public key triggers ErrKeyIDMismatch.
	if err := peercrypto.VerifyGroupInviteProof(reg, signed, otherPub); !errors.Is(err, peercrypto.ErrKeyIDMismatch) {
		t.Fatalf("wrong key err = %v, want ErrKeyIDMismatch", err)
	}

	// Tampering with any signed field invalidates the signature.
	tampered := proto.CloneOf(signed)
	tampered.InviteeBaseUrl = "https://evil.example.com"
	if err := peercrypto.VerifyGroupInviteProof(reg, tampered, pub); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered url err = %v, want ErrInvalidSignature", err)
	}

	tamperedExpiry := proto.CloneOf(signed)
	tamperedExpiry.ExpiresAtUnixMs++
	if err := peercrypto.VerifyGroupInviteProof(reg, tamperedExpiry, pub); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered expiry err = %v, want ErrInvalidSignature", err)
	}

	tamperedIssued := proto.CloneOf(signed)
	tamperedIssued.IssuedAtUnixMs--
	if err := peercrypto.VerifyGroupInviteProof(reg, tamperedIssued, pub); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered issued_at err = %v, want ErrInvalidSignature", err)
	}

	invalidWindow := proto.CloneOf(proof)
	invalidWindow.IssuedAtUnixMs = invalidWindow.ExpiresAtUnixMs
	if _, err := peercrypto.SignGroupInviteProof(reg, invalidWindow, priv); !errors.Is(err, peercrypto.ErrInvalidGroupInviteProof) {
		t.Fatalf("issued_at == expires_at err = %v, want ErrInvalidGroupInviteProof", err)
	}
}

func testEncryptedName(b byte) []byte {
	out := make([]byte, peercrypto.MinEncryptedNameBytes+8)
	out[3] = 1 // epoch 1
	for i := 4; i < len(out); i++ {
		out[i] = b
	}
	return out
}

func TestGroupSnapshotSignVerifyDeterministicAndSize(t *testing.T) {
	t.Parallel()

	reg := peercrypto.DefaultRegistry()
	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	snap := &wicketv1.GroupSnapshot{
		GroupId:          "grp-1",
		EncryptedName:    testEncryptedName(0x11),
		SnapshotAtUnixMs: 1700000000000,
		SuiteId:          suite.ID(),
		SignerKeyId:      peercrypto.KeyID(suite.ID(), pub),
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://charlie.example.com", DisplayName: "Charlie", KeyId: "key-c", Role: "member"},
			{BaseUrl: "https://alice.example.com", DisplayName: "Alice", KeyId: peercrypto.KeyID(suite.ID(), pub), Role: "admin"},
			{BaseUrl: "https://bob.example.com", DisplayName: "Bob", KeyId: "key-b", Role: "member"},
		},
		IncludedEventIds:  []string{"ev-2", "ev-1", "ev-2"},
		ConsumedInviteIds: []string{"inv-b", "inv-a", "inv-a"},
	}

	signed, err := peercrypto.SignGroupSnapshot(reg, snap, priv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot: %v", err)
	}

	// Verify succeeds on the signed snapshot.
	if verifyErr := peercrypto.VerifyGroupSnapshot(reg, signed, pub); verifyErr != nil {
		t.Fatalf("VerifyGroupSnapshot: %v", verifyErr)
	}

	// Verify succeeds even if slices are reordered in transit.
	reordered := proto.CloneOf(signed)
	reordered.Roster[0], reordered.Roster[2] = reordered.Roster[2], reordered.Roster[0]
	reordered.IncludedEventIds[0], reordered.IncludedEventIds[1] = reordered.IncludedEventIds[1], reordered.IncludedEventIds[0]
	reordered.ConsumedInviteIds[0], reordered.ConsumedInviteIds[1] = reordered.ConsumedInviteIds[1], reordered.ConsumedInviteIds[0]
	if verifyErr := peercrypto.VerifyGroupSnapshot(reg, reordered, pub); verifyErr != nil {
		t.Fatalf("VerifyGroupSnapshot reordered: %v", verifyErr)
	}

	// Tampering with any field fails snapshot_hash check.
	tampered := proto.CloneOf(signed)
	tampered.EncryptedName = testEncryptedName(0x22)
	if verifyErr := peercrypto.VerifyGroupSnapshot(reg, tampered, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidGroupSnapshot) {
		t.Fatalf("tampered name err = %v, want ErrInvalidGroupSnapshot", verifyErr)
	}

	// Updating snapshot_hash to match tampered content still fails signature check.
	tamperedRehashed := proto.CloneOf(tampered)
	newHash, hashErr := peercrypto.SnapshotHash(tamperedRehashed)
	if hashErr != nil {
		t.Fatalf("SnapshotHash: %v", hashErr)
	}
	tamperedRehashed.SnapshotHash = newHash
	if verifyErr := peercrypto.VerifyGroupSnapshot(reg, tamperedRehashed, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered rehashed err = %v, want ErrInvalidSignature", verifyErr)
	}

	// 50-member snapshot serializes well under peerclient.MaxBodyBytes (~10 KB).
	roster50 := make([]*wicketv1.GroupMemberRef, 0, 50)
	for i := range 50 {
		role := "member"
		keyID := fmt.Sprintf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%02d", i)
		if i == 0 {
			role = "admin"
			keyID = peercrypto.KeyID(suite.ID(), pub)
		}
		roster50 = append(roster50, &wicketv1.GroupMemberRef{
			BaseUrl:     fmt.Sprintf("https://member-%02d.chat.example.com", i),
			DisplayName: fmt.Sprintf("Member Number %02d", i),
			KeyId:       keyID,
			Role:        role,
		})
	}
	bigSnap := &wicketv1.GroupSnapshot{
		GroupId:           "0195a3d4-0000-7000-8000-000000000001",
		EncryptedName:     testEncryptedName(0x33),
		SnapshotAtUnixMs:  1700000000000,
		SuiteId:           suite.ID(),
		SignerKeyId:       peercrypto.KeyID(suite.ID(), pub),
		Roster:            roster50,
		IncludedEventIds:  []string{"0195a3d4-0000-7000-8000-000000000002"},
		ConsumedInviteIds: []string{"0195a3d4-0000-7000-8000-000000000003"},
	}
	signedBig, err := peercrypto.SignGroupSnapshot(reg, bigSnap, priv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(50): %v", err)
	}
	raw, err := proto.Marshal(signedBig)
	if err != nil {
		t.Fatalf("proto.Marshal(50): %v", err)
	}
	if len(raw) >= peerclient.MaxBodyBytes {
		t.Fatalf("50-member snapshot size %d >= MaxBodyBytes (%d)", len(raw), peerclient.MaxBodyBytes)
	}
	if len(raw) > 20*1024 {
		t.Fatalf("50-member snapshot size %d unexpectedly large (expected ~10 KB)", len(raw))
	}
}

func TestGroupEventSignVerifyAndContentAddressedID(t *testing.T) {
	t.Parallel()

	reg := peercrypto.DefaultRegistry()
	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherPub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}

	raw := &wicketv1.DeliverGroupEventRequest{
		GroupId:         "0195a3d4-0000-7000-8000-000000000010",
		EventType:       "GROUP_RENAMED",
		ActorKeyId:      peercrypto.KeyID(suite.ID(), pub),
		EncryptedName:   testEncryptedName(0x44),
		TimestampUnixMs: 1700000000000,
	}
	signed, err := peercrypto.SignGroupEvent(reg, suite.ID(), priv, raw)
	if err != nil {
		t.Fatalf("SignGroupEvent: %v", err)
	}
	if signed.GetEventId() == "" || len(signed.GetEventSignature()) == 0 {
		t.Fatal("SignGroupEvent did not populate event_id and event_signature")
	}
	if raw.GetEventId() != "" || len(raw.GetEventSignature()) != 0 {
		t.Fatal("SignGroupEvent mutated input event")
	}
	if verifyErr := peercrypto.VerifyGroupEvent(reg, suite.ID(), signed, pub); verifyErr != nil {
		t.Fatalf("VerifyGroupEvent: %v", verifyErr)
	}

	// Wrong public key -> ErrKeyIDMismatch.
	if verifyErr := peercrypto.VerifyGroupEvent(reg, suite.ID(), signed, otherPub); !errors.Is(verifyErr, peercrypto.ErrKeyIDMismatch) {
		t.Fatalf("wrong key err = %v, want ErrKeyIDMismatch", verifyErr)
	}

	// Mismatched event_id -> ErrInvalidGroupEvent.
	badID := proto.CloneOf(signed)
	badID.EventId = "not-the-content-hash"
	if verifyErr := peercrypto.VerifyGroupEvent(reg, suite.ID(), badID, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidGroupEvent) {
		t.Fatalf("bad event_id err = %v, want ErrInvalidGroupEvent", verifyErr)
	}

	// Tampered field with recomputed event_id -> ErrInvalidSignature.
	tampered := proto.CloneOf(signed)
	tampered.EncryptedName = testEncryptedName(0x55)
	rehashedID, hashErr := peercrypto.GroupEventID(tampered)
	if hashErr != nil {
		t.Fatalf("GroupEventID(tampered): %v", hashErr)
	}
	tampered.EventId = rehashedID
	if verifyErr := peercrypto.VerifyGroupEvent(reg, suite.ID(), tampered, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered rehashed event err = %v, want ErrInvalidSignature", verifyErr)
	}

	// Empty signature -> ErrInvalidGroupEvent.
	unsigned := proto.CloneOf(signed)
	unsigned.EventSignature = nil
	if verifyErr := peercrypto.VerifyGroupEvent(reg, suite.ID(), unsigned, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidGroupEvent) {
		t.Fatalf("unsigned event err = %v, want ErrInvalidGroupEvent", verifyErr)
	}
}

func TestGroupSnapshotPrevHashOwnerRoleAndIncludedEventCap(t *testing.T) {
	t.Parallel()

	reg := peercrypto.DefaultRegistry()
	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	ownerKeyID := peercrypto.KeyID(suite.ID(), pub)
	snap := &wicketv1.GroupSnapshot{
		GroupId:          "0195a3d4-0000-7000-8000-000000000020",
		EncryptedName:    testEncryptedName(0x66),
		SnapshotAtUnixMs: 1700000000000,
		SuiteId:          suite.ID(),
		SignerKeyId:      ownerKeyID,
		PrevSnapshotHash: "prev-hash-abc",
		Roster: []*wicketv1.GroupMemberRef{
			{BaseUrl: "https://owner.example.com", DisplayName: "Owner", KeyId: ownerKeyID, Role: "owner"},
			{BaseUrl: "https://admin.example.com", DisplayName: "Admin", KeyId: "admin-key", Role: "admin"},
			{BaseUrl: "https://member.example.com", DisplayName: "Member", KeyId: "member-key", Role: "member"},
		},
	}
	signed, err := peercrypto.SignGroupSnapshot(reg, snap, priv)
	if err != nil {
		t.Fatalf("SignGroupSnapshot(owner): %v", err)
	}
	if err = peercrypto.VerifyGroupSnapshot(reg, signed, pub); err != nil {
		t.Fatalf("VerifyGroupSnapshot(owner): %v", err)
	}

	// Mutating prev_snapshot_hash invalidates snapshot_hash.
	tamperedPrev := proto.CloneOf(signed)
	tamperedPrev.PrevSnapshotHash = "different-prev"
	if err = peercrypto.VerifyGroupSnapshot(reg, tamperedPrev, pub); !errors.Is(err, peercrypto.ErrInvalidGroupSnapshot) {
		t.Fatalf("tampered prev_snapshot_hash err = %v, want ErrInvalidGroupSnapshot", err)
	}

	// >200 included_event_ids rejected.
	tooMany := make([]string, peercrypto.MaxSnapshotIncludedEventIDs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("ev-%03d", i)
	}
	snap.IncludedEventIds = tooMany
	if _, err = peercrypto.SignGroupSnapshot(reg, snap, priv); !errors.Is(err, peercrypto.ErrInvalidGroupSnapshot) {
		t.Fatalf("SignGroupSnapshot(>200 events) err = %v, want ErrInvalidGroupSnapshot", err)
	}
}
