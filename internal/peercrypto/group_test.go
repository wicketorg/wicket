package peercrypto_test

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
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
		GroupName:        "Engineering",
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

	// Tampering with any field fails verification.
	tampered := proto.CloneOf(signed)
	tampered.GroupName = "Tampered"
	if verifyErr := peercrypto.VerifyGroupSnapshot(reg, tampered, pub); !errors.Is(verifyErr, peercrypto.ErrInvalidSignature) {
		t.Fatalf("tampered name err = %v, want ErrInvalidSignature", verifyErr)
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
		GroupName:         "Fifty Member Group",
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
