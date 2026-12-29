package peercrypto_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

func genRotationKey(t *testing.T) (suiteID, keyID string, pub, priv []byte) {
	t.Helper()
	reg := peercrypto.DefaultRegistry()
	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("get suite: %v", err)
	}
	pub, priv, err = suite.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return suite.ID(), peercrypto.KeyID(suite.ID(), pub), pub, priv
}

func TestKeyRotationStatementSignAndVerify(t *testing.T) {
	t.Parallel()
	reg := peercrypto.DefaultRegistry()
	suiteID, k1ID, k1Pub, k1Priv := genRotationKey(t)
	_, k2ID, k2Pub, k2Priv := genRotationKey(t)
	_, attackerID, attackerPub, attackerPriv := genRotationKey(t)
	nowMs := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC).UnixMilli()

	stmt, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k1ID, k1Priv, k2Pub, k2Priv, nowMs)
	if err != nil {
		t.Fatalf("SignKeyRotationStatement: %v", err)
	}
	gotNewID, err := peercrypto.VerifyKeyRotationStatement(reg, stmt, suiteID, k1Pub)
	if err != nil {
		t.Fatalf("VerifyKeyRotationStatement: %v", err)
	}
	if gotNewID != k2ID {
		t.Fatalf("got new key ID %q, want %q", gotNewID, k2ID)
	}

	t.Run("self-rotation rejected", func(t *testing.T) {
		if _, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k1ID, k1Priv, k1Pub, k1Priv, nowMs); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("suite mismatch rejected", func(t *testing.T) {
		if _, err := peercrypto.VerifyKeyRotationStatement(reg, stmt, "other-suite", k1Pub); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("tampered timestamp rejected", func(t *testing.T) {
		tampered := &wicketv1.KeyRotationStatement{
			SuiteId:         stmt.GetSuiteId(),
			OldKeyId:        stmt.GetOldKeyId(),
			NewPublicKey:    bytes.Clone(stmt.GetNewPublicKey()),
			RotatedAtUnixMs: stmt.GetRotatedAtUnixMs() + 1,
			OldSignature:    bytes.Clone(stmt.GetOldSignature()),
			NewSignature:    bytes.Clone(stmt.GetNewSignature()),
		}
		if _, err := peercrypto.VerifyKeyRotationStatement(reg, tampered, suiteID, k1Pub); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("forged old_signature rejected", func(t *testing.T) {
		forged, err := peercrypto.SignKeyRotationStatement(reg, suiteID, attackerID, attackerPriv, k2Pub, k2Priv, nowMs)
		if err != nil {
			t.Fatalf("SignKeyRotationStatement forged: %v", err)
		}
		forged.OldKeyId = k1ID
		if _, err := peercrypto.VerifyKeyRotationStatement(reg, forged, suiteID, k1Pub); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
		_ = attackerPub
	})

	t.Run("forged new_signature rejected", func(t *testing.T) {
		bad := &wicketv1.KeyRotationStatement{
			SuiteId:         stmt.GetSuiteId(),
			OldKeyId:        stmt.GetOldKeyId(),
			NewPublicKey:    bytes.Clone(stmt.GetNewPublicKey()),
			RotatedAtUnixMs: stmt.GetRotatedAtUnixMs(),
			OldSignature:    bytes.Clone(stmt.GetOldSignature()),
			NewSignature:    bytes.Clone(stmt.GetOldSignature()),
		}
		if _, err := peercrypto.VerifyKeyRotationStatement(reg, bad, suiteID, k1Pub); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})
}

func TestVerifyRotationChain(t *testing.T) {
	t.Parallel()
	reg := peercrypto.DefaultRegistry()
	suiteID, k1ID, k1Pub, k1Priv := genRotationKey(t)
	_, k2ID, k2Pub, k2Priv := genRotationKey(t)
	_, k3ID, k3Pub, k3Priv := genRotationKey(t)
	_, k4ID, k4Pub, k4Priv := genRotationKey(t)
	nowMs := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC).UnixMilli()

	s12, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k1ID, k1Priv, k2Pub, k2Priv, nowMs)
	if err != nil {
		t.Fatal(err)
	}
	s23, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k2ID, k2Priv, k3Pub, k3Priv, nowMs+1000)
	if err != nil {
		t.Fatal(err)
	}
	s34, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k3ID, k3Priv, k4Pub, k4Priv, nowMs+2000)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("full multi-hop chain from K1 to K3", func(t *testing.T) {
		hops, err := peercrypto.VerifyRotationChain(reg, suiteID, k1Pub, []*wicketv1.KeyRotationStatement{s12, s23}, k3ID)
		if err != nil {
			t.Fatalf("VerifyRotationChain: %v", err)
		}
		if len(hops) != 2 || hops[0].NewKeyID != k2ID || hops[1].NewKeyID != k3ID {
			t.Fatalf("unexpected hops: %+v", hops)
		}
	})

	t.Run("starts from mid-chain pinned K2", func(t *testing.T) {
		hops, err := peercrypto.VerifyRotationChain(reg, suiteID, k2Pub, []*wicketv1.KeyRotationStatement{s12, s23}, k3ID)
		if err != nil {
			t.Fatalf("VerifyRotationChain mid-chain: %v", err)
		}
		if len(hops) != 1 || hops[0].OldKeyID != k2ID || hops[0].NewKeyID != k3ID {
			t.Fatalf("unexpected hops: %+v", hops)
		}
	})

	t.Run("disjoint chain rejected", func(t *testing.T) {
		if _, err := peercrypto.VerifyRotationChain(reg, suiteID, k1Pub, []*wicketv1.KeyRotationStatement{s12, s34}, k4ID); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("target not reached rejected", func(t *testing.T) {
		if _, err := peercrypto.VerifyRotationChain(reg, suiteID, k1Pub, []*wicketv1.KeyRotationStatement{s12}, k3ID); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("cycle rejected", func(t *testing.T) {
		s21, err := peercrypto.SignKeyRotationStatement(reg, suiteID, k2ID, k2Priv, k1Pub, k1Priv, nowMs+3000)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peercrypto.VerifyRotationChain(reg, suiteID, k1Pub, []*wicketv1.KeyRotationStatement{s12, s21}, k3ID); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})

	t.Run("exceeds max chain length rejected", func(t *testing.T) {
		long := make([]*wicketv1.KeyRotationStatement, peercrypto.MaxRotationChainLen+1)
		if _, err := peercrypto.VerifyRotationChain(reg, suiteID, k1Pub, long, k2ID); !errors.Is(err, peercrypto.ErrInvalidKeyRotation) {
			t.Fatalf("expected ErrInvalidKeyRotation, got %v", err)
		}
	})
}

func TestOwnerE2EEBindingSignAndVerify(t *testing.T) {
	t.Parallel()
	reg := peercrypto.DefaultRegistry()
	suiteID, k1ID, k1Pub, k1Priv := genRotationKey(t)
	_, _, k2Pub, _ := genRotationKey(t)

	raw := &wicketv1.OwnerE2EEBinding{
		IdentityX25519Pub:   bytes.Repeat([]byte{0x01}, 32),
		IdentityMlkem768Pub: bytes.Repeat([]byte{0x02}, 64),
		IdentityEd25519Pub:  bytes.Repeat([]byte{0x03}, 32),
	}
	signed, err := peercrypto.SignOwnerE2EEBinding(reg, suiteID, k1ID, k1Priv, raw)
	if err != nil {
		t.Fatalf("SignOwnerE2EEBinding: %v", err)
	}
	if err := peercrypto.VerifyOwnerE2EEBinding(reg, suiteID, k1Pub, signed); err != nil {
		t.Fatalf("VerifyOwnerE2EEBinding: %v", err)
	}
	if err := peercrypto.VerifyOwnerE2EEBinding(reg, suiteID, k2Pub, signed); !errors.Is(err, peercrypto.ErrInvalidOwnerE2EEBinding) {
		t.Fatalf("expected ErrInvalidOwnerE2EEBinding for wrong key, got %v", err)
	}

	tampered := &wicketv1.OwnerE2EEBinding{
		IdentityX25519Pub:   bytes.Repeat([]byte{0xFF}, 32),
		IdentityMlkem768Pub: bytes.Clone(signed.GetIdentityMlkem768Pub()),
		IdentityEd25519Pub:  bytes.Clone(signed.GetIdentityEd25519Pub()),
		SigningKeyId:        signed.GetSigningKeyId(),
		ServerSignature:     bytes.Clone(signed.GetServerSignature()),
	}
	if err := peercrypto.VerifyOwnerE2EEBinding(reg, suiteID, k1Pub, tampered); !errors.Is(err, peercrypto.ErrInvalidOwnerE2EEBinding) {
		t.Fatalf("expected ErrInvalidOwnerE2EEBinding for tampered binding, got %v", err)
	}
}
