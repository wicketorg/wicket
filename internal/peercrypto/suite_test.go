package peercrypto_test

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/wicketorg/wicket/internal/peercrypto"
)

func TestDefaultRegistry(t *testing.T) {
	t.Parallel()

	reg := peercrypto.DefaultRegistry()
	if reg == nil {
		t.Fatal("DefaultRegistry() returned nil")
	}

	ids := reg.SupportedIDs()
	want := []string{peercrypto.SuiteIDMLDSA65Ed25519V1}
	if !slices.Equal(ids, want) {
		t.Fatalf("SupportedIDs() = %v, want %v", ids, want)
	}

	suite, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("Get(%q) unexpected error: %v", peercrypto.SuiteIDMLDSA65Ed25519V1, err)
	}
	if suite.ID() != peercrypto.SuiteIDMLDSA65Ed25519V1 {
		t.Fatalf("suite.ID() = %q, want %q", suite.ID(), peercrypto.SuiteIDMLDSA65Ed25519V1)
	}

	_, err = reg.Get("unknown-suite-v1")
	if !errors.Is(err, peercrypto.ErrUnknownSuite) {
		t.Fatalf("Get(unknown) error = %v, want ErrUnknownSuite", err)
	}
}

func TestNewRegistryValidation(t *testing.T) {
	t.Parallel()

	suite := peercrypto.NewMLDSA65Ed25519V1()

	if _, err := peercrypto.NewRegistry(nil); err == nil {
		t.Fatal("NewRegistry(nil) expected error, got nil")
	}

	if _, err := peercrypto.NewRegistry(suite, suite); err == nil {
		t.Fatal("NewRegistry(duplicate) expected error, got nil")
	}

	reg, err := peercrypto.NewRegistry(suite)
	if err != nil {
		t.Fatalf("NewRegistry(suite) unexpected error: %v", err)
	}
	if _, err := reg.Get(peercrypto.SuiteIDMLDSA65Ed25519V1); err != nil {
		t.Fatalf("Get(%q) unexpected error: %v", peercrypto.SuiteIDMLDSA65Ed25519V1, err)
	}
}

func TestMLDSA65Ed25519V1RoundTripAndLayout(t *testing.T) {
	t.Parallel()

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}

	// Verify canonical public key layout: uint32be(len(mldsa65_pub)) || mldsa65_pub || ed25519_pub.
	wantPubLen := 4 + mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	if len(pub) != wantPubLen {
		t.Fatalf("len(pub) = %d, want %d", len(pub), wantPubLen)
	}
	gotMLDSALen := binary.BigEndian.Uint32(pub[:4])
	if gotMLDSALen != mldsa.MLDSA65PublicKeySize {
		t.Fatalf("mldsa65_pub length prefix = %d, want %d", gotMLDSALen, mldsa.MLDSA65PublicKeySize)
	}
	if _, pkErr := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[4:4+mldsa.MLDSA65PublicKeySize]); pkErr != nil {
		t.Fatalf("embedded ML-DSA-65 public key invalid: %v", pkErr)
	}

	// Verify KeyID is unpadded base64url of SHA-256(suiteID || "\x00" || canonical_pubkey).
	h := sha256.New()
	h.Write([]byte(suite.ID()))
	h.Write([]byte{0})
	h.Write(pub)
	wantKeyID := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	if got := peercrypto.KeyID(suite.ID(), pub); got != wantKeyID {
		t.Fatalf("KeyID(suite.ID(), pub) = %q, want %q", got, wantKeyID)
	}
	if other := peercrypto.KeyID("other-suite-v1", pub); other == wantKeyID {
		t.Fatalf("KeyID must differ across suites for the same public key: both %q", other)
	}

	msg := []byte("wicket hybrid post-quantum signature test")
	sig, err := suite.Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign() error: %v", err)
	}

	wantSigLen := 4 + mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
	if len(sig) != wantSigLen {
		t.Fatalf("len(sig) = %d, want %d", len(sig), wantSigLen)
	}

	if verifyErr := suite.Verify(pub, msg, sig); verifyErr != nil {
		t.Fatalf("Verify() valid signature failed: %v", verifyErr)
	}

	// Wrong message fails.
	if verifyErr := suite.Verify(pub, []byte("different message"), sig); !errors.Is(verifyErr, peercrypto.ErrInvalidSignature) {
		t.Fatalf("Verify(wrong message) error = %v, want ErrInvalidSignature", verifyErr)
	}

	// Wrong public key fails.
	otherPub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey(other) error: %v", err)
	}
	if err := suite.Verify(otherPub, msg, sig); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("Verify(otherPub) error = %v, want ErrInvalidSignature", err)
	}
}

func TestMLDSA65Ed25519V1ANDCombinerTampering(t *testing.T) {
	t.Parallel()

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}

	msg := []byte("and-combiner-message")
	sig, err := suite.Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign() error: %v", err)
	}

	t.Run("flip only ML-DSA-65 signature bit", func(t *testing.T) {
		t.Parallel()
		tampered := slices.Clone(sig)
		tampered[4+10] ^= 0x01
		if err := suite.Verify(pub, msg, tampered); !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("Verify(tampered ML-DSA sig) = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("flip only Ed25519 signature bit", func(t *testing.T) {
		t.Parallel()
		tampered := slices.Clone(sig)
		tampered[len(tampered)-1] ^= 0x01
		if err := suite.Verify(pub, msg, tampered); !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("Verify(tampered Ed25519 sig) = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("flip only ML-DSA-65 public key bit", func(t *testing.T) {
		t.Parallel()
		tamperedPub := slices.Clone(pub)
		tamperedPub[4+10] ^= 0x01
		if err := suite.Verify(tamperedPub, msg, sig); err == nil {
			t.Fatal("Verify(tampered ML-DSA pub) succeeded, want error")
		}
	})

	t.Run("flip only Ed25519 public key bit", func(t *testing.T) {
		t.Parallel()
		tamperedPub := slices.Clone(pub)
		tamperedPub[len(tamperedPub)-1] ^= 0x01
		if err := suite.Verify(tamperedPub, msg, sig); !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("Verify(tampered Ed25519 pub) = %v, want ErrInvalidSignature", err)
		}
	})
}

func TestMLDSA65Ed25519V1MalformedInputs(t *testing.T) {
	t.Parallel()

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	msg := []byte("hello")
	sig, err := suite.Sign(priv, msg)
	if err != nil {
		t.Fatalf("Sign() error: %v", err)
	}

	// Malformed private keys.
	badPrivs := [][]byte{
		nil,
		{},
		{0, 0, 0},
		priv[:len(priv)-1],
		append(slices.Clone(priv), 0x00),
		func() []byte {
			b := slices.Clone(priv)
			binary.BigEndian.PutUint32(b[:4], 16)
			return b
		}(),
	}
	for i, bp := range badPrivs {
		if _, err := suite.Sign(bp, msg); !errors.Is(err, peercrypto.ErrInvalidKey) {
			t.Errorf("Sign(badPriv[%d]) error = %v, want ErrInvalidKey", i, err)
		}
	}

	// Malformed public keys.
	badPubs := [][]byte{
		nil,
		{},
		{0, 0, 0},
		pub[:len(pub)-1],
		append(slices.Clone(pub), 0x00),
		func() []byte {
			b := slices.Clone(pub)
			binary.BigEndian.PutUint32(b[:4], 100)
			return b
		}(),
	}
	for i, bp := range badPubs {
		if err := suite.Verify(bp, msg, sig); !errors.Is(err, peercrypto.ErrInvalidKey) {
			t.Errorf("Verify(badPub[%d]) error = %v, want ErrInvalidKey", i, err)
		}
	}

	// Malformed signatures.
	badSigs := [][]byte{
		nil,
		{},
		{0, 0, 0},
		sig[:len(sig)-1],
		append(slices.Clone(sig), 0x00),
		func() []byte {
			b := slices.Clone(sig)
			binary.BigEndian.PutUint32(b[:4], 100)
			return b
		}(),
	}
	for i, bs := range badSigs {
		if err := suite.Verify(pub, msg, bs); !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Errorf("Verify(badSig[%d]) error = %v, want ErrInvalidSignature", i, err)
		}
	}
}
