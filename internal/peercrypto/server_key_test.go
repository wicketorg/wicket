package peercrypto_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/wicketchat/wicket/internal/peercrypto"
)

func TestServerKeyProofSignAndVerify(t *testing.T) {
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

	nonce := bytes.Repeat([]byte{0x42}, peercrypto.ServerKeyNonceSize)
	const baseURL = "https://alice.example.com"

	sig, err := peercrypto.SignServerKeyProof(reg, suite.ID(), priv, baseURL, nonce)
	if err != nil {
		t.Fatalf("SignServerKeyProof: %v", err)
	}

	if err := peercrypto.VerifyServerKeyProof(reg, suite.ID(), pub, baseURL, nonce, sig); err != nil {
		t.Fatalf("VerifyServerKeyProof(valid): %v", err)
	}

	// Wrong nonce length rejected on sign and verify.
	if _, err := peercrypto.SignServerKeyProof(reg, suite.ID(), priv, baseURL, nonce[:31]); !errors.Is(err, peercrypto.ErrInvalidServerKeyResponse) {
		t.Fatalf("SignServerKeyProof(short nonce) err = %v, want ErrInvalidServerKeyResponse", err)
	}
	if err := peercrypto.VerifyServerKeyProof(reg, suite.ID(), pub, baseURL, nonce[:31], sig); !errors.Is(err, peercrypto.ErrInvalidServerKeyResponse) {
		t.Fatalf("VerifyServerKeyProof(short nonce) err = %v, want ErrInvalidServerKeyResponse", err)
	}

	// Different nonce fails signature check.
	otherNonce := bytes.Repeat([]byte{0x43}, peercrypto.ServerKeyNonceSize)
	if err := peercrypto.VerifyServerKeyProof(reg, suite.ID(), pub, baseURL, otherNonce, sig); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("VerifyServerKeyProof(wrong nonce) err = %v, want ErrInvalidSignature", err)
	}

	// Different base_url fails signature check.
	if err := peercrypto.VerifyServerKeyProof(reg, suite.ID(), pub, "https://evil.example.com", nonce, sig); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("VerifyServerKeyProof(wrong base_url) err = %v, want ErrInvalidSignature", err)
	}

	// Wrong public key fails signature check.
	if err := peercrypto.VerifyServerKeyProof(reg, suite.ID(), otherPub, baseURL, nonce, sig); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("VerifyServerKeyProof(wrong key) err = %v, want ErrInvalidSignature", err)
	}
}
