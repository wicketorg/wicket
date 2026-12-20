package peercrypto

import (
	"errors"
	"fmt"
)

const (
	// ServerKeyNonceSize is the required length in bytes of a GetServerKey nonce.
	ServerKeyNonceSize = 32

	serverKeyDomainSeparator = "wicket-server-key-v1\x00"
)

// ErrInvalidServerKeyResponse is returned when a GetServerKey proof-of-possession
// request or response is malformed.
var ErrInvalidServerKeyResponse = errors.New("invalid server key response")

// SignServerKeyProof signs the canonical GetServerKey proof-of-possession payload:
// "wicket-server-key-v1\x00" || len(baseURL) || baseURL || nonce.
func SignServerKeyProof(reg *Registry, suiteID string, privKey []byte, baseURL string, nonce []byte) ([]byte, error) {
	canonical, suite, err := prepareServerKeyProof(reg, suiteID, baseURL, nonce)
	if err != nil {
		return nil, err
	}
	return suite.Sign(privKey, canonical)
}

// VerifyServerKeyProof verifies a GetServerKey proof-of-possession signature over:
// "wicket-server-key-v1\x00" || len(baseURL) || baseURL || nonce.
func VerifyServerKeyProof(reg *Registry, suiteID string, pubKey []byte, baseURL string, nonce, sig []byte) error {
	if len(pubKey) == 0 {
		return fmt.Errorf("%w: empty public key", ErrInvalidKey)
	}
	if len(sig) == 0 {
		return fmt.Errorf("%w: empty signature", ErrInvalidServerKeyResponse)
	}
	canonical, suite, err := prepareServerKeyProof(reg, suiteID, baseURL, nonce)
	if err != nil {
		return err
	}
	return suite.Verify(pubKey, canonical, sig)
}

func prepareServerKeyProof(reg *Registry, suiteID, baseURL string, nonce []byte) ([]byte, Suite, error) {
	if len(nonce) != ServerKeyNonceSize {
		return nil, nil, fmt.Errorf("%w: nonce must be %d bytes", ErrInvalidServerKeyResponse, ServerKeyNonceSize)
	}
	if baseURL == "" {
		return nil, nil, fmt.Errorf("%w: empty base_url", ErrInvalidServerKeyResponse)
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	suite, err := reg.Get(suiteID)
	if err != nil {
		return nil, nil, err
	}
	canonical, err := canonicalServerKeyProofBytes(baseURL, nonce)
	if err != nil {
		return nil, nil, err
	}
	return canonical, suite, nil
}

func canonicalServerKeyProofBytes(baseURL string, nonce []byte) ([]byte, error) {
	buf := make([]byte, 0, len(serverKeyDomainSeparator)+lengthPrefixSize+len(baseURL)+len(nonce))
	buf = append(buf, serverKeyDomainSeparator...)
	buf, err := appendLengthPrefixedString(buf, baseURL)
	if err != nil {
		return nil, err
	}
	buf = append(buf, nonce...)
	return buf, nil
}
