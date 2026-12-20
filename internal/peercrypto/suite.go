package peercrypto

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
)

var (
	ErrUnknownSuite         = errors.New("unknown cryptographic suite")
	ErrInvalidKey           = errors.New("invalid cryptographic key")
	ErrInvalidSignature     = errors.New("invalid signature")
	ErrInvalidEnvelope      = errors.New("invalid signed envelope")
	ErrTimestampOutOfWindow = errors.New("envelope timestamp outside replay window")
	ErrKeyIDMismatch        = errors.New("envelope key_id does not match public key")
	ErrInvalidInvite        = errors.New("invalid invite")
)

type Suite interface {
	ID() string
	GenerateKey() (pub, priv []byte, err error)
	Sign(priv, message []byte) ([]byte, error)
	Verify(pub, message, sig []byte) error
}

type Registry struct {
	suites map[string]Suite
}

func NewRegistry(suites ...Suite) (*Registry, error) {
	m := make(map[string]Suite, len(suites))
	for _, s := range suites {
		if s == nil {
			return nil, errors.New("suite must not be nil")
		}
		id := s.ID()
		if id == "" {
			return nil, errors.New("suite ID must not be empty")
		}
		if _, exists := m[id]; exists {
			return nil, fmt.Errorf("duplicate suite ID %q", id)
		}
		m[id] = s
	}
	return &Registry{suites: m}, nil
}

var defaultRegistryOnce = sync.OnceValue(func() *Registry {
	reg, err := NewRegistry(NewMLDSA65Ed25519V1())
	if err != nil {
		panic(err)
	}
	return reg
})

func DefaultRegistry() *Registry {
	return defaultRegistryOnce()
}

func (r *Registry) Get(id string) (Suite, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownSuite, id)
	}
	s, ok := r.suites[id]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownSuite, id)
	}
	return s, nil
}

func (r *Registry) SupportedIDs() []string {
	if r == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(r.suites))
}

// KeyID derives the canonical key identifier binding suiteID and canonicalPubKey:
// base64url(SHA-256(suiteID || "\x00" || canonicalPubKey)).
func KeyID(suiteID string, canonicalPubKey []byte) string {
	h := sha256.New()
	h.Write([]byte(suiteID))
	h.Write([]byte{0})
	h.Write(canonicalPubKey)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
