// Package webauthntest provides a deterministic virtual WebAuthn authenticator
// for unit, integration, and E2E tests without a browser.
package webauthntest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

const (
	flagUserPresent  byte = 0x01
	flagUserVerified byte = 0x04
	flagAttestedData byte = 0x40
)

// Credential represents a virtual passkey held by an Authenticator.
type Credential struct {
	ID         []byte
	RPID       string
	UserHandle []byte
	PrivateKey *ecdsa.PrivateKey
	SignCount  uint32
}

// Authenticator simulates a WebAuthn authenticator bound to an origin.
type Authenticator struct {
	// SkipUserVerification clears the UV flag in new responses.
	SkipUserVerification bool

	origin      string
	credentials []*Credential
}

func (a *Authenticator) flags() byte {
	if a.SkipUserVerification {
		return flagUserPresent
	}
	return flagUserPresent | flagUserVerified
}

// NewAuthenticator creates a virtual WebAuthn authenticator for the given
// browser origin (e.g. "https://example.com" or "https://127.0.0.1:12345").
func NewAuthenticator(origin string) *Authenticator {
	return &Authenticator{
		origin: origin,
	}
}

type creationOptionsEnvelope struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptionsEnvelope struct {
	PublicKey struct {
		Challenge        string `json:"challenge"`
		RPID             string `json:"rpId"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// CreateCredential handles a WebAuthn PublicKeyCredentialCreationOptions JSON
// payload (as returned by BeginSetup or BeginAddPasskey), generates a new ECDSA
// P-256 credential, and returns the serialized PublicKeyCredential JSON response.
func (a *Authenticator) CreateCredential(creationOptionsJSON []byte) ([]byte, *Credential, error) {
	var opts creationOptionsEnvelope
	if err := json.Unmarshal(creationOptionsJSON, &opts); err != nil {
		return nil, nil, fmt.Errorf("unmarshal creation options: %w", err)
	}
	if opts.PublicKey.Challenge == "" || opts.PublicKey.RP.ID == "" {
		return nil, nil, errors.New("creation options missing challenge or rp.id")
	}

	var userHandle []byte
	if opts.PublicKey.User.ID != "" {
		var err error
		userHandle, err = decodeBase64URL(opts.PublicKey.User.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("decode user.id: %w", err)
		}
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate P-256 key: %w", err)
	}

	const credentialIDLen = 32
	credID := make([]byte, credentialIDLen)
	if _, err = rand.Read(credID); err != nil {
		return nil, nil, fmt.Errorf("generate credential id: %w", err)
	}

	cosePubKey, err := encodeCOSEES256(&privKey.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("encode COSE public key: %w", err)
	}

	rpIDHash := sha256.Sum256([]byte(opts.PublicKey.RP.ID))
	var authData bytes.Buffer
	authData.Write(rpIDHash[:])
	authData.WriteByte(a.flags() | flagAttestedData)
	var signCountBuf [4]byte
	authData.Write(signCountBuf[:]) // initial signCount = 0
	var aaguid [16]byte
	authData.Write(aaguid[:])
	var credIDLenBuf [2]byte
	binary.BigEndian.PutUint16(credIDLenBuf[:], credentialIDLen)
	authData.Write(credIDLenBuf[:])
	authData.Write(credID)
	authData.Write(cosePubKey)

	attestationObj, err := webauthncbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal attestation object: %w", err)
	}

	cdJSON, err := json.Marshal(clientData{
		Type:        "webauthn.create",
		Challenge:   opts.PublicKey.Challenge,
		Origin:      a.origin,
		CrossOrigin: false,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("marshal clientDataJSON: %w", err)
	}

	cred := &Credential{
		ID:         credID,
		RPID:       opts.PublicKey.RP.ID,
		UserHandle: userHandle,
		PrivateKey: privKey,
	}
	a.credentials = append(a.credentials, cred)

	encodedID := base64.RawURLEncoding.EncodeToString(credID)
	respPayload := map[string]any{
		"id":    encodedID,
		"rawId": encodedID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attestationObj),
		},
	}

	respJSON, err := json.Marshal(respPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal creation response: %w", err)
	}
	return respJSON, cred, nil
}

// Assert handles a WebAuthn PublicKeyCredentialRequestOptions JSON payload (as
// returned by BeginLogin). If cred is nil, the first stored credential matching
// allowCredentials (or the most recently registered credential if
// allowCredentials is empty) is used.
func (a *Authenticator) Assert(requestOptionsJSON []byte, cred *Credential) ([]byte, error) {
	var opts requestOptionsEnvelope
	if err := json.Unmarshal(requestOptionsJSON, &opts); err != nil {
		return nil, fmt.Errorf("unmarshal request options: %w", err)
	}
	if opts.PublicKey.Challenge == "" || opts.PublicKey.RPID == "" {
		return nil, errors.New("request options missing challenge or rpId")
	}

	if cred == nil {
		var err error
		cred, err = a.selectCredential(opts)
		if err != nil {
			return nil, err
		}
	}

	cdJSON, err := json.Marshal(clientData{
		Type:        "webauthn.get",
		Challenge:   opts.PublicKey.Challenge,
		Origin:      a.origin,
		CrossOrigin: false,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal clientDataJSON: %w", err)
	}

	cred.SignCount++
	rpIDHash := sha256.Sum256([]byte(opts.PublicKey.RPID))
	authData := make([]byte, 37)
	copy(authData[:32], rpIDHash[:])
	authData[32] = a.flags()
	binary.BigEndian.PutUint32(authData[33:37], cred.SignCount)

	clientDataHash := sha256.Sum256(cdJSON)
	signedData := make([]byte, 0, len(authData)+len(clientDataHash))
	signedData = append(signedData, authData...)
	signedData = append(signedData, clientDataHash[:]...)
	digest := sha256.Sum256(signedData)

	sig, err := ecdsa.SignASN1(rand.Reader, cred.PrivateKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign assertion: %w", err)
	}

	encodedID := base64.RawURLEncoding.EncodeToString(cred.ID)
	responseMap := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cdJSON),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(cred.UserHandle) > 0 {
		responseMap["userHandle"] = base64.RawURLEncoding.EncodeToString(cred.UserHandle)
	}

	respPayload := map[string]any{
		"id":       encodedID,
		"rawId":    encodedID,
		"type":     "public-key",
		"response": responseMap,
	}

	respJSON, err := json.Marshal(respPayload)
	if err != nil {
		return nil, fmt.Errorf("marshal assertion response: %w", err)
	}
	return respJSON, nil
}

func (a *Authenticator) selectCredential(opts requestOptionsEnvelope) (*Credential, error) {
	if len(opts.PublicKey.AllowCredentials) == 0 {
		if len(a.credentials) == 0 {
			return nil, errors.New("authenticator has no credentials")
		}
		return a.credentials[len(a.credentials)-1], nil
	}

	allowed := make([][]byte, 0, len(opts.PublicKey.AllowCredentials))
	for _, entry := range opts.PublicKey.AllowCredentials {
		raw, err := decodeBase64URL(entry.ID)
		if err != nil {
			return nil, fmt.Errorf("decode allowCredentials id: %w", err)
		}
		allowed = append(allowed, raw)
	}

	for _, cred := range a.credentials {
		if slices.ContainsFunc(allowed, func(id []byte) bool {
			return bytes.Equal(id, cred.ID)
		}) {
			return cred, nil
		}
	}
	return nil, errors.New("no stored credential matches allowCredentials")
}

func encodeCOSEES256(pub *ecdsa.PublicKey) ([]byte, error) {
	raw, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode public key bytes: %w", err)
	}
	// Uncompressed P-256 point: 0x04 || X (32 bytes) || Y (32 bytes).
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, fmt.Errorf("unexpected P-256 public key encoding length %d", len(raw))
	}

	coseKey := map[int]any{
		1:  2,          // kty: EC2
		3:  -7,         // alg: ES256
		-1: 1,          // crv: P-256
		-2: raw[1:33],  // x
		-3: raw[33:65], // y
	}
	return webauthncbor.Marshal(coseKey)
}

func decodeBase64URL(s string) ([]byte, error) {
	if raw, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return raw, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
