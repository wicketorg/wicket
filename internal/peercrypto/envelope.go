package peercrypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"time"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"google.golang.org/protobuf/proto"
)

type Direction string

const (
	DirectionRequest  Direction = "request"
	DirectionResponse Direction = "response"
)

const (
	DefaultReplayWindow = 5 * time.Minute

	envelopeDomainSeparator = "wicket-peer-envelope-v2\x00"
)

type EnvelopeOption func(*EnvelopeCoder)

func WithRegistry(r *Registry) EnvelopeOption {
	return func(c *EnvelopeCoder) {
		if r != nil {
			c.registry = r
		}
	}
}

func WithReplayWindow(d time.Duration) EnvelopeOption {
	return func(c *EnvelopeCoder) {
		if d > 0 {
			c.replayWindow = d
		}
	}
}

func WithClock(now func() time.Time) EnvelopeOption {
	return func(c *EnvelopeCoder) {
		if now != nil {
			c.now = now
		}
	}
}

// WithSenderBaseURL sets an unauthenticated sender_base_url routing hint on
// outgoing request envelopes for offline key-rotation catch-up.
func WithSenderBaseURL(baseURL string) EnvelopeOption {
	return func(c *EnvelopeCoder) {
		c.senderBaseURL = baseURL
	}
}

// EnvelopeCoder signs and verifies PeerService SignedEnvelope messages.
// Signatures are carried in the Protobuf SignedEnvelope body rather than HTTP
// headers because ML-DSA-65 signatures (~3.3 KB) exceed reverse proxy header
// size limits and would be dropped in transit.
type EnvelopeCoder struct {
	registry      *Registry
	replayWindow  time.Duration
	now           func() time.Time
	senderBaseURL string
}

func NewEnvelopeCoder(opts ...EnvelopeOption) *EnvelopeCoder {
	c := &EnvelopeCoder{
		registry:     DefaultRegistry(),
		replayWindow: DefaultReplayWindow,
		now:          time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

func (c *EnvelopeCoder) SignEnvelope(
	procedure string,
	direction Direction,
	suiteID string,
	keyID string,
	privKey []byte,
	audience string,
	requestHash []byte,
	payload []byte,
) (*wicketv1.SignedEnvelope, error) {
	if err := validateDirection(direction); err != nil {
		return nil, err
	}
	if procedure == "" {
		return nil, fmt.Errorf("%w: empty procedure", ErrInvalidEnvelope)
	}
	if keyID == "" {
		return nil, fmt.Errorf("%w: empty key_id", ErrInvalidEnvelope)
	}
	if err := validateBinding(direction, audience, requestHash); err != nil {
		return nil, err
	}
	suite, err := c.registry.Get(suiteID)
	if err != nil {
		return nil, err
	}

	timestampUnix := c.now().Unix()
	canonical, err := canonicalEnvelopeBytes(procedure, direction, suiteID, keyID, timestampUnix, audience, requestHash, payload)
	if err != nil {
		return nil, err
	}
	sig, err := suite.Sign(privKey, canonical)
	if err != nil {
		return nil, err
	}

	var senderHint string
	if direction == DirectionRequest {
		senderHint = c.senderBaseURL
	}
	return &wicketv1.SignedEnvelope{
		SuiteId:       suiteID,
		KeyId:         keyID,
		TimestampUnix: timestampUnix,
		Payload:       slices.Clone(payload),
		Signature:     sig,
		Audience:      audience,
		RequestHash:   slices.Clone(requestHash),
		SenderBaseUrl: senderHint,
	}, nil
}

func (c *EnvelopeCoder) SignMessage(
	procedure string,
	direction Direction,
	suiteID string,
	keyID string,
	privKey []byte,
	audience string,
	requestHash []byte,
	msg proto.Message,
) (*wicketv1.SignedEnvelope, error) {
	if msg == nil {
		return nil, fmt.Errorf("%w: nil message", ErrInvalidEnvelope)
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("marshal envelope payload: %w", err)
	}
	return c.SignEnvelope(procedure, direction, suiteID, keyID, privKey, audience, requestHash, payload)
}

func (c *EnvelopeCoder) VerifyEnvelope(
	env *wicketv1.SignedEnvelope,
	procedure string,
	direction Direction,
	expectedPubKey []byte,
) error {
	suite, err := c.validateEnvelopeHeader(env, procedure, direction)
	if err != nil {
		return err
	}
	return verifyEnvelopeWithKey(suite, env, procedure, direction, expectedPubKey)
}

func (c *EnvelopeCoder) VerifyAndUnmarshal(
	env *wicketv1.SignedEnvelope,
	procedure string,
	direction Direction,
	expectedPubKey []byte,
	dst proto.Message,
) error {
	if dst == nil {
		return fmt.Errorf("%w: nil destination message", ErrInvalidEnvelope)
	}
	if err := c.VerifyEnvelope(env, procedure, direction, expectedPubKey); err != nil {
		return err
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(env.GetPayload(), dst); err != nil {
		return fmt.Errorf("%w: unmarshal payload: %w", ErrInvalidEnvelope, err)
	}
	return nil
}

func (c *EnvelopeCoder) UnmarshalAndVerify(
	env *wicketv1.SignedEnvelope,
	procedure string,
	direction Direction,
	dst proto.Message,
	extractPubKey func() ([]byte, error),
) error {
	if dst == nil {
		return fmt.Errorf("%w: nil destination message", ErrInvalidEnvelope)
	}
	if extractPubKey == nil {
		return fmt.Errorf("%w: nil public key extractor", ErrInvalidEnvelope)
	}
	suite, err := c.validateEnvelopeHeader(env, procedure, direction)
	if err != nil {
		return err
	}
	if unmarshalErr := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(env.GetPayload(), dst); unmarshalErr != nil {
		return fmt.Errorf("%w: unmarshal payload: %w", ErrInvalidEnvelope, unmarshalErr)
	}
	pubKey, err := extractPubKey()
	if err != nil {
		proto.Reset(dst)
		return err
	}
	if verifyErr := verifyEnvelopeWithKey(suite, env, procedure, direction, pubKey); verifyErr != nil {
		proto.Reset(dst)
		return verifyErr
	}
	return nil
}

func (c *EnvelopeCoder) validateEnvelopeHeader(
	env *wicketv1.SignedEnvelope,
	procedure string,
	direction Direction,
) (Suite, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrInvalidEnvelope)
	}
	if err := validateDirection(direction); err != nil {
		return nil, err
	}
	if procedure == "" {
		return nil, fmt.Errorf("%w: empty procedure", ErrInvalidEnvelope)
	}
	if env.GetSuiteId() == "" {
		return nil, fmt.Errorf("%w: empty suite_id", ErrInvalidEnvelope)
	}
	if env.GetKeyId() == "" {
		return nil, fmt.Errorf("%w: empty key_id", ErrInvalidEnvelope)
	}
	if len(env.GetSignature()) == 0 {
		return nil, fmt.Errorf("%w: empty signature", ErrInvalidEnvelope)
	}
	if err := validateBinding(direction, env.GetAudience(), env.GetRequestHash()); err != nil {
		return nil, err
	}

	suite, err := c.registry.Get(env.GetSuiteId())
	if err != nil {
		return nil, err
	}

	tsUnix := env.GetTimestampUnix()
	if tsUnix <= 0 {
		return nil, fmt.Errorf("%w: non-positive timestamp %d", ErrTimestampOutOfWindow, tsUnix)
	}
	diff := c.now().Sub(time.Unix(tsUnix, 0))
	if diff > c.replayWindow || diff < -c.replayWindow {
		return nil, fmt.Errorf("%w: skew %s exceeds %s", ErrTimestampOutOfWindow, diff, c.replayWindow)
	}

	return suite, nil
}

func verifyEnvelopeWithKey(
	suite Suite,
	env *wicketv1.SignedEnvelope,
	procedure string,
	direction Direction,
	pubKey []byte,
) error {
	if len(pubKey) == 0 {
		return fmt.Errorf("%w: empty public key", ErrInvalidKey)
	}
	derivedKeyID := KeyID(env.GetSuiteId(), pubKey)
	if subtle.ConstantTimeCompare([]byte(env.GetKeyId()), []byte(derivedKeyID)) != 1 {
		return fmt.Errorf("%w: envelope key_id %q does not match public key", ErrKeyIDMismatch, env.GetKeyId())
	}

	canonical, err := canonicalEnvelopeBytes(
		procedure,
		direction,
		env.GetSuiteId(),
		env.GetKeyId(),
		env.GetTimestampUnix(),
		env.GetAudience(),
		env.GetRequestHash(),
		env.GetPayload(),
	)
	if err != nil {
		return err
	}
	return suite.Verify(pubKey, canonical, env.GetSignature())
}

func validateDirection(direction Direction) error {
	switch direction {
	case DirectionRequest, DirectionResponse:
		return nil
	default:
		return fmt.Errorf("%w: unsupported direction %q", ErrInvalidEnvelope, direction)
	}
}

// RequestHash returns the SHA-256 of a request envelope's signed bytes. A
// response carries it so that the requester can match the response to its request.
func RequestHash(env *wicketv1.SignedEnvelope, procedure string) ([]byte, error) {
	canonical, err := canonicalEnvelopeBytes(
		procedure,
		DirectionRequest,
		env.GetSuiteId(),
		env.GetKeyId(),
		env.GetTimestampUnix(),
		env.GetAudience(),
		env.GetRequestHash(),
		env.GetPayload(),
	)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	return sum[:], nil
}

// validateBinding requires an audience on every envelope and a request hash
// on responses only.
func validateBinding(direction Direction, audience string, requestHash []byte) error {
	if audience == "" {
		return fmt.Errorf("%w: empty audience", ErrInvalidEnvelope)
	}
	switch {
	case direction == DirectionRequest && len(requestHash) != 0:
		return fmt.Errorf("%w: request_hash on a request", ErrInvalidEnvelope)
	case direction == DirectionResponse && len(requestHash) != sha256.Size:
		return fmt.Errorf("%w: request_hash must be %d bytes", ErrInvalidEnvelope, sha256.Size)
	}
	return nil
}

func canonicalEnvelopeBytes(
	procedure string,
	direction Direction,
	suiteID string,
	keyID string,
	timestampUnix int64,
	audience string,
	requestHash []byte,
	payload []byte,
) ([]byte, error) {
	totalSize := len(envelopeDomainSeparator) +
		lengthPrefixSize + len(procedure) +
		lengthPrefixSize + len(direction) +
		lengthPrefixSize + len(suiteID) +
		lengthPrefixSize + len(keyID) +
		8 +
		lengthPrefixSize + len(audience) +
		lengthPrefixSize + len(requestHash) +
		lengthPrefixSize + len(payload)

	buf := make([]byte, 0, totalSize)
	buf = append(buf, envelopeDomainSeparator...)

	var err error
	if buf, err = appendLengthPrefixedString(buf, procedure); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, string(direction)); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, suiteID); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedString(buf, keyID); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestampUnix)) //nolint:gosec // canonical big-endian two's-complement wire encoding of int64 timestamp
	if buf, err = appendLengthPrefixedString(buf, audience); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, requestHash); err != nil {
		return nil, err
	}
	if buf, err = appendLengthPrefixedBytes(buf, payload); err != nil {
		return nil, err
	}
	return buf, nil
}

func appendLengthPrefixedString(dst []byte, s string) ([]byte, error) {
	if len(s) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: field length exceeds uint32", ErrInvalidEnvelope)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // bounds checked above
	return append(dst, s...), nil
}

func appendLengthPrefixedBytes(dst, b []byte) ([]byte, error) {
	if len(b) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: field length exceeds uint32", ErrInvalidEnvelope)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(b))) //nolint:gosec // bounds checked above
	return append(dst, b...), nil
}
