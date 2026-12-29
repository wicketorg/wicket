package peercrypto_test

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"google.golang.org/protobuf/proto"
)

const testAudience = "https://bob.example.com"

func TestEnvelopeSignAndVerifyMessage(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return fixedNow }))

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	req := &wicketv1.DeliverMessageRequest{
		MessageId:    "01950000-0000-7000-8000-000000000001",
		SentAtUnixMs: fixedNow.UnixMilli(),
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuitePQXDHDR,
			Header:      []byte{1, 2, 3, 4},
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 32),
		},
	}

	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		testAudience,
		nil,
		req,
	)
	if err != nil {
		t.Fatalf("SignMessage() error: %v", err)
	}
	if env.GetSuiteId() != suite.ID() {
		t.Fatalf("SuiteId = %q, want %q", env.GetSuiteId(), suite.ID())
	}
	if env.GetKeyId() != keyID {
		t.Fatalf("KeyId = %q, want %q", env.GetKeyId(), keyID)
	}
	if env.GetTimestampUnix() != fixedNow.Unix() {
		t.Fatalf("TimestampUnix = %d, want %d", env.GetTimestampUnix(), fixedNow.Unix())
	}

	var decoded wicketv1.DeliverMessageRequest
	if err := coder.VerifyAndUnmarshal(
		env,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		pub,
		&decoded,
	); err != nil {
		t.Fatalf("VerifyAndUnmarshal() error: %v", err)
	}
	if !proto.Equal(req, &decoded) {
		t.Fatalf("decoded message mismatch: got %v, want %v", &decoded, req)
	}
}

func TestEnvelopeUnmarshalAndVerifySelfSigned(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return fixedNow }))

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	req := &wicketv1.AcceptInviteRequest{
		Token:           "dG9rZW4",
		BaseUrl:         "https://bob.example.com",
		DisplayName:     "Bob",
		SuiteId:         suite.ID(),
		PublicKey:       pub,
		SupportedSuites: []string{suite.ID()},
	}

	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		testAudience,
		nil,
		req,
	)
	if err != nil {
		t.Fatalf("SignMessage() error: %v", err)
	}

	var decoded wicketv1.AcceptInviteRequest
	if verifyErr := coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		&decoded,
		func() ([]byte, error) { return decoded.GetPublicKey(), nil },
	); verifyErr != nil {
		t.Fatalf("UnmarshalAndVerify() error: %v", verifyErr)
	}
	if !proto.Equal(req, &decoded) {
		t.Fatalf("decoded message mismatch: got %v, want %v", &decoded, req)
	}

	// Mismatched public key in payload vs envelope key_id fails with ErrKeyIDMismatch.
	otherPub, _, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey(other) error: %v", err)
	}
	var decoded2 wicketv1.AcceptInviteRequest
	err = coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		&decoded2,
		func() ([]byte, error) { return otherPub, nil },
	)
	if !errors.Is(err, peercrypto.ErrKeyIDMismatch) {
		t.Fatalf("UnmarshalAndVerify(wrong extracted key) = %v, want ErrKeyIDMismatch", err)
	}
	if decoded2.GetToken() != "" || decoded2.GetDisplayName() != "" || len(decoded2.GetPublicKey()) != 0 {
		t.Fatalf("UnmarshalAndVerify did not reset dst on verification failure: %v", &decoded2)
	}

	// Extractor error also resets dst.
	extractErr := errors.New("extract failed")
	var decoded3 wicketv1.AcceptInviteRequest
	err = coder.UnmarshalAndVerify(
		env,
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		&decoded3,
		func() ([]byte, error) { return nil, extractErr },
	)
	if !errors.Is(err, extractErr) {
		t.Fatalf("UnmarshalAndVerify(extractor error) = %v, want %v", err, extractErr)
	}
	if decoded3.GetToken() != "" || decoded3.GetDisplayName() != "" || len(decoded3.GetPublicKey()) != 0 {
		t.Fatalf("UnmarshalAndVerify did not reset dst on extractor failure: %v", &decoded3)
	}
}

func TestEnvelopeTamperingAndReplayChecks(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithClock(func() time.Time { return fixedNow }),
		peercrypto.WithReplayWindow(peercrypto.DefaultReplayWindow),
	)

	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)
	payload := []byte("signed payload bytes")

	validEnv, err := coder.SignEnvelope(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		testAudience,
		nil,
		payload,
	)
	if err != nil {
		t.Fatalf("SignEnvelope() error: %v", err)
	}

	t.Run("nil envelope", func(t *testing.T) {
		t.Parallel()
		err := coder.VerifyEnvelope(nil, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			t.Fatalf("got %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("cross-RPC replay rejected", func(t *testing.T) {
		t.Parallel()
		err := coder.VerifyEnvelope(validEnv, wicketv1connect.PeerServiceAcceptInviteProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("direction swap rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.RequestHash = make([]byte, sha256.Size)
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionResponse, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("invalid direction rejected", func(t *testing.T) {
		t.Parallel()
		err := coder.VerifyEnvelope(validEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.Direction("bogus"), pub)
		if !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			t.Fatalf("got %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("unknown suite rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.SuiteId = "unknown-suite"
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrUnknownSuite) {
			t.Fatalf("got %v, want ErrUnknownSuite", err)
		}
	})

	t.Run("wrong key_id rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.KeyId = "different-key-id"
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrKeyIDMismatch) {
			t.Fatalf("got %v, want ErrKeyIDMismatch", err)
		}
	})

	t.Run("tampered timestamp within window fails signature", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.TimestampUnix++
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered payload fails signature", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Payload = append(slices.Clone(env.Payload), '!')
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered ML-DSA part of signature fails", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Signature[10] ^= 0x01
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered Ed25519 part of signature fails", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Signature[len(env.Signature)-1] ^= 0x01
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered audience fails signature", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Audience = "https://carol.example.com"
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("missing audience rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Audience = ""
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			t.Fatalf("got %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("request_hash on a request rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.RequestHash = make([]byte, sha256.Size)
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			t.Fatalf("got %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("missing signature rejected", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Signature = nil
		err := coder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
			t.Fatalf("got %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("suite_id swap to compatible registered suite rejected", func(t *testing.T) {
		t.Parallel()
		aliasSuite := aliasSuiteID{Suite: suite, id: "mldsa65-ed25519-v2"}
		customReg, regErr := peercrypto.NewRegistry(suite, aliasSuite)
		if regErr != nil {
			t.Fatalf("NewRegistry() error: %v", regErr)
		}
		customCoder := peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(customReg),
			peercrypto.WithClock(func() time.Time { return fixedNow }),
		)
		env := proto.CloneOf(validEnv)
		env.SuiteId = aliasSuite.id
		err := customCoder.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
		if !errors.Is(err, peercrypto.ErrKeyIDMismatch) {
			t.Fatalf("got %v, want ErrKeyIDMismatch", err)
		}
	})

	t.Run("VerifyAndUnmarshal verifies signature before unmarshaling payload", func(t *testing.T) {
		t.Parallel()
		env := proto.CloneOf(validEnv)
		env.Payload = []byte{0xff, 0xff, 0xff} // invalid protobuf wire bytes
		var dst wicketv1.DeliverMessageRequest
		err := coder.VerifyAndUnmarshal(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub, &dst)
		if !errors.Is(err, peercrypto.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})
}

type aliasSuiteID struct {
	peercrypto.Suite
	id string
}

func (a aliasSuiteID) ID() string {
	return a.id
}

func TestEnvelopeReplayWindowBoundaries(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	signer := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return baseTime }))
	env, err := signer.SignEnvelope(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		testAudience,
		nil,
		[]byte("payload"),
	)
	if err != nil {
		t.Fatalf("SignEnvelope() error: %v", err)
	}

	cases := []struct {
		name      string
		verifyAt  time.Time
		wantErrIs error
	}{
		{
			name:     "exact timestamp",
			verifyAt: baseTime,
		},
		{
			name:     "exact past boundary (+5m)",
			verifyAt: baseTime.Add(peercrypto.DefaultReplayWindow),
		},
		{
			name:      "stale beyond past boundary (+5m1s)",
			verifyAt:  baseTime.Add(peercrypto.DefaultReplayWindow + time.Second),
			wantErrIs: peercrypto.ErrTimestampOutOfWindow,
		},
		{
			name:     "exact future boundary (-5m)",
			verifyAt: baseTime.Add(-peercrypto.DefaultReplayWindow),
		},
		{
			name:      "too far in future (-5m1s)",
			verifyAt:  baseTime.Add(-peercrypto.DefaultReplayWindow - time.Second),
			wantErrIs: peercrypto.ErrTimestampOutOfWindow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verifier := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return tc.verifyAt }))
			err := verifier.VerifyEnvelope(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub)
			if tc.wantErrIs == nil {
				if err != nil {
					t.Fatalf("VerifyEnvelope() unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("VerifyEnvelope() error = %v, want %v", err, tc.wantErrIs)
			}
		})
	}
}

func TestEnvelopeResponseRequestHash(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return fixedNow }))
	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)
	proc := wicketv1connect.PeerServiceDeliverMessageProcedure

	req, err := coder.SignEnvelope(proc, peercrypto.DirectionRequest, suite.ID(), keyID, priv, testAudience, nil, []byte("request"))
	if err != nil {
		t.Fatalf("SignEnvelope(request) error: %v", err)
	}
	reqHash, err := peercrypto.RequestHash(req, proc)
	if err != nil {
		t.Fatalf("RequestHash() error: %v", err)
	}

	resp, err := coder.SignEnvelope(proc, peercrypto.DirectionResponse, suite.ID(), keyID, priv, "https://alice.example.com", reqHash, []byte("response"))
	if err != nil {
		t.Fatalf("SignEnvelope(response) error: %v", err)
	}
	if err = coder.VerifyEnvelope(resp, proc, peercrypto.DirectionResponse, pub); err != nil {
		t.Fatalf("VerifyEnvelope(response) error: %v", err)
	}

	// A response to another request has another request_hash.
	other := proto.CloneOf(req)
	other.Payload = []byte("other request")
	otherHash, err := peercrypto.RequestHash(other, proc)
	if err != nil {
		t.Fatalf("RequestHash(other) error: %v", err)
	}
	if slices.Equal(otherHash, reqHash) {
		t.Fatal("RequestHash() is the same for two requests")
	}

	tampered := proto.CloneOf(resp)
	tampered.RequestHash = otherHash
	if err = coder.VerifyEnvelope(tampered, proc, peercrypto.DirectionResponse, pub); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("VerifyEnvelope(tampered request_hash) = %v, want ErrInvalidSignature", err)
	}

	if _, err = coder.SignEnvelope(proc, peercrypto.DirectionResponse, suite.ID(), keyID, priv, testAudience, nil, nil); !errors.Is(err, peercrypto.ErrInvalidEnvelope) {
		t.Fatalf("SignEnvelope(response without request_hash) = %v, want ErrInvalidEnvelope", err)
	}
}

func TestEnvelopeV1SignatureDoesNotVerify(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return fixedNow }))
	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)
	proc := wicketv1connect.PeerServiceDeliverMessageProcedure
	payload := []byte("payload")

	// v1 signed bytes: domain sep | procedure | direction | suite | key_id | ts | payload
	lp := func(dst, b []byte) []byte {
		return append(binary.BigEndian.AppendUint32(dst, uint32(len(b))), b...)
	}
	v1 := []byte("wicket-peer-envelope-v1\x00")
	v1 = lp(v1, []byte(proc))
	v1 = lp(v1, []byte(peercrypto.DirectionRequest))
	v1 = lp(v1, []byte(suite.ID()))
	v1 = lp(v1, []byte(keyID))
	v1 = binary.BigEndian.AppendUint64(v1, uint64(fixedNow.Unix()))
	v1 = lp(v1, payload)
	sig, err := suite.Sign(priv, v1)
	if err != nil {
		t.Fatalf("Sign() error: %v", err)
	}

	env := &wicketv1.SignedEnvelope{
		SuiteId:       suite.ID(),
		KeyId:         keyID,
		TimestampUnix: fixedNow.Unix(),
		Payload:       payload,
		Signature:     sig,
		Audience:      testAudience,
	}
	if err = coder.VerifyEnvelope(env, proc, peercrypto.DirectionRequest, pub); !errors.Is(err, peercrypto.ErrInvalidSignature) {
		t.Fatalf("VerifyEnvelope(v1 signature) = %v, want ErrInvalidSignature", err)
	}
}

func TestEnvelopeUnmarshalDiscardsUnknownFields(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return fixedNow }))
	suite := peercrypto.NewMLDSA65Ed25519V1()
	pub, priv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey() error: %v", err)
	}
	keyID := peercrypto.KeyID(suite.ID(), pub)

	msg := &wicketv1.DeliverMessageRequest{
		MessageId:    "msg-1",
		SentAtUnixMs: fixedNow.UnixMilli(),
		Payload: &wicketv1.EncryptedPayload{
			CipherSuite: peercrypto.CipherSuitePQXDHDR,
			Header:      []byte{1, 2, 3, 4},
			Nonce:       make([]byte, peercrypto.AEADNonceSize),
			Ciphertext:  make([]byte, 32),
		},
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	// Append unknown field #99 (wire type 2 = length-delimited, value "future").
	// Tag = (99 << 3) | 2 = 794 = 0x9a 0x06 in varint.
	payload = append(payload, 0x9a, 0x06, 0x06)
	payload = append(payload, []byte("future")...)

	env, err := coder.SignEnvelope(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		suite.ID(),
		keyID,
		priv,
		testAudience,
		nil,
		payload,
	)
	if err != nil {
		t.Fatalf("SignEnvelope: %v", err)
	}

	var dst1 wicketv1.DeliverMessageRequest
	if err = coder.VerifyAndUnmarshal(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, pub, &dst1); err != nil {
		t.Fatalf("VerifyAndUnmarshal with unknown field: %v", err)
	}
	if dst1.GetMessageId() != "msg-1" || len(dst1.ProtoReflect().GetUnknown()) != 0 {
		t.Fatalf("VerifyAndUnmarshal got message_id=%q unknown=%d, want msg-1 / 0", dst1.GetMessageId(), len(dst1.ProtoReflect().GetUnknown()))
	}

	var dst2 wicketv1.DeliverMessageRequest
	if err = coder.UnmarshalAndVerify(env, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, &dst2, func() ([]byte, error) {
		return pub, nil
	}); err != nil {
		t.Fatalf("UnmarshalAndVerify with unknown field: %v", err)
	}
	if dst2.GetMessageId() != "msg-1" || len(dst2.ProtoReflect().GetUnknown()) != 0 {
		t.Fatalf("UnmarshalAndVerify got message_id=%q unknown=%d, want msg-1 / 0", dst2.GetMessageId(), len(dst2.ProtoReflect().GetUnknown()))
	}
}
