package e2ee

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"strings"
	"testing"
)

func TestRecoveryKit_EncodeDecodeAndValidation(t *testing.T) {
	t.Parallel()

	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	text := EncodeRecoveryKit(mk)
	groups := strings.Split(text, "-")
	if len(groups) != 14 {
		t.Fatalf("expected 14 groups, got %d (%q)", len(groups), text)
	}
	for _, g := range groups {
		if len(g) != 4 {
			t.Fatalf("expected 4-char group, got %q", g)
		}
	}
	uri := EncodeRecoveryKitURI(mk)
	if !strings.HasPrefix(uri, "wicket-recovery:v1:") {
		t.Fatalf("unexpected URI prefix: %q", uri)
	}

	got1, err := DecodeRecoveryKit(text)
	if err != nil || got1 != mk {
		t.Fatalf("DecodeRecoveryKit(text) = %x, %v; want %x", got1, err, mk)
	}
	got2, err := DecodeRecoveryKit(uri)
	if err != nil || got2 != mk {
		t.Fatalf("DecodeRecoveryKit(uri) = %x, %v; want %x", got2, err, mk)
	}

	// Lowercase must be rejected.
	if _, decErr := DecodeRecoveryKit(strings.ToLower(text)); !errors.Is(decErr, ErrInvalidRecoveryKit) {
		t.Fatalf("expected ErrInvalidRecoveryKit for lowercase, got %v", decErr)
	}
	// URI payloads must reject hyphens and internal whitespace.
	if _, decErr := DecodeRecoveryKit("wicket-recovery:v1:" + text); !errors.Is(decErr, ErrInvalidRecoveryKit) {
		t.Fatalf("expected ErrInvalidRecoveryKit for hyphenated URI, got %v", decErr)
	}
	if _, decErr := DecodeRecoveryKit(uri[:25] + " " + uri[25:]); !errors.Is(decErr, ErrInvalidRecoveryKit) {
		t.Fatalf("expected ErrInvalidRecoveryKit for whitespace in URI, got %v", decErr)
	}
	// Wrong checksum must be rejected.
	raw := strings.ReplaceAll(text, "-", "")
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	badSum := cloneBytes(decoded)
	badSum[34] ^= 0x01
	if _, err := DecodeRecoveryKit(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(badSum)); !errors.Is(err, ErrInvalidRecoveryKit) {
		t.Fatalf("expected ErrInvalidRecoveryKit for bad checksum, got %v", err)
	}
	// Wrong version (even with valid checksum) must be rejected.
	badVer := cloneBytes(decoded)
	badVer[0] = 0x02
	sum := recoveryKitChecksum(badVer[:33])
	copy(badVer[33:35], sum[:])
	if _, err := DecodeRecoveryKit(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(badVer)); !errors.Is(err, ErrInvalidRecoveryKit) {
		t.Fatalf("expected ErrInvalidRecoveryKit for bad version, got %v", err)
	}
}

func TestPRFWrapAndOwnerIdentity(t *testing.T) {
	t.Parallel()

	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	prfOut := bytes.Repeat([]byte{0x11}, 32)
	prfSalt := bytes.Repeat([]byte{0x22}, 32)
	credID := []byte("credential-123")

	wrapped, err := WrapMasterKeyPRF(prfOut, prfSalt, credID, mk)
	if err != nil {
		t.Fatal(err)
	}
	if len(wrapped) != NonceSize+MasterKeySize+TagSize {
		t.Fatalf("wrapped len = %d, want %d", len(wrapped), NonceSize+MasterKeySize+TagSize)
	}
	unwrapped, err := UnwrapMasterKeyPRF(prfOut, prfSalt, credID, wrapped)
	if err != nil || unwrapped != mk {
		t.Fatalf("UnwrapMasterKeyPRF failed: %v", err)
	}
	if _, unwrapErr := UnwrapMasterKeyPRF(prfOut, prfSalt, []byte("other-cred"), wrapped); !errors.Is(unwrapErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong credID, got %v", unwrapErr)
	}
	if _, unwrapErr := UnwrapMasterKeyPRF(bytes.Repeat([]byte{0x12}, 32), prfSalt, credID, wrapped); !errors.Is(unwrapErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong prfOut, got %v", unwrapErr)
	}

	// Reject malformed PRF inputs in both WrapMasterKeyPRF and UnwrapMasterKeyPRF.
	invalidPRFCases := []struct {
		name   string
		out    []byte
		salt   []byte
		credID []byte
	}{
		{name: "empty prfOut", out: nil, salt: prfSalt, credID: credID},
		{name: "short prfOut", out: bytes.Repeat([]byte{0x11}, 31), salt: prfSalt, credID: credID},
		{name: "long prfOut", out: bytes.Repeat([]byte{0x11}, 33), salt: prfSalt, credID: credID},
		{name: "empty prfSalt", out: prfOut, salt: nil, credID: credID},
		{name: "short prfSalt", out: prfOut, salt: bytes.Repeat([]byte{0x22}, 16), credID: credID},
		{name: "long prfSalt", out: prfOut, salt: bytes.Repeat([]byte{0x22}, 33), credID: credID},
		{name: "empty credID", out: prfOut, salt: prfSalt, credID: nil},
	}
	for _, tc := range invalidPRFCases {
		if _, wrapErr := WrapMasterKeyPRF(tc.out, tc.salt, tc.credID, mk); !errors.Is(wrapErr, ErrInvalidKey) {
			t.Fatalf("WrapMasterKeyPRF(%s): expected ErrInvalidKey, got %v", tc.name, wrapErr)
		}
		if _, unwrapErr := UnwrapMasterKeyPRF(tc.out, tc.salt, tc.credID, wrapped); !errors.Is(unwrapErr, ErrInvalidKey) {
			t.Fatalf("UnwrapMasterKeyPRF(%s): expected ErrInvalidKey, got %v", tc.name, unwrapErr)
		}
	}

	// Deterministic identity derivation from Master Key.
	id1, err := DeriveOwnerIdentity(mk)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := DeriveOwnerIdentity(mk)
	if err != nil {
		t.Fatal(err)
	}
	if id1.ID != id2.ID || !bytes.Equal(id1.X25519Pub, id2.X25519Pub) || !bytes.Equal(id1.MLKEM768Pub, id2.MLKEM768Pub) || !bytes.Equal(id1.Ed25519Pub, id2.Ed25519Pub) {
		t.Fatal("DeriveOwnerIdentity is not deterministic")
	}

	spkX, err := x25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	spkKEM, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignPreKeyTranscript(id1.Ed25519Priv, spkX.PublicKey().Bytes(), spkKEM.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPreKeyTranscript(id1.Ed25519Pub, spkX.PublicKey().Bytes(), spkKEM.EncapsulationKey().Bytes(), sig); err != nil {
		t.Fatalf("VerifyPreKeyTranscript: %v", err)
	}
	sigBad := cloneBytes(sig)
	sigBad[0] ^= 0xff
	if err := VerifyPreKeyTranscript(id1.Ed25519Pub, spkX.PublicKey().Bytes(), spkKEM.EncapsulationKey().Bytes(), sigBad); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}

func TestPadding_BucketBoundariesAndStrictRejections(t *testing.T) {
	t.Parallel()

	for _, bodyLen := range []int{0, 1, 243, 244, 245, 500, 512} {
		pt := InnerPlaintext{ContentType: "", Body: bytes.Repeat([]byte("x"), bodyLen)}
		padded, err := MarshalAndPadInner(pt)
		if err != nil {
			t.Fatalf("bodyLen=%d MarshalAndPadInner: %v", bodyLen, err)
		}
		if len(padded)%256 != 0 {
			t.Fatalf("bodyLen=%d padded len %d not multiple of 256", bodyLen, len(padded))
		}
		// Boundary: 4 + 4 + 0 + 4 + 244 == 256 (fits in 1 bucket); 245 needs 512.
		if bodyLen == 244 && len(padded) != 256 {
			t.Fatalf("bodyLen=244 padded len = %d, want 256", len(padded))
		}
		if bodyLen == 245 && len(padded) != 512 {
			t.Fatalf("bodyLen=245 padded len = %d, want 512", len(padded))
		}
		got, err := UnpadAndUnmarshalInner(padded)
		if err != nil {
			t.Fatalf("bodyLen=%d UnpadAndUnmarshalInner: %v", bodyLen, err)
		}
		if got.ContentType != pt.ContentType || !bytes.Equal(got.Body, pt.Body) {
			t.Fatalf("bodyLen=%d roundtrip mismatch", bodyLen)
		}
	}

	// Empty.
	if _, err := UnpadAndUnmarshalInner(nil); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for empty, got %v", err)
	}
	// Non-multiple of 256.
	if _, err := UnpadAndUnmarshalInner(make([]byte, 255)); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for 255 bytes, got %v", err)
	}
	// Non-minimal bucket (extra 256 zero bytes).
	small, _ := MarshalAndPadInner(InnerPlaintext{ContentType: "a", Body: []byte("b")})
	nonMinimal := append(cloneBytes(small), make([]byte, 256)...)
	if _, err := UnpadAndUnmarshalInner(nonMinimal); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for non-minimal bucket, got %v", err)
	}
	// Non-zero pad byte.
	nonZero := cloneBytes(small)
	nonZero[len(nonZero)-1] = 0x01
	if _, err := UnpadAndUnmarshalInner(nonZero); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for non-zero pad byte, got %v", err)
	}
	// Inner length overflow.
	overflow := make([]byte, 256)
	binary.BigEndian.PutUint32(overflow[:4], 300)
	if _, err := UnpadAndUnmarshalInner(overflow); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for overflow, got %v", err)
	}
	// Trailing bytes inside inner plaintext.
	trailing := make([]byte, 256)
	binary.BigEndian.PutUint32(trailing[:4], 9) // lp("") + lp("") + 1 trailing byte
	if _, err := UnpadAndUnmarshalInner(trailing); !errors.Is(err, ErrInvalidPadding) {
		t.Fatalf("expected ErrInvalidPadding for trailing bytes, got %v", err)
	}
}

func setupPairwiseSessions(t *testing.T, withOPK bool) (alice, bob *DoubleRatchetSession) {
	t.Helper()
	r := mrand.New(mrand.NewPCG(1, 2))
	aliceServer, err := makeDiffServerKey(r)
	if err != nil {
		t.Fatal(err)
	}
	bobServer, err := makeDiffServerKey(r)
	if err != nil {
		t.Fatal(err)
	}
	aliceMK, _ := GenerateMasterKey()
	bobMK, _ := GenerateMasterKey()
	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		t.Fatal(err)
	}
	bobID, err := DeriveOwnerIdentity(bobMK)
	if err != nil {
		t.Fatal(err)
	}
	aliceBindSig, aliceBindProto, err := aliceServer.signBinding(aliceID.Public())
	if err != nil {
		t.Fatal(err)
	}
	bobBindSig, _, err := bobServer.signBinding(bobID.Public())
	if err != nil {
		t.Fatal(err)
	}
	bobSPKX, err := x25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	bobSPKKEM, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignPreKeyTranscript(bobID.Ed25519Priv, bobSPKX.PublicKey().Bytes(), bobSPKKEM.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}

	initP := PQXDHInitParams{
		SuiteID:              SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:    aliceServer.keyID,
		BobSigningKeyID:      bobServer.keyID,
		BobServerPubKey:      bobServer.pubBytes,
		BobBindingSigningKey: bobServer.keyID,
		BobBindingSignature:  bobBindSig,
		AliceIdentity:        aliceID,
		BobIdentityPub:       bobID.Public(),
		BobSPKX25519Pub:      bobSPKX.PublicKey().Bytes(),
		BobSPKMLKEM768Pub:    bobSPKKEM.EncapsulationKey().Bytes(),
		BobSPKSig:            sig,
	}
	respP := PQXDHRespondParams{
		SuiteID:                SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:      aliceServer.keyID,
		BobSigningKeyID:        bobServer.keyID,
		AliceServerPubKey:      aliceServer.pubBytes,
		AliceBindingSigningKey: aliceServer.keyID,
		AliceBindingSignature:  aliceBindSig,
		AliceIdentityPub:       aliceID.Public(),
		BobIdentity:            bobID,
		BobSPKX25519Priv:       bobSPKX,
		BobSPKMLKEM768DK:       bobSPKKEM,
	}
	if withOPK {
		opkX, _ := x25519Generate()
		opkKEM, _ := mlkem.GenerateKey768()
		opkSig, opkSigErr := SignOneTimePreKey(bobID.Ed25519Priv, 42, opkX.PublicKey().Bytes(), opkKEM.EncapsulationKey().Bytes())
		if opkSigErr != nil {
			t.Fatal(opkSigErr)
		}
		initP.OneTimePreKeyID = 42
		initP.BobOPKX25519Pub = opkX.PublicKey().Bytes()
		initP.BobOPKMLKEM768Pub = opkKEM.EncapsulationKey().Bytes()
		initP.BobOPKSig = opkSig
		respP.OneTimePreKeyID = 42
		respP.BobOPKX25519Priv = opkX
		respP.BobOPKMLKEM768DK = opkKEM
	}

	res, err := PQXDHInitiate(initP)
	if err != nil {
		t.Fatalf("PQXDHInitiate: %v", err)
	}
	respP.EphemeralX25519Pub = res.EphemeralX25519Pub
	respP.KEMCiphertext = res.KEMCiphertext
	respSK, err := PQXDHRespond(respP)
	if err != nil {
		t.Fatalf("PQXDHRespond: %v", err)
	}
	if res.SharedSecret != respSK {
		t.Fatalf("PQXDH shared secret mismatch")
	}

	// Wrong signing key ID must be rejected with ErrKeyIDMismatch.
	wrongP := respP
	wrongP.AliceSigningKeyID = "eve-key"
	if _, err = PQXDHRespond(wrongP); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch, got %v", err)
	}

	alice, err = NewInitiatorSession(res.SharedSecret, bobSPKX.PublicKey().Bytes(), &InitExt{
		OneTimePreKeyID:       res.OneTimePreKeyID,
		EphemeralX25519Pub:    res.EphemeralX25519Pub,
		KEMCiphertext:         res.KEMCiphertext,
		IdentityPub:           aliceID.Public(),
		OwnerE2EEBindingProto: aliceBindProto,
	})
	if err != nil {
		t.Fatal(err)
	}
	bob, err = NewResponderSession(respSK, bobSPKX)
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

func TestPQXDH_AndDoubleRatchet_Lifecycle(t *testing.T) {
	t.Parallel()

	for _, withOPK := range []bool{false, true} {
		alice, bob := setupPairwiseSessions(t, withOPK)

		// Burst of 4 messages; deliver 0, 3, 1, drop 2; replay 0 and 1.
		msgs := make([]EncryptedPayload, 4)
		for i := range msgs {
			var err error
			msgs[i], err = alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m-"+string(rune('0'+i)), InnerPlaintext{
				ContentType: "text/plain",
				Body:        []byte{byte(i)},
			})
			if err != nil {
				t.Fatal(err)
			}
		}

		for _, idx := range []int{0, 3, 1} {
			pt, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "m-"+string(rune('0'+idx)), msgs[idx])
			if err != nil {
				t.Fatalf("withOPK=%v decrypt[%d]: %v", withOPK, idx, err)
			}
			if !bytes.Equal(pt.Body, []byte{byte(idx)}) {
				t.Fatalf("withOPK=%v body[%d] = %x", withOPK, idx, pt.Body)
			}
		}

		// Replays must fail.
		for _, idx := range []int{0, 1, 3} {
			if _, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "m-"+string(rune('0'+idx)), msgs[idx]); !errors.Is(err, ErrDuplicateOrStaleMessage) {
				t.Fatalf("withOPK=%v expected ErrDuplicateOrStaleMessage for replay [%d], got %v", withOPK, idx, err)
			}
		}

		// Persistence round-trip.
		aliceState, err := alice.MarshalState()
		if err != nil {
			t.Fatal(err)
		}
		alice, err = UnmarshalDoubleRatchetState(aliceState)
		if err != nil {
			t.Fatal(err)
		}
		bobState, err := bob.MarshalState()
		if err != nil {
			t.Fatal(err)
		}
		bob, err = UnmarshalDoubleRatchetState(bobState)
		if err != nil {
			t.Fatal(err)
		}

		// Bob replies; Alice receives and sends a steady-state message.
		reply, err := bob.Encrypt(CipherSuitePQXDHDR, "bob-key", "alice-key", "conv-1", "b-0", InnerPlaintext{ContentType: "text/plain", Body: []byte("reply")})
		if err != nil {
			t.Fatal(err)
		}
		pt, err := alice.Decrypt("bob-key", "alice-key", "conv-1", "b-0", reply)
		if err != nil {
			t.Fatal(err)
		}
		if string(pt.Body) != "reply" {
			t.Fatalf("got %q", pt.Body)
		}
		if alice.PendingInit != nil {
			t.Fatal("expected PendingInit cleared after receiving reply")
		}
		steady, err := alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "a-next", InnerPlaintext{ContentType: "text/plain", Body: []byte("steady")})
		if err != nil {
			t.Fatal(err)
		}
		if steady.Header[0] != drHeaderFlagSteady {
			t.Fatalf("expected steady header flag 0x00, got 0x%02x", steady.Header[0])
		}
		pt2, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "a-next", steady)
		if err != nil || string(pt2.Body) != "steady" {
			t.Fatalf("steady decrypt failed: %v %q", err, pt2.Body)
		}
	}

	if !ShouldKeepInitiatorSession("a-key", "b-key") || ShouldKeepInitiatorSession("b-key", "a-key") {
		t.Fatal("ShouldKeepInitiatorSession tie-break wrong")
	}
}

func TestDoubleRatchet_OPKZeroInitReplayRejected(t *testing.T) {
	t.Parallel()

	alice, bob := setupPairwiseSessions(t, false)
	m1, err := alice.Encrypt(CipherSuitePQXDHDR, "alice-id", "bob-id", "conv-1", "m-1", InnerPlaintext{
		ContentType: "text/plain",
		Body:        []byte("first"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, decErr := bob.Decrypt("alice-id", "bob-id", "conv-1", "m-1", m1); decErr != nil {
		t.Fatalf("initial decrypt failed: %v", decErr)
	}

	// State round-trip preserves accepted INIT fingerprints.
	raw, err := bob.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	bobRestored, err := UnmarshalDoubleRatchetState(raw)
	if err != nil {
		t.Fatal(err)
	}

	// A different OPK=0 INIT header against the established session must be rejected with ErrReplayRejected.
	alice2, _ := setupPairwiseSessions(t, false)
	bogus, err := alice2.Encrypt(CipherSuitePQXDHDR, "alice-id", "bob-id", "conv-1", "m-bogus", InnerPlaintext{
		ContentType: "text/plain",
		Body:        []byte("replay"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobRestored.Decrypt("alice-id", "bob-id", "conv-1", "m-bogus", bogus); !errors.Is(err, ErrReplayRejected) {
		t.Fatalf("expected ErrReplayRejected for unknown OPK=0 INIT, got %v", err)
	}
}

func TestDoubleRatchet_RejectsForgedMessageBeforeReceivingChain(t *testing.T) {
	t.Parallel()

	alice, _ := setupPairwiseSessions(t, false)
	if alice.HasCKr {
		t.Fatal("fresh initiator session must not have a receiving chain")
	}

	// Forge a steady-state message carrying Bob's public SPK as DHPub and encrypted
	// under the key derived from an all-zero receiving chain key.
	hdrBytes, err := MarshalHeader(Header{
		Flags: drHeaderFlagSteady,
		DHPub: cloneBytes(alice.DHrPub[:]),
		PN:    0,
		N:     0,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, forgedMK, err := KDFCK(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	padded, err := MarshalAndPadInner(InnerPlaintext{ContentType: "text/plain", Body: []byte("forged")})
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x42}, NonceSize)
	aad := DoubleRatchetAAD(CipherSuitePQXDHDR, "bob-id", "alice-id", "conv-1", "m-forged", hdrBytes)
	ct, err := aesGCMEncrypt(forgedMK[:], nonce, aad, padded)
	if err != nil {
		t.Fatal(err)
	}
	forged := EncryptedPayload{
		CipherSuite: CipherSuitePQXDHDR,
		Header:      hdrBytes,
		Nonce:       nonce,
		Ciphertext:  ct,
	}

	beforeState, err := alice.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if _, decErr := alice.Decrypt("bob-id", "alice-id", "conv-1", "m-forged", forged); !errors.Is(decErr, ErrInvalidHeader) {
		t.Fatalf("expected ErrInvalidHeader for forged message on fresh initiator session, got %v", decErr)
	}
	afterState, err := alice.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeState, afterState) {
		t.Fatal("fresh initiator session state mutated after forged message rejection")
	}
}

func TestKeys_RejectAllZeroPublicKeys(t *testing.T) {
	t.Parallel()

	validX := bytes.Repeat([]byte{0x01}, X25519KeySize)
	validKEM := bytes.Repeat([]byte{0x02}, MLKEM768PublicKeySize)
	validEd := bytes.Repeat([]byte{0x03}, Ed25519PublicKeySize)
	zeroX := make([]byte, X25519KeySize)
	zeroKEM := make([]byte, MLKEM768PublicKeySize)
	zeroEd := make([]byte, Ed25519PublicKeySize)
	dummySig := bytes.Repeat([]byte{0x04}, Ed25519SignatureSize)

	for name, pub := range map[string]OwnerIdentityPublic{
		"zero x25519": {X25519Pub: zeroX, MLKEM768Pub: validKEM, Ed25519Pub: validEd},
		"zero mlkem":  {X25519Pub: validX, MLKEM768Pub: zeroKEM, Ed25519Pub: validEd},
		"zero ed":     {X25519Pub: validX, MLKEM768Pub: validKEM, Ed25519Pub: zeroEd},
	} {
		if err := pub.Validate(); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("%s: expected ErrInvalidKey, got %v", name, err)
		}
	}

	if err := VerifyPreKeyTranscript(zeroEd, validX, validKEM, dummySig); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("VerifyPreKeyTranscript zero ed: expected ErrInvalidKey, got %v", err)
	}
	if err := VerifyPreKeyTranscript(validEd, zeroX, validKEM, dummySig); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("VerifyPreKeyTranscript zero spk x25519: expected ErrInvalidKey, got %v", err)
	}
	if err := VerifyPreKeyTranscript(validEd, validX, zeroKEM, dummySig); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("VerifyPreKeyTranscript zero spk mlkem: expected ErrInvalidKey, got %v", err)
	}
}

func TestDoubleRatchet_MaxSkipBoundaryAndNoMutation(t *testing.T) {
	t.Parallel()

	alice, bob := setupPairwiseSessions(t, false)
	// Deliver msg 0 to establish bob's receiving chain.
	m0, err := alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m-0", InnerPlaintext{Body: []byte("0")})
	if err != nil {
		t.Fatal(err)
	}
	if _, decErr := bob.Decrypt("alice-key", "bob-key", "conv-1", "m-0", m0); decErr != nil {
		t.Fatal(decErr)
	}

	// Skip 1001 messages -> must fail without mutating bob.
	beforeBytes, _ := bob.MarshalState()
	aliceClone := alice.Clone()
	var m1002 EncryptedPayload
	for i := 1; i <= MaxSkip+2; i++ {
		p, encErr := aliceClone.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m", InnerPlaintext{Body: []byte("x")})
		if encErr != nil {
			t.Fatal(encErr)
		}
		if i == MaxSkip+2 {
			m1002 = p
		}
	}
	if _, decErr := bob.Decrypt("alice-key", "bob-key", "conv-1", "m", m1002); !errors.Is(decErr, ErrMaxSkipExceeded) {
		t.Fatalf("expected ErrMaxSkipExceeded for 1001 skip, got %v", decErr)
	}
	afterBytes, _ := bob.MarshalState()
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("bob state mutated after MAX_SKIP rejection")
	}

	// Skip exactly 1000 messages -> must succeed and store 1000 skipped keys.
	var m1001 EncryptedPayload
	for i := 1; i <= MaxSkip+1; i++ {
		p, encErr := alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m", InnerPlaintext{Body: []byte("ok")})
		if encErr != nil {
			t.Fatal(encErr)
		}
		if i == MaxSkip+1 {
			m1001 = p
		}
	}
	pt, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "m", m1001)
	if err != nil || string(pt.Body) != "ok" {
		t.Fatalf("expected skip=1000 to succeed, got %v %q", err, pt.Body)
	}
	if len(bob.Skipped) != MaxSkip {
		t.Fatalf("expected %d skipped keys, got %d", MaxSkip, len(bob.Skipped))
	}

	// S1 FIFO eviction: advance another 5 messages so oldest skipped keys are evicted without wedging.
	var mNext EncryptedPayload
	for range 5 {
		p, encErr := alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m-fifo", InnerPlaintext{Body: []byte("fifo")})
		if encErr != nil {
			t.Fatal(encErr)
		}
		mNext = p
	}
	pt, err = bob.Decrypt("alice-key", "bob-key", "conv-1", "m-fifo", mNext)
	if err != nil || string(pt.Body) != "fifo" {
		t.Fatalf("expected FIFO skip advance to succeed, got %v %q", err, pt.Body)
	}
	if len(bob.Skipped) != MaxSkip {
		t.Fatalf("expected %d skipped keys after FIFO eviction, got %d", MaxSkip, len(bob.Skipped))
	}
}

func TestSenderKeys_GroupAndEvictionConfidentiality(t *testing.T) {
	t.Parallel()

	aliceMK, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		t.Fatal(err)
	}

	sk1, err := NewSenderKey(1000)
	if err != nil {
		t.Fatal(err)
	}
	mk1, err := NewGroupMetadataKey(1)
	if err != nil {
		t.Fatal(err)
	}
	distBytes, err := MarshalSKDistBody(SKDistMessage{
		ChainID: sk1.ChainID, ChainKey: sk1.ChainKey, Iteration: 0,
		MetaKeyVersion: mk1.Version, MetaKey: mk1.Key,
	})
	if err != nil || len(distBytes) != SenderKeyBodySize {
		t.Fatalf("MarshalSKDistBody len=%d err=%v", len(distBytes), err)
	}
	dist, err := UnmarshalSKDistBody(distBytes)
	if err != nil {
		t.Fatal(err)
	}
	bobSK := NewSenderKeyFromDist(dist, 1000)
	carolSK := NewSenderKeyFromDist(dist, 1000)

	metaBytes, err := MarshalGroupMetaBody(mk1)
	if err != nil || len(metaBytes) != GroupMetaBodySize {
		t.Fatalf("MarshalGroupMetaBody len=%d err=%v", len(metaBytes), err)
	}
	if _, umErr := UnmarshalGroupMetaBody(metaBytes); umErr != nil {
		t.Fatal(umErr)
	}

	g0, err := sk1.Encrypt(aliceID.ID, "grp-1", "m0", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: []byte("before")})
	if err != nil {
		t.Fatal(err)
	}
	if len(g0.Header) != SenderKeyHeaderSize {
		t.Fatalf("SenderKey header len = %d, want %d", len(g0.Header), SenderKeyHeaderSize)
	}
	// Tampered Ed25519 signature must fail without mutating state.
	tamperedSig := g0
	tamperedSig.Header = cloneBytes(g0.Header)
	tamperedSig.Header[SenderKeyHeaderSize-1] ^= 0xff
	if _, decErr := bobSK.Decrypt(aliceID.ID, "grp-1", "m0", aliceID.Ed25519Pub, tamperedSig); !errors.Is(decErr, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered Sender Key sig, got %v", decErr)
	}
	if _, decErr := bobSK.Decrypt(aliceID.ID, "grp-1", "m0", aliceID.Ed25519Pub, g0); decErr != nil {
		t.Fatal(decErr)
	}
	if _, decErr := carolSK.Decrypt(aliceID.ID, "grp-1", "m0", aliceID.Ed25519Pub, g0); decErr != nil {
		t.Fatal(decErr)
	}
	// Replay must fail.
	if _, decErr := bobSK.Decrypt(aliceID.ID, "grp-1", "m0", aliceID.Ed25519Pub, g0); !errors.Is(decErr, ErrDuplicateOrStaleMessage) {
		t.Fatalf("expected ErrDuplicateOrStaleMessage for replay, got %v", decErr)
	}

	// Evict Carol: rotate both Sender Key and Metadata Key.
	sk2, err := NewSenderKey(2000)
	if err != nil {
		t.Fatal(err)
	}
	mk2, err := NewGroupMetadataKey(2)
	if err != nil {
		t.Fatal(err)
	}
	bobSK = NewSenderKeyFromDist(SKDistMessage{ChainID: sk2.ChainID, ChainKey: sk2.ChainKey}, 2000)
	g1, err := sk2.Encrypt(aliceID.ID, "grp-1", "m1", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: []byte("secret")})
	if err != nil {
		t.Fatal(err)
	}
	if pt, decErr := bobSK.Decrypt(aliceID.ID, "grp-1", "m1", aliceID.Ed25519Pub, g1); decErr != nil || string(pt.Body) != "secret" {
		t.Fatalf("bob failed post-rotation decrypt: %v", decErr)
	}
	if _, decErr := carolSK.Decrypt(aliceID.ID, "grp-1", "m1", aliceID.Ed25519Pub, g1); !errors.Is(decErr, ErrSenderKeyMismatch) {
		t.Fatalf("expected ErrSenderKeyMismatch for evicted member carol, got %v", decErr)
	}
	// Also verify AEAD key confidentiality: giving evicted Carol the new chain_id
	// with her old chain key must pass header/signature checks and fail AEAD.
	carolOldKeyNewChainID := &SenderKeyState{
		ChainID:         sk2.ChainID,
		ChainKey:        sk1.ChainKey,
		Iteration:       0,
		CreatedAtUnixMs: 1000,
		Skipped:         make(map[uint32][32]byte),
	}
	if _, decErr := carolOldKeyNewChainID.Decrypt(aliceID.ID, "grp-1", "m1", aliceID.Ed25519Pub, g1); !errors.Is(decErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for evicted member with new chain_id and old key, got %v", decErr)
	}

	// Group name rename with NFC normalization and eviction confidentiality.
	encName, err := EncryptGroupName(mk2, "grp-1", "Cafe\u0301")
	if err != nil {
		t.Fatal(err)
	}
	name, err := DecryptGroupName(mk2, "grp-1", encName)
	if err != nil || name != "Caf\u00e9" {
		t.Fatalf("DecryptGroupName = %q, %v; want %q", name, err, "Caf\u00e9")
	}
	if _, decErr := DecryptGroupName(mk1, "grp-1", encName); !errors.Is(decErr, ErrInvalidGroupMetaVersion) {
		t.Fatalf("expected ErrInvalidGroupMetaVersion for old metadata key, got %v", decErr)
	}
	if _, decErr := DecryptGroupName(GroupMetadataKey{Version: mk2.Version, Key: mk1.Key}, "grp-1", encName); !errors.Is(decErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for new version with old metadata key bytes, got %v", decErr)
	}
	if _, decErr := DecryptGroupName(mk2, "grp-other", encName); !errors.Is(decErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for wrong group_id, got %v", decErr)
	}

	// Rotation threshold checks.
	if ShouldRotateSenderKey(99, 0, 1000) {
		t.Fatal("should not rotate at 99 messages")
	}
	if !ShouldRotateSenderKey(100, 0, 1000) {
		t.Fatal("must rotate at 100 messages")
	}
	if !ShouldRotateSenderKey(0, 0, SenderKeyMaxAge.Milliseconds()) {
		t.Fatal("must rotate at 7 days")
	}

	// Sender Key state persistence round-trip.
	rawState, err := bobSK.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalSenderKeyState(rawState); err != nil {
		t.Fatal(err)
	}
}

func TestVault_RatchetState_Nickname(t *testing.T) {
	t.Parallel()

	mk, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}

	nonce, ct, err := EncryptVaultMessage(mk, "conv-1", "msg-1", InnerPlaintext{ContentType: "text/plain", Body: []byte("vaulted")})
	if err != nil {
		t.Fatal(err)
	}
	pt, err := DecryptVaultMessage(mk, "conv-1", "msg-1", nonce, ct)
	if err != nil || string(pt.Body) != "vaulted" {
		t.Fatalf("DecryptVaultMessage = %q, %v", pt.Body, err)
	}
	if _, decErr := DecryptVaultMessage(mk, "conv-2", "msg-1", nonce, ct); !errors.Is(decErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong conversation_id, got %v", decErr)
	}

	sNonce, sCT, err := EncryptRatchetState(mk, "sess-1", 5, []byte("state-json"))
	if err != nil {
		t.Fatal(err)
	}
	sPT, err := DecryptRatchetState(mk, "sess-1", 5, sNonce, sCT)
	if err != nil || string(sPT) != "state-json" {
		t.Fatalf("DecryptRatchetState = %q, %v", sPT, err)
	}
	if _, decErr := DecryptRatchetState(mk, "sess-1", 6, sNonce, sCT); !errors.Is(decErr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong version, got %v", decErr)
	}

	nickBlob, err := EncryptContactNickname(mk, "peer-1", "Ame\u0301lie")
	if err != nil {
		t.Fatal(err)
	}
	nick, err := DecryptContactNickname(mk, "peer-1", nickBlob)
	if err != nil || nick != "Am\u00e9lie" {
		t.Fatalf("DecryptContactNickname = %q, %v", nick, err)
	}
	// Verify DecryptContactNickname itself NFC-normalizes even if ciphertext held NFD bytes.
	nfdKey, err := hkdfSHA256(mk[:], nil, domainContactNickname, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(nfdKey)
	nfdNonce := bytes.Repeat([]byte{0x44}, NonceSize)
	nfdCT, err := aesGCMEncrypt(nfdKey, nfdNonce, contactNicknameAAD("peer-1"), []byte("Ame\u0301lie"))
	if err != nil {
		t.Fatal(err)
	}
	nfdBlob := append(cloneBytes(nfdNonce), nfdCT...)
	normNick, err := DecryptContactNickname(mk, "peer-1", nfdBlob)
	if err != nil || normNick != "Am\u00e9lie" {
		t.Fatalf("DecryptContactNickname(NFD) = %q, %v; want NFC Am\u00e9lie", normNick, err)
	}
	if _, err := DecryptContactNickname(mk, "peer-2", nickBlob); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on wrong peer_public_id, got %v", err)
	}
}

func TestGroupMetaKeyStore_MonotonicAndNeverOverwrite(t *testing.T) {
	t.Parallel()

	store := NewGroupMetaKeyStore()
	if store.HighestVersion() != 0 {
		t.Fatalf("empty store HighestVersion = %d, want 0", store.HighestVersion())
	}
	if err := store.Install(GroupMetadataKey{Version: 0}); !errors.Is(err, ErrInvalidGroupMetaVersion) {
		t.Fatalf("version 0: got %v, want ErrInvalidGroupMetaVersion", err)
	}
	if _, err := store.Get(1); !errors.Is(err, ErrMissingGroupMetaKey) {
		t.Fatalf("missing v1: got %v, want ErrMissingGroupMetaKey", err)
	}

	mk1, err := NewGroupMetadataKey(1)
	if err != nil {
		t.Fatal(err)
	}
	mk2, err := NewGroupMetadataKey(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Install(mk1); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	// Idempotent reinstall with identical bytes succeeds.
	if err := store.Install(mk1); err != nil {
		t.Fatalf("idempotent reinstall v1: %v", err)
	}
	// Conflicting overwrite for v1 fails.
	mk1Conflict := mk1
	mk1Conflict.Key[0] ^= 0xff
	if err := store.Install(mk1Conflict); !errors.Is(err, ErrGroupMetaKeyConflict) {
		t.Fatalf("conflict v1: got %v, want ErrGroupMetaKeyConflict", err)
	}
	if err := store.Install(mk2); err != nil {
		t.Fatalf("install v2: %v", err)
	}
	if store.HighestVersion() != 2 {
		t.Fatalf("HighestVersion = %d, want 2", store.HighestVersion())
	}
	// Downgrade from v2 to v1 fails even with original bytes.
	if err := store.Install(mk1); !errors.Is(err, ErrStaleGroupMetaVersion) {
		t.Fatalf("downgrade v1: got %v, want ErrStaleGroupMetaVersion", err)
	}
	// Conflicting overwrite for v2 fails.
	mk2Conflict := mk2
	mk2Conflict.Key[0] ^= 0xff
	if err := store.Install(mk2Conflict); !errors.Is(err, ErrGroupMetaKeyConflict) {
		t.Fatalf("conflict v2: got %v, want ErrGroupMetaKeyConflict", err)
	}
}

func TestDifferentialTranscript_GenerateAndVerify(t *testing.T) {
	t.Parallel()

	for _, withOPK := range []bool{false, true} {
		tx, err := GenerateDifferentialTranscript(12345, withOPK)
		if err != nil {
			t.Fatalf("withOPK=%v GenerateDifferentialTranscript: %v", withOPK, err)
		}
		raw, err := json.Marshal(tx)
		if err != nil {
			t.Fatal(err)
		}
		var roundTrip DifferentialTranscript
		if err := json.Unmarshal(raw, &roundTrip); err != nil {
			t.Fatalf("withOPK=%v unmarshal differential transcript: %v", withOPK, err)
		}
		if err := VerifyDifferentialTranscript(&roundTrip); err != nil {
			t.Fatalf("withOPK=%v VerifyDifferentialTranscript: %v", withOPK, err)
		}
	}
}
