package e2ee

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"unicode/utf8"
)

func FuzzPaddingRoundTripAndReject(f *testing.F) {
	f.Add("text/plain", []byte("hello"))
	f.Add("", []byte{})
	f.Add("application/octet-stream", bytes.Repeat([]byte{0x42}, 256))

	f.Fuzz(func(t *testing.T, contentType string, body []byte) {
		if len(contentType)+len(body) > 16384 || !utf8.ValidString(contentType) {
			return
		}
		padded, err := MarshalAndPadInner(InnerPlaintext{ContentType: contentType, Body: body})
		if err != nil {
			t.Fatalf("MarshalAndPadInner failed: %v", err)
		}
		if len(padded) == 0 || len(padded)%PaddingBucketSize != 0 {
			t.Fatalf("invalid padded length: %d", len(padded))
		}
		got, err := UnpadAndUnmarshalInner(padded)
		if err != nil {
			t.Fatalf("UnpadAndUnmarshalInner failed: %v", err)
		}
		if got.ContentType != contentType || !bytes.Equal(got.Body, body) {
			t.Fatalf("roundtrip mismatch")
		}

		// Any flipped pad byte must fail.
		innerLen := binary.BigEndian.Uint32(padded[:4])
		if int(4+innerLen) < len(padded) {
			mut := cloneBytes(padded)
			mut[len(mut)-1] ^= 0x01
			if _, err := UnpadAndUnmarshalInner(mut); !errors.Is(err, ErrInvalidPadding) {
				t.Fatalf("expected ErrInvalidPadding for mutated pad byte, got %v", err)
			}
		}
		// Extra 256 zero bytes must fail non-minimal bucket check.
		extra := append(cloneBytes(padded), make([]byte, PaddingBucketSize)...)
		if _, err := UnpadAndUnmarshalInner(extra); !errors.Is(err, ErrInvalidPadding) {
			t.Fatalf("expected ErrInvalidPadding for non-minimal bucket, got %v", err)
		}
	})
}

func FuzzDoubleRatchetTamperAndReplay(f *testing.F) {
	for target := range byte(11) {
		f.Add([]byte("msg-body"), target, byte(0x01))
	}
	f.Add([]byte{}, byte(2), byte(0x80))

	f.Fuzz(func(t *testing.T, body []byte, target byte, mask byte) {
		if len(body) > 4096 || mask == 0 {
			return
		}
		alice, bob := setupPairwiseSessions(t, false)
		p, err := alice.Encrypt(CipherSuitePQXDHDR, "alice-key", "bob-key", "conv-1", "m-0", InnerPlaintext{ContentType: "text/plain", Body: body})
		if err != nil {
			t.Fatal(err)
		}
		beforeBob, _ := bob.MarshalState()

		tampered := p
		tampered.Header = cloneBytes(p.Header)
		tampered.Nonce = cloneBytes(p.Nonce)
		tampered.Ciphertext = cloneBytes(p.Ciphertext)
		senderID := "alice-key"
		recipientID := "bob-key"
		convID := "conv-1"
		msgID := "m-0"
		// Header layout: flags[1] || dh_pub[32] || pn[4] || n[4] || ...
		switch target % 11 {
		case 0:
			tampered.Ciphertext[0] ^= mask
		case 1:
			tampered.Nonce[0] ^= mask
		case 2:
			tampered.Header[0] ^= mask // flags
		case 3:
			tampered.Header[1] ^= mask // dh_pub
		case 4:
			tampered.Header[1+X25519KeySize+3] ^= mask // PN
		case 5:
			tampered.Header[1+X25519KeySize+7] ^= mask // N
		case 6:
			senderID = "eve-key"
		case 7:
			recipientID = "carol-key"
		case 8:
			convID = "conv-2"
		case 9:
			msgID = "m-1"
		case 10:
			tampered.CipherSuite = CipherSuiteSKDist
		}
		if _, decErr := bob.Decrypt(senderID, recipientID, convID, msgID, tampered); decErr == nil {
			t.Fatalf("tampered payload (target=%d) accepted", target%11)
		}
		afterTamper, _ := bob.MarshalState()
		if !bytes.Equal(beforeBob, afterTamper) {
			t.Fatalf("tampered decrypt (target=%d) mutated ratchet state", target%11)
		}

		pt, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "m-0", p)
		if err != nil {
			t.Fatalf("valid decrypt failed: %v", err)
		}
		if !bytes.Equal(pt.Body, body) {
			t.Fatal("decrypted body mismatch")
		}
		if _, err := bob.Decrypt("alice-key", "bob-key", "conv-1", "m-0", p); !errors.Is(err, ErrDuplicateOrStaleMessage) {
			t.Fatalf("expected ErrDuplicateOrStaleMessage for replayed ciphertext, got %v", err)
		}
	})
}

func FuzzSenderKeyEvictionAndTamper(f *testing.F) {
	f.Add([]byte("group-msg"), "group-name", byte(0x01))
	f.Add([]byte{}, "Café", byte(0x55))

	f.Fuzz(func(t *testing.T, body []byte, name string, mask byte) {
		if len(body) > 2048 || len(name) > 256 || mask == 0 {
			return
		}
		aliceMK, err := GenerateMasterKey()
		if err != nil {
			t.Fatal(err)
		}
		aliceID, err := DeriveOwnerIdentity(aliceMK)
		if err != nil {
			t.Fatal(err)
		}
		sk1, err := NewSenderKey(0)
		if err != nil {
			t.Fatal(err)
		}
		mk1, err := NewGroupMetadataKey(1)
		if err != nil {
			t.Fatal(err)
		}
		carol := NewSenderKeyFromDist(SKDistMessage{ChainID: sk1.ChainID, ChainKey: sk1.ChainKey}, 0)

		sk2, err := NewSenderKey(1)
		if err != nil {
			t.Fatal(err)
		}
		mk2, err := NewGroupMetadataKey(2)
		if err != nil {
			t.Fatal(err)
		}
		bob := NewSenderKeyFromDist(SKDistMessage{ChainID: sk2.ChainID, ChainKey: sk2.ChainKey}, 1)

		p, err := sk2.Encrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: body})
		if err != nil {
			t.Fatal(err)
		}
		if _, decErr := carol.Decrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Pub, p); !errors.Is(decErr, ErrSenderKeyMismatch) {
			t.Fatalf("expected ErrSenderKeyMismatch for evicted carol, got %v", decErr)
		}
		// Reach the AEAD key check with new chain_id + old chain key.
		carolNewChainID := &SenderKeyState{
			ChainID:         sk2.ChainID,
			ChainKey:        sk1.ChainKey,
			Iteration:       0,
			CreatedAtUnixMs: 0,
			Skipped:         make(map[uint32][32]byte),
		}
		if _, decErr := carolNewChainID.Decrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Pub, p); !errors.Is(decErr, ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed for evicted carol with new chain_id and old key, got %v", decErr)
		}
		bad := p
		bad.Ciphertext = cloneBytes(p.Ciphertext)
		bad.Ciphertext[0] ^= mask
		if _, decErr := bob.Decrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Pub, bad); !errors.Is(decErr, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature for tampered sender-key payload, got %v", decErr)
		}
		pt, decErr := bob.Decrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Pub, p)
		if decErr != nil || !bytes.Equal(pt.Body, body) {
			t.Fatalf("bob decrypt failed: %v", decErr)
		}
		if _, decErr := bob.Decrypt(aliceID.ID, "grp", "m-1", aliceID.Ed25519Pub, p); !errors.Is(decErr, ErrDuplicateOrStaleMessage) {
			t.Fatalf("expected ErrDuplicateOrStaleMessage for replayed sender-key payload, got %v", decErr)
		}

		encName, err := EncryptGroupName(mk2, "grp", name)
		if err != nil {
			return // invalid UTF-8 fuzz input is allowed to fail
		}
		if _, err := DecryptGroupName(mk1, "grp", encName); !errors.Is(err, ErrInvalidGroupMetaVersion) {
			t.Fatalf("expected ErrInvalidGroupMetaVersion for evicted carol, got %v", err)
		}
		if _, err := DecryptGroupName(GroupMetadataKey{Version: mk2.Version, Key: mk1.Key}, "grp", encName); !errors.Is(err, ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed for evicted carol with new version and old key, got %v", err)
		}
	})
}

func TestSenderKey_AADTampOutOfOrderMaxSkipAndFIFO(t *testing.T) {
	t.Parallel()

	aliceMK, err := GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		t.Fatal(err)
	}

	// 1. AAD tamper reaching inner AEAD (re-signed by sender so Ed25519 verify passes).
	tx, err := NewSenderKey(1000)
	if err != nil {
		t.Fatal(err)
	}
	rx := NewSenderKeyFromDist(SKDistMessage{ChainID: tx.ChainID, ChainKey: tx.ChainKey}, 1000)
	p0, err := tx.Encrypt(aliceID.ID, "grp-1", "m-0", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: []byte("hello")})
	if err != nil {
		t.Fatal(err)
	}

	resign := func(senderID, groupID, msgID string, coreHeader []byte) EncryptedPayload {
		aad := SenderKeyAAD(senderID, groupID, msgID, coreHeader)
		sig := ed25519.Sign(aliceID.Ed25519Priv, SenderKeySignatureTranscript(aad, p0.Nonce, p0.Ciphertext))
		hdr := make([]byte, SenderKeyHeaderSize)
		copy(hdr[:SenderKeyCoreHeaderSize], coreHeader)
		copy(hdr[SenderKeyCoreHeaderSize:], sig)
		return EncryptedPayload{
			CipherSuite: CipherSuiteSenderKey,
			Header:      hdr,
			Nonce:       cloneBytes(p0.Nonce),
			Ciphertext:  cloneBytes(p0.Ciphertext),
		}
	}

	beforeRX, err := rx.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	origCore := p0.Header[:SenderKeyCoreHeaderSize]
	tamperCases := []struct {
		name     string
		senderID string
		groupID  string
		msgID    string
		coreHdr  []byte
	}{
		{name: "senderIdentityID", senderID: "other-sender", groupID: "grp-1", msgID: "m-0", coreHdr: origCore},
		{name: "groupID", senderID: aliceID.ID, groupID: "grp-other", msgID: "m-0", coreHdr: origCore},
		{name: "messageID", senderID: aliceID.ID, groupID: "grp-1", msgID: "m-other", coreHdr: origCore},
		{name: "coreHeader iteration", senderID: aliceID.ID, groupID: "grp-1", msgID: "m-0", coreHdr: MarshalSenderKeyCoreHeader(tx.ChainID, 1)},
	}
	for _, tc := range tamperCases {
		forged := resign(tc.senderID, tc.groupID, tc.msgID, tc.coreHdr)
		if _, decErr := rx.Decrypt(tc.senderID, tc.groupID, tc.msgID, aliceID.Ed25519Pub, forged); !errors.Is(decErr, ErrDecryptFailed) {
			t.Fatalf("re-signed AAD tamper (%s): expected ErrDecryptFailed, got %v", tc.name, decErr)
		}
	}
	afterRX, err := rx.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeRX, afterRX) {
		t.Fatal("failed Sender Key AAD tamper mutated receiver state")
	}

	// 2. Out-of-order delivery (deliver 3, 1, 0, 2) and replay rejection.
	msgs := make([]EncryptedPayload, 4)
	msgs[0] = p0
	for i := 1; i < len(msgs); i++ {
		msgs[i], err = tx.Encrypt(aliceID.ID, "grp-1", fmt.Sprintf("m-%d", i), aliceID.Ed25519Priv, InnerPlaintext{
			ContentType: "text/plain",
			Body:        []byte{byte(i)},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, idx := range []int{3, 1, 0, 2} {
		pt, decErr := rx.Decrypt(aliceID.ID, "grp-1", fmt.Sprintf("m-%d", idx), aliceID.Ed25519Pub, msgs[idx])
		if decErr != nil {
			t.Fatalf("out-of-order decrypt[%d]: %v", idx, decErr)
		}
		if idx == 0 && string(pt.Body) != "hello" {
			t.Fatalf("decrypt[0] body = %q, want hello", pt.Body)
		}
		if idx > 0 && !bytes.Equal(pt.Body, []byte{byte(idx)}) {
			t.Fatalf("decrypt[%d] body = %x, want %x", idx, pt.Body, []byte{byte(idx)})
		}
	}
	for idx := range msgs {
		if _, decErr := rx.Decrypt(aliceID.ID, "grp-1", fmt.Sprintf("m-%d", idx), aliceID.Ed25519Pub, msgs[idx]); !errors.Is(decErr, ErrDuplicateOrStaleMessage) {
			t.Fatalf("replay[%d]: expected ErrDuplicateOrStaleMessage, got %v", idx, decErr)
		}
	}

	// 3. MaxSkip boundary (jump == MaxSkip succeeds, jump == MaxSkip+1 fails without mutation)
	// and skipped-key FIFO eviction.
	tx2, err := NewSenderKey(2000)
	if err != nil {
		t.Fatal(err)
	}
	rx2 := NewSenderKeyFromDist(SKDistMessage{ChainID: tx2.ChainID, ChainKey: tx2.ChainKey}, 2000)

	allMsgs := make([]EncryptedPayload, MaxSkip+6)
	for i := range allMsgs {
		allMsgs[i], err = tx2.Encrypt(aliceID.ID, "grp-2", fmt.Sprintf("s-%d", i), aliceID.Ed25519Priv, InnerPlaintext{
			ContentType: "text/plain",
			Body:        fmt.Appendf(nil, "msg-%d", i),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	beforeRX2, err := rx2.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if _, decErr := rx2.Decrypt(aliceID.ID, "grp-2", fmt.Sprintf("s-%d", MaxSkip+1), aliceID.Ed25519Pub, allMsgs[MaxSkip+1]); !errors.Is(decErr, ErrMaxSkipExceeded) {
		t.Fatalf("SenderKey jump=MaxSkip+1: expected ErrMaxSkipExceeded, got %v", decErr)
	}
	afterRX2, err := rx2.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeRX2, afterRX2) {
		t.Fatal("SenderKey failed MaxSkip+1 mutated receiver state")
	}

	// jump == MaxSkip (iteration 1000 from 0) succeeds and caches iterations 0..999.
	ptBoundary, err := rx2.Decrypt(aliceID.ID, "grp-2", fmt.Sprintf("s-%d", MaxSkip), aliceID.Ed25519Pub, allMsgs[MaxSkip])
	if err != nil || string(ptBoundary.Body) != fmt.Sprintf("msg-%d", MaxSkip) {
		t.Fatalf("SenderKey jump=MaxSkip: got %q, %v", ptBoundary.Body, err)
	}
	if len(rx2.Skipped) != MaxSkip {
		t.Fatalf("SenderKey jump=MaxSkip: skipped = %d, want %d", len(rx2.Skipped), MaxSkip)
	}

	// Advance to iteration MaxSkip+5 (skipping MaxSkip+1..MaxSkip+4 -> 4 new skipped keys),
	// evicting the 4 oldest skipped keys (iterations 0..3) in FIFO order.
	ptFIFO, err := rx2.Decrypt(aliceID.ID, "grp-2", fmt.Sprintf("s-%d", MaxSkip+5), aliceID.Ed25519Pub, allMsgs[MaxSkip+5])
	if err != nil || string(ptFIFO.Body) != fmt.Sprintf("msg-%d", MaxSkip+5) {
		t.Fatalf("SenderKey FIFO advance: got %q, %v", ptFIFO.Body, err)
	}
	if len(rx2.Skipped) != MaxSkip {
		t.Fatalf("SenderKey FIFO: skipped = %d, want %d", len(rx2.Skipped), MaxSkip)
	}
	for evicted := range 4 {
		if _, decErr := rx2.Decrypt(aliceID.ID, "grp-2", fmt.Sprintf("s-%d", evicted), aliceID.Ed25519Pub, allMsgs[evicted]); !errors.Is(decErr, ErrDuplicateOrStaleMessage) {
			t.Fatalf("SenderKey evicted iteration %d: expected ErrDuplicateOrStaleMessage, got %v", evicted, decErr)
		}
	}
	// Iteration 4 (oldest surviving skipped key) must still decrypt.
	ptKept, err := rx2.Decrypt(aliceID.ID, "grp-2", "s-4", aliceID.Ed25519Pub, allMsgs[4])
	if err != nil || string(ptKept.Body) != "msg-4" {
		t.Fatalf("SenderKey surviving skipped iteration 4: got %q, %v", ptKept.Body, err)
	}
}

func FuzzRecoveryKit(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0xab}, MasterKeySize), "not-a-valid-kit")

	f.Fuzz(func(t *testing.T, mkBytes []byte, arbitrary string) {
		if len(mkBytes) == MasterKeySize {
			var mk [MasterKeySize]byte
			copy(mk[:], mkBytes)
			got, err := DecodeRecoveryKit(EncodeRecoveryKit(mk))
			if err != nil || got != mk {
				t.Fatalf("text roundtrip failed: %v", err)
			}
			got2, err := DecodeRecoveryKit(EncodeRecoveryKitURI(mk))
			if err != nil || got2 != mk {
				t.Fatalf("uri roundtrip failed: %v", err)
			}
		}
		// Arbitrary invalid input must never panic; if accepted, it must re-encode cleanly.
		if mk, err := DecodeRecoveryKit(arbitrary); err == nil {
			got, err2 := DecodeRecoveryKit(EncodeRecoveryKit(mk))
			if err2 != nil || got != mk {
				t.Fatalf("decoded kit failed re-encode roundtrip: %v", err2)
			}
		}
	})
}
