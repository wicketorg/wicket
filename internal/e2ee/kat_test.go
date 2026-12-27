package e2ee

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func TestKAT_RFC5869_HKDF_SHA256(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		ikm  string
		salt string
		info string
		okm  string
	}{
		{
			name: "TC1",
			ikm:  "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
			salt: "000102030405060708090a0b0c",
			info: "f0f1f2f3f4f5f6f7f8f9",
			okm:  "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
		},
		{
			name: "TC2",
			ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
				"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" +
				"404142434445464748494a4b4c4d4e4f",
			salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f" +
				"808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" +
				"a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
			info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
				"d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
				"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
			okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c" +
				"59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71" +
				"cc30c58179ec3e87c14c01d5c1f3434f1d87",
		},
		{
			name: "TC3",
			ikm:  "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
			salt: "",
			info: "",
			okm:  "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var salt []byte
			if tc.salt != "" {
				salt = mustDecodeHex(t, tc.salt)
			}
			info := string(mustDecodeHex(t, tc.info))
			want := mustDecodeHex(t, tc.okm)
			got, err := hkdfSHA256(mustDecodeHex(t, tc.ikm), salt, info, len(want))
			if err != nil {
				t.Fatalf("hkdfSHA256: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
}

func TestKAT_RFC7748_X25519(t *testing.T) {
	t.Parallel()

	// RFC 7748 Section 6.1 test vector.
	alicePriv, err := x25519PrivFromBytes(mustDecodeHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	if err != nil {
		t.Fatal(err)
	}
	wantAlicePub := mustDecodeHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if !bytes.Equal(alicePriv.PublicKey().Bytes(), wantAlicePub) {
		t.Fatalf("alice pub = %x, want %x", alicePriv.PublicKey().Bytes(), wantAlicePub)
	}
	bobPub := mustDecodeHex(t, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
	wantSS := mustDecodeHex(t, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

	ss, err := x25519DH(alicePriv, bobPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss, wantSS) {
		t.Fatalf("shared secret = %x, want %x", ss, wantSS)
	}

	// Low-order all-zero point must be rejected.
	zeroPub := make([]byte, X25519KeySize)
	if _, dhErr := x25519DH(alicePriv, zeroPub); !errors.Is(dhErr, ErrAllZeroSharedSecret) {
		t.Fatalf("expected ErrAllZeroSharedSecret for all-zero x25519 peer public key, got %v", dhErr)
	}

	// Confirm clamping consistency through package helper x25519PrivFromBytes.
	bobPriv, err := x25519PrivFromBytes(mustDecodeHex(t, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bobPriv.PublicKey().Bytes(), bobPub) {
		t.Fatalf("bob pub = %x, want %x", bobPriv.PublicKey().Bytes(), bobPub)
	}
}

func TestKAT_AES256GCM_ValidAndLocalMutations(t *testing.T) {
	t.Parallel()

	// Published AES-256-GCM (96-bit IV, 128-bit tag) known-answer test vectors:
	// - NIST SP 800-38D / McGrew-Viega GCM Appendix B Test Cases 13 and 14
	// - C2SP/wycheproof testvectors_v1/aes_gcm_test.json tcId 91, 92, 93
	valid := []struct {
		name  string
		key   string
		nonce string
		pt    string
		aad   string
		ct    string
	}{
		{
			name:  "NIST_GCM_TC13_empty_pt_empty_aad",
			key:   "0000000000000000000000000000000000000000000000000000000000000000",
			nonce: "000000000000000000000000",
			pt:    "",
			aad:   "",
			ct:    "530f8afbc74536b9a963b4f1c4cb738b",
		},
		{
			name:  "NIST_GCM_TC14_16byte_zero_pt",
			key:   "0000000000000000000000000000000000000000000000000000000000000000",
			nonce: "000000000000000000000000",
			pt:    "00000000000000000000000000000000",
			aad:   "",
			ct:    "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
		},
		{
			name:  "Wycheproof_aes_gcm_tcId_91_pt_with_aad",
			key:   "92ace3e348cd821092cd921aa3546374299ab46209691bc28b8752d17f123c20",
			nonce: "00112233445566778899aabb",
			pt:    "00010203040506070809",
			aad:   "00000000ffffffff",
			ct:    "e27abdd2d2a53d2f136b9a4a2579529301bcfb71c78d4060f52c",
		},
		{
			name:  "Wycheproof_aes_gcm_tcId_92_empty_pt_with_aad",
			key:   "29d3a44f8723dc640239100c365423a312934ac80239212ac3df3421a2098123",
			nonce: "00112233445566778899aabb",
			pt:    "",
			aad:   "aabbccddeeff",
			ct:    "2a7d77fa526b8250cb296078926b5020",
		},
		{
			name:  "Wycheproof_aes_gcm_tcId_93_empty_pt_empty_aad",
			key:   "80ba3192c803ce965ea371d5ff073cf0f43b6a2ab576b208426e11409c09b9b0",
			nonce: "4da5bf8dfd5852c1ea12379d",
			pt:    "",
			aad:   "",
			ct:    "4771a7c404a472966cea8f73c8bfe17a",
		},
	}

	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key := mustDecodeHex(t, tc.key)
			nonce := mustDecodeHex(t, tc.nonce)
			pt := mustDecodeHex(t, tc.pt)
			aad := mustDecodeHex(t, tc.aad)
			wantCT := mustDecodeHex(t, tc.ct)

			gotCT, err := aesGCMEncrypt(key, nonce, aad, pt)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotCT, wantCT) {
				t.Fatalf("ct = %x, want %x", gotCT, wantCT)
			}
			gotPT, err := aesGCMDecrypt(key, nonce, aad, gotCT)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Fatalf("pt = %x, want %x", gotPT, pt)
			}

			// Local mutation checks derived from the valid vector above.
			badTag := cloneBytes(gotCT)
			badTag[len(badTag)-1] ^= 0x01
			if _, err := aesGCMDecrypt(key, nonce, aad, badTag); !errors.Is(err, ErrDecryptFailed) {
				t.Fatalf("expected ErrDecryptFailed for modified tag, got %v", err)
			}
			badNonce := cloneBytes(nonce)
			badNonce[0] ^= 0x01
			if _, err := aesGCMDecrypt(key, badNonce, aad, gotCT); !errors.Is(err, ErrDecryptFailed) {
				t.Fatalf("expected ErrDecryptFailed for modified nonce, got %v", err)
			}
			badAAD := append(cloneBytes(aad), 0xff)
			if _, err := aesGCMDecrypt(key, nonce, badAAD, gotCT); !errors.Is(err, ErrDecryptFailed) {
				t.Fatalf("expected ErrDecryptFailed for modified AAD, got %v", err)
			}
			if _, err := aesGCMDecrypt(key, nonce, aad, gotCT[:len(gotCT)-1]); !errors.Is(err, ErrDecryptFailed) {
				t.Fatalf("expected ErrDecryptFailed for truncated tag, got %v", err)
			}
			if _, err := aesGCMDecrypt(key, nonce[:11], aad, gotCT); !errors.Is(err, ErrDecryptFailed) {
				t.Fatalf("expected ErrDecryptFailed for 11-byte nonce, got %v", err)
			}
		})
	}
}
