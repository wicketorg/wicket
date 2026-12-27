package peercrypto

import (
	"testing"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
)

func TestValidateEncryptedPayloadPaddingBucket(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		suite   string
		header  int
		ctLen   int
		wantErr bool
	}{
		{name: "pqxdh valid 1 bucket", suite: CipherSuitePQXDHDR, header: 41, ctLen: 256 + AEADTagSize},
		{name: "pqxdh valid init binding header", suite: CipherSuitePQXDHDR, header: MaxEncryptedHeaderBytes, ctLen: 256 + AEADTagSize},
		{name: "pqxdh header too large rejected", suite: CipherSuitePQXDHDR, header: MaxEncryptedHeaderBytes + 1, ctLen: 256 + AEADTagSize, wantErr: true},
		{name: "pqxdh valid 2 buckets", suite: CipherSuitePQXDHDR, header: 41, ctLen: 512 + AEADTagSize},
		{name: "sender key valid 1 bucket", suite: CipherSuiteSenderKey, header: SenderKeyHeaderBytes, ctLen: 256 + AEADTagSize},
		{name: "sender key old 20-byte header rejected", suite: CipherSuiteSenderKey, header: 20, ctLen: 256 + AEADTagSize, wantErr: true},
		{name: "sk dist valid 1 bucket", suite: CipherSuiteSKDist, header: 41, ctLen: 256 + AEADTagSize},
		{name: "pqxdh tag only rejected", suite: CipherSuitePQXDHDR, header: 41, ctLen: AEADTagSize, wantErr: true},
		{name: "pqxdh unpadded rejected", suite: CipherSuitePQXDHDR, header: 41, ctLen: 1000, wantErr: true},
		{name: "sender key unpadded rejected", suite: CipherSuiteSenderKey, header: SenderKeyHeaderBytes, ctLen: 64, wantErr: true},
		{name: "sk dist unpadded rejected", suite: CipherSuiteSKDist, header: 41, ctLen: 64, wantErr: true},
		{name: "max valid padded accepted", suite: CipherSuitePQXDHDR, header: 41, ctLen: MaxEncryptedPayloadBytes - 256 + AEADTagSize},
		{name: "max unpadded rejected", suite: CipherSuitePQXDHDR, header: 41, ctLen: MaxEncryptedPayloadBytes, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateEncryptedPayload(&wicketv1.EncryptedPayload{
				CipherSuite: tc.suite,
				Header:      make([]byte, tc.header),
				Nonce:       make([]byte, AEADNonceSize),
				Ciphertext:  make([]byte, tc.ctLen),
			}, tc.suite)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for ctLen=%d suite=%s, got nil", tc.ctLen, tc.suite)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for ctLen=%d suite=%s: %v", tc.ctLen, tc.suite, err)
			}
		})
	}
}
