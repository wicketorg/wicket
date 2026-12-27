package e2ee

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/subtle"
	"fmt"
)

// PQXDHInitParams contains the inputs for the initiator side of PQXDH.
type PQXDHInitParams struct {
	SuiteID              string
	AliceSigningKeyID    string
	BobSigningKeyID      string
	BobServerPubKey      []byte
	BobBindingSigningKey string
	BobBindingSignature  []byte
	AliceIdentity        *OwnerIdentity
	BobIdentityPub       OwnerIdentityPublic
	BobSPKX25519Pub      []byte
	BobSPKMLKEM768Pub    []byte
	BobSPKSig            []byte
	OneTimePreKeyID      uint32
	BobOPKX25519Pub      []byte
	BobOPKMLKEM768Pub    []byte
	BobOPKSig            []byte
	EphemeralX25519Priv  []byte // optional; generated randomly if nil
}

// PQXDHInitResult contains the PQXDH shared secret and handshake parameters sent in init_ext.
type PQXDHInitResult struct {
	SharedSecret       [32]byte
	EphemeralX25519Pub []byte
	KEMCiphertext      []byte
	OneTimePreKeyID    uint32
}

// PQXDHRespondParams contains the inputs for the responder side of PQXDH.
type PQXDHRespondParams struct {
	SuiteID                string
	AliceSigningKeyID      string
	BobSigningKeyID        string
	AliceServerPubKey      []byte
	AliceBindingSigningKey string
	AliceBindingSignature  []byte
	AliceIdentityPub       OwnerIdentityPublic
	BobIdentity            *OwnerIdentity
	BobSPKX25519Priv       *ecdh.PrivateKey
	BobSPKMLKEM768DK       *mlkem.DecapsulationKey768
	OneTimePreKeyID        uint32
	BobOPKX25519Priv       *ecdh.PrivateKey
	BobOPKMLKEM768DK       *mlkem.DecapsulationKey768
	EphemeralX25519Pub     []byte
	KEMCiphertext          []byte
}

func pqxdhInfo(
	aliceSigningKeyID, bobSigningKeyID string,
	alicePub, bobPub OwnerIdentityPublic,
	bobSPKX25519Pub, bobSPKMLKEM768Pub []byte,
	oneTimePreKeyID uint32,
	bobOPKX25519Pub, bobOPKMLKEM768Pub []byte,
	ekAPub, kemCT []byte,
) string {
	var opkX, opkKEM []byte
	if oneTimePreKeyID != 0 {
		opkX = bobOPKX25519Pub
		opkKEM = bobOPKMLKEM768Pub
	}
	buf := make([]byte, 0, len(domainPQXDH)+64+len(aliceSigningKeyID)+len(bobSigningKeyID)+
		len(alicePub.X25519Pub)+len(alicePub.MLKEM768Pub)+len(alicePub.Ed25519Pub)+
		len(bobPub.X25519Pub)+len(bobPub.MLKEM768Pub)+len(bobPub.Ed25519Pub)+
		len(bobSPKX25519Pub)+len(bobSPKMLKEM768Pub)+len(opkX)+len(opkKEM)+len(ekAPub)+len(kemCT))
	buf = append(buf, domainPQXDH...)
	buf = appendLPString(buf, aliceSigningKeyID)
	buf = appendLPString(buf, bobSigningKeyID)
	buf = appendLP(buf, alicePub.X25519Pub)
	buf = appendLP(buf, alicePub.MLKEM768Pub)
	buf = appendLP(buf, alicePub.Ed25519Pub)
	buf = appendLP(buf, bobPub.X25519Pub)
	buf = appendLP(buf, bobPub.MLKEM768Pub)
	buf = appendLP(buf, bobPub.Ed25519Pub)
	buf = appendLP(buf, bobSPKX25519Pub)
	buf = appendLP(buf, bobSPKMLKEM768Pub)
	buf = appendBE32(buf, oneTimePreKeyID)
	buf = appendLP(buf, opkX)
	buf = appendLP(buf, opkKEM)
	buf = appendLP(buf, ekAPub)
	buf = appendLP(buf, kemCT)
	return string(buf)
}

func pqxdhIKM(dh1, dh2, dh3, dh4, kemSS []byte) []byte {
	ikm := make([]byte, 0, 32+len(dh1)+len(dh2)+len(dh3)+len(dh4)+len(kemSS))
	for range 32 {
		ikm = append(ikm, 0xFF)
	}
	ikm = append(ikm, dh1...)
	ikm = append(ikm, dh2...)
	ikm = append(ikm, dh3...)
	ikm = append(ikm, dh4...)
	ikm = append(ikm, kemSS...)
	return ikm
}

// PQXDHInitiate runs the initiator side of PQXDH (pqxdh-dr-v1).
// It verifies Bob's OwnerE2EEBinding, signed prekey signature, and (when present)
// one-time prekey signature before performing key agreement.
func PQXDHInitiate(p PQXDHInitParams) (PQXDHInitResult, error) {
	if p.BobBindingSigningKey == "" || len(p.BobBindingSignature) == 0 {
		return PQXDHInitResult{}, ErrMissingBinding
	}
	if subtle.ConstantTimeCompare([]byte(p.BobSigningKeyID), []byte(p.BobBindingSigningKey)) != 1 {
		return PQXDHInitResult{}, ErrKeyIDMismatch
	}
	if p.AliceIdentity == nil || p.AliceIdentity.X25519Priv == nil {
		return PQXDHInitResult{}, fmt.Errorf("%w: missing alice identity", ErrInvalidKey)
	}
	alicePub := p.AliceIdentity.Public()
	if err := alicePub.Validate(); err != nil {
		return PQXDHInitResult{}, err
	}
	if err := VerifyOwnerE2EEBinding(p.SuiteID, p.BobServerPubKey, p.BobBindingSigningKey, p.BobBindingSignature, p.BobIdentityPub); err != nil {
		return PQXDHInitResult{}, err
	}
	if err := VerifyPreKeyTranscript(p.BobIdentityPub.Ed25519Pub, p.BobSPKX25519Pub, p.BobSPKMLKEM768Pub, p.BobSPKSig); err != nil {
		return PQXDHInitResult{}, err
	}
	if p.OneTimePreKeyID != 0 {
		if err := VerifyOneTimePreKey(p.BobIdentityPub.Ed25519Pub, p.OneTimePreKeyID, p.BobOPKX25519Pub, p.BobOPKMLKEM768Pub, p.BobOPKSig); err != nil {
			return PQXDHInitResult{}, err
		}
	}

	var ekPriv *ecdh.PrivateKey
	var err error
	if len(p.EphemeralX25519Priv) > 0 {
		ekPriv, err = x25519PrivFromBytes(p.EphemeralX25519Priv)
	} else {
		ekPriv, err = x25519Generate()
	}
	if err != nil {
		return PQXDHInitResult{}, err
	}
	ekPub := ekPriv.PublicKey().Bytes()

	dh1, err := x25519DH(p.AliceIdentity.X25519Priv, p.BobSPKX25519Pub)
	if err != nil {
		return PQXDHInitResult{}, err
	}
	defer zeroBytes(dh1)
	dh2, err := x25519DH(ekPriv, p.BobIdentityPub.X25519Pub)
	if err != nil {
		return PQXDHInitResult{}, err
	}
	defer zeroBytes(dh2)
	dh3, err := x25519DH(ekPriv, p.BobSPKX25519Pub)
	if err != nil {
		return PQXDHInitResult{}, err
	}
	defer zeroBytes(dh3)

	var dh4 []byte
	kemTarget := p.BobSPKMLKEM768Pub
	if p.OneTimePreKeyID != 0 {
		if len(p.BobOPKX25519Pub) != X25519KeySize || len(p.BobOPKMLKEM768Pub) != MLKEM768PublicKeySize {
			return PQXDHInitResult{}, fmt.Errorf("%w: invalid one-time prekey lengths", ErrInvalidKey)
		}
		dh4, err = x25519DH(ekPriv, p.BobOPKX25519Pub)
		if err != nil {
			return PQXDHInitResult{}, err
		}
		defer zeroBytes(dh4)
		kemTarget = p.BobOPKMLKEM768Pub
	}

	ek, err := mlkem.NewEncapsulationKey768(kemTarget)
	if err != nil {
		return PQXDHInitResult{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	kemSS, kemCT := ek.Encapsulate()
	defer zeroBytes(kemSS)

	ikm := pqxdhIKM(dh1, dh2, dh3, dh4, kemSS)
	defer zeroBytes(ikm)
	info := pqxdhInfo(
		p.AliceSigningKeyID, p.BobSigningKeyID,
		alicePub, p.BobIdentityPub,
		p.BobSPKX25519Pub, p.BobSPKMLKEM768Pub,
		p.OneTimePreKeyID, p.BobOPKX25519Pub, p.BobOPKMLKEM768Pub,
		ekPub, kemCT,
	)
	sk, err := hkdfSHA256Array32(ikm, info)
	if err != nil {
		return PQXDHInitResult{}, err
	}

	return PQXDHInitResult{
		SharedSecret:       sk,
		EphemeralX25519Pub: ekPub,
		KEMCiphertext:      kemCT,
		OneTimePreKeyID:    p.OneTimePreKeyID,
	}, nil
}

// PQXDHRespond runs the responder side of PQXDH (pqxdh-dr-v1).
// It verifies Alice's OwnerE2EEBinding before deriving the shared secret.
func PQXDHRespond(p PQXDHRespondParams) ([32]byte, error) {
	if p.AliceBindingSigningKey == "" || len(p.AliceBindingSignature) == 0 {
		return [32]byte{}, ErrMissingBinding
	}
	if subtle.ConstantTimeCompare([]byte(p.AliceSigningKeyID), []byte(p.AliceBindingSigningKey)) != 1 {
		return [32]byte{}, ErrKeyIDMismatch
	}
	if p.BobIdentity == nil || p.BobIdentity.X25519Priv == nil || p.BobSPKX25519Priv == nil || p.BobSPKMLKEM768DK == nil {
		return [32]byte{}, fmt.Errorf("%w: missing bob identity or signed prekey", ErrInvalidKey)
	}
	if err := VerifyOwnerE2EEBinding(p.SuiteID, p.AliceServerPubKey, p.AliceBindingSigningKey, p.AliceBindingSignature, p.AliceIdentityPub); err != nil {
		return [32]byte{}, err
	}
	if len(p.EphemeralX25519Pub) != X25519KeySize {
		return [32]byte{}, fmt.Errorf("%w: invalid ephemeral x25519 pub", ErrInvalidKey)
	}
	if len(p.KEMCiphertext) != MLKEM768CiphertextSize {
		return [32]byte{}, fmt.Errorf("%w: invalid ml-kem-768 ciphertext", ErrInvalidKey)
	}
	bobPub := p.BobIdentity.Public()
	if err := bobPub.Validate(); err != nil {
		return [32]byte{}, err
	}

	bobSPKXPub := p.BobSPKX25519Priv.PublicKey().Bytes()
	bobSPKKEMPub := p.BobSPKMLKEM768DK.EncapsulationKey().Bytes()

	dh1, err := x25519DH(p.BobSPKX25519Priv, p.AliceIdentityPub.X25519Pub)
	if err != nil {
		return [32]byte{}, err
	}
	defer zeroBytes(dh1)
	dh2, err := x25519DH(p.BobIdentity.X25519Priv, p.EphemeralX25519Pub)
	if err != nil {
		return [32]byte{}, err
	}
	defer zeroBytes(dh2)
	dh3, err := x25519DH(p.BobSPKX25519Priv, p.EphemeralX25519Pub)
	if err != nil {
		return [32]byte{}, err
	}
	defer zeroBytes(dh3)

	var dh4, opkXPub, opkKEMPub []byte
	kemDK := p.BobSPKMLKEM768DK
	if p.OneTimePreKeyID != 0 {
		if p.BobOPKX25519Priv == nil || p.BobOPKMLKEM768DK == nil {
			return [32]byte{}, fmt.Errorf("%w: missing bob one-time prekey", ErrInvalidKey)
		}
		opkXPub = p.BobOPKX25519Priv.PublicKey().Bytes()
		opkKEMPub = p.BobOPKMLKEM768DK.EncapsulationKey().Bytes()
		dh4, err = x25519DH(p.BobOPKX25519Priv, p.EphemeralX25519Pub)
		if err != nil {
			return [32]byte{}, err
		}
		defer zeroBytes(dh4)
		kemDK = p.BobOPKMLKEM768DK
	}

	kemSS, err := kemDK.Decapsulate(p.KEMCiphertext)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: ml-kem-768 decapsulate: %w", ErrDecryptFailed, err)
	}
	defer zeroBytes(kemSS)

	ikm := pqxdhIKM(dh1, dh2, dh3, dh4, kemSS)
	defer zeroBytes(ikm)
	info := pqxdhInfo(
		p.AliceSigningKeyID, p.BobSigningKeyID,
		p.AliceIdentityPub, bobPub,
		bobSPKXPub, bobSPKKEMPub,
		p.OneTimePreKeyID, opkXPub, opkKEMPub,
		p.EphemeralX25519Pub, p.KEMCiphertext,
	)
	return hkdfSHA256Array32(ikm, info)
}
