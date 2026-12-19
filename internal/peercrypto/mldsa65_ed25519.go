package peercrypto

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// SuiteIDMLDSA65Ed25519V1 identifies the default hybrid post-quantum signature
// suite (ML-DSA-65 + Ed25519 AND-combiner). Wicket uses a hybrid PQ suite from
// v0.1 rather than standalone Ed25519 because post-quantum and AI-assisted
// cryptanalysis timelines justify PQ peer authentication from the start.
const SuiteIDMLDSA65Ed25519V1 = "mldsa65-ed25519-v1"

const (
	lengthPrefixSize = 4

	mldsa65Ed25519PubSize  = lengthPrefixSize + mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	mldsa65Ed25519PrivSize = lengthPrefixSize + mldsa.PrivateKeySize + ed25519.PrivateKeySize
	mldsa65Ed25519SigSize  = lengthPrefixSize + mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
)

type mldsa65Ed25519V1 struct{}

func NewMLDSA65Ed25519V1() Suite {
	return mldsa65Ed25519V1{}
}

func (mldsa65Ed25519V1) ID() string {
	return SuiteIDMLDSA65Ed25519V1
}

func (mldsa65Ed25519V1) GenerateKey() ([]byte, []byte, error) {
	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	mldsaPubBytes := mldsaPriv.PublicKey().Bytes()
	mldsaSeed := mldsaPriv.Bytes()

	pub := make([]byte, 0, mldsa65Ed25519PubSize)
	pub = binary.BigEndian.AppendUint32(pub, mldsa.MLDSA65PublicKeySize)
	pub = append(pub, mldsaPubBytes...)
	pub = append(pub, edPub...)

	priv := make([]byte, 0, mldsa65Ed25519PrivSize)
	priv = binary.BigEndian.AppendUint32(priv, mldsa.PrivateKeySize)
	priv = append(priv, mldsaSeed...)
	priv = append(priv, edPriv...)

	return pub, priv, nil
}

func (mldsa65Ed25519V1) Sign(priv, message []byte) ([]byte, error) {
	mldsaPriv, edPriv, err := decodeMLDSA65Ed25519Priv(priv)
	if err != nil {
		return nil, err
	}

	mldsaSig, err := mldsaPriv.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, fmt.Errorf("sign ML-DSA-65: %w", err)
	}
	edSig := ed25519.Sign(edPriv, message)

	sig := make([]byte, 0, mldsa65Ed25519SigSize)
	sig = binary.BigEndian.AppendUint32(sig, mldsa.MLDSA65SignatureSize)
	sig = append(sig, mldsaSig...)
	sig = append(sig, edSig...)
	return sig, nil
}

func (mldsa65Ed25519V1) Verify(pub, message, sig []byte) error {
	mldsaPub, edPub, err := decodeMLDSA65Ed25519Pub(pub)
	if err != nil {
		return err
	}
	mldsaSig, edSig, err := decodeMLDSA65Ed25519Sig(sig)
	if err != nil {
		return err
	}

	if verifyErr := mldsa.Verify(mldsaPub, message, mldsaSig, nil); verifyErr != nil {
		return fmt.Errorf("%w: ML-DSA-65 verification failed: %w", ErrInvalidSignature, verifyErr)
	}
	if !ed25519.Verify(edPub, message, edSig) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
	}
	return nil
}

func decodeMLDSA65Ed25519Pub(raw []byte) (*mldsa.PublicKey, ed25519.PublicKey, error) {
	if len(raw) != mldsa65Ed25519PubSize {
		return nil, nil, fmt.Errorf("%w: unexpected public key length %d", ErrInvalidKey, len(raw))
	}
	if binary.BigEndian.Uint32(raw[:lengthPrefixSize]) != mldsa.MLDSA65PublicKeySize {
		return nil, nil, fmt.Errorf("%w: unexpected ML-DSA-65 public key length prefix", ErrInvalidKey)
	}
	mldsaEnd := lengthPrefixSize + mldsa.MLDSA65PublicKeySize
	mldsaPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[lengthPrefixSize:mldsaEnd])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: decode ML-DSA-65 public key: %w", ErrInvalidKey, err)
	}
	edPub := ed25519.PublicKey(raw[mldsaEnd:])
	return mldsaPub, edPub, nil
}

func decodeMLDSA65Ed25519Priv(raw []byte) (*mldsa.PrivateKey, ed25519.PrivateKey, error) {
	if len(raw) != mldsa65Ed25519PrivSize {
		return nil, nil, fmt.Errorf("%w: unexpected private key length %d", ErrInvalidKey, len(raw))
	}
	if binary.BigEndian.Uint32(raw[:lengthPrefixSize]) != mldsa.PrivateKeySize {
		return nil, nil, fmt.Errorf("%w: unexpected ML-DSA-65 private key length prefix", ErrInvalidKey)
	}
	mldsaEnd := lengthPrefixSize + mldsa.PrivateKeySize
	mldsaPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), raw[lengthPrefixSize:mldsaEnd])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: decode ML-DSA-65 private key: %w", ErrInvalidKey, err)
	}
	edPriv := ed25519.PrivateKey(raw[mldsaEnd:])
	return mldsaPriv, edPriv, nil
}

func decodeMLDSA65Ed25519Sig(raw []byte) ([]byte, []byte, error) {
	if len(raw) != mldsa65Ed25519SigSize {
		return nil, nil, fmt.Errorf("%w: unexpected signature length %d", ErrInvalidSignature, len(raw))
	}
	if binary.BigEndian.Uint32(raw[:lengthPrefixSize]) != mldsa.MLDSA65SignatureSize {
		return nil, nil, fmt.Errorf("%w: unexpected ML-DSA-65 signature length prefix", ErrInvalidSignature)
	}
	mldsaEnd := lengthPrefixSize + mldsa.MLDSA65SignatureSize
	return raw[lengthPrefixSize:mldsaEnd], raw[mldsaEnd:], nil
}
