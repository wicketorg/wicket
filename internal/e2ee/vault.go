package e2ee

import (
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

func vaultAAD(conversationID, messageID string) []byte {
	aad := make([]byte, 0, len(domainVaultAAD)+8+len(conversationID)+len(messageID))
	aad = append(aad, domainVaultAAD...)
	aad = appendLPString(aad, conversationID)
	aad = appendLPString(aad, messageID)
	return aad
}

func ratchetStateAAD(sessionID string, version int64) []byte {
	aad := make([]byte, 0, len(domainRatchetStateAAD)+12+len(sessionID))
	aad = append(aad, domainRatchetStateAAD...)
	aad = appendLPString(aad, sessionID)
	aad = appendBE64(aad, version)
	return aad
}

func contactNicknameAAD(peerPublicID string) []byte {
	aad := make([]byte, 0, len(domainContactNicknameAAD)+4+len(peerPublicID))
	aad = append(aad, domainContactNicknameAAD...)
	aad = appendLPString(aad, peerPublicID)
	return aad
}

// EncryptVaultMessage encrypts a padded InnerPlaintext under the Owner Master Key for messages.vault_*.
func EncryptVaultMessage(mk [MasterKeySize]byte, conversationID, messageID string, pt InnerPlaintext) (nonce, ct []byte, err error) {
	nonce, err = randomBytes(NonceSize)
	if err != nil {
		return nil, nil, err
	}
	ct, err = encryptVaultMessageWithNonce(mk, conversationID, messageID, pt, nonce)
	if err != nil {
		return nil, nil, err
	}
	return nonce, ct, nil
}

func encryptVaultMessageWithNonce(mk [MasterKeySize]byte, conversationID, messageID string, pt InnerPlaintext, nonce []byte) ([]byte, error) {
	key, err := hkdfSHA256(mk[:], nil, domainVault, 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	padded, err := MarshalAndPadInner(pt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(padded)
	return aesGCMEncrypt(key, nonce, vaultAAD(conversationID, messageID), padded)
}

// DecryptVaultMessage decrypts and strictly unpads a History Vault message.
func DecryptVaultMessage(mk [MasterKeySize]byte, conversationID, messageID string, nonce, ct []byte) (InnerPlaintext, error) {
	key, err := hkdfSHA256(mk[:], nil, domainVault, 32)
	if err != nil {
		return InnerPlaintext{}, err
	}
	defer zeroBytes(key)
	padded, err := aesGCMDecrypt(key, nonce, vaultAAD(conversationID, messageID), ct)
	if err != nil {
		return InnerPlaintext{}, err
	}
	defer zeroBytes(padded)
	return UnpadAndUnmarshalInner(padded)
}

// EncryptRatchetState encrypts serialized ratchet state bytes under the Owner Master Key.
func EncryptRatchetState(mk [MasterKeySize]byte, sessionID string, version int64, stateBytes []byte) (nonce, ct []byte, err error) {
	nonce, err = randomBytes(NonceSize)
	if err != nil {
		return nil, nil, err
	}
	ct, err = encryptRatchetStateWithNonce(mk, sessionID, version, stateBytes, nonce)
	if err != nil {
		return nil, nil, err
	}
	return nonce, ct, nil
}

func encryptRatchetStateWithNonce(mk [MasterKeySize]byte, sessionID string, version int64, stateBytes, nonce []byte) ([]byte, error) {
	key, err := hkdfSHA256(mk[:], nil, domainRatchetState, 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	return aesGCMEncrypt(key, nonce, ratchetStateAAD(sessionID, version), stateBytes)
}

// DecryptRatchetState decrypts serialized ratchet state bytes bound to sessionID and version.
func DecryptRatchetState(mk [MasterKeySize]byte, sessionID string, version int64, nonce, ct []byte) ([]byte, error) {
	key, err := hkdfSHA256(mk[:], nil, domainRatchetState, 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	return aesGCMDecrypt(key, nonce, ratchetStateAAD(sessionID, version), ct)
}

// EncryptContactNickname NFC-normalizes and encrypts a local contact nickname as nonce[12] || ct.
func EncryptContactNickname(mk [MasterKeySize]byte, peerPublicID, nickname string) ([]byte, error) {
	nonce, err := randomBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	return encryptContactNicknameWithNonce(mk, peerPublicID, nickname, nonce)
}

func encryptContactNicknameWithNonce(mk [MasterKeySize]byte, peerPublicID, nickname string, nonce []byte) ([]byte, error) {
	if !utf8.ValidString(nickname) {
		return nil, ErrInvalidUTF8
	}
	key, err := hkdfSHA256(mk[:], nil, domainContactNickname, 32)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)
	normalized := norm.NFC.String(nickname)
	ct, err := aesGCMEncrypt(key, nonce, contactNicknameAAD(peerPublicID), []byte(normalized))
	if err != nil {
		return nil, err
	}
	out := make([]byte, NonceSize+len(ct))
	copy(out[:NonceSize], nonce)
	copy(out[NonceSize:], ct)
	return out, nil
}

// DecryptContactNickname decrypts a nonce[12] || ct blob for peers.encrypted_nickname.
func DecryptContactNickname(mk [MasterKeySize]byte, peerPublicID string, blob []byte) (string, error) {
	if len(blob) < NonceSize+TagSize {
		return "", ErrDecryptFailed
	}
	key, err := hkdfSHA256(mk[:], nil, domainContactNickname, 32)
	if err != nil {
		return "", err
	}
	defer zeroBytes(key)
	pt, err := aesGCMDecrypt(key, blob[:NonceSize], contactNicknameAAD(peerPublicID), blob[NonceSize:])
	if err != nil {
		return "", err
	}
	if !utf8.Valid(pt) {
		return "", ErrInvalidUTF8
	}
	return norm.NFC.String(string(pt)), nil
}
