package store

import (
	"encoding/hex"
	"strconv"

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	tableServerKeys        = "server_keys"
	colPrivateKey          = "private_key"
	tablePeers             = "peers"
	colBaseURL             = "base_url"
	colDisplayName         = "display_name"
	tableInvites           = "invites"
	colLabel               = "label"
	tableGroupPendingPeers = "group_pending_peers"
	tableGroupInvites      = "group_invites"
	colInviterBaseURL      = "inviter_base_url"
	colInviterDisplayName  = "inviter_display_name"
	colInviteeBaseURL      = "invitee_base_url"
	colInviteeDisplayName  = "invitee_display_name"
	colProof               = "proof"
	colSnapshot            = "snapshot"
	tableConversations     = "conversations"
	colBaseSnapshot        = "base_snapshot"
	tableGroupEvents       = "group_events"
	colTargetBaseURL       = "target_base_url"
	colTargetDisplayName   = "target_display_name"
	colInviteProof         = "invite_proof"
	tableControlOutbox     = "control_outbox"
	tableEvents            = "events"
	colPayload             = "payload"
	tableMessages          = "messages"
	colSignedEnvelope      = "signed_envelope"
)

// peerRowKey binds peers ciphertexts to base_url_blind_index. Swapping the full
// (base_url_ciphertext, base_url_nonce, base_url_blind_index) triple between
// rows requires direct SQLite write access (which can already modify
// unencrypted peer_keys) and is out of scope per the protocol threat model.
func peerRowKey(blindIndex []byte) string {
	return hex.EncodeToString(blindIndex)
}

// ServerKey holds a server signing key row with its decrypted private key.
type ServerKey struct {
	ID         int64
	SuiteID    string
	KeyID      string
	PublicKey  []byte
	PrivateKey []byte
	IsActive   int64
	CreatedAt  int64
}

// Cipher returns the Store's DEK-derived at-rest cipher.
func (s *Store) Cipher() *atrest.Cipher {
	return s.cipher
}

// EncryptServerPrivateKey encrypts server_keys.private_key bound to keyID.
func (s *Store) EncryptServerPrivateKey(keyID string, priv []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.Encrypt(tableServerKeys, colPrivateKey, priv, keyID)
}

// DecryptServerPrivateKey decrypts server_keys.private_key bound to keyID.
func (s *Store) DecryptServerPrivateKey(keyID string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.Decrypt(tableServerKeys, colPrivateKey, ciphertext, nonce, keyID)
}

// DecryptServerKey decrypts a sqlcgen.ServerKey row into a ServerKey.
func (s *Store) DecryptServerKey(row sqlcgen.ServerKey) (ServerKey, error) {
	priv, err := s.DecryptServerPrivateKey(row.KeyID, row.PrivateKeyCiphertext, row.PrivateKeyNonce)
	if err != nil {
		return ServerKey{}, err
	}
	return ServerKey{
		ID:         row.ID,
		SuiteID:    row.SuiteID,
		KeyID:      row.KeyID,
		PublicKey:  row.PublicKey,
		PrivateKey: priv,
		IsActive:   row.IsActive,
		CreatedAt:  row.CreatedAt,
	}, nil
}

// PeerBaseURLBlindIndex returns the HMAC-SHA256 blind index for peers.base_url.
func (s *Store) PeerBaseURLBlindIndex(baseURL string) []byte {
	return s.cipher.BlindIndex(tablePeers, colBaseURL, baseURL)
}

// EncryptPeerBaseURL encrypts peers.base_url bound to hex(base_url_blind_index)
// and returns the blind index alongside ciphertext and nonce.
func (s *Store) EncryptPeerBaseURL(baseURL string) (ciphertext, nonce, blindIndex []byte, err error) {
	blindIndex = s.PeerBaseURLBlindIndex(baseURL)
	ciphertext, nonce, err = s.cipher.EncryptString(tablePeers, colBaseURL, baseURL, peerRowKey(blindIndex))
	if err != nil {
		return nil, nil, nil, err
	}
	return ciphertext, nonce, blindIndex, nil
}

// DecryptPeerBaseURL decrypts peers.base_url bound to hex(baseURLBlindIndex).
func (s *Store) DecryptPeerBaseURL(baseURLBlindIndex, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tablePeers, colBaseURL, ciphertext, nonce, peerRowKey(baseURLBlindIndex))
}

// EncryptPeerDisplayName encrypts nullable peers.display_name bound to
// hex(baseURLBlindIndex). Empty displayName is stored as SQL NULL.
func (s *Store) EncryptPeerDisplayName(baseURLBlindIndex []byte, displayName string) (ciphertext, nonce []byte, err error) {
	var pt []byte
	if displayName != "" {
		pt = []byte(displayName)
	}
	return s.cipher.EncryptNullable(tablePeers, colDisplayName, pt, peerRowKey(baseURLBlindIndex))
}

// DecryptPeerDisplayName decrypts nullable peers.display_name bound to
// hex(baseURLBlindIndex). SQL NULL returns "".
func (s *Store) DecryptPeerDisplayName(baseURLBlindIndex, ciphertext, nonce []byte) (string, error) {
	pt, err := s.cipher.DecryptNullable(tablePeers, colDisplayName, ciphertext, nonce, peerRowKey(baseURLBlindIndex))
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// EncryptInviteLabel encrypts invites.label bound to publicID.
func (s *Store) EncryptInviteLabel(publicID, label string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableInvites, colLabel, label, publicID)
}

// DecryptInviteLabel decrypts invites.label bound to publicID.
func (s *Store) DecryptInviteLabel(publicID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableInvites, colLabel, ciphertext, nonce, publicID)
}

// PendingPeerBaseURLBlindIndex returns the HMAC-SHA256 blind index for group_pending_peers.base_url.
func (s *Store) PendingPeerBaseURLBlindIndex(baseURL string) []byte {
	return s.cipher.BlindIndex(tableGroupPendingPeers, colBaseURL, baseURL)
}

// EncryptPendingPeerBaseURL encrypts group_pending_peers.base_url bound to (conversationID, expectedKeyID).
func (s *Store) EncryptPendingPeerBaseURL(conversationID int64, expectedKeyID, baseURL string) (ciphertext, nonce, blindIndex []byte, err error) {
	ciphertext, nonce, err = s.cipher.EncryptString(tableGroupPendingPeers, colBaseURL, baseURL, strconv.FormatInt(conversationID, 10), expectedKeyID)
	if err != nil {
		return nil, nil, nil, err
	}
	blindIndex = s.PendingPeerBaseURLBlindIndex(baseURL)
	return ciphertext, nonce, blindIndex, nil
}

// DecryptPendingPeerBaseURL decrypts group_pending_peers.base_url bound to (conversationID, expectedKeyID).
func (s *Store) DecryptPendingPeerBaseURL(conversationID int64, expectedKeyID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupPendingPeers, colBaseURL, ciphertext, nonce, strconv.FormatInt(conversationID, 10), expectedKeyID)
}

// EncryptPendingPeerDisplayName encrypts nullable group_pending_peers.display_name
// bound to (conversationID, expectedKeyID). Empty displayName is stored as SQL NULL.
func (s *Store) EncryptPendingPeerDisplayName(conversationID int64, expectedKeyID, displayName string) (ciphertext, nonce []byte, err error) {
	var pt []byte
	if displayName != "" {
		pt = []byte(displayName)
	}
	return s.cipher.EncryptNullable(tableGroupPendingPeers, colDisplayName, pt, strconv.FormatInt(conversationID, 10), expectedKeyID)
}

// DecryptPendingPeerDisplayName decrypts nullable group_pending_peers.display_name
// bound to (conversationID, expectedKeyID). SQL NULL returns "".
func (s *Store) DecryptPendingPeerDisplayName(conversationID int64, expectedKeyID string, ciphertext, nonce []byte) (string, error) {
	pt, err := s.cipher.DecryptNullable(tableGroupPendingPeers, colDisplayName, ciphertext, nonce, strconv.FormatInt(conversationID, 10), expectedKeyID)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// EncryptGroupInviteInviterBaseURL encrypts group_invites.inviter_base_url bound to inviteID.
func (s *Store) EncryptGroupInviteInviterBaseURL(inviteID, baseURL string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupInvites, colInviterBaseURL, baseURL, inviteID)
}

// DecryptGroupInviteInviterBaseURL decrypts group_invites.inviter_base_url bound to inviteID.
func (s *Store) DecryptGroupInviteInviterBaseURL(inviteID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupInvites, colInviterBaseURL, ciphertext, nonce, inviteID)
}

// EncryptGroupInviteInviterDisplayName encrypts group_invites.inviter_display_name bound to inviteID.
func (s *Store) EncryptGroupInviteInviterDisplayName(inviteID, displayName string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupInvites, colInviterDisplayName, displayName, inviteID)
}

// DecryptGroupInviteInviterDisplayName decrypts group_invites.inviter_display_name bound to inviteID.
func (s *Store) DecryptGroupInviteInviterDisplayName(inviteID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupInvites, colInviterDisplayName, ciphertext, nonce, inviteID)
}

// EncryptGroupInviteInviteeBaseURL encrypts group_invites.invitee_base_url bound to inviteID.
func (s *Store) EncryptGroupInviteInviteeBaseURL(inviteID, baseURL string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupInvites, colInviteeBaseURL, baseURL, inviteID)
}

// DecryptGroupInviteInviteeBaseURL decrypts group_invites.invitee_base_url bound to inviteID.
func (s *Store) DecryptGroupInviteInviteeBaseURL(inviteID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupInvites, colInviteeBaseURL, ciphertext, nonce, inviteID)
}

// EncryptGroupInviteInviteeDisplayName encrypts group_invites.invitee_display_name bound to inviteID.
func (s *Store) EncryptGroupInviteInviteeDisplayName(inviteID, displayName string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupInvites, colInviteeDisplayName, displayName, inviteID)
}

// DecryptGroupInviteInviteeDisplayName decrypts group_invites.invitee_display_name bound to inviteID.
func (s *Store) DecryptGroupInviteInviteeDisplayName(inviteID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupInvites, colInviteeDisplayName, ciphertext, nonce, inviteID)
}

// EncryptGroupInviteProof encrypts group_invites.proof bound to inviteID.
func (s *Store) EncryptGroupInviteProof(inviteID string, proof []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.Encrypt(tableGroupInvites, colProof, proof, inviteID)
}

// DecryptGroupInviteProof decrypts group_invites.proof bound to inviteID.
func (s *Store) DecryptGroupInviteProof(inviteID string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.Decrypt(tableGroupInvites, colProof, ciphertext, nonce, inviteID)
}

// EncryptGroupInviteSnapshot encrypts group_invites.snapshot bound to inviteID.
func (s *Store) EncryptGroupInviteSnapshot(inviteID string, snapshot []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.Encrypt(tableGroupInvites, colSnapshot, snapshot, inviteID)
}

// DecryptGroupInviteSnapshot decrypts group_invites.snapshot bound to inviteID.
func (s *Store) DecryptGroupInviteSnapshot(inviteID string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.Decrypt(tableGroupInvites, colSnapshot, ciphertext, nonce, inviteID)
}

// EncryptConversationBaseSnapshot encrypts nullable conversations.base_snapshot bound to publicID.
func (s *Store) EncryptConversationBaseSnapshot(publicID string, snapshot []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptNullable(tableConversations, colBaseSnapshot, snapshot, publicID)
}

// DecryptConversationBaseSnapshot decrypts nullable conversations.base_snapshot bound to publicID.
func (s *Store) DecryptConversationBaseSnapshot(publicID string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.DecryptNullable(tableConversations, colBaseSnapshot, ciphertext, nonce, publicID)
}

// EncryptGroupEventTargetBaseURL encrypts group_events.target_base_url bound to eventID.
func (s *Store) EncryptGroupEventTargetBaseURL(eventID, baseURL string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupEvents, colTargetBaseURL, baseURL, eventID)
}

// DecryptGroupEventTargetBaseURL decrypts group_events.target_base_url bound to eventID.
func (s *Store) DecryptGroupEventTargetBaseURL(eventID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupEvents, colTargetBaseURL, ciphertext, nonce, eventID)
}

// EncryptGroupEventTargetDisplayName encrypts group_events.target_display_name bound to eventID.
func (s *Store) EncryptGroupEventTargetDisplayName(eventID, displayName string) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptString(tableGroupEvents, colTargetDisplayName, displayName, eventID)
}

// DecryptGroupEventTargetDisplayName decrypts group_events.target_display_name bound to eventID.
func (s *Store) DecryptGroupEventTargetDisplayName(eventID string, ciphertext, nonce []byte) (string, error) {
	return s.cipher.DecryptString(tableGroupEvents, colTargetDisplayName, ciphertext, nonce, eventID)
}

// EncryptGroupEventInviteProof encrypts nullable group_events.invite_proof bound to eventID.
func (s *Store) EncryptGroupEventInviteProof(eventID string, proof []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.EncryptNullable(tableGroupEvents, colInviteProof, proof, eventID)
}

// DecryptGroupEventInviteProof decrypts nullable group_events.invite_proof bound to eventID.
func (s *Store) DecryptGroupEventInviteProof(eventID string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.DecryptNullable(tableGroupEvents, colInviteProof, ciphertext, nonce, eventID)
}

// EncryptControlOutboxPayload encrypts control_outbox.payload bound to (rpcType, peerID, dedupeKey).
func (s *Store) EncryptControlOutboxPayload(rpcType string, peerID int64, dedupeKey string, payload []byte) (ciphertext, nonce []byte, err error) {
	return s.cipher.Encrypt(tableControlOutbox, colPayload, payload, rpcType, strconv.FormatInt(peerID, 10), dedupeKey)
}

// DecryptControlOutboxPayload decrypts control_outbox.payload bound to (rpcType, peerID, dedupeKey).
func (s *Store) DecryptControlOutboxPayload(rpcType string, peerID int64, dedupeKey string, ciphertext, nonce []byte) ([]byte, error) {
	return s.cipher.Decrypt(tableControlOutbox, colPayload, ciphertext, nonce, rpcType, strconv.FormatInt(peerID, 10), dedupeKey)
}

// EncryptEventPayload encrypts events.payload bound to eventUID.
func (s *Store) EncryptEventPayload(eventUID string, plaintext []byte) (ct, nonce []byte, err error) {
	return s.cipher.Encrypt(tableEvents, colPayload, plaintext, eventUID)
}

// DecryptEventPayload decrypts events.payload bound to eventUID.
func (s *Store) DecryptEventPayload(eventUID string, ct, nonce []byte) ([]byte, error) {
	return s.cipher.Decrypt(tableEvents, colPayload, ct, nonce, eventUID)
}

// EncryptMessageSignedEnvelope encrypts nullable messages.signed_envelope bound
// to the immutable (conversationPublicID, messagePublicID) natural key.
func (s *Store) EncryptMessageSignedEnvelope(conversationPublicID, messagePublicID string, raw []byte) (ct, nonce []byte, err error) {
	return s.cipher.EncryptNullable(tableMessages, colSignedEnvelope, raw, conversationPublicID, messagePublicID)
}

// DecryptMessageSignedEnvelope decrypts nullable messages.signed_envelope bound
// to the immutable (conversationPublicID, messagePublicID) natural key.
func (s *Store) DecryptMessageSignedEnvelope(conversationPublicID, messagePublicID string, ct, nonce []byte) ([]byte, error) {
	return s.cipher.DecryptNullable(tableMessages, colSignedEnvelope, ct, nonce, conversationPublicID, messagePublicID)
}
