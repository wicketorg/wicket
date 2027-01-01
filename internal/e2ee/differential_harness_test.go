package e2ee

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"time"

	"github.com/wicketorg/wicket/internal/peercrypto"
)

// DifferentialSuite wraps multiple cross-language protocol transcripts in one JSON fixture.
type DifferentialSuite struct {
	Version      uint32                   `json:"version"`
	GeneratedBy  string                   `json:"generated_by"`
	Transcripts  []DifferentialTranscript `json:"transcripts"`
	InteropCheck *DiffInteropCheck        `json:"interop_check,omitempty"`
}

// DiffInteropCheck holds Go-generated standalone primitive, prekey, binding,
// and SignedEnvelope vectors verified by the Rust crypto-core-wasm test suite.
type DiffInteropCheck struct {
	ServerSuiteID     string `json:"server_suite_id"`
	ServerPubKeyHex   string `json:"server_pub_key_hex"`
	ServerKeyID       string `json:"server_key_id"`
	MasterKeyHex      string `json:"master_key_hex"`
	OwnerIdentityID   string `json:"owner_identity_id"`
	IDX25519PubHex    string `json:"id_x25519_pub_hex"`
	IDMLKEM768SeedHex string `json:"id_mlkem768_seed_hex"`
	IDMLKEM768PubHex  string `json:"id_mlkem768_pub_hex"`
	IDEd25519SeedHex  string `json:"id_ed25519_seed_hex"`
	IDEd25519PubHex   string `json:"id_ed25519_pub_hex"`
	BindingSigHex     string `json:"binding_sig_hex"`
	SPKX25519PubHex   string `json:"spk_x25519_pub_hex"`
	SPKMLKEM768PubHex string `json:"spk_mlkem768_pub_hex"`
	SPKSigHex         string `json:"spk_sig_hex"`
	OPKID             uint32 `json:"opk_id"`
	OPKX25519PubHex   string `json:"opk_x25519_pub_hex"`
	OPKMLKEM768PubHex string `json:"opk_mlkem768_pub_hex"`
	OPKSigHex         string `json:"opk_sig_hex"`
	EnvProcedure      string `json:"env_procedure"`
	EnvDirection      string `json:"env_direction"`
	EnvTimestampUnix  int64  `json:"env_timestamp_unix"`
	EnvAudience       string `json:"env_audience"`
	EnvPayloadHex     string `json:"env_payload_hex"`
	EnvSigHex         string `json:"env_sig_hex"`
	KEMCTHex          string `json:"kem_ct_hex"`
	KEMSSHex          string `json:"kem_ss_hex"`
	X25519PrivAHex    string `json:"x25519_priv_a_hex"`
	X25519PubBHex     string `json:"x25519_pub_b_hex"`
	X25519SSHex       string `json:"x25519_ss_hex"`
	HKDFOutHex        string `json:"hkdf_out_hex"`
	AEADKeyHex        string `json:"aead_key_hex"`
	AEADNonceHex      string `json:"aead_nonce_hex"`
	AEADAADHex        string `json:"aead_aad_hex"`
	AEADPlaintextHex  string `json:"aead_plaintext_hex"`
	AEADCiphertextHex string `json:"aead_ciphertext_hex"`
}

// DifferentialTranscript is a JSON-serializable cross-language protocol transcript
// executed by both the Go reference oracle and the TypeScript browser engine.
type DifferentialTranscript struct {
	Version                   uint32                `json:"version"`
	SuiteID                   string                `json:"suite_id,omitempty"`
	AliceSigningKeyID         string                `json:"alice_signing_key_id"`
	BobSigningKeyID           string                `json:"bob_signing_key_id"`
	AliceServerPubKeyHex      string                `json:"alice_server_pub_key_hex,omitempty"`
	BobServerPubKeyHex        string                `json:"bob_server_pub_key_hex,omitempty"`
	AliceBindingSigHex        string                `json:"alice_binding_sig_hex,omitempty"`
	BobBindingSigHex          string                `json:"bob_binding_sig_hex,omitempty"`
	AliceBindingProtoHex      string                `json:"alice_binding_proto_hex,omitempty"`
	AliceMasterKey            string                `json:"alice_master_key"`
	BobMasterKey              string                `json:"bob_master_key"`
	AliceOwnerIdentityID      string                `json:"alice_owner_identity_id,omitempty"`
	BobOwnerIdentityID        string                `json:"bob_owner_identity_id,omitempty"`
	BobSPKX25519Seed          string                `json:"bob_spk_x25519_seed"`
	BobSPKMLKEM768Seed        string                `json:"bob_spk_mlkem768_seed"`
	BobSPKSigHex              string                `json:"bob_spk_sig_hex,omitempty"`
	OneTimePreKeyID           uint32                `json:"onetime_prekey_id"`
	BobOPKX25519Seed          string                `json:"bob_opk_x25519_seed,omitempty"`
	BobOPKMLKEM768Seed        string                `json:"bob_opk_mlkem768_seed,omitempty"`
	BobOPKSigHex              string                `json:"bob_opk_sig_hex,omitempty"`
	AliceEphemeralX25519Seed  string                `json:"alice_ephemeral_x25519_seed"`
	AliceInitialDHSeed        string                `json:"alice_initial_dh_seed"`
	ExpectedPQXDHSharedSecret string                `json:"expected_pqxdh_shared_secret"`
	ConversationID            string                `json:"conversation_id"`
	GroupID                   string                `json:"group_id"`
	DMSteps                   []DifferentialDMStep  `json:"dm_steps"`
	GroupSteps                []DifferentialGrpStep `json:"group_steps"`
	SimultaneousInit          *DiffSimultaneousInit `json:"simultaneous_init,omitempty"`
	VaultCheck                *DiffVaultCheck       `json:"vault_check,omitempty"`
	RatchetStateCheck         *DiffStateCheck       `json:"ratchet_state_check,omitempty"`
	NicknameCheck             *DiffNicknameCheck    `json:"nickname_check,omitempty"`
	PRFWrapCheck              *DiffPRFWrapCheck     `json:"prf_wrap_check,omitempty"`
	RecoveryKitCheck          *DiffRecoveryKitCheck `json:"recovery_kit_check,omitempty"`
	GroupMetaBodyCheck        *DiffGroupMetaCheck   `json:"group_meta_body_check,omitempty"`
	PaddingChecks             []DiffPaddingCheck    `json:"padding_checks,omitempty"`
	TieBreakChecks            []DiffTieBreakCheck   `json:"tie_break_checks,omitempty"`
}

// DiffSimultaneousInit captures a simultaneous-initiation race where both Alice
// and Bob initiate PQXDH to each other, apply the lexicographic tie-break, and
// converge on the winning initiator's session.
type DiffSimultaneousInit struct {
	ConversationID           string             `json:"conversation_id"`
	AliceSPKX25519Seed       string             `json:"alice_spk_x25519_seed"`
	AliceSPKMLKEM768Seed     string             `json:"alice_spk_mlkem768_seed"`
	AliceSPKSigHex           string             `json:"alice_spk_sig_hex"`
	AliceBindingProtoHex     string             `json:"alice_binding_proto_hex"`
	BobBindingProtoHex       string             `json:"bob_binding_proto_hex"`
	AliceEphemeralX25519Seed string             `json:"alice_ephemeral_x25519_seed"`
	AliceInitialDHSeed       string             `json:"alice_initial_dh_seed"`
	BobEphemeralX25519Seed   string             `json:"bob_ephemeral_x25519_seed"`
	BobInitialDHSeed         string             `json:"bob_initial_dh_seed"`
	ExpectedAliceInitSecret  string             `json:"expected_alice_init_secret"`
	ExpectedBobInitSecret    string             `json:"expected_bob_init_secret"`
	Winner                   string             `json:"winner"` // "alice" | "bob"
	AliceInitMsg             DifferentialDMStep `json:"alice_init_msg"`
	BobInitMsg               DifferentialDMStep `json:"bob_init_msg"`
	LoserReplyDHSeed         string             `json:"loser_reply_dh_seed"`
	LoserReplyMsg            DifferentialDMStep `json:"loser_reply_msg"`
	WinnerFollowupDHSeed     string             `json:"winner_followup_dh_seed"`
	WinnerFollowupMsg        DifferentialDMStep `json:"winner_followup_msg"`
}

// DifferentialDMStep encodes one step in a pairwise Double Ratchet transcript.
type DifferentialDMStep struct {
	ID            string `json:"id"`
	Op            string `json:"op"`        // "encrypt" | "decrypt" | "expect_fail"
	Direction     string `json:"direction"` // "alice_to_bob" | "bob_to_alice"
	RefID         string `json:"ref_id,omitempty"`
	CipherSuite   string `json:"cipher_suite,omitempty"`
	MessageID     string `json:"message_id,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	BodyB64       string `json:"body_b64,omitempty"`
	HeaderHex     string `json:"header_hex,omitempty"`
	NonceHex      string `json:"nonce_hex,omitempty"`
	CipherHex     string `json:"cipher_hex,omitempty"`
	NextDHSeed    string `json:"next_dh_seed,omitempty"`
	ExpectedError string `json:"expected_error,omitempty"`
}

// DifferentialGrpStep encodes one step in a group Sender Key + Metadata Key transcript.
type DifferentialGrpStep struct {
	ID             string `json:"id"`
	Op             string `json:"op"` // "init_sender_key" | "encrypt" | "decrypt" | "rotate" | "rename_group" | "decrypt_group_name" | "expect_decrypt_fail" | "expect_group_name_fail" | "expect_meta_key_fail"
	Sender         string `json:"sender,omitempty"`
	Receiver       string `json:"receiver,omitempty"`
	RefID          string `json:"ref_id,omitempty"`
	MessageID      string `json:"message_id,omitempty"`
	ContentType    string `json:"content_type,omitempty"`
	BodyB64        string `json:"body_b64,omitempty"`
	ChainIDHex     string `json:"chain_id_hex,omitempty"`
	ChainKeyHex    string `json:"chain_key_hex,omitempty"`
	Iteration      uint32 `json:"iteration,omitempty"`
	MetaKeyVersion uint32 `json:"meta_key_version,omitempty"`
	MetaKeyHex     string `json:"meta_key_hex,omitempty"`
	GroupName      string `json:"group_name,omitempty"`
	HeaderHex      string `json:"header_hex,omitempty"`
	NonceHex       string `json:"nonce_hex,omitempty"`
	CipherHex      string `json:"cipher_hex,omitempty"`
	EncNameHex     string `json:"enc_name_hex,omitempty"`
	ExpectedError  string `json:"expected_error,omitempty"`
}

type DiffVaultCheck struct {
	MasterKeyHex   string `json:"master_key_hex"`
	ConversationID string `json:"conversation_id"`
	MessageID      string `json:"message_id"`
	ContentType    string `json:"content_type"`
	BodyB64        string `json:"body_b64"`
	NonceHex       string `json:"nonce_hex"`
	CipherHex      string `json:"cipher_hex"`
}

type DiffStateCheck struct {
	MasterKeyHex string `json:"master_key_hex"`
	SessionID    string `json:"session_id"`
	Version      int64  `json:"version"`
	PlainB64     string `json:"plain_b64"`
	NonceHex     string `json:"nonce_hex"`
	CipherHex    string `json:"cipher_hex"`
}

type DiffNicknameCheck struct {
	MasterKeyHex string `json:"master_key_hex"`
	PeerPublicID string `json:"peer_public_id"`
	Nickname     string `json:"nickname"`
	NonceHex     string `json:"nonce_hex"`
	BlobHex      string `json:"blob_hex"`
}

type DiffPRFWrapCheck struct {
	MasterKeyHex    string `json:"master_key_hex"`
	PRFOutHex       string `json:"prf_out_hex"`
	PRFSaltHex      string `json:"prf_salt_hex"`
	CredentialIDHex string `json:"credential_id_hex"`
	NonceHex        string `json:"nonce_hex"`
	WrappedHex      string `json:"wrapped_hex"`
}

type DiffRecoveryKitCheck struct {
	MasterKeyHex string `json:"master_key_hex"`
	Text         string `json:"text"`
	URI          string `json:"uri"`
}

type DiffGroupMetaCheck struct {
	MetaKeyVersion uint32 `json:"meta_key_version"`
	MetaKeyHex     string `json:"meta_key_hex"`
	BodyHex        string `json:"body_hex"`
}

type DiffPaddingCheck struct {
	ContentType string `json:"content_type"`
	BodyB64     string `json:"body_b64"`
	PaddedLen   int    `json:"padded_len"`
	PaddedHex   string `json:"padded_hex"`
}

type DiffTieBreakCheck struct {
	LocalID       string `json:"local_id"`
	RemoteID      string `json:"remote_id"`
	KeepInitiator bool   `json:"keep_initiator"`
}

// NegativeVectorSuite holds crafted hostile inputs that both the Go oracle and
// the TypeScript/Rust browser engine must reject with the same error kind.
type NegativeVectorSuite struct {
	Version                   uint32                        `json:"version"`
	GeneratedBy               string                        `json:"generated_by"`
	ForgedFreshInitiator      *NegForgedFreshInitiator      `json:"forged_fresh_initiator"`
	RecoveryKitCases          []NegRecoveryKitCase          `json:"recovery_kit_cases"`
	GroupMetaKeyCases         []NegGroupMetaKeyCase         `json:"group_meta_key_cases"`
	DRTamperedAADCases        []NegDRTamperedAADCase        `json:"dr_tampered_aad_cases"`
	SKTamperedAADCases        []NegSKTamperedAADCase        `json:"sk_tampered_aad_cases"`
	PQXDHInvalidModeCases     []NegPQXDHInvalidModeCase     `json:"pqxdh_invalid_mode_cases"`
	ResponderInitInvalidCases []NegResponderInitInvalidCase `json:"responder_init_invalid_cases"`
}

type NegPQXDHInvalidModeCase struct {
	Name                string `json:"name"`
	Op                  string `json:"op"` // "initiate" | "respond"
	SuiteID             string `json:"suite_id"`
	AliceSigningKeyID   string `json:"alice_signing_key_id"`
	BobSigningKeyID     string `json:"bob_signing_key_id"`
	AliceServerPubHex   string `json:"alice_server_pub_hex"`
	BobServerPubHex     string `json:"bob_server_pub_hex"`
	AliceBindingSigHex  string `json:"alice_binding_sig_hex"`
	BobBindingSigHex    string `json:"bob_binding_sig_hex"`
	AliceMasterKeyHex   string `json:"alice_master_key_hex"`
	BobMasterKeyHex     string `json:"bob_master_key_hex"`
	BobSPKX25519SeedHex string `json:"bob_spk_x25519_seed_hex"`
	BobSPKMLKEMSeedHex  string `json:"bob_spk_mlkem768_seed_hex"`
	BobSPKSigHex        string `json:"bob_spk_sig_hex"`
	OneTimePreKeyID     uint32 `json:"onetime_prekey_id"`
	BobOPKX25519SeedHex string `json:"bob_opk_x25519_seed_hex,omitempty"`
	BobOPKMLKEMSeedHex  string `json:"bob_opk_mlkem768_seed_hex,omitempty"`
	BobOPKSigHex        string `json:"bob_opk_sig_hex,omitempty"`
	EphemeralX25519Hex  string `json:"ephemeral_x25519_pub_hex,omitempty"`
	KEMCiphertextHex    string `json:"kem_ciphertext_hex,omitempty"`
	ExpectedError       string `json:"expected_error"`
}

type NegResponderInitInvalidCase struct {
	Name                string `json:"name"`
	SharedSecretHex     string `json:"shared_secret_hex"`
	BobSPKX25519SeedHex string `json:"bob_spk_x25519_seed_hex"`
	AcceptedEkAPubHex   string `json:"accepted_ek_a_pub_hex,omitempty"`
	AcceptedKemCTHex    string `json:"accepted_kem_ct_hex,omitempty"`
	AcceptedOPKID       uint32 `json:"accepted_opk_id"`
	ExpectedError       string `json:"expected_error"`
}

type NegForgedFreshInitiator struct {
	Name                     string `json:"name"`
	SharedSecretHex          string `json:"shared_secret_hex"`
	BobSPKX25519PubHex       string `json:"bob_spk_x25519_pub_hex"`
	AliceInitialDHSeedHex    string `json:"alice_initial_dh_seed_hex"`
	AliceMasterKeyHex        string `json:"alice_master_key_hex"`
	OneTimePreKeyID          uint32 `json:"onetime_prekey_id"`
	EphemeralX25519PubHex    string `json:"ephemeral_x25519_pub_hex"`
	KEMCiphertextHex         string `json:"kem_ciphertext_hex"`
	OwnerE2EEBindingProtoHex string `json:"owner_e2ee_binding_proto_hex"`
	CipherSuite              string `json:"cipher_suite"`
	SenderIdentityID         string `json:"sender_identity_id"`
	RecipientIdentityID      string `json:"recipient_identity_id"`
	ConversationID           string `json:"conversation_id"`
	MessageID                string `json:"message_id"`
	HeaderHex                string `json:"header_hex"`
	NonceHex                 string `json:"nonce_hex"`
	CipherHex                string `json:"cipher_hex"`
	ExpectedError            string `json:"expected_error"`
}

type NegRecoveryKitCase struct {
	Name          string `json:"name"`
	Input         string `json:"input"`
	IsURI         bool   `json:"is_uri"`
	ExpectedError string `json:"expected_error"`
}

type NegMetaKeyEntry struct {
	Version     uint32 `json:"version"`
	KeyHex      string `json:"key_hex"`
	ChainIDHex  string `json:"chain_id_hex"`
	ChainKeyHex string `json:"chain_key_hex"`
}

type NegGroupMetaKeyCase struct {
	Name          string            `json:"name"`
	InitialKeys   []NegMetaKeyEntry `json:"initial_keys"`
	Attempt       NegMetaKeyEntry   `json:"attempt"`
	ExpectedError string            `json:"expected_error"`
}

type NegDRTamperedAADCase struct {
	Name                string `json:"name"`
	SharedSecretHex     string `json:"shared_secret_hex"`
	BobSPKX25519SeedHex string `json:"bob_spk_x25519_seed_hex"`
	CipherSuite         string `json:"cipher_suite"`
	SenderIdentityID    string `json:"sender_identity_id"`
	RecipientIdentityID string `json:"recipient_identity_id"`
	ConversationID      string `json:"conversation_id"`
	MessageID           string `json:"message_id"`
	HeaderHex           string `json:"header_hex"`
	NonceHex            string `json:"nonce_hex"`
	CipherHex           string `json:"cipher_hex"`
	ExpectedError       string `json:"expected_error"`
}

type NegSKTamperedAADCase struct {
	Name                string `json:"name"`
	ChainIDHex          string `json:"chain_id_hex"`
	ChainKeyHex         string `json:"chain_key_hex"`
	Iteration           uint32 `json:"iteration"`
	SenderEd25519PubHex string `json:"sender_ed25519_pub_hex"`
	SenderIdentityID    string `json:"sender_identity_id"`
	GroupID             string `json:"group_id"`
	MessageID           string `json:"message_id"`
	HeaderHex           string `json:"header_hex"`
	NonceHex            string `json:"nonce_hex"`
	CipherHex           string `json:"cipher_hex"`
	ExpectedError       string `json:"expected_error"`
}

func expectedDiffError(kind string) (error, error) {
	switch kind {
	case "duplicate_or_stale_message":
		return ErrDuplicateOrStaleMessage, nil
	case "sender_key_mismatch":
		return ErrSenderKeyMismatch, nil
	case "missing_group_meta_key":
		return ErrMissingGroupMetaKey, nil
	case "stale_meta_key_version":
		return ErrStaleGroupMetaVersion, nil
	case "meta_key_conflict":
		return ErrGroupMetaKeyConflict, nil
	case "decrypt_failed":
		return ErrDecryptFailed, nil
	case "invalid_signature":
		return ErrInvalidSignature, nil
	case "invalid_header":
		return ErrInvalidHeader, nil
	case "no_receiving_chain", "invalid_state":
		return ErrInvalidState, nil
	case "invalid_group_meta_version":
		return ErrInvalidGroupMetaVersion, nil
	case "invalid_recovery_kit":
		return ErrInvalidRecoveryKit, nil
	case "replay_rejected":
		return ErrReplayRejected, nil
	case "max_skip_exceeded":
		return ErrMaxSkipExceeded, nil
	default:
		return nil, fmt.Errorf("e2ee: missing or unknown expected_error %q", kind)
	}
}

func rngBytes(r *mrand.Rand, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(r.UintN(256))
	}
	return out
}

func rngArray32(r *mrand.Rand) [32]byte {
	var out [32]byte
	copy(out[:], rngBytes(r, 32))
	return out
}

func rngArray16(r *mrand.Rand) [16]byte {
	var out [16]byte
	copy(out[:], rngBytes(r, 16))
	return out
}

type diffServerKey struct {
	pubBytes  []byte
	privBytes []byte
	keyID     string
	mldsaSk   *mldsa.PrivateKey
	edSk      ed25519.PrivateKey
}

func makeDiffServerKey(r *mrand.Rand) (*diffServerKey, error) {
	mldsaSeed := rngBytes(r, 32)
	edSeed := rngBytes(r, Ed25519SeedSize)
	mldsaSk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mldsaSeed)
	if err != nil {
		return nil, err
	}
	edSk := ed25519.NewKeyFromSeed(edSeed)
	edPub := edSk.Public().(ed25519.PublicKey)
	pub := make([]byte, 0, 4+mldsa.MLDSA65PublicKeySize+ed25519.PublicKeySize)
	pub = binary.BigEndian.AppendUint32(pub, mldsa.MLDSA65PublicKeySize)
	pub = append(pub, mldsaSk.PublicKey().Bytes()...)
	pub = append(pub, edPub...)
	priv := make([]byte, 0, 4+mldsa.PrivateKeySize+ed25519.PrivateKeySize)
	priv = binary.BigEndian.AppendUint32(priv, mldsa.PrivateKeySize)
	priv = append(priv, mldsaSk.Bytes()...)
	priv = append(priv, edSk...)
	return &diffServerKey{
		pubBytes:  pub,
		privBytes: priv,
		keyID:     ComputeServerKeyID(SuiteIDMLDSA65Ed25519V1, pub),
		mldsaSk:   mldsaSk,
		edSk:      edSk,
	}, nil
}

func (k *diffServerKey) signBinding(idPub OwnerIdentityPublic) (sig []byte, protoBytes []byte, err error) {
	transcript, err := ownerE2EEBindingTranscript(k.keyID, idPub)
	if err != nil {
		return nil, nil, err
	}
	mldsaSig, err := k.mldsaSk.Sign(rand.Reader, transcript, nil)
	if err != nil {
		return nil, nil, err
	}
	edSig := ed25519.Sign(k.edSk, transcript)
	sig = make([]byte, 0, 4+mldsa.MLDSA65SignatureSize+ed25519.SignatureSize)
	sig = binary.BigEndian.AppendUint32(sig, mldsa.MLDSA65SignatureSize)
	sig = append(sig, mldsaSig...)
	sig = append(sig, edSig...)
	protoBytes = marshalOwnerE2EEBindingProto(idPub, k.keyID, sig)
	return sig, protoBytes, nil
}

func appendProtoBytes(dst []byte, fieldNum byte, val []byte) []byte {
	dst = append(dst, (fieldNum<<3)|2)
	dst = binary.AppendUvarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func marshalOwnerE2EEBindingProto(idPub OwnerIdentityPublic, signingKeyID string, sig []byte) []byte {
	var out []byte
	out = appendProtoBytes(out, 1, idPub.X25519Pub)
	out = appendProtoBytes(out, 2, idPub.MLKEM768Pub)
	out = appendProtoBytes(out, 3, idPub.Ed25519Pub)
	out = appendProtoBytes(out, 4, []byte(signingKeyID))
	out = appendProtoBytes(out, 5, sig)
	return out
}

// GenerateInteropCheck deterministically builds standalone primitive, prekey,
// binding, and SignedEnvelope vectors verified by both Go and Rust.
func GenerateInteropCheck(seed int64) (*DiffInteropCheck, error) {
	r := mrand.New(mrand.NewPCG(uint64(seed), uint64(seed)^0x243f6a8885a308d3))

	srv, err := makeDiffServerKey(r)
	if err != nil {
		return nil, err
	}
	mk := rngArray32(r)
	id, err := DeriveOwnerIdentity(mk)
	if err != nil {
		return nil, err
	}
	bindSig, _, err := srv.signBinding(id.Public())
	if err != nil {
		return nil, err
	}

	spkXPriv, err := x25519PrivFromBytes(rngBytes(r, X25519KeySize))
	if err != nil {
		return nil, err
	}
	spkKEMDK, err := mlkem.NewDecapsulationKey768(rngBytes(r, MLKEM768SeedSize))
	if err != nil {
		return nil, err
	}
	spkSig, err := SignPreKeyTranscript(id.Ed25519Priv, spkXPriv.PublicKey().Bytes(), spkKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}

	const opkID uint32 = 7
	opkXPriv, err := x25519PrivFromBytes(rngBytes(r, X25519KeySize))
	if err != nil {
		return nil, err
	}
	opkKEMDK, err := mlkem.NewDecapsulationKey768(rngBytes(r, MLKEM768SeedSize))
	if err != nil {
		return nil, err
	}
	opkSig, err := SignOneTimePreKey(id.Ed25519Priv, opkID, opkXPriv.PublicKey().Bytes(), opkKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}

	const (
		envProc = "/wicket.v1.PeerService/DeliverMessage"
		envTS   = int64(1766840000)
		envAud  = "https://bob.example"
	)
	envPayload := []byte("hello-interop-envelope-payload")
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(func() time.Time { return time.Unix(envTS, 0) }))
	env, err := coder.SignEnvelope(envProc, peercrypto.DirectionRequest, SuiteIDMLDSA65Ed25519V1, srv.keyID, srv.privBytes, envAud, nil, envPayload)
	if err != nil {
		return nil, err
	}

	kemSS, kemCT := id.MLKEM768DK.EncapsulationKey().Encapsulate()

	xPrivASeed := rngBytes(r, X25519KeySize)
	xPrivA, err := x25519PrivFromBytes(xPrivASeed)
	if err != nil {
		return nil, err
	}
	xSS, err := xPrivA.ECDH(spkXPriv.PublicKey())
	if err != nil {
		return nil, err
	}

	hkdfOut, err := hkdf.Key(sha256.New, []byte("ikm-test"), []byte("salt-test"), "wicket-dr-root-v1", 64)
	if err != nil {
		return nil, err
	}

	aeadKey := rngBytes(r, 32)
	aeadNonce := rngBytes(r, NonceSize)
	aeadAAD := []byte("wicket-vault-aad-v1\x00test")
	aeadPT := []byte("secret-plaintext-123")
	aeadCT, err := aesGCMEncrypt(aeadKey, aeadNonce, aeadAAD, aeadPT)
	if err != nil {
		return nil, err
	}

	return &DiffInteropCheck{
		ServerSuiteID:     SuiteIDMLDSA65Ed25519V1,
		ServerPubKeyHex:   hex.EncodeToString(srv.pubBytes),
		ServerKeyID:       srv.keyID,
		MasterKeyHex:      hex.EncodeToString(mk[:]),
		OwnerIdentityID:   id.ID,
		IDX25519PubHex:    hex.EncodeToString(id.X25519Pub),
		IDMLKEM768SeedHex: hex.EncodeToString(id.MLKEM768DK.Bytes()),
		IDMLKEM768PubHex:  hex.EncodeToString(id.MLKEM768Pub),
		IDEd25519SeedHex:  hex.EncodeToString(id.Ed25519Priv.Seed()),
		IDEd25519PubHex:   hex.EncodeToString(id.Ed25519Pub),
		BindingSigHex:     hex.EncodeToString(bindSig),
		SPKX25519PubHex:   hex.EncodeToString(spkXPriv.PublicKey().Bytes()),
		SPKMLKEM768PubHex: hex.EncodeToString(spkKEMDK.EncapsulationKey().Bytes()),
		SPKSigHex:         hex.EncodeToString(spkSig),
		OPKID:             opkID,
		OPKX25519PubHex:   hex.EncodeToString(opkXPriv.PublicKey().Bytes()),
		OPKMLKEM768PubHex: hex.EncodeToString(opkKEMDK.EncapsulationKey().Bytes()),
		OPKSigHex:         hex.EncodeToString(opkSig),
		EnvProcedure:      envProc,
		EnvDirection:      string(peercrypto.DirectionRequest),
		EnvTimestampUnix:  envTS,
		EnvAudience:       envAud,
		EnvPayloadHex:     hex.EncodeToString(envPayload),
		EnvSigHex:         hex.EncodeToString(env.GetSignature()),
		KEMCTHex:          hex.EncodeToString(kemCT),
		KEMSSHex:          hex.EncodeToString(kemSS),
		X25519PrivAHex:    hex.EncodeToString(xPrivASeed),
		X25519PubBHex:     hex.EncodeToString(spkXPriv.PublicKey().Bytes()),
		X25519SSHex:       hex.EncodeToString(xSS),
		HKDFOutHex:        hex.EncodeToString(hkdfOut),
		AEADKeyHex:        hex.EncodeToString(aeadKey),
		AEADNonceHex:      hex.EncodeToString(aeadNonce),
		AEADAADHex:        hex.EncodeToString(aeadAAD),
		AEADPlaintextHex:  hex.EncodeToString(aeadPT),
		AEADCiphertextHex: hex.EncodeToString(aeadCT),
	}, nil
}

// VerifyInteropCheck validates all standalone interop vectors in Go.
func VerifyInteropCheck(c *DiffInteropCheck) error {
	if c == nil {
		return errors.New("e2ee: missing interop_check")
	}
	srvPub, err := hex.DecodeString(c.ServerPubKeyHex)
	if err != nil {
		return err
	}
	if got := ComputeServerKeyID(c.ServerSuiteID, srvPub); got != c.ServerKeyID {
		return fmt.Errorf("e2ee: interop_check server_key_id mismatch: got %q want %q", got, c.ServerKeyID)
	}
	var mk [32]byte
	if decErr := decodeHexInto(c.MasterKeyHex, mk[:]); decErr != nil {
		return decErr
	}
	id, err := DeriveOwnerIdentity(mk)
	if err != nil {
		return err
	}
	if id.ID != c.OwnerIdentityID {
		return fmt.Errorf("e2ee: interop_check owner_identity_id mismatch")
	}
	bindSig, err := hex.DecodeString(c.BindingSigHex)
	if err != nil {
		return err
	}
	if bindErr := VerifyOwnerE2EEBinding(c.ServerSuiteID, srvPub, c.ServerKeyID, bindSig, id.Public()); bindErr != nil {
		return fmt.Errorf("e2ee: interop_check binding verify: %w", bindErr)
	}
	spkX, err := hex.DecodeString(c.SPKX25519PubHex)
	if err != nil {
		return err
	}
	spkKEM, err := hex.DecodeString(c.SPKMLKEM768PubHex)
	if err != nil {
		return err
	}
	spkSig, err := hex.DecodeString(c.SPKSigHex)
	if err != nil {
		return err
	}
	if spkErr := VerifyPreKeyTranscript(id.Ed25519Pub, spkX, spkKEM, spkSig); spkErr != nil {
		return fmt.Errorf("e2ee: interop_check spk verify: %w", spkErr)
	}
	opkX, err := hex.DecodeString(c.OPKX25519PubHex)
	if err != nil {
		return err
	}
	opkKEM, err := hex.DecodeString(c.OPKMLKEM768PubHex)
	if err != nil {
		return err
	}
	opkSig, err := hex.DecodeString(c.OPKSigHex)
	if err != nil {
		return err
	}
	if opkErr := VerifyOneTimePreKey(id.Ed25519Pub, c.OPKID, opkX, opkKEM, opkSig); opkErr != nil {
		return fmt.Errorf("e2ee: interop_check opk verify: %w", opkErr)
	}
	kemCT, err := hex.DecodeString(c.KEMCTHex)
	if err != nil {
		return err
	}
	kemSSWant, err := hex.DecodeString(c.KEMSSHex)
	if err != nil {
		return err
	}
	kemSSGot, err := id.MLKEM768DK.Decapsulate(kemCT)
	if err != nil {
		return fmt.Errorf("e2ee: interop_check kem decapsulate: %w", err)
	}
	if !bytes.Equal(kemSSGot, kemSSWant) {
		return errors.New("e2ee: interop_check kem_ss mismatch")
	}
	aeadKey, err := hex.DecodeString(c.AEADKeyHex)
	if err != nil {
		return err
	}
	aeadNonce, err := hex.DecodeString(c.AEADNonceHex)
	if err != nil {
		return err
	}
	aeadAAD, err := hex.DecodeString(c.AEADAADHex)
	if err != nil {
		return err
	}
	aeadPT, err := hex.DecodeString(c.AEADPlaintextHex)
	if err != nil {
		return err
	}
	aeadCT, err := hex.DecodeString(c.AEADCiphertextHex)
	if err != nil {
		return err
	}
	gotPT, err := aesGCMDecrypt(aeadKey, aeadNonce, aeadAAD, aeadCT)
	if err != nil || !bytes.Equal(gotPT, aeadPT) {
		return errors.New("e2ee: interop_check aead decrypt mismatch")
	}
	return nil
}

// GenerateDifferentialTranscript deterministically builds a transcript covering PQXDH,
// Double Ratchet bursts/reorders/drops/replays, Sender Keys, group rename, eviction rotation,
// metadata key monotonicity/conflict checks, and Master Key local helpers.
func GenerateDifferentialTranscript(seed int64, withOPK bool) (*DifferentialTranscript, error) {
	return generateDifferentialTranscriptOpts(seed, withOPK, false)
}

func generateDifferentialTranscriptOpts(seed int64, withOPK, withSimultaneousInit bool) (*DifferentialTranscript, error) {
	r := mrand.New(mrand.NewPCG(uint64(seed), uint64(seed)^0x9e3779b97f4a7c15))

	aliceMK := rngArray32(r)
	bobMK := rngArray32(r)
	bobSPKXSeed := rngBytes(r, X25519KeySize)
	bobSPKKEMSeed := rngBytes(r, MLKEM768SeedSize)
	aliceEKSeed := rngBytes(r, X25519KeySize)
	aliceInitDHSeed := rngBytes(r, X25519KeySize)

	aliceServer, err := makeDiffServerKey(r)
	if err != nil {
		return nil, err
	}
	bobServer, err := makeDiffServerKey(r)
	if err != nil {
		return nil, err
	}

	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		return nil, err
	}
	bobID, err := DeriveOwnerIdentity(bobMK)
	if err != nil {
		return nil, err
	}
	aliceBindSig, aliceBindProto, err := aliceServer.signBinding(aliceID.Public())
	if err != nil {
		return nil, err
	}
	bobBindSig, bobBindProto, err := bobServer.signBinding(bobID.Public())
	if err != nil {
		return nil, err
	}

	bobSPKXPriv, err := x25519PrivFromBytes(bobSPKXSeed)
	if err != nil {
		return nil, err
	}
	bobSPKKEMDK, err := mlkem.NewDecapsulationKey768(bobSPKKEMSeed)
	if err != nil {
		return nil, err
	}
	bobSPKSig, err := SignPreKeyTranscript(bobID.Ed25519Priv, bobSPKXPriv.PublicKey().Bytes(), bobSPKKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}

	tx := &DifferentialTranscript{
		Version:                  2,
		SuiteID:                  SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:        aliceServer.keyID,
		BobSigningKeyID:          bobServer.keyID,
		AliceServerPubKeyHex:     hex.EncodeToString(aliceServer.pubBytes),
		BobServerPubKeyHex:       hex.EncodeToString(bobServer.pubBytes),
		AliceBindingSigHex:       hex.EncodeToString(aliceBindSig),
		BobBindingSigHex:         hex.EncodeToString(bobBindSig),
		AliceBindingProtoHex:     hex.EncodeToString(aliceBindProto),
		AliceMasterKey:           hex.EncodeToString(aliceMK[:]),
		BobMasterKey:             hex.EncodeToString(bobMK[:]),
		AliceOwnerIdentityID:     aliceID.ID,
		BobOwnerIdentityID:       bobID.ID,
		BobSPKX25519Seed:         hex.EncodeToString(bobSPKXSeed),
		BobSPKMLKEM768Seed:       hex.EncodeToString(bobSPKKEMSeed),
		BobSPKSigHex:             hex.EncodeToString(bobSPKSig),
		AliceEphemeralX25519Seed: hex.EncodeToString(aliceEKSeed),
		AliceInitialDHSeed:       hex.EncodeToString(aliceInitDHSeed),
		ConversationID:           fmt.Sprintf("conv-%d", seed),
		GroupID:                  fmt.Sprintf("grp-%d", seed),
	}

	initParams := PQXDHInitParams{
		SuiteID:              SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:    tx.AliceSigningKeyID,
		BobSigningKeyID:      tx.BobSigningKeyID,
		BobServerPubKey:      bobServer.pubBytes,
		BobBindingSigningKey: bobServer.keyID,
		BobBindingSignature:  bobBindSig,
		AliceIdentity:        aliceID,
		BobIdentityPub:       bobID.Public(),
		BobSPKX25519Pub:      bobSPKXPriv.PublicKey().Bytes(),
		BobSPKMLKEM768Pub:    bobSPKKEMDK.EncapsulationKey().Bytes(),
		BobSPKSig:            bobSPKSig,
		Mode:                 &PQXDHInitSignedPreKeyOnly{},
		EphemeralX25519Priv:  aliceEKSeed,
	}
	if withOPK {
		opkXSeed := rngBytes(r, X25519KeySize)
		opkKEMSeed := rngBytes(r, MLKEM768SeedSize)
		opkXPriv, opkErr := x25519PrivFromBytes(opkXSeed)
		if opkErr != nil {
			return nil, opkErr
		}
		opkKEMDK, opkErr := mlkem.NewDecapsulationKey768(opkKEMSeed)
		if opkErr != nil {
			return nil, opkErr
		}
		tx.OneTimePreKeyID = 7
		tx.BobOPKX25519Seed = hex.EncodeToString(opkXSeed)
		tx.BobOPKMLKEM768Seed = hex.EncodeToString(opkKEMSeed)
		opkSig, sigErr := SignOneTimePreKey(bobID.Ed25519Priv, tx.OneTimePreKeyID, opkXPriv.PublicKey().Bytes(), opkKEMDK.EncapsulationKey().Bytes())
		if sigErr != nil {
			return nil, sigErr
		}
		tx.BobOPKSigHex = hex.EncodeToString(opkSig)
		initParams.Mode = &PQXDHInitWithOneTimePreKey{
			ID:          tx.OneTimePreKeyID,
			X25519Pub:   opkXPriv.PublicKey().Bytes(),
			MLKEM768Pub: opkKEMDK.EncapsulationKey().Bytes(),
			Sig:         opkSig,
		}
	}

	initRes, err := PQXDHInitiate(initParams)
	if err != nil {
		return nil, err
	}
	tx.ExpectedPQXDHSharedSecret = hex.EncodeToString(initRes.SharedSecret[:])

	initExt := &InitExt{
		OneTimePreKeyID:       initRes.OneTimePreKeyID,
		EphemeralX25519Pub:    initRes.EphemeralX25519Pub,
		KEMCiphertext:         initRes.KEMCiphertext,
		IdentityPub:           aliceID.Public(),
		OwnerE2EEBindingProto: aliceBindProto,
	}
	aliceSession, err := NewInitiatorSessionWithDH(initRes.SharedSecret, bobSPKXPriv.PublicKey().Bytes(), aliceInitDHSeed, initExt)
	if err != nil {
		return nil, err
	}

	dmEncrypt := func(convID, id, dir, suite, msgID, ct string, body []byte, sess *DoubleRatchetSession) (DifferentialDMStep, EncryptedPayload, error) {
		sender, recip := tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID
		if dir == "bob_to_alice" {
			sender, recip = tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID
		}
		nonce := rngBytes(r, NonceSize)
		p, encErr := sess.encryptWithNonce(suite, sender, recip, convID, msgID, InnerPlaintext{ContentType: ct, Body: body}, nonce)
		if encErr != nil {
			return DifferentialDMStep{}, EncryptedPayload{}, encErr
		}
		step := DifferentialDMStep{
			ID:          id,
			Op:          "encrypt",
			Direction:   dir,
			CipherSuite: suite,
			MessageID:   msgID,
			ContentType: ct,
			BodyB64:     base64.StdEncoding.EncodeToString(body),
			HeaderHex:   hex.EncodeToString(p.Header),
			NonceHex:    hex.EncodeToString(p.Nonce),
			CipherHex:   hex.EncodeToString(p.Ciphertext),
		}
		return step, p, nil
	}

	m0Step, _, err := dmEncrypt(tx.ConversationID, "m0", "alice_to_bob", CipherSuitePQXDHDR, "dm-0", "text/plain", []byte("hello bob"), aliceSession)
	if err != nil {
		return nil, err
	}
	m1Step, _, err := dmEncrypt(tx.ConversationID, "m1", "alice_to_bob", CipherSuitePQXDHDR, "dm-1", "text/plain", []byte("out of order"), aliceSession)
	if err != nil {
		return nil, err
	}
	m2Step, _, err := dmEncrypt(tx.ConversationID, "m2", "alice_to_bob", CipherSuitePQXDHDR, "dm-2", "text/plain", bytes.Repeat([]byte("A"), 300), aliceSession)
	if err != nil {
		return nil, err
	}
	m3Step, _, err := dmEncrypt(tx.ConversationID, "m3", "alice_to_bob", CipherSuitePQXDHDR, "dm-3", "text/plain", []byte("dropped message"), aliceSession)
	if err != nil {
		return nil, err
	}
	m4Step, _, err := dmEncrypt(tx.ConversationID, "m4", "alice_to_bob", CipherSuitePQXDHDR, "dm-4", "text/plain", []byte("after drop"), aliceSession)
	if err != nil {
		return nil, err
	}
	tx.DMSteps = append(tx.DMSteps,
		m0Step,
		m1Step,
		m2Step,
		m3Step,
		m4Step,
		DifferentialDMStep{ID: "d-m0", Op: "decrypt", Direction: "alice_to_bob", RefID: "m0"},
		DifferentialDMStep{ID: "d-m2", Op: "decrypt", Direction: "alice_to_bob", RefID: "m2"},
		DifferentialDMStep{ID: "d-m1", Op: "decrypt", Direction: "alice_to_bob", RefID: "m1"},
		DifferentialDMStep{ID: "d-m4", Op: "decrypt", Direction: "alice_to_bob", RefID: "m4"},
		DifferentialDMStep{ID: "r-m0", Op: "expect_fail", Direction: "alice_to_bob", RefID: "m0", ExpectedError: "duplicate_or_stale_message"},
	)

	// Prepare initial group Sender Key + Metadata Key before building a3 so sk-dist-v1 carries real encoded key material.
	chainID1 := rngArray16(r)
	chainKey1 := rngArray32(r)
	metaKey1 := GroupMetadataKey{Version: 1, Key: rngArray32(r)}
	skDist1Bytes, err := MarshalSKDistBody(SKDistMessage{
		ChainID:        chainID1,
		ChainKey:       chainKey1,
		Iteration:      0,
		MetaKeyVersion: metaKey1.Version,
		MetaKey:        metaKey1.Key,
	})
	if err != nil {
		return nil, err
	}
	groupMeta1Bytes, err := MarshalGroupMetaBody(metaKey1)
	if err != nil {
		return nil, err
	}

	// Bob replies (using a deterministic DH ratchet seed), then Alice receives and replies with sk-dist-v1.
	bobDHSeed := rngBytes(r, X25519KeySize)
	aliceReplyDHSeed := rngBytes(r, X25519KeySize)
	bobSession, err := NewResponderSession(initRes.SharedSecret, bobSPKXPriv)
	if err != nil {
		return nil, err
	}
	for _, ref := range []DifferentialDMStep{m0Step, m2Step, m1Step, m4Step} {
		hdr, _ := hex.DecodeString(ref.HeaderHex)
		nonce, _ := hex.DecodeString(ref.NonceHex)
		ct, _ := hex.DecodeString(ref.CipherHex)
		var nextSeed []byte
		if ref.ID == "m0" {
			nextSeed = bobDHSeed
		}
		if _, decErr := bobSession.DecryptWithDH(tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID, tx.ConversationID, ref.MessageID, EncryptedPayload{
			CipherSuite: ref.CipherSuite, Header: hdr, Nonce: nonce, Ciphertext: ct,
		}, nextSeed); decErr != nil {
			return nil, decErr
		}
	}
	b0Step, b0Payload, err := dmEncrypt(tx.ConversationID, "b0", "bob_to_alice", CipherSuitePQXDHDR, "dm-b0", "text/plain", []byte("hi alice"), bobSession)
	if err != nil {
		return nil, err
	}
	b0Step.NextDHSeed = hex.EncodeToString(bobDHSeed)
	if _, decErr := aliceSession.DecryptWithDH(tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID, tx.ConversationID, "dm-b0", b0Payload, aliceReplyDHSeed); decErr != nil {
		return nil, decErr
	}
	a3Step, _, err := dmEncrypt(tx.ConversationID, "a3", "alice_to_bob", CipherSuiteSKDist, "dist-1", ContentTypeSKDist, skDist1Bytes, aliceSession)
	if err != nil {
		return nil, err
	}
	a3Step.NextDHSeed = hex.EncodeToString(aliceReplyDHSeed)
	tx.DMSteps = append(tx.DMSteps,
		b0Step,
		DifferentialDMStep{ID: "d-b0", Op: "decrypt", Direction: "bob_to_alice", RefID: "b0"},
		a3Step,
		DifferentialDMStep{ID: "d-a3", Op: "decrypt", Direction: "alice_to_bob", RefID: "a3"},
	)

	// Group Sender Key + rename + eviction rotation + metadata key monotonicity/conflict checks.
	skAlice1 := &SenderKeyState{ChainID: chainID1, ChainKey: chainKey1, Skipped: make(map[uint32][32]byte)}

	g0Nonce := rngBytes(r, NonceSize)
	g0Body := []byte("welcome group")
	g0Payload, err := skAlice1.encryptWithNonce(tx.AliceOwnerIdentityID, tx.GroupID, "grp-0", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: g0Body}, g0Nonce)
	if err != nil {
		return nil, err
	}
	gDropNonce := rngBytes(r, NonceSize)
	gDropBody := []byte("dropped group msg")
	gDropPayload, err := skAlice1.encryptWithNonce(tx.AliceOwnerIdentityID, tx.GroupID, "grp-drop", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: gDropBody}, gDropNonce)
	if err != nil {
		return nil, err
	}
	g1Nonce := rngBytes(r, NonceSize)
	g1Body := []byte("second group msg")
	g1Payload, err := skAlice1.encryptWithNonce(tx.AliceOwnerIdentityID, tx.GroupID, "grp-1", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: g1Body}, g1Nonce)
	if err != nil {
		return nil, err
	}
	name1Nonce := rngBytes(r, NonceSize)
	name1Enc, err := encryptGroupNameWithNonce(metaKey1, tx.GroupID, "Cafe\u0301", name1Nonce)
	if err != nil {
		return nil, err
	}

	chainID2 := rngArray16(r)
	chainKey2 := rngArray32(r)
	metaKey2 := GroupMetadataKey{Version: 2, Key: rngArray32(r)}
	metaKey2Conflict := metaKey2.Key
	metaKey2Conflict[0] ^= 0xff
	skAlice2 := &SenderKeyState{ChainID: chainID2, ChainKey: chainKey2, Skipped: make(map[uint32][32]byte)}
	g2Nonce := rngBytes(r, NonceSize)
	g2Body := []byte("post eviction secret")
	g2Payload, err := skAlice2.encryptWithNonce(tx.AliceOwnerIdentityID, tx.GroupID, "grp-2", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: g2Body}, g2Nonce)
	if err != nil {
		return nil, err
	}
	name2Nonce := rngBytes(r, NonceSize)
	name2Enc, err := encryptGroupNameWithNonce(metaKey2, tx.GroupID, "Private Room", name2Nonce)
	if err != nil {
		return nil, err
	}

	tx.GroupSteps = []DifferentialGrpStep{
		{ID: "init-bob-1", Op: "init_sender_key", Sender: "alice", Receiver: "bob", ChainIDHex: hex.EncodeToString(chainID1[:]), ChainKeyHex: hex.EncodeToString(chainKey1[:]), MetaKeyVersion: 1, MetaKeyHex: hex.EncodeToString(metaKey1.Key[:])},
		{ID: "init-carol-1", Op: "init_sender_key", Sender: "alice", Receiver: "carol", ChainIDHex: hex.EncodeToString(chainID1[:]), ChainKeyHex: hex.EncodeToString(chainKey1[:]), MetaKeyVersion: 1, MetaKeyHex: hex.EncodeToString(metaKey1.Key[:])},
		{ID: "g0", Op: "encrypt", Sender: "alice", MessageID: "grp-0", ContentType: "text/plain", BodyB64: base64.StdEncoding.EncodeToString(g0Body), HeaderHex: hex.EncodeToString(g0Payload.Header), NonceHex: hex.EncodeToString(g0Payload.Nonce), CipherHex: hex.EncodeToString(g0Payload.Ciphertext)},
		{ID: "g_drop", Op: "encrypt", Sender: "alice", MessageID: "grp-drop", ContentType: "text/plain", BodyB64: base64.StdEncoding.EncodeToString(gDropBody), HeaderHex: hex.EncodeToString(gDropPayload.Header), NonceHex: hex.EncodeToString(gDropPayload.Nonce), CipherHex: hex.EncodeToString(gDropPayload.Ciphertext)},
		{ID: "g1", Op: "encrypt", Sender: "alice", MessageID: "grp-1", ContentType: "text/plain", BodyB64: base64.StdEncoding.EncodeToString(g1Body), HeaderHex: hex.EncodeToString(g1Payload.Header), NonceHex: hex.EncodeToString(g1Payload.Nonce), CipherHex: hex.EncodeToString(g1Payload.Ciphertext)},
		{ID: "dg1-bob", Op: "decrypt", Sender: "alice", Receiver: "bob", RefID: "g1"},
		{ID: "dg0-bob", Op: "decrypt", Sender: "alice", Receiver: "bob", RefID: "g0"},
		{ID: "rg0-bob", Op: "expect_decrypt_fail", Sender: "alice", Receiver: "bob", RefID: "g0", ExpectedError: "duplicate_or_stale_message"},
		{ID: "dg0-carol", Op: "decrypt", Sender: "alice", Receiver: "carol", RefID: "g0"},
		{ID: "n1", Op: "rename_group", MetaKeyVersion: 1, MetaKeyHex: hex.EncodeToString(metaKey1.Key[:]), GroupName: "Caf\u00e9", NonceHex: hex.EncodeToString(name1Nonce), EncNameHex: hex.EncodeToString(name1Enc)},
		{ID: "dn1-carol", Op: "decrypt_group_name", Receiver: "carol", RefID: "n1"},
		// Evict carol: rotate Sender Key + Metadata Key, distribute only to bob.
		{ID: "rot-bob-2", Op: "rotate", Sender: "alice", Receiver: "bob", ChainIDHex: hex.EncodeToString(chainID2[:]), ChainKeyHex: hex.EncodeToString(chainKey2[:]), MetaKeyVersion: 2, MetaKeyHex: hex.EncodeToString(metaKey2.Key[:])},
		{ID: "mk-downgrade-bob", Op: "expect_meta_key_fail", Receiver: "bob", MetaKeyVersion: 1, MetaKeyHex: hex.EncodeToString(metaKey1.Key[:]), ExpectedError: "stale_meta_key_version"},
		{ID: "mk-conflict-bob", Op: "expect_meta_key_fail", Receiver: "bob", MetaKeyVersion: 2, MetaKeyHex: hex.EncodeToString(metaKey2Conflict[:]), ExpectedError: "meta_key_conflict"},
		{ID: "g2", Op: "encrypt", Sender: "alice", MessageID: "grp-2", ContentType: "text/plain", BodyB64: base64.StdEncoding.EncodeToString(g2Body), HeaderHex: hex.EncodeToString(g2Payload.Header), NonceHex: hex.EncodeToString(g2Payload.Nonce), CipherHex: hex.EncodeToString(g2Payload.Ciphertext)},
		{ID: "dg2-bob", Op: "decrypt", Sender: "alice", Receiver: "bob", RefID: "g2"},
		{ID: "dg2-carol-fail", Op: "expect_decrypt_fail", Sender: "alice", Receiver: "carol", RefID: "g2", ExpectedError: "sender_key_mismatch"},
		{ID: "n2", Op: "rename_group", MetaKeyVersion: 2, MetaKeyHex: hex.EncodeToString(metaKey2.Key[:]), GroupName: "Private Room", NonceHex: hex.EncodeToString(name2Nonce), EncNameHex: hex.EncodeToString(name2Enc)},
		{ID: "dn2-bob", Op: "decrypt_group_name", Receiver: "bob", RefID: "n2"},
		{ID: "dn2-carol-fail", Op: "expect_group_name_fail", Receiver: "carol", RefID: "n2", ExpectedError: "missing_group_meta_key"},
	}

	tx.GroupMetaBodyCheck = &DiffGroupMetaCheck{
		MetaKeyVersion: metaKey1.Version,
		MetaKeyHex:     hex.EncodeToString(metaKey1.Key[:]),
		BodyHex:        hex.EncodeToString(groupMeta1Bytes),
	}

	padCases := []InnerPlaintext{
		{ContentType: "", Body: nil},
		{ContentType: "", Body: bytes.Repeat([]byte("b"), 244)},
		{ContentType: "", Body: bytes.Repeat([]byte("c"), 245)},
		{ContentType: "text/plain", Body: bytes.Repeat([]byte("p"), 300)},
	}
	for _, pc := range padCases {
		padded, padErr := MarshalAndPadInner(pc)
		if padErr != nil {
			return nil, padErr
		}
		tx.PaddingChecks = append(tx.PaddingChecks, DiffPaddingCheck{
			ContentType: pc.ContentType,
			BodyB64:     base64.StdEncoding.EncodeToString(pc.Body),
			PaddedLen:   len(padded),
			PaddedHex:   hex.EncodeToString(padded),
		})
	}

	tx.TieBreakChecks = []DiffTieBreakCheck{
		{LocalID: "a-key", RemoteID: "b-key", KeepInitiator: ShouldKeepInitiatorSession("a-key", "b-key")},
		{LocalID: "b-key", RemoteID: "a-key", KeepInitiator: ShouldKeepInitiatorSession("b-key", "a-key")},
		{LocalID: "same-key", RemoteID: "same-key", KeepInitiator: ShouldKeepInitiatorSession("same-key", "same-key")},
		{LocalID: tx.AliceSigningKeyID, RemoteID: tx.BobSigningKeyID, KeepInitiator: ShouldKeepInitiatorSession(tx.AliceSigningKeyID, tx.BobSigningKeyID)},
	}

	// Master-key local helper checks.
	vNonce := rngBytes(r, NonceSize)
	vBody := []byte("history vault payload")
	vCT, err := encryptVaultMessageWithNonce(aliceMK, tx.ConversationID, "dm-0", InnerPlaintext{ContentType: "text/plain", Body: vBody}, vNonce)
	if err != nil {
		return nil, err
	}
	tx.VaultCheck = &DiffVaultCheck{
		MasterKeyHex:   tx.AliceMasterKey,
		ConversationID: tx.ConversationID,
		MessageID:      "dm-0",
		ContentType:    "text/plain",
		BodyB64:        base64.StdEncoding.EncodeToString(vBody),
		NonceHex:       hex.EncodeToString(vNonce),
		CipherHex:      hex.EncodeToString(vCT),
	}

	stNonce := rngBytes(r, NonceSize)
	stPlain := []byte(`{"state":"ok"}`)
	stCT, err := encryptRatchetStateWithNonce(aliceMK, tx.ConversationID, 3, stPlain, stNonce)
	if err != nil {
		return nil, err
	}
	tx.RatchetStateCheck = &DiffStateCheck{
		MasterKeyHex: tx.AliceMasterKey,
		SessionID:    tx.ConversationID,
		Version:      3,
		PlainB64:     base64.StdEncoding.EncodeToString(stPlain),
		NonceHex:     hex.EncodeToString(stNonce),
		CipherHex:    hex.EncodeToString(stCT),
	}

	nickNonce := rngBytes(r, NonceSize)
	nickBlob, err := encryptContactNicknameWithNonce(aliceMK, tx.BobSigningKeyID, "Bob \u00e9", nickNonce)
	if err != nil {
		return nil, err
	}
	tx.NicknameCheck = &DiffNicknameCheck{
		MasterKeyHex: tx.AliceMasterKey,
		PeerPublicID: tx.BobSigningKeyID,
		Nickname:     "Bob \u00e9",
		NonceHex:     hex.EncodeToString(nickNonce),
		BlobHex:      hex.EncodeToString(nickBlob),
	}

	prfOut := rngBytes(r, 32)
	prfSalt := rngBytes(r, 32)
	credID := rngBytes(r, 24)
	prfNonce := rngBytes(r, NonceSize)
	wrapped, err := wrapMasterKeyPRFWithNonce(prfOut, prfSalt, credID, prfNonce, aliceMK)
	if err != nil {
		return nil, err
	}
	tx.PRFWrapCheck = &DiffPRFWrapCheck{
		MasterKeyHex:    tx.AliceMasterKey,
		PRFOutHex:       hex.EncodeToString(prfOut),
		PRFSaltHex:      hex.EncodeToString(prfSalt),
		CredentialIDHex: hex.EncodeToString(credID),
		NonceHex:        hex.EncodeToString(prfNonce),
		WrappedHex:      hex.EncodeToString(wrapped),
	}

	tx.RecoveryKitCheck = &DiffRecoveryKitCheck{
		MasterKeyHex: tx.AliceMasterKey,
		Text:         EncodeRecoveryKit(aliceMK),
		URI:          EncodeRecoveryKitURI(aliceMK),
	}

	if withSimultaneousInit {
		sim, simErr := generateSimultaneousInit(r, tx, aliceID, bobID, aliceServer, bobServer, aliceBindSig, aliceBindProto, bobBindSig, bobBindProto, bobSPKXPriv, bobSPKKEMDK, bobSPKSig, dmEncrypt)
		if simErr != nil {
			return nil, simErr
		}
		tx.SimultaneousInit = sim
	}

	return tx, nil
}

func generateSimultaneousInit(
	r *mrand.Rand,
	tx *DifferentialTranscript,
	aliceID, bobID *OwnerIdentity,
	aliceServer, bobServer *diffServerKey,
	aliceBindSig, aliceBindProto, bobBindSig, bobBindProto []byte,
	bobSPKXPriv *ecdh.PrivateKey,
	bobSPKKEMDK *mlkem.DecapsulationKey768,
	bobSPKSig []byte,
	dmEncrypt func(convID, id, dir, suite, msgID, ct string, body []byte, sess *DoubleRatchetSession) (DifferentialDMStep, EncryptedPayload, error),
) (*DiffSimultaneousInit, error) {
	simConvID := tx.ConversationID + "-sim"
	aliceSPKXSeed := rngBytes(r, X25519KeySize)
	aliceSPKKEMSeed := rngBytes(r, MLKEM768SeedSize)
	aliceSPKXPriv, err := x25519PrivFromBytes(aliceSPKXSeed)
	if err != nil {
		return nil, err
	}
	aliceSPKKEMDK, err := mlkem.NewDecapsulationKey768(aliceSPKKEMSeed)
	if err != nil {
		return nil, err
	}
	aliceSPKSig, err := SignPreKeyTranscript(aliceID.Ed25519Priv, aliceSPKXPriv.PublicKey().Bytes(), aliceSPKKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}

	simAliceEKSeed := rngBytes(r, X25519KeySize)
	simAliceInitDHSeed := rngBytes(r, X25519KeySize)
	simBobEKSeed := rngBytes(r, X25519KeySize)
	simBobInitDHSeed := rngBytes(r, X25519KeySize)
	loserReplyDHSeed := rngBytes(r, X25519KeySize)
	winnerFollowupDHSeed := rngBytes(r, X25519KeySize)

	// Alice initiates to Bob.
	aliceInitRes, err := PQXDHInitiate(PQXDHInitParams{
		SuiteID:              SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:    tx.AliceSigningKeyID,
		BobSigningKeyID:      tx.BobSigningKeyID,
		BobServerPubKey:      bobServer.pubBytes,
		BobBindingSigningKey: bobServer.keyID,
		BobBindingSignature:  bobBindSig,
		AliceIdentity:        aliceID,
		BobIdentityPub:       bobID.Public(),
		BobSPKX25519Pub:      bobSPKXPriv.PublicKey().Bytes(),
		BobSPKMLKEM768Pub:    bobSPKKEMDK.EncapsulationKey().Bytes(),
		BobSPKSig:            bobSPKSig,
		Mode:                 &PQXDHInitSignedPreKeyOnly{},
		EphemeralX25519Priv:  simAliceEKSeed,
	})
	if err != nil {
		return nil, err
	}
	aliceInitSess, err := NewInitiatorSessionWithDH(aliceInitRes.SharedSecret, bobSPKXPriv.PublicKey().Bytes(), simAliceInitDHSeed, &InitExt{
		EphemeralX25519Pub:    aliceInitRes.EphemeralX25519Pub,
		KEMCiphertext:         aliceInitRes.KEMCiphertext,
		IdentityPub:           aliceID.Public(),
		OwnerE2EEBindingProto: aliceBindProto,
	})
	if err != nil {
		return nil, err
	}
	aliceInitStep, aliceInitPayload, err := dmEncrypt(simConvID, "sim-a0", "alice_to_bob", CipherSuitePQXDHDR, "sim-a0", "text/plain", []byte("alice simultaneous init"), aliceInitSess)
	if err != nil {
		return nil, err
	}

	// Bob simultaneously initiates to Alice.
	bobInitRes, err := PQXDHInitiate(PQXDHInitParams{
		SuiteID:              SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:    tx.BobSigningKeyID,
		BobSigningKeyID:      tx.AliceSigningKeyID,
		BobServerPubKey:      aliceServer.pubBytes,
		BobBindingSigningKey: aliceServer.keyID,
		BobBindingSignature:  aliceBindSig,
		AliceIdentity:        bobID,
		BobIdentityPub:       aliceID.Public(),
		BobSPKX25519Pub:      aliceSPKXPriv.PublicKey().Bytes(),
		BobSPKMLKEM768Pub:    aliceSPKKEMDK.EncapsulationKey().Bytes(),
		BobSPKSig:            aliceSPKSig,
		Mode:                 &PQXDHInitSignedPreKeyOnly{},
		EphemeralX25519Priv:  simBobEKSeed,
	})
	if err != nil {
		return nil, err
	}
	bobInitSess, err := NewInitiatorSessionWithDH(bobInitRes.SharedSecret, aliceSPKXPriv.PublicKey().Bytes(), simBobInitDHSeed, &InitExt{
		EphemeralX25519Pub:    bobInitRes.EphemeralX25519Pub,
		KEMCiphertext:         bobInitRes.KEMCiphertext,
		IdentityPub:           bobID.Public(),
		OwnerE2EEBindingProto: bobBindProto,
	})
	if err != nil {
		return nil, err
	}
	bobInitStep, bobInitPayload, err := dmEncrypt(simConvID, "sim-b0", "bob_to_alice", CipherSuitePQXDHDR, "sim-b0", "text/plain", []byte("bob simultaneous init"), bobInitSess)
	if err != nil {
		return nil, err
	}

	// Tie-break: winner keeps initiator session; loser drops initiator session and responds.
	aliceWins := ShouldKeepInitiatorSession(tx.AliceSigningKeyID, tx.BobSigningKeyID)
	winner := "bob"
	var loserReplyStep, winnerFollowupStep DifferentialDMStep
	if aliceWins {
		winner = "alice"
		bobResp, respErr := NewResponderSession(aliceInitRes.SharedSecret, bobSPKXPriv)
		if respErr != nil {
			return nil, respErr
		}
		if _, decErr := bobResp.DecryptWithDH(tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID, simConvID, "sim-a0", aliceInitPayload, loserReplyDHSeed); decErr != nil {
			return nil, decErr
		}
		var replyPayload EncryptedPayload
		loserReplyStep, replyPayload, err = dmEncrypt(simConvID, "sim-reply", "bob_to_alice", CipherSuitePQXDHDR, "sim-reply", "text/plain", []byte("converged reply"), bobResp)
		if err != nil {
			return nil, err
		}
		loserReplyStep.NextDHSeed = hex.EncodeToString(loserReplyDHSeed)
		if _, decErr := aliceInitSess.DecryptWithDH(tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID, simConvID, "sim-reply", replyPayload, winnerFollowupDHSeed); decErr != nil {
			return nil, decErr
		}
		var followPayload EncryptedPayload
		winnerFollowupStep, followPayload, err = dmEncrypt(simConvID, "sim-followup", "alice_to_bob", CipherSuitePQXDHDR, "sim-followup", "text/plain", []byte("converged steady"), aliceInitSess)
		if err != nil {
			return nil, err
		}
		winnerFollowupStep.NextDHSeed = hex.EncodeToString(winnerFollowupDHSeed)
		if _, decErr := bobResp.Decrypt(tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID, simConvID, "sim-followup", followPayload); decErr != nil {
			return nil, decErr
		}
	} else {
		aliceResp, respErr := NewResponderSession(bobInitRes.SharedSecret, aliceSPKXPriv)
		if respErr != nil {
			return nil, respErr
		}
		if _, decErr := aliceResp.DecryptWithDH(tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID, simConvID, "sim-b0", bobInitPayload, loserReplyDHSeed); decErr != nil {
			return nil, decErr
		}
		var replyPayload EncryptedPayload
		loserReplyStep, replyPayload, err = dmEncrypt(simConvID, "sim-reply", "alice_to_bob", CipherSuitePQXDHDR, "sim-reply", "text/plain", []byte("converged reply"), aliceResp)
		if err != nil {
			return nil, err
		}
		loserReplyStep.NextDHSeed = hex.EncodeToString(loserReplyDHSeed)
		if _, decErr := bobInitSess.DecryptWithDH(tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID, simConvID, "sim-reply", replyPayload, winnerFollowupDHSeed); decErr != nil {
			return nil, decErr
		}
		var followPayload EncryptedPayload
		winnerFollowupStep, followPayload, err = dmEncrypt(simConvID, "sim-followup", "bob_to_alice", CipherSuitePQXDHDR, "sim-followup", "text/plain", []byte("converged steady"), bobInitSess)
		if err != nil {
			return nil, err
		}
		winnerFollowupStep.NextDHSeed = hex.EncodeToString(winnerFollowupDHSeed)
		if _, decErr := aliceResp.Decrypt(tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID, simConvID, "sim-followup", followPayload); decErr != nil {
			return nil, decErr
		}
	}

	return &DiffSimultaneousInit{
		ConversationID:           simConvID,
		AliceSPKX25519Seed:       hex.EncodeToString(aliceSPKXSeed),
		AliceSPKMLKEM768Seed:     hex.EncodeToString(aliceSPKKEMSeed),
		AliceSPKSigHex:           hex.EncodeToString(aliceSPKSig),
		AliceBindingProtoHex:     hex.EncodeToString(aliceBindProto),
		BobBindingProtoHex:       hex.EncodeToString(bobBindProto),
		AliceEphemeralX25519Seed: hex.EncodeToString(simAliceEKSeed),
		AliceInitialDHSeed:       hex.EncodeToString(simAliceInitDHSeed),
		BobEphemeralX25519Seed:   hex.EncodeToString(simBobEKSeed),
		BobInitialDHSeed:         hex.EncodeToString(simBobInitDHSeed),
		ExpectedAliceInitSecret:  hex.EncodeToString(aliceInitRes.SharedSecret[:]),
		ExpectedBobInitSecret:    hex.EncodeToString(bobInitRes.SharedSecret[:]),
		Winner:                   winner,
		AliceInitMsg:             aliceInitStep,
		BobInitMsg:               bobInitStep,
		LoserReplyDHSeed:         hex.EncodeToString(loserReplyDHSeed),
		LoserReplyMsg:            loserReplyStep,
		WinnerFollowupDHSeed:     hex.EncodeToString(winnerFollowupDHSeed),
		WinnerFollowupMsg:        winnerFollowupStep,
	}, nil
}

// GenerateNegativeVectorSuite deterministically builds crafted hostile-input vectors
// verified by both the Go oracle and the TypeScript/Rust browser engine.
func GenerateNegativeVectorSuite(seed int64) (*NegativeVectorSuite, error) {
	r := mrand.New(mrand.NewPCG(uint64(seed), uint64(seed)^0x517cc1b727220a95))

	// 1. Forged message to fresh initiator with uninitialized CKr.
	aliceMK := rngArray32(r)
	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		return nil, err
	}
	aliceServer, err := makeDiffServerKey(r)
	if err != nil {
		return nil, err
	}
	_, aliceBindProto, err := aliceServer.signBinding(aliceID.Public())
	if err != nil {
		return nil, err
	}
	sharedSecret := rngArray32(r)
	bobSPKXSeed := rngBytes(r, X25519KeySize)
	bobSPKXPriv, err := x25519PrivFromBytes(bobSPKXSeed)
	if err != nil {
		return nil, err
	}
	aliceInitDHSeed := rngBytes(r, X25519KeySize)
	aliceEKPriv, err := x25519PrivFromBytes(rngBytes(r, X25519KeySize))
	if err != nil {
		return nil, err
	}
	kemCT := rngBytes(r, MLKEM768CiphertextSize)
	forgedHdrBytes, err := MarshalHeader(Header{
		Flags: drHeaderFlagSteady,
		DHPub: cloneBytes(bobSPKXPriv.PublicKey().Bytes()),
		PN:    0,
		N:     0,
	})
	if err != nil {
		return nil, err
	}
	_, forgedMK, err := KDFCK(make([]byte, 32))
	if err != nil {
		return nil, err
	}
	forgedPadded, err := MarshalAndPadInner(InnerPlaintext{ContentType: "text/plain", Body: []byte("forged before ckr")})
	if err != nil {
		return nil, err
	}
	forgedNonce := rngBytes(r, NonceSize)
	forgedAAD := DoubleRatchetAAD(CipherSuitePQXDHDR, "bob-neg", "alice-neg", "conv-neg", "msg-forged", forgedHdrBytes)
	forgedCT, err := aesGCMEncrypt(forgedMK[:], forgedNonce, forgedAAD, forgedPadded)
	if err != nil {
		return nil, err
	}

	// 2. Recovery Kit negative cases.
	kitMK := rngArray32(r)
	kitText := EncodeRecoveryKit(kitMK)
	kitURI := EncodeRecoveryKitURI(kitMK)
	rawB32 := strings.ReplaceAll(kitText, "-", "")
	kitDecoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(rawB32)
	if err != nil {
		return nil, err
	}
	badChecksum := cloneBytes(kitDecoded)
	badChecksum[len(badChecksum)-1] ^= 0x01
	badChecksumText := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(badChecksum)

	// 3. Group Metadata Key downgrade and conflict cases.
	mk1 := rngArray32(r)
	mk2 := rngArray32(r)
	mk2Conflict := mk2
	mk2Conflict[0] ^= 0xff
	cid1 := rngArray16(r)
	ck1 := rngArray32(r)
	cid2 := rngArray16(r)
	ck2 := rngArray32(r)
	cid3 := rngArray16(r)
	ck3 := rngArray32(r)

	// 4. Double Ratchet tampered AAD cases.
	drSecret := rngArray32(r)
	drBobSPKSeed := rngBytes(r, X25519KeySize)
	drBobSPKPriv, err := x25519PrivFromBytes(drBobSPKSeed)
	if err != nil {
		return nil, err
	}
	drAliceInitDH := rngBytes(r, X25519KeySize)
	drAliceSess, err := NewInitiatorSessionWithDH(drSecret, drBobSPKPriv.PublicKey().Bytes(), drAliceInitDH, &InitExt{
		EphemeralX25519Pub:    aliceEKPriv.PublicKey().Bytes(),
		KEMCiphertext:         kemCT,
		IdentityPub:           aliceID.Public(),
		OwnerE2EEBindingProto: aliceBindProto,
	})
	if err != nil {
		return nil, err
	}
	drNonce := rngBytes(r, NonceSize)
	drPayload, err := drAliceSess.encryptWithNonce(CipherSuitePQXDHDR, "alice-neg", "bob-neg", "conv-dr-neg", "msg-dr-orig", InnerPlaintext{ContentType: "text/plain", Body: []byte("aad bound")}, drNonce)
	if err != nil {
		return nil, err
	}

	// 5. Sender Key tampered AAD cases (one unsigned -> invalid_signature, one re-signed -> decrypt_failed).
	skChainID := rngArray16(r)
	skChainKey := rngArray32(r)
	skSender := &SenderKeyState{ChainID: skChainID, ChainKey: skChainKey, Skipped: make(map[uint32][32]byte)}
	skNonce := rngBytes(r, NonceSize)
	skPayload, err := skSender.encryptWithNonce("alice-neg", "grp-sk-neg", "msg-sk-orig", aliceID.Ed25519Priv, InnerPlaintext{ContentType: "text/plain", Body: []byte("sk aad bound")}, skNonce)
	if err != nil {
		return nil, err
	}
	// Re-sign the same ciphertext under a tampered group_id so the Ed25519 signature passes and AEAD fails.
	tamperedCoreHeader := skPayload.Header[:SenderKeyCoreHeaderSize]
	tamperedAAD := SenderKeyAAD("alice-neg", "grp-sk-tampered", "msg-sk-orig", tamperedCoreHeader)
	resignedSig := ed25519.Sign(aliceID.Ed25519Priv, SenderKeySignatureTranscript(tamperedAAD, skPayload.Nonce, skPayload.Ciphertext))
	resignedHeader, err := MarshalSenderKeyHeader(skChainID, 0, resignedSig)
	if err != nil {
		return nil, err
	}

	// 6. PQXDH invalid mode boundary cases (onetime_prekey_id == 0 with non-empty OPK material).
	bobNegMK := rngArray32(r)
	bobNegID, err := DeriveOwnerIdentity(bobNegMK)
	if err != nil {
		return nil, err
	}
	bobNegServer, err := makeDiffServerKey(r)
	if err != nil {
		return nil, err
	}
	aliceNegBindSig, _, err := aliceServer.signBinding(aliceID.Public())
	if err != nil {
		return nil, err
	}
	bobNegBindSig, _, err := bobNegServer.signBinding(bobNegID.Public())
	if err != nil {
		return nil, err
	}
	bobNegSPKXSeed := rngBytes(r, X25519KeySize)
	bobNegSPKXPriv, err := x25519PrivFromBytes(bobNegSPKXSeed)
	if err != nil {
		return nil, err
	}
	bobNegSPKKEMSeed := rngBytes(r, MLKEM768SeedSize)
	bobNegSPKKEMDK, err := mlkem.NewDecapsulationKey768(bobNegSPKKEMSeed)
	if err != nil {
		return nil, err
	}
	bobNegSPKSig, err := SignPreKeyTranscript(bobNegID.Ed25519Priv, bobNegSPKXPriv.PublicKey().Bytes(), bobNegSPKKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}
	bobNegOPKXSeed := rngBytes(r, X25519KeySize)
	bobNegOPKXPriv, err := x25519PrivFromBytes(bobNegOPKXSeed)
	if err != nil {
		return nil, err
	}
	bobNegOPKKEMSeed := rngBytes(r, MLKEM768SeedSize)
	bobNegOPKKEMDK, err := mlkem.NewDecapsulationKey768(bobNegOPKKEMSeed)
	if err != nil {
		return nil, err
	}
	bobNegOPKSig, err := SignOneTimePreKey(bobNegID.Ed25519Priv, 99, bobNegOPKXPriv.PublicKey().Bytes(), bobNegOPKKEMDK.EncapsulationKey().Bytes())
	if err != nil {
		return nil, err
	}
	negInitRes, err := PQXDHInitiate(PQXDHInitParams{
		SuiteID:              SuiteIDMLDSA65Ed25519V1,
		AliceSigningKeyID:    aliceServer.keyID,
		BobSigningKeyID:      bobNegServer.keyID,
		BobServerPubKey:      bobNegServer.pubBytes,
		BobBindingSigningKey: bobNegServer.keyID,
		BobBindingSignature:  bobNegBindSig,
		AliceIdentity:        aliceID,
		BobIdentityPub:       bobNegID.Public(),
		BobSPKX25519Pub:      bobNegSPKXPriv.PublicKey().Bytes(),
		BobSPKMLKEM768Pub:    bobNegSPKKEMDK.EncapsulationKey().Bytes(),
		BobSPKSig:            bobNegSPKSig,
		Mode:                 &PQXDHInitSignedPreKeyOnly{},
		EphemeralX25519Priv:  rngBytes(r, X25519KeySize),
	})
	if err != nil {
		return nil, err
	}

	return &NegativeVectorSuite{
		Version:     1,
		GeneratedBy: "go",
		ForgedFreshInitiator: &NegForgedFreshInitiator{
			Name:                     "forged_message_to_fresh_initiator_no_ckr",
			SharedSecretHex:          hex.EncodeToString(sharedSecret[:]),
			BobSPKX25519PubHex:       hex.EncodeToString(bobSPKXPriv.PublicKey().Bytes()),
			AliceInitialDHSeedHex:    hex.EncodeToString(aliceInitDHSeed),
			AliceMasterKeyHex:        hex.EncodeToString(aliceMK[:]),
			OneTimePreKeyID:          0,
			EphemeralX25519PubHex:    hex.EncodeToString(aliceEKPriv.PublicKey().Bytes()),
			KEMCiphertextHex:         hex.EncodeToString(kemCT),
			OwnerE2EEBindingProtoHex: hex.EncodeToString(aliceBindProto),
			CipherSuite:              CipherSuitePQXDHDR,
			SenderIdentityID:         "bob-neg",
			RecipientIdentityID:      "alice-neg",
			ConversationID:           "conv-neg",
			MessageID:                "msg-forged",
			HeaderHex:                hex.EncodeToString(forgedHdrBytes),
			NonceHex:                 hex.EncodeToString(forgedNonce),
			CipherHex:                hex.EncodeToString(forgedCT),
			ExpectedError:            "no_receiving_chain",
		},
		RecoveryKitCases: []NegRecoveryKitCase{
			{Name: "hyphenated_uri", Input: "wicket-recovery:v1:" + kitText, IsURI: true, ExpectedError: "invalid_recovery_kit"},
			{Name: "whitespace_in_uri", Input: kitURI[:25] + " " + kitURI[25:], IsURI: true, ExpectedError: "invalid_recovery_kit"},
			{Name: "bad_checksum_text", Input: badChecksumText, IsURI: false, ExpectedError: "invalid_recovery_kit"},
		},
		GroupMetaKeyCases: []NegGroupMetaKeyCase{
			{
				Name: "meta_key_downgrade",
				InitialKeys: []NegMetaKeyEntry{
					{Version: 2, KeyHex: hex.EncodeToString(mk2[:]), ChainIDHex: hex.EncodeToString(cid2[:]), ChainKeyHex: hex.EncodeToString(ck2[:])},
				},
				Attempt:       NegMetaKeyEntry{Version: 1, KeyHex: hex.EncodeToString(mk1[:]), ChainIDHex: hex.EncodeToString(cid1[:]), ChainKeyHex: hex.EncodeToString(ck1[:])},
				ExpectedError: "stale_meta_key_version",
			},
			{
				Name: "meta_key_conflict",
				InitialKeys: []NegMetaKeyEntry{
					{Version: 2, KeyHex: hex.EncodeToString(mk2[:]), ChainIDHex: hex.EncodeToString(cid2[:]), ChainKeyHex: hex.EncodeToString(ck2[:])},
				},
				Attempt:       NegMetaKeyEntry{Version: 2, KeyHex: hex.EncodeToString(mk2Conflict[:]), ChainIDHex: hex.EncodeToString(cid3[:]), ChainKeyHex: hex.EncodeToString(ck3[:])},
				ExpectedError: "meta_key_conflict",
			},
		},
		DRTamperedAADCases: []NegDRTamperedAADCase{
			{
				Name:                "dr_tampered_message_id",
				SharedSecretHex:     hex.EncodeToString(drSecret[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(drBobSPKSeed),
				CipherSuite:         CipherSuitePQXDHDR,
				SenderIdentityID:    "alice-neg",
				RecipientIdentityID: "bob-neg",
				ConversationID:      "conv-dr-neg",
				MessageID:           "msg-dr-tampered",
				HeaderHex:           hex.EncodeToString(drPayload.Header),
				NonceHex:            hex.EncodeToString(drPayload.Nonce),
				CipherHex:           hex.EncodeToString(drPayload.Ciphertext),
				ExpectedError:       "decrypt_failed",
			},
			{
				Name:                "dr_tampered_conversation_id",
				SharedSecretHex:     hex.EncodeToString(drSecret[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(drBobSPKSeed),
				CipherSuite:         CipherSuitePQXDHDR,
				SenderIdentityID:    "alice-neg",
				RecipientIdentityID: "bob-neg",
				ConversationID:      "conv-dr-tampered",
				MessageID:           "msg-dr-orig",
				HeaderHex:           hex.EncodeToString(drPayload.Header),
				NonceHex:            hex.EncodeToString(drPayload.Nonce),
				CipherHex:           hex.EncodeToString(drPayload.Ciphertext),
				ExpectedError:       "decrypt_failed",
			},
		},
		SKTamperedAADCases: []NegSKTamperedAADCase{
			{
				Name:                "sk_tampered_message_id_sig",
				ChainIDHex:          hex.EncodeToString(skChainID[:]),
				ChainKeyHex:         hex.EncodeToString(skChainKey[:]),
				Iteration:           0,
				SenderEd25519PubHex: hex.EncodeToString(aliceID.Ed25519Pub),
				SenderIdentityID:    "alice-neg",
				GroupID:             "grp-sk-neg",
				MessageID:           "msg-sk-tampered",
				HeaderHex:           hex.EncodeToString(skPayload.Header),
				NonceHex:            hex.EncodeToString(skPayload.Nonce),
				CipherHex:           hex.EncodeToString(skPayload.Ciphertext),
				ExpectedError:       "invalid_signature",
			},
			{
				Name:                "sk_tampered_group_id_aead",
				ChainIDHex:          hex.EncodeToString(skChainID[:]),
				ChainKeyHex:         hex.EncodeToString(skChainKey[:]),
				Iteration:           0,
				SenderEd25519PubHex: hex.EncodeToString(aliceID.Ed25519Pub),
				SenderIdentityID:    "alice-neg",
				GroupID:             "grp-sk-tampered",
				MessageID:           "msg-sk-orig",
				HeaderHex:           hex.EncodeToString(resignedHeader),
				NonceHex:            hex.EncodeToString(skPayload.Nonce),
				CipherHex:           hex.EncodeToString(skPayload.Ciphertext),
				ExpectedError:       "decrypt_failed",
			},
		},
		PQXDHInvalidModeCases: []NegPQXDHInvalidModeCase{
			{
				Name:                "pqxdh_init_opk_id_zero_with_opk_bytes",
				Op:                  "initiate",
				SuiteID:             SuiteIDMLDSA65Ed25519V1,
				AliceSigningKeyID:   aliceServer.keyID,
				BobSigningKeyID:     bobNegServer.keyID,
				AliceServerPubHex:   hex.EncodeToString(aliceServer.pubBytes),
				BobServerPubHex:     hex.EncodeToString(bobNegServer.pubBytes),
				AliceBindingSigHex:  hex.EncodeToString(aliceNegBindSig),
				BobBindingSigHex:    hex.EncodeToString(bobNegBindSig),
				AliceMasterKeyHex:   hex.EncodeToString(aliceMK[:]),
				BobMasterKeyHex:     hex.EncodeToString(bobNegMK[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(bobNegSPKXSeed),
				BobSPKMLKEMSeedHex:  hex.EncodeToString(bobNegSPKKEMSeed),
				BobSPKSigHex:        hex.EncodeToString(bobNegSPKSig),
				OneTimePreKeyID:     0,
				BobOPKX25519SeedHex: hex.EncodeToString(bobNegOPKXSeed),
				BobOPKMLKEMSeedHex:  hex.EncodeToString(bobNegOPKKEMSeed),
				BobOPKSigHex:        hex.EncodeToString(bobNegOPKSig),
				ExpectedError:       "invalid_state",
			},
			{
				Name:                "pqxdh_respond_opk_id_zero_with_opk_material",
				Op:                  "respond",
				SuiteID:             SuiteIDMLDSA65Ed25519V1,
				AliceSigningKeyID:   aliceServer.keyID,
				BobSigningKeyID:     bobNegServer.keyID,
				AliceServerPubHex:   hex.EncodeToString(aliceServer.pubBytes),
				BobServerPubHex:     hex.EncodeToString(bobNegServer.pubBytes),
				AliceBindingSigHex:  hex.EncodeToString(aliceNegBindSig),
				BobBindingSigHex:    hex.EncodeToString(bobNegBindSig),
				AliceMasterKeyHex:   hex.EncodeToString(aliceMK[:]),
				BobMasterKeyHex:     hex.EncodeToString(bobNegMK[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(bobNegSPKXSeed),
				BobSPKMLKEMSeedHex:  hex.EncodeToString(bobNegSPKKEMSeed),
				BobSPKSigHex:        hex.EncodeToString(bobNegSPKSig),
				OneTimePreKeyID:     0,
				BobOPKX25519SeedHex: hex.EncodeToString(bobNegOPKXSeed),
				BobOPKMLKEMSeedHex:  hex.EncodeToString(bobNegOPKKEMSeed),
				BobOPKSigHex:        hex.EncodeToString(bobNegOPKSig),
				EphemeralX25519Hex:  hex.EncodeToString(negInitRes.EphemeralX25519Pub),
				KEMCiphertextHex:    hex.EncodeToString(negInitRes.KEMCiphertext),
				ExpectedError:       "invalid_state",
			},
		},
		ResponderInitInvalidCases: []NegResponderInitInvalidCase{
			{
				Name:                "responder_init_empty_ek_ct_with_nonzero_opk_id",
				SharedSecretHex:     hex.EncodeToString(drSecret[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(drBobSPKSeed),
				AcceptedOPKID:       7,
				ExpectedError:       "invalid_state",
			},
			{
				Name:                "responder_init_half_populated_ek_only",
				SharedSecretHex:     hex.EncodeToString(drSecret[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(drBobSPKSeed),
				AcceptedEkAPubHex:   hex.EncodeToString(aliceEKPriv.PublicKey().Bytes()),
				AcceptedOPKID:       0,
				ExpectedError:       "invalid_state",
			},
			{
				Name:                "responder_init_half_populated_ct_only",
				SharedSecretHex:     hex.EncodeToString(drSecret[:]),
				BobSPKX25519SeedHex: hex.EncodeToString(drBobSPKSeed),
				AcceptedKemCTHex:    hex.EncodeToString(kemCT),
				AcceptedOPKID:       0,
				ExpectedError:       "invalid_state",
			},
		},
	}, nil
}

// VerifyNegativeVectorSuite executes every crafted negative vector and asserts the exact sentinel error.
func VerifyNegativeVectorSuite(suite *NegativeVectorSuite) error {
	if suite == nil || suite.Version != 1 {
		return errors.New("e2ee: unsupported negative vector suite version")
	}
	if c := suite.ForgedFreshInitiator; c != nil {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		var ss, aliceMK [32]byte
		if decErr := decodeHexInto(c.SharedSecretHex, ss[:]); decErr != nil {
			return decErr
		}
		if decErr := decodeHexInto(c.AliceMasterKeyHex, aliceMK[:]); decErr != nil {
			return decErr
		}
		aliceID, err := DeriveOwnerIdentity(aliceMK)
		if err != nil {
			return err
		}
		bobSPKPub, err := hex.DecodeString(c.BobSPKX25519PubHex)
		if err != nil {
			return err
		}
		initDHSeed, err := hex.DecodeString(c.AliceInitialDHSeedHex)
		if err != nil {
			return err
		}
		ephemPub, err := hex.DecodeString(c.EphemeralX25519PubHex)
		if err != nil {
			return err
		}
		kemCT, err := hex.DecodeString(c.KEMCiphertextHex)
		if err != nil {
			return err
		}
		bindProto, err := hex.DecodeString(c.OwnerE2EEBindingProtoHex)
		if err != nil {
			return err
		}
		sess, err := NewInitiatorSessionWithDH(ss, bobSPKPub, initDHSeed, &InitExt{
			OneTimePreKeyID:       c.OneTimePreKeyID,
			EphemeralX25519Pub:    ephemPub,
			KEMCiphertext:         kemCT,
			IdentityPub:           aliceID.Public(),
			OwnerE2EEBindingProto: bindProto,
		})
		if err != nil {
			return err
		}
		hdr, err := hex.DecodeString(c.HeaderHex)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		ct, err := hex.DecodeString(c.CipherHex)
		if err != nil {
			return err
		}
		_, decErr := sess.Decrypt(c.SenderIdentityID, c.RecipientIdentityID, c.ConversationID, c.MessageID, EncryptedPayload{
			CipherSuite: c.CipherSuite, Header: hdr, Nonce: nonce, Ciphertext: ct,
		})
		if !errors.Is(decErr, wantErr) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, decErr, wantErr.Error())
		}
	}

	for _, c := range suite.RecoveryKitCases {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		if _, decErr := DecodeRecoveryKit(c.Input); !errors.Is(decErr, wantErr) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, decErr, wantErr.Error())
		}
	}

	for _, c := range suite.GroupMetaKeyCases {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		store := NewGroupMetaKeyStore()
		for _, initKey := range c.InitialKeys {
			var mk GroupMetadataKey
			mk.Version = initKey.Version
			if decErr := decodeHexInto(initKey.KeyHex, mk.Key[:]); decErr != nil {
				return decErr
			}
			if instErr := store.Install(mk); instErr != nil {
				return fmt.Errorf("negative %s initial install v%d: %w", c.Name, initKey.Version, instErr)
			}
		}
		var attempt GroupMetadataKey
		attempt.Version = c.Attempt.Version
		if decErr := decodeHexInto(c.Attempt.KeyHex, attempt.Key[:]); decErr != nil {
			return decErr
		}
		if instErr := store.Install(attempt); !errors.Is(instErr, wantErr) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, instErr, wantErr.Error())
		}
	}

	for _, c := range suite.DRTamperedAADCases {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		var ss [32]byte
		if decErr := decodeHexInto(c.SharedSecretHex, ss[:]); decErr != nil {
			return decErr
		}
		spkSeed, err := hex.DecodeString(c.BobSPKX25519SeedHex)
		if err != nil {
			return err
		}
		spkPriv, err := x25519PrivFromBytes(spkSeed)
		if err != nil {
			return err
		}
		bobSess, err := NewResponderSession(ss, spkPriv)
		if err != nil {
			return err
		}
		hdr, err := hex.DecodeString(c.HeaderHex)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		ct, err := hex.DecodeString(c.CipherHex)
		if err != nil {
			return err
		}
		_, decErr := bobSess.Decrypt(c.SenderIdentityID, c.RecipientIdentityID, c.ConversationID, c.MessageID, EncryptedPayload{
			CipherSuite: c.CipherSuite, Header: hdr, Nonce: nonce, Ciphertext: ct,
		})
		if !errors.Is(decErr, wantErr) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, decErr, wantErr.Error())
		}
	}

	for _, c := range suite.SKTamperedAADCases {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		var dist SKDistMessage
		if decErr := decodeHexInto(c.ChainIDHex, dist.ChainID[:]); decErr != nil {
			return decErr
		}
		if decErr := decodeHexInto(c.ChainKeyHex, dist.ChainKey[:]); decErr != nil {
			return decErr
		}
		dist.Iteration = c.Iteration
		rs := NewSenderKeyFromDist(dist, 0)
		edPub, err := hex.DecodeString(c.SenderEd25519PubHex)
		if err != nil {
			return err
		}
		hdr, err := hex.DecodeString(c.HeaderHex)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		ct, err := hex.DecodeString(c.CipherHex)
		if err != nil {
			return err
		}
		_, decErr := rs.Decrypt(c.SenderIdentityID, c.GroupID, c.MessageID, edPub, EncryptedPayload{
			CipherSuite: CipherSuiteSenderKey, Header: hdr, Nonce: nonce, Ciphertext: ct,
		})
		if !errors.Is(decErr, wantErr) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, decErr, wantErr.Error())
		}
	}

	for _, c := range suite.PQXDHInvalidModeCases {
		wantErr, err := expectedDiffError(c.ExpectedError)
		if err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		var aliceMK, bobMK [32]byte
		if decErr := decodeHexInto(c.AliceMasterKeyHex, aliceMK[:]); decErr != nil {
			return decErr
		}
		if decErr := decodeHexInto(c.BobMasterKeyHex, bobMK[:]); decErr != nil {
			return decErr
		}
		aliceID, err := DeriveOwnerIdentity(aliceMK)
		if err != nil {
			return err
		}
		bobID, err := DeriveOwnerIdentity(bobMK)
		if err != nil {
			return err
		}
		aliceServerPub, err := hex.DecodeString(c.AliceServerPubHex)
		if err != nil {
			return err
		}
		bobServerPub, err := hex.DecodeString(c.BobServerPubHex)
		if err != nil {
			return err
		}
		aliceBindSig, err := hex.DecodeString(c.AliceBindingSigHex)
		if err != nil {
			return err
		}
		bobBindSig, err := hex.DecodeString(c.BobBindingSigHex)
		if err != nil {
			return err
		}
		bobSPKXSeed, err := hex.DecodeString(c.BobSPKX25519SeedHex)
		if err != nil {
			return err
		}
		bobSPKXPriv, err := x25519PrivFromBytes(bobSPKXSeed)
		if err != nil {
			return err
		}
		bobSPKKEMSeed, err := hex.DecodeString(c.BobSPKMLKEMSeedHex)
		if err != nil {
			return err
		}
		bobSPKKEMDK, err := mlkem.NewDecapsulationKey768(bobSPKKEMSeed)
		if err != nil {
			return err
		}
		bobSPKSig, err := hex.DecodeString(c.BobSPKSigHex)
		if err != nil {
			return err
		}
		bobOPKXSeed, err := hex.DecodeString(c.BobOPKX25519SeedHex)
		if err != nil {
			return err
		}
		bobOPKXPriv, err := x25519PrivFromBytes(bobOPKXSeed)
		if err != nil {
			return err
		}
		bobOPKKEMSeed, err := hex.DecodeString(c.BobOPKMLKEMSeedHex)
		if err != nil {
			return err
		}
		bobOPKKEMDK, err := mlkem.NewDecapsulationKey768(bobOPKKEMSeed)
		if err != nil {
			return err
		}
		bobOPKSig, err := hex.DecodeString(c.BobOPKSigHex)
		if err != nil {
			return err
		}

		// Go's explicit Mode type makes opk_id=0 with OPK bytes unrepresentable
		// in SignedPreKeyOnly; verify both nil Mode and ID=0 WithOneTimePreKey fail.
		switch c.Op {
		case "initiate":
			baseInit := PQXDHInitParams{
				SuiteID:              c.SuiteID,
				AliceSigningKeyID:    c.AliceSigningKeyID,
				BobSigningKeyID:      c.BobSigningKeyID,
				BobServerPubKey:      bobServerPub,
				BobBindingSigningKey: c.BobSigningKeyID,
				BobBindingSignature:  bobBindSig,
				AliceIdentity:        aliceID,
				BobIdentityPub:       bobID.Public(),
				BobSPKX25519Pub:      bobSPKXPriv.PublicKey().Bytes(),
				BobSPKMLKEM768Pub:    bobSPKKEMDK.EncapsulationKey().Bytes(),
				BobSPKSig:            bobSPKSig,
			}
			if _, initErr := PQXDHInitiate(baseInit); !errors.Is(initErr, wantErr) {
				return fmt.Errorf("negative %s (nil mode): got %w, want %s", c.Name, initErr, wantErr.Error())
			}
			baseInit.Mode = &PQXDHInitWithOneTimePreKey{
				ID:          c.OneTimePreKeyID,
				X25519Pub:   bobOPKXPriv.PublicKey().Bytes(),
				MLKEM768Pub: bobOPKKEMDK.EncapsulationKey().Bytes(),
				Sig:         bobOPKSig,
			}
			if _, initErr := PQXDHInitiate(baseInit); !errors.Is(initErr, wantErr) {
				return fmt.Errorf("negative %s (zero id): got %w, want %s", c.Name, initErr, wantErr.Error())
			}
		case "respond":
			ekPub, decErr := hex.DecodeString(c.EphemeralX25519Hex)
			if decErr != nil {
				return decErr
			}
			kemCT, decErr := hex.DecodeString(c.KEMCiphertextHex)
			if decErr != nil {
				return decErr
			}
			baseResp := PQXDHRespondParams{
				SuiteID:                c.SuiteID,
				AliceSigningKeyID:      c.AliceSigningKeyID,
				BobSigningKeyID:        c.BobSigningKeyID,
				AliceServerPubKey:      aliceServerPub,
				AliceBindingSigningKey: c.AliceSigningKeyID,
				AliceBindingSignature:  aliceBindSig,
				AliceIdentityPub:       aliceID.Public(),
				BobIdentity:            bobID,
				BobSPKX25519Priv:       bobSPKXPriv,
				BobSPKMLKEM768DK:       bobSPKKEMDK,
				EphemeralX25519Pub:     ekPub,
				KEMCiphertext:          kemCT,
			}
			if _, respErr := PQXDHRespond(baseResp); !errors.Is(respErr, wantErr) {
				return fmt.Errorf("negative %s (nil mode): got %w, want %s", c.Name, respErr, wantErr.Error())
			}
			baseResp.Mode = &PQXDHRespondWithOneTimePreKey{
				ID:         c.OneTimePreKeyID,
				X25519Priv: bobOPKXPriv,
				MLKEM768DK: bobOPKKEMDK,
			}
			if _, respErr := PQXDHRespond(baseResp); !errors.Is(respErr, wantErr) {
				return fmt.Errorf("negative %s (zero id): got %w, want %s", c.Name, respErr, wantErr.Error())
			}
		default:
			return fmt.Errorf("negative %s: unknown op %q", c.Name, c.Op)
		}
	}

	for _, c := range suite.ResponderInitInvalidCases {
		if _, err := expectedDiffError(c.ExpectedError); err != nil {
			return fmt.Errorf("negative %s: %w", c.Name, err)
		}
		var ss [32]byte
		if decErr := decodeHexInto(c.SharedSecretHex, ss[:]); decErr != nil {
			return decErr
		}
		spkSeed, err := hex.DecodeString(c.BobSPKX25519SeedHex)
		if err != nil {
			return err
		}
		spkPriv, err := x25519PrivFromBytes(spkSeed)
		if err != nil {
			return err
		}
		ekPub, err := hex.DecodeString(c.AcceptedEkAPubHex)
		if err != nil {
			return err
		}
		kemCT, err := hex.DecodeString(c.AcceptedKemCTHex)
		if err != nil {
			return err
		}
		// Go validates non-nil *InitExt through acceptedInitFingerprint (returning
		// ErrInvalidHeader), whereas Rust/WASM validates raw (ek, ct, opk_id) wire
		// tuples in new_responder (returning ProtoError::InvalidState).
		if _, respErr := NewResponderSessionWithAcceptedInit(ss, spkPriv, &InitExt{
			OneTimePreKeyID:    c.AcceptedOPKID,
			EphemeralX25519Pub: ekPub,
			KEMCiphertext:      kemCT,
		}); !errors.Is(respErr, ErrInvalidHeader) {
			return fmt.Errorf("negative %s: got %w, want %s", c.Name, respErr, ErrInvalidHeader.Error())
		}
	}

	return nil
}

// VerifyDifferentialTranscript executes every step in tx and fails on any mismatch.
func VerifyDifferentialTranscript(tx *DifferentialTranscript) error {
	if tx == nil || tx.Version != 2 {
		return errors.New("e2ee: unsupported differential transcript version")
	}
	var aliceMK, bobMK [32]byte
	if err := decodeHexInto(tx.AliceMasterKey, aliceMK[:]); err != nil {
		return err
	}
	if err := decodeHexInto(tx.BobMasterKey, bobMK[:]); err != nil {
		return err
	}
	aliceID, err := DeriveOwnerIdentity(aliceMK)
	if err != nil {
		return err
	}
	bobID, err := DeriveOwnerIdentity(bobMK)
	if err != nil {
		return err
	}
	bobSPKXSeed, err := hex.DecodeString(tx.BobSPKX25519Seed)
	if err != nil {
		return err
	}
	bobSPKXPriv, err := x25519PrivFromBytes(bobSPKXSeed)
	if err != nil {
		return err
	}
	bobSPKKEMSeed, err := hex.DecodeString(tx.BobSPKMLKEM768Seed)
	if err != nil {
		return err
	}
	bobSPKKEMDK, err := mlkem.NewDecapsulationKey768(bobSPKKEMSeed)
	if err != nil {
		return err
	}
	if tx.AliceOwnerIdentityID != "" && aliceID.ID != tx.AliceOwnerIdentityID {
		return fmt.Errorf("e2ee: alice owner_identity_id mismatch: got %q want %q", aliceID.ID, tx.AliceOwnerIdentityID)
	}
	if tx.BobOwnerIdentityID != "" && bobID.ID != tx.BobOwnerIdentityID {
		return fmt.Errorf("e2ee: bob owner_identity_id mismatch: got %q want %q", bobID.ID, tx.BobOwnerIdentityID)
	}
	if tx.BobSPKSigHex != "" {
		spkSig, decErr := hex.DecodeString(tx.BobSPKSigHex)
		if decErr != nil {
			return decErr
		}
		if sigErr := VerifyPreKeyTranscript(bobID.Ed25519Pub, bobSPKXPriv.PublicKey().Bytes(), bobSPKKEMDK.EncapsulationKey().Bytes(), spkSig); sigErr != nil {
			return fmt.Errorf("e2ee: bob_spk_sig_hex verification failed: %w", sigErr)
		}
		reSigned, signErr := SignPreKeyTranscript(bobID.Ed25519Priv, bobSPKXPriv.PublicKey().Bytes(), bobSPKKEMDK.EncapsulationKey().Bytes())
		if signErr != nil {
			return signErr
		}
		if !bytes.Equal(reSigned, spkSig) {
			return errors.New("e2ee: bob_spk_sig_hex byte mismatch")
		}
	}
	if tx.OneTimePreKeyID != 0 {
		opkXSeed, decErr := hex.DecodeString(tx.BobOPKX25519Seed)
		if decErr != nil {
			return decErr
		}
		opkXPriv, xErr := x25519PrivFromBytes(opkXSeed)
		if xErr != nil {
			return xErr
		}
		opkKEMSeed, decErr := hex.DecodeString(tx.BobOPKMLKEM768Seed)
		if decErr != nil {
			return decErr
		}
		opkKEMDK, kErr := mlkem.NewDecapsulationKey768(opkKEMSeed)
		if kErr != nil {
			return kErr
		}
		opkSig, decErr := hex.DecodeString(tx.BobOPKSigHex)
		if decErr != nil {
			return decErr
		}
		if vErr := VerifyOneTimePreKey(bobID.Ed25519Pub, tx.OneTimePreKeyID, opkXPriv.PublicKey().Bytes(), opkKEMDK.EncapsulationKey().Bytes(), opkSig); vErr != nil {
			return fmt.Errorf("e2ee: bob_opk_sig_hex verification failed: %w", vErr)
		}
	}
	if err := verifyDMSteps(tx, aliceID, bobID, bobSPKXPriv, bobSPKKEMDK); err != nil {
		return err
	}
	if err := verifyGroupSteps(tx, aliceID, bobID); err != nil {
		return err
	}
	if tx.SimultaneousInit != nil {
		if err := verifySimultaneousInit(tx, aliceID, bobID, bobSPKXPriv, bobSPKKEMDK); err != nil {
			return err
		}
	}
	return verifyLocalChecks(tx)
}

func verifySimultaneousInit(tx *DifferentialTranscript, aliceID, bobID *OwnerIdentity, bobSPKXPriv *ecdh.PrivateKey, bobSPKKEMDK *mlkem.DecapsulationKey768) error {
	sim := tx.SimultaneousInit
	aliceSPKXSeed, err := hex.DecodeString(sim.AliceSPKX25519Seed)
	if err != nil {
		return err
	}
	aliceSPKXPriv, err := x25519PrivFromBytes(aliceSPKXSeed)
	if err != nil {
		return err
	}
	aliceSPKKEMSeed, err := hex.DecodeString(sim.AliceSPKMLKEM768Seed)
	if err != nil {
		return err
	}
	aliceSPKKEMDK, err := mlkem.NewDecapsulationKey768(aliceSPKKEMSeed)
	if err != nil {
		return err
	}
	aliceSPKSig, err := hex.DecodeString(sim.AliceSPKSigHex)
	if err != nil {
		return err
	}
	if sigErr := VerifyPreKeyTranscript(aliceID.Ed25519Pub, aliceSPKXPriv.PublicKey().Bytes(), aliceSPKKEMDK.EncapsulationKey().Bytes(), aliceSPKSig); sigErr != nil {
		return fmt.Errorf("sim alice_spk_sig_hex: %w", sigErr)
	}

	aliceServerPub, err := hex.DecodeString(tx.AliceServerPubKeyHex)
	if err != nil {
		return err
	}
	bobServerPub, err := hex.DecodeString(tx.BobServerPubKeyHex)
	if err != nil {
		return err
	}
	aliceBindSig, err := hex.DecodeString(tx.AliceBindingSigHex)
	if err != nil {
		return err
	}
	bobBindSig, err := hex.DecodeString(tx.BobBindingSigHex)
	if err != nil {
		return err
	}

	// Verify both initial messages carry INIT headers and derive both shared secrets.
	aHdrBytes, err := hex.DecodeString(sim.AliceInitMsg.HeaderHex)
	if err != nil {
		return err
	}
	aHdr, err := UnmarshalHeader(aHdrBytes)
	if err != nil {
		return err
	}
	if aHdr.Flags != drHeaderFlagInit || aHdr.InitExt == nil {
		return errors.New("sim: alice_init_msg missing INIT header")
	}
	bHdrBytes, err := hex.DecodeString(sim.BobInitMsg.HeaderHex)
	if err != nil {
		return err
	}
	bHdr, err := UnmarshalHeader(bHdrBytes)
	if err != nil {
		return err
	}
	if bHdr.Flags != drHeaderFlagInit || bHdr.InitExt == nil {
		return errors.New("sim: bob_init_msg missing INIT header")
	}

	aliceInitSK, err := PQXDHRespond(PQXDHRespondParams{
		SuiteID:                tx.SuiteID,
		AliceSigningKeyID:      tx.AliceSigningKeyID,
		BobSigningKeyID:        tx.BobSigningKeyID,
		AliceServerPubKey:      aliceServerPub,
		AliceBindingSigningKey: tx.AliceSigningKeyID,
		AliceBindingSignature:  aliceBindSig,
		AliceIdentityPub:       aliceID.Public(),
		BobIdentity:            bobID,
		BobSPKX25519Priv:       bobSPKXPriv,
		BobSPKMLKEM768DK:       bobSPKKEMDK,
		Mode:                   &PQXDHRespondSignedPreKeyOnly{},
		EphemeralX25519Pub:     aHdr.InitExt.EphemeralX25519Pub,
		KEMCiphertext:          aHdr.InitExt.KEMCiphertext,
	})
	if err != nil {
		return fmt.Errorf("sim alice init PQXDHRespond: %w", err)
	}
	var wantAliceSK [32]byte
	if decErr := decodeHexInto(sim.ExpectedAliceInitSecret, wantAliceSK[:]); decErr != nil {
		return decErr
	}
	if aliceInitSK != wantAliceSK {
		return errors.New("sim: expected_alice_init_secret mismatch")
	}

	bobInitSK, err := PQXDHRespond(PQXDHRespondParams{
		SuiteID:                tx.SuiteID,
		AliceSigningKeyID:      tx.BobSigningKeyID,
		BobSigningKeyID:        tx.AliceSigningKeyID,
		AliceServerPubKey:      bobServerPub,
		AliceBindingSigningKey: tx.BobSigningKeyID,
		AliceBindingSignature:  bobBindSig,
		AliceIdentityPub:       bobID.Public(),
		BobIdentity:            aliceID,
		BobSPKX25519Priv:       aliceSPKXPriv,
		BobSPKMLKEM768DK:       aliceSPKKEMDK,
		Mode:                   &PQXDHRespondSignedPreKeyOnly{},
		EphemeralX25519Pub:     bHdr.InitExt.EphemeralX25519Pub,
		KEMCiphertext:          bHdr.InitExt.KEMCiphertext,
	})
	if err != nil {
		return fmt.Errorf("sim bob init PQXDHRespond: %w", err)
	}
	var wantBobSK [32]byte
	if decErr := decodeHexInto(sim.ExpectedBobInitSecret, wantBobSK[:]); decErr != nil {
		return decErr
	}
	if bobInitSK != wantBobSK {
		return errors.New("sim: expected_bob_init_secret mismatch")
	}

	aliceWins := ShouldKeepInitiatorSession(tx.AliceSigningKeyID, tx.BobSigningKeyID)
	wantWinner := "bob"
	if aliceWins {
		wantWinner = "alice"
	}
	if sim.Winner != wantWinner {
		return fmt.Errorf("sim: winner mismatch: got %q want %q", sim.Winner, wantWinner)
	}

	aliceInitDHSeed, err := hex.DecodeString(sim.AliceInitialDHSeed)
	if err != nil {
		return err
	}
	bobInitDHSeed, err := hex.DecodeString(sim.BobInitialDHSeed)
	if err != nil {
		return err
	}
	loserReplyDHSeed, err := hex.DecodeString(sim.LoserReplyDHSeed)
	if err != nil {
		return err
	}
	winnerFollowupDHSeed, err := hex.DecodeString(sim.WinnerFollowupDHSeed)
	if err != nil {
		return err
	}

	verifyStepEncrypt := func(sess *DoubleRatchetSession, sender, recip string, st DifferentialDMStep) (EncryptedPayload, error) {
		body, decErr := base64.StdEncoding.DecodeString(st.BodyB64)
		if decErr != nil {
			return EncryptedPayload{}, decErr
		}
		nonce, decErr := hex.DecodeString(st.NonceHex)
		if decErr != nil {
			return EncryptedPayload{}, decErr
		}
		got, encErr := sess.encryptWithNonce(st.CipherSuite, sender, recip, sim.ConversationID, st.MessageID, InnerPlaintext{ContentType: st.ContentType, Body: body}, nonce)
		if encErr != nil {
			return EncryptedPayload{}, encErr
		}
		if hex.EncodeToString(got.Header) != st.HeaderHex {
			return EncryptedPayload{}, fmt.Errorf("sim encrypt %s header mismatch", st.ID)
		}
		if hex.EncodeToString(got.Ciphertext) != st.CipherHex {
			return EncryptedPayload{}, fmt.Errorf("sim encrypt %s ciphertext mismatch", st.ID)
		}
		return got, nil
	}

	var winnerSess, loserSess *DoubleRatchetSession
	var winnerID, loserID string
	var winnerInitMsg DifferentialDMStep
	if aliceWins {
		winnerID, loserID = tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID
		winnerInitMsg = sim.AliceInitMsg
		winnerSess, err = NewInitiatorSessionWithDH(aliceInitSK, bobSPKXPriv.PublicKey().Bytes(), aliceInitDHSeed, aHdr.InitExt)
		if err != nil {
			return err
		}
		loserSess, err = NewResponderSession(aliceInitSK, bobSPKXPriv)
		if err != nil {
			return err
		}
	} else {
		winnerID, loserID = tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID
		winnerInitMsg = sim.BobInitMsg
		winnerSess, err = NewInitiatorSessionWithDH(bobInitSK, aliceSPKXPriv.PublicKey().Bytes(), bobInitDHSeed, bHdr.InitExt)
		if err != nil {
			return err
		}
		loserSess, err = NewResponderSession(bobInitSK, aliceSPKXPriv)
		if err != nil {
			return err
		}
	}

	winInitPayload, err := verifyStepEncrypt(winnerSess, winnerID, loserID, winnerInitMsg)
	if err != nil {
		return err
	}
	ptInit, err := loserSess.DecryptWithDH(winnerID, loserID, sim.ConversationID, winnerInitMsg.MessageID, winInitPayload, loserReplyDHSeed)
	if err != nil {
		return fmt.Errorf("sim loser decrypt winner init: %w", err)
	}
	wantInitBody, err := base64.StdEncoding.DecodeString(winnerInitMsg.BodyB64)
	if err != nil {
		return err
	}
	if !bytes.Equal(ptInit.Body, wantInitBody) {
		return errors.New("sim: winner init plaintext mismatch")
	}

	replyPayload, err := verifyStepEncrypt(loserSess, loserID, winnerID, sim.LoserReplyMsg)
	if err != nil {
		return err
	}
	ptReply, err := winnerSess.DecryptWithDH(loserID, winnerID, sim.ConversationID, sim.LoserReplyMsg.MessageID, replyPayload, winnerFollowupDHSeed)
	if err != nil {
		return fmt.Errorf("sim winner decrypt loser reply: %w", err)
	}
	wantReplyBody, err := base64.StdEncoding.DecodeString(sim.LoserReplyMsg.BodyB64)
	if err != nil {
		return err
	}
	if !bytes.Equal(ptReply.Body, wantReplyBody) {
		return errors.New("sim: loser reply plaintext mismatch")
	}
	if winnerSess.HasPendingInit() {
		return errors.New("sim: winner PendingInit not cleared after loser reply")
	}

	followPayload, err := verifyStepEncrypt(winnerSess, winnerID, loserID, sim.WinnerFollowupMsg)
	if err != nil {
		return err
	}
	if followPayload.Header[0] != drHeaderFlagSteady {
		return fmt.Errorf("sim: winner followup header flag = 0x%02x, want 0x00", followPayload.Header[0])
	}
	ptFollow, err := loserSess.Decrypt(winnerID, loserID, sim.ConversationID, sim.WinnerFollowupMsg.MessageID, followPayload)
	if err != nil {
		return fmt.Errorf("sim loser decrypt winner followup: %w", err)
	}
	wantFollowBody, err := base64.StdEncoding.DecodeString(sim.WinnerFollowupMsg.BodyB64)
	if err != nil {
		return err
	}
	if !bytes.Equal(ptFollow.Body, wantFollowBody) {
		return errors.New("sim: winner followup plaintext mismatch")
	}
	return nil
}

func verifyDMSteps(tx *DifferentialTranscript, aliceID, bobID *OwnerIdentity, bobSPKXPriv *ecdh.PrivateKey, bobSPKKEMDK *mlkem.DecapsulationKey768) error {
	if len(tx.DMSteps) == 0 {
		return nil
	}
	// Derive shared secret from the first alice_to_bob encrypt step's init_ext (works for both Go- and TS-generated transcripts).
	var firstInit *InitExt
	for _, st := range tx.DMSteps {
		if st.Op == "encrypt" && st.Direction == "alice_to_bob" {
			hdrBytes, err := hex.DecodeString(st.HeaderHex)
			if err != nil {
				return err
			}
			hdr, err := UnmarshalHeader(hdrBytes)
			if err != nil {
				return err
			}
			firstInit = hdr.InitExt
			break
		}
	}
	if firstInit == nil {
		return errors.New("e2ee: differential transcript missing initial init_ext")
	}

	aliceServerPub, err := hex.DecodeString(tx.AliceServerPubKeyHex)
	if err != nil {
		return err
	}
	aliceBindSig, err := hex.DecodeString(tx.AliceBindingSigHex)
	if err != nil {
		return err
	}
	respParams := PQXDHRespondParams{
		SuiteID:                tx.SuiteID,
		AliceSigningKeyID:      tx.AliceSigningKeyID,
		BobSigningKeyID:        tx.BobSigningKeyID,
		AliceServerPubKey:      aliceServerPub,
		AliceBindingSigningKey: tx.AliceSigningKeyID,
		AliceBindingSignature:  aliceBindSig,
		AliceIdentityPub:       aliceID.Public(),
		BobIdentity:            bobID,
		BobSPKX25519Priv:       bobSPKXPriv,
		BobSPKMLKEM768DK:       bobSPKKEMDK,
		Mode:                   &PQXDHRespondSignedPreKeyOnly{},
		EphemeralX25519Pub:     firstInit.EphemeralX25519Pub,
		KEMCiphertext:          firstInit.KEMCiphertext,
	}
	if tx.OneTimePreKeyID != 0 {
		opkXSeed, opkErr := hex.DecodeString(tx.BobOPKX25519Seed)
		if opkErr != nil {
			return opkErr
		}
		opkXPriv, opkErr := x25519PrivFromBytes(opkXSeed)
		if opkErr != nil {
			return opkErr
		}
		opkKEMSeed, opkErr := hex.DecodeString(tx.BobOPKMLKEM768Seed)
		if opkErr != nil {
			return opkErr
		}
		opkKEMDK, opkErr := mlkem.NewDecapsulationKey768(opkKEMSeed)
		if opkErr != nil {
			return opkErr
		}
		respParams.Mode = &PQXDHRespondWithOneTimePreKey{
			ID:         firstInit.OneTimePreKeyID,
			X25519Priv: opkXPriv,
			MLKEM768DK: opkKEMDK,
		}
	}

	sk, err := PQXDHRespond(respParams)
	if err != nil {
		return err
	}
	var wantSK [32]byte
	if decErr := decodeHexInto(tx.ExpectedPQXDHSharedSecret, wantSK[:]); decErr != nil {
		return decErr
	}
	if sk != wantSK {
		return fmt.Errorf("e2ee: pqxdh shared secret mismatch: got %x want %x", sk, wantSK)
	}

	aliceInitDHSeed, err := hex.DecodeString(tx.AliceInitialDHSeed)
	if err != nil {
		return err
	}
	aliceSession, err := NewInitiatorSessionWithDH(sk, bobSPKXPriv.PublicKey().Bytes(), aliceInitDHSeed, firstInit)
	if err != nil {
		return err
	}
	bobSession, err := NewResponderSession(sk, bobSPKXPriv)
	if err != nil {
		return err
	}

	// Queue per-direction DH ratchet seeds from encrypt steps that declare NextDHSeed.
	pendingDHSeeds := map[string][][]byte{}
	for _, st := range tx.DMSteps {
		if st.Op == "encrypt" && st.NextDHSeed != "" {
			seed, err := hex.DecodeString(st.NextDHSeed)
			if err != nil {
				return err
			}
			pendingDHSeeds[st.Direction] = append(pendingDHSeeds[st.Direction], seed)
		}
	}

	recorded := make(map[string]DifferentialDMStep, len(tx.DMSteps))
	for _, st := range tx.DMSteps {
		switch st.Op {
		case "encrypt":
			recorded[st.ID] = st
			sess := aliceSession
			sender, recip := tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID
			if st.Direction == "bob_to_alice" {
				sess = bobSession
				sender, recip = tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID
			}
			body, err := base64.StdEncoding.DecodeString(st.BodyB64)
			if err != nil {
				return err
			}
			nonce, err := hex.DecodeString(st.NonceHex)
			if err != nil {
				return err
			}
			got, err := sess.encryptWithNonce(st.CipherSuite, sender, recip, tx.ConversationID, st.MessageID, InnerPlaintext{ContentType: st.ContentType, Body: body}, nonce)
			if err != nil {
				return fmt.Errorf("dm encrypt %s: %w", st.ID, err)
			}
			if hex.EncodeToString(got.Header) != st.HeaderHex {
				return fmt.Errorf("dm encrypt %s header mismatch", st.ID)
			}
			if hex.EncodeToString(got.Ciphertext) != st.CipherHex {
				return fmt.Errorf("dm encrypt %s ciphertext mismatch", st.ID)
			}
		case "decrypt", "expect_fail":
			ref, ok := recorded[st.RefID]
			if !ok {
				return fmt.Errorf("dm %s references unknown id %q", st.ID, st.RefID)
			}
			sess := bobSession
			sender, recip := tx.AliceOwnerIdentityID, tx.BobOwnerIdentityID
			receiverDir := "bob_to_alice"
			if ref.Direction == "bob_to_alice" {
				sess = aliceSession
				sender, recip = tx.BobOwnerIdentityID, tx.AliceOwnerIdentityID
				receiverDir = "alice_to_bob"
			}
			hdrBytes, err := hex.DecodeString(ref.HeaderHex)
			if err != nil {
				return err
			}
			hdr, err := UnmarshalHeader(hdrBytes)
			if err != nil {
				return err
			}
			nonce, err := hex.DecodeString(ref.NonceHex)
			if err != nil {
				return err
			}
			ct, err := hex.DecodeString(ref.CipherHex)
			if err != nil {
				return err
			}
			var hdrDH [X25519KeySize]byte
			copy(hdrDH[:], hdr.DHPub)
			curDHr, hasDHr := sess.DHrPub()
			triggersDHRatchet := (!hasDHr || hdrDH != curDHr)
			var nextDHSeed []byte
			if st.Op == "decrypt" && triggersDHRatchet && len(pendingDHSeeds[receiverDir]) > 0 {
				nextDHSeed = pendingDHSeeds[receiverDir][0]
				pendingDHSeeds[receiverDir] = pendingDHSeeds[receiverDir][1:]
			}
			pt, err := sess.DecryptWithDH(sender, recip, tx.ConversationID, ref.MessageID, EncryptedPayload{
				CipherSuite: ref.CipherSuite, Header: hdrBytes, Nonce: nonce, Ciphertext: ct,
			}, nextDHSeed)
			if st.Op == "expect_fail" {
				wantErr, mapErr := expectedDiffError(st.ExpectedError)
				if mapErr != nil {
					return fmt.Errorf("dm %s: %w", st.ID, mapErr)
				}
				if !errors.Is(err, wantErr) {
					return fmt.Errorf("dm %s: got %w, want %s", st.ID, err, wantErr.Error())
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("dm decrypt %s: %w", st.ID, err)
			}
			wantBody, err := base64.StdEncoding.DecodeString(ref.BodyB64)
			if err != nil {
				return err
			}
			if pt.ContentType != ref.ContentType || !bytes.Equal(pt.Body, wantBody) {
				return fmt.Errorf("dm decrypt %s plaintext mismatch", st.ID)
			}
		default:
			return fmt.Errorf("e2ee: unknown dm op %q", st.Op)
		}
	}
	return nil
}

func verifyGroupSteps(tx *DifferentialTranscript, aliceID, bobID *OwnerIdentity) error {
	if len(tx.GroupSteps) == 0 {
		return nil
	}
	type memberKey struct {
		receiver string
		sender   string
	}
	senderStates := make(map[string]*SenderKeyState)
	recvStates := make(map[memberKey]*SenderKeyState)
	metaStores := make(map[string]*GroupMetaKeyStore)
	recorded := make(map[string]DifferentialGrpStep, len(tx.GroupSteps))

	identityIDFor := func(name string) string {
		if name == "alice" {
			return tx.AliceOwnerIdentityID
		}
		if name == "bob" {
			return tx.BobOwnerIdentityID
		}
		return name
	}
	edPrivFor := func(name string) ed25519.PrivateKey {
		if name == "alice" {
			return aliceID.Ed25519Priv
		}
		if name == "bob" {
			return bobID.Ed25519Priv
		}
		return nil
	}
	edPubFor := func(name string) []byte {
		if name == "alice" {
			return aliceID.Ed25519Pub
		}
		if name == "bob" {
			return bobID.Ed25519Pub
		}
		return nil
	}

	installMemberMeta := func(receiver string, version uint32, keyHex string) error {
		var mk GroupMetadataKey
		mk.Version = version
		if err := decodeHexInto(keyHex, mk.Key[:]); err != nil {
			return err
		}
		store := metaStores[receiver]
		if store == nil {
			store = NewGroupMetaKeyStore()
			metaStores[receiver] = store
		}
		return store.Install(mk)
	}

	for _, st := range tx.GroupSteps {
		switch st.Op {
		case "init_sender_key", "rotate":
			var dist SKDistMessage
			if err := decodeHexInto(st.ChainIDHex, dist.ChainID[:]); err != nil {
				return err
			}
			if err := decodeHexInto(st.ChainKeyHex, dist.ChainKey[:]); err != nil {
				return err
			}
			dist.Iteration = st.Iteration
			dist.MetaKeyVersion = st.MetaKeyVersion
			if st.MetaKeyHex != "" {
				if err := decodeHexInto(st.MetaKeyHex, dist.MetaKey[:]); err != nil {
					return err
				}
				if err := installMemberMeta(st.Receiver, st.MetaKeyVersion, st.MetaKeyHex); err != nil {
					return fmt.Errorf("group %s install meta key: %w", st.ID, err)
				}
			}
			recvStates[memberKey{receiver: st.Receiver, sender: st.Sender}] = NewSenderKeyFromDist(dist, 0)
			if existing, ok := senderStates[st.Sender]; !ok || existing.ChainID != dist.ChainID {
				senderStates[st.Sender] = NewSenderKeyFromDist(dist, 0)
			}
		case "expect_meta_key_fail":
			wantErr, mapErr := expectedDiffError(st.ExpectedError)
			if mapErr != nil {
				return fmt.Errorf("group %s: %w", st.ID, mapErr)
			}
			store, ok := metaStores[st.Receiver]
			if !ok {
				return fmt.Errorf("group %s: missing metadata key store for receiver %q", st.ID, st.Receiver)
			}
			var mk GroupMetadataKey
			mk.Version = st.MetaKeyVersion
			if err := decodeHexInto(st.MetaKeyHex, mk.Key[:]); err != nil {
				return err
			}
			if err := store.Install(mk); !errors.Is(err, wantErr) {
				return fmt.Errorf("group %s: got %w, want %s", st.ID, err, wantErr.Error())
			}
		case "encrypt":
			recorded[st.ID] = st
			ss, ok := senderStates[st.Sender]
			if !ok {
				return fmt.Errorf("group encrypt %s: missing sender state for %q", st.ID, st.Sender)
			}
			body, err := base64.StdEncoding.DecodeString(st.BodyB64)
			if err != nil {
				return err
			}
			nonce, err := hex.DecodeString(st.NonceHex)
			if err != nil {
				return err
			}
			got, err := ss.encryptWithNonce(identityIDFor(st.Sender), tx.GroupID, st.MessageID, edPrivFor(st.Sender), InnerPlaintext{ContentType: st.ContentType, Body: body}, nonce)
			if err != nil {
				return fmt.Errorf("group encrypt %s: %w", st.ID, err)
			}
			if hex.EncodeToString(got.Header) != st.HeaderHex {
				return fmt.Errorf("group encrypt %s header mismatch", st.ID)
			}
			if hex.EncodeToString(got.Ciphertext) != st.CipherHex {
				return fmt.Errorf("group encrypt %s ciphertext mismatch", st.ID)
			}
		case "decrypt", "expect_decrypt_fail":
			ref, ok := recorded[st.RefID]
			if !ok {
				return fmt.Errorf("group %s references unknown id %q", st.ID, st.RefID)
			}
			rs, ok := recvStates[memberKey{receiver: st.Receiver, sender: st.Sender}]
			if !ok {
				return fmt.Errorf("group %s: missing receiver state for receiver=%q sender=%q", st.ID, st.Receiver, st.Sender)
			}
			hdr, err := hex.DecodeString(ref.HeaderHex)
			if err != nil {
				return err
			}
			nonce, err := hex.DecodeString(ref.NonceHex)
			if err != nil {
				return err
			}
			ct, err := hex.DecodeString(ref.CipherHex)
			if err != nil {
				return err
			}
			pt, err := rs.Decrypt(identityIDFor(ref.Sender), tx.GroupID, ref.MessageID, edPubFor(ref.Sender), EncryptedPayload{
				CipherSuite: CipherSuiteSenderKey, Header: hdr, Nonce: nonce, Ciphertext: ct,
			})
			if st.Op == "expect_decrypt_fail" {
				wantErr, mapErr := expectedDiffError(st.ExpectedError)
				if mapErr != nil {
					return fmt.Errorf("group %s: %w", st.ID, mapErr)
				}
				if !errors.Is(err, wantErr) {
					return fmt.Errorf("group %s: got %w, want %s", st.ID, err, wantErr.Error())
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("group decrypt %s: %w", st.ID, err)
			}
			wantBody, err := base64.StdEncoding.DecodeString(ref.BodyB64)
			if err != nil {
				return err
			}
			if pt.ContentType != ref.ContentType || !bytes.Equal(pt.Body, wantBody) {
				return fmt.Errorf("group decrypt %s plaintext mismatch", st.ID)
			}
		case "rename_group":
			recorded[st.ID] = st
			var mk GroupMetadataKey
			mk.Version = st.MetaKeyVersion
			if err := decodeHexInto(st.MetaKeyHex, mk.Key[:]); err != nil {
				return err
			}
			nonce, err := hex.DecodeString(st.NonceHex)
			if err != nil {
				return err
			}
			got, err := encryptGroupNameWithNonce(mk, tx.GroupID, st.GroupName, nonce)
			if err != nil {
				return fmt.Errorf("group rename %s: %w", st.ID, err)
			}
			if hex.EncodeToString(got) != st.EncNameHex {
				return fmt.Errorf("group rename %s ciphertext mismatch", st.ID)
			}
		case "decrypt_group_name", "expect_group_name_fail":
			ref, ok := recorded[st.RefID]
			if !ok {
				return fmt.Errorf("group %s references unknown id %q", st.ID, st.RefID)
			}
			store, ok := metaStores[st.Receiver]
			if !ok {
				return fmt.Errorf("group %s: missing metadata key store for receiver %q", st.ID, st.Receiver)
			}
			blob, err := hex.DecodeString(ref.EncNameHex)
			if err != nil {
				return err
			}
			got, err := store.DecryptGroupName(tx.GroupID, blob)
			if st.Op == "expect_group_name_fail" {
				wantErr, mapErr := expectedDiffError(st.ExpectedError)
				if mapErr != nil {
					return fmt.Errorf("group %s: %w", st.ID, mapErr)
				}
				if !errors.Is(err, wantErr) {
					return fmt.Errorf("group %s: got %w, want %s", st.ID, err, wantErr.Error())
				}
				continue
			}
			if err != nil {
				return fmt.Errorf("group %s decrypt name: %w", st.ID, err)
			}
			if got != ref.GroupName {
				return fmt.Errorf("group %s name mismatch: got %q want %q", st.ID, got, ref.GroupName)
			}
		default:
			return fmt.Errorf("e2ee: unknown group op %q", st.Op)
		}
	}
	return nil
}

func verifyLocalChecks(tx *DifferentialTranscript) error {
	if c := tx.VaultCheck; c != nil {
		var mk [32]byte
		if err := decodeHexInto(c.MasterKeyHex, mk[:]); err != nil {
			return err
		}
		body, err := base64.StdEncoding.DecodeString(c.BodyB64)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		gotCT, err := encryptVaultMessageWithNonce(mk, c.ConversationID, c.MessageID, InnerPlaintext{ContentType: c.ContentType, Body: body}, nonce)
		if err != nil {
			return err
		}
		if hex.EncodeToString(gotCT) != c.CipherHex {
			return errors.New("e2ee: vault_check ciphertext mismatch")
		}
		pt, err := DecryptVaultMessage(mk, c.ConversationID, c.MessageID, nonce, gotCT)
		if err != nil || pt.ContentType != c.ContentType || !bytes.Equal(pt.Body, body) {
			return errors.New("e2ee: vault_check decrypt mismatch")
		}
	}
	if c := tx.RatchetStateCheck; c != nil {
		var mk [32]byte
		if err := decodeHexInto(c.MasterKeyHex, mk[:]); err != nil {
			return err
		}
		plain, err := base64.StdEncoding.DecodeString(c.PlainB64)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		gotCT, err := encryptRatchetStateWithNonce(mk, c.SessionID, c.Version, plain, nonce)
		if err != nil {
			return err
		}
		if hex.EncodeToString(gotCT) != c.CipherHex {
			return errors.New("e2ee: ratchet_state_check ciphertext mismatch")
		}
		got, err := DecryptRatchetState(mk, c.SessionID, c.Version, nonce, gotCT)
		if err != nil || !bytes.Equal(got, plain) {
			return errors.New("e2ee: ratchet_state_check decrypt mismatch")
		}
	}
	if c := tx.NicknameCheck; c != nil {
		var mk [32]byte
		if err := decodeHexInto(c.MasterKeyHex, mk[:]); err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		gotBlob, err := encryptContactNicknameWithNonce(mk, c.PeerPublicID, c.Nickname, nonce)
		if err != nil {
			return err
		}
		if hex.EncodeToString(gotBlob) != c.BlobHex {
			return errors.New("e2ee: nickname_check blob mismatch")
		}
		got, err := DecryptContactNickname(mk, c.PeerPublicID, gotBlob)
		if err != nil || got != c.Nickname {
			return errors.New("e2ee: nickname_check decrypt mismatch")
		}
	}
	if c := tx.PRFWrapCheck; c != nil {
		var mk [32]byte
		if err := decodeHexInto(c.MasterKeyHex, mk[:]); err != nil {
			return err
		}
		prfOut, err := hex.DecodeString(c.PRFOutHex)
		if err != nil {
			return err
		}
		prfSalt, err := hex.DecodeString(c.PRFSaltHex)
		if err != nil {
			return err
		}
		credID, err := hex.DecodeString(c.CredentialIDHex)
		if err != nil {
			return err
		}
		nonce, err := hex.DecodeString(c.NonceHex)
		if err != nil {
			return err
		}
		gotWrapped, err := wrapMasterKeyPRFWithNonce(prfOut, prfSalt, credID, nonce, mk)
		if err != nil {
			return err
		}
		if hex.EncodeToString(gotWrapped) != c.WrappedHex {
			return errors.New("e2ee: prf_wrap_check mismatch")
		}
		gotMK, err := UnwrapMasterKeyPRF(prfOut, prfSalt, credID, gotWrapped)
		if err != nil || gotMK != mk {
			return errors.New("e2ee: prf_wrap_check unwrap mismatch")
		}
	}
	if c := tx.RecoveryKitCheck; c != nil {
		var mk [32]byte
		if err := decodeHexInto(c.MasterKeyHex, mk[:]); err != nil {
			return err
		}
		if EncodeRecoveryKit(mk) != c.Text || EncodeRecoveryKitURI(mk) != c.URI {
			return errors.New("e2ee: recovery_kit_check encode mismatch")
		}
		gotMK, err := DecodeRecoveryKit(c.Text)
		if err != nil || gotMK != mk {
			return errors.New("e2ee: recovery_kit_check text decode mismatch")
		}
		gotMK2, err := DecodeRecoveryKit(c.URI)
		if err != nil || gotMK2 != mk {
			return errors.New("e2ee: recovery_kit_check uri decode mismatch")
		}
	}
	if c := tx.GroupMetaBodyCheck; c != nil {
		var mk GroupMetadataKey
		mk.Version = c.MetaKeyVersion
		if err := decodeHexInto(c.MetaKeyHex, mk.Key[:]); err != nil {
			return err
		}
		body, err := MarshalGroupMetaBody(mk)
		if err != nil {
			return err
		}
		if hex.EncodeToString(body) != c.BodyHex {
			return errors.New("e2ee: group_meta_body_check encode mismatch")
		}
		got, err := UnmarshalGroupMetaBody(body)
		if err != nil || got != mk {
			return errors.New("e2ee: group_meta_body_check decode mismatch")
		}
	}
	for i, c := range tx.PaddingChecks {
		body, err := base64.StdEncoding.DecodeString(c.BodyB64)
		if err != nil {
			return err
		}
		padded, err := MarshalAndPadInner(InnerPlaintext{ContentType: c.ContentType, Body: body})
		if err != nil {
			return fmt.Errorf("e2ee: padding_checks[%d]: %w", i, err)
		}
		if len(padded) != c.PaddedLen || hex.EncodeToString(padded) != c.PaddedHex {
			return fmt.Errorf("e2ee: padding_checks[%d] mismatch", i)
		}
		got, err := UnpadAndUnmarshalInner(padded)
		if err != nil || got.ContentType != c.ContentType || !bytes.Equal(got.Body, body) {
			return fmt.Errorf("e2ee: padding_checks[%d] unpad mismatch", i)
		}
	}
	for i, c := range tx.TieBreakChecks {
		if got := ShouldKeepInitiatorSession(c.LocalID, c.RemoteID); got != c.KeepInitiator {
			return fmt.Errorf("e2ee: tie_break_checks[%d] mismatch: got %v want %v", i, got, c.KeepInitiator)
		}
	}
	return nil
}
