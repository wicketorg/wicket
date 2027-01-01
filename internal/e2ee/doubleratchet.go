package e2ee

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
)

const maxAcceptedInitFingerprints = 16

// InitExt carries the initial PQXDH handshake parameters in EncryptedPayload.header when flags == 0x01.
type InitExt struct {
	OneTimePreKeyID       uint32
	EphemeralX25519Pub    []byte
	KEMCiphertext         []byte
	IdentityPub           OwnerIdentityPublic
	OwnerE2EEBindingProto []byte
}

// Header represents a serialized Double Ratchet header.
type Header struct {
	Flags   byte
	DHPub   []byte
	PN      uint32
	N       uint32
	InitExt *InitExt
}

// MarshalHeader encodes h according to the canonical Double Ratchet wire format.
func MarshalHeader(h Header) ([]byte, error) {
	if len(h.DHPub) != X25519KeySize {
		return nil, fmt.Errorf("%w: expected %d-byte dh_pub, got %d", ErrInvalidHeader, X25519KeySize, len(h.DHPub))
	}
	switch h.Flags {
	case drHeaderFlagSteady:
		if h.InitExt != nil {
			return nil, fmt.Errorf("%w: steady-state header must not carry init_ext", ErrInvalidHeader)
		}
		buf := make([]byte, 0, 1+X25519KeySize+8)
		buf = append(buf, drHeaderFlagSteady)
		buf = append(buf, h.DHPub...)
		buf = appendBE32(buf, h.PN)
		buf = appendBE32(buf, h.N)
		return buf, nil
	case drHeaderFlagInit:
		if h.InitExt == nil {
			return nil, fmt.Errorf("%w: init header missing init_ext", ErrInvalidHeader)
		}
		if len(h.InitExt.EphemeralX25519Pub) != X25519KeySize {
			return nil, fmt.Errorf("%w: invalid init_ext EK_A_pub length", ErrInvalidHeader)
		}
		if len(h.InitExt.KEMCiphertext) != MLKEM768CiphertextSize {
			return nil, fmt.Errorf("%w: invalid init_ext KEM_CT length", ErrInvalidHeader)
		}
		if err := h.InitExt.IdentityPub.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
		}
		if len(h.InitExt.OwnerE2EEBindingProto) == 0 {
			return nil, ErrMissingBinding
		}
		buf := make([]byte, 0, 1+X25519KeySize+8+4+X25519KeySize+MLKEM768CiphertextSize+16+X25519KeySize+MLKEM768PublicKeySize+Ed25519PublicKeySize+len(h.InitExt.OwnerE2EEBindingProto))
		buf = append(buf, drHeaderFlagInit)
		buf = append(buf, h.DHPub...)
		buf = appendBE32(buf, h.PN)
		buf = appendBE32(buf, h.N)
		buf = appendBE32(buf, h.InitExt.OneTimePreKeyID)
		buf = append(buf, h.InitExt.EphemeralX25519Pub...)
		buf = append(buf, h.InitExt.KEMCiphertext...)
		buf = appendLP(buf, h.InitExt.IdentityPub.X25519Pub)
		buf = appendLP(buf, h.InitExt.IdentityPub.MLKEM768Pub)
		buf = appendLP(buf, h.InitExt.IdentityPub.Ed25519Pub)
		buf = appendLP(buf, h.InitExt.OwnerE2EEBindingProto)
		if len(buf) > MaxEncryptedHeaderBytes {
			return nil, fmt.Errorf("%w: init header exceeds %d bytes", ErrInvalidHeader, MaxEncryptedHeaderBytes)
		}
		return buf, nil
	default:
		return nil, fmt.Errorf("%w: unsupported flags 0x%02x", ErrInvalidHeader, h.Flags)
	}
}

// UnmarshalHeader strictly parses a serialized Double Ratchet header.
func UnmarshalHeader(raw []byte) (Header, error) {
	baseLen := 1 + X25519KeySize + 8
	if len(raw) < baseLen || len(raw) > MaxEncryptedHeaderBytes {
		return Header{}, fmt.Errorf("%w: invalid header size (%d bytes)", ErrInvalidHeader, len(raw))
	}
	flags := raw[0]
	dhPub := cloneBytes(raw[1 : 1+X25519KeySize])
	rest := raw[1+X25519KeySize:]
	pn, rest, err := readBE32(rest)
	if err != nil {
		return Header{}, err
	}
	n, rest, err := readBE32(rest)
	if err != nil {
		return Header{}, err
	}
	switch flags {
	case drHeaderFlagSteady:
		if len(rest) != 0 {
			return Header{}, fmt.Errorf("%w: trailing bytes in steady-state header", ErrInvalidHeader)
		}
		return Header{Flags: flags, DHPub: dhPub, PN: pn, N: n}, nil
	case drHeaderFlagInit:
		var opkID uint32
		opkID, rest, err = readBE32(rest)
		if err != nil {
			return Header{}, err
		}
		if len(rest) < X25519KeySize+MLKEM768CiphertextSize {
			return Header{}, fmt.Errorf("%w: truncated init_ext", ErrInvalidHeader)
		}
		ekAPub := cloneBytes(rest[:X25519KeySize])
		rest = rest[X25519KeySize:]
		kemCT := cloneBytes(rest[:MLKEM768CiphertextSize])
		rest = rest[MLKEM768CiphertextSize:]
		var ikX, ikKEM, ikEd []byte
		ikX, rest, err = readLP(rest)
		if err != nil {
			return Header{}, err
		}
		ikKEM, rest, err = readLP(rest)
		if err != nil {
			return Header{}, err
		}
		ikEd, rest, err = readLP(rest)
		if err != nil {
			return Header{}, err
		}
		var bindingProto []byte
		bindingProto, rest, err = readLP(rest)
		if err != nil {
			return Header{}, err
		}
		if len(rest) != 0 {
			return Header{}, fmt.Errorf("%w: trailing bytes in init_ext", ErrInvalidHeader)
		}
		idPub := OwnerIdentityPublic{
			X25519Pub:   cloneBytes(ikX),
			MLKEM768Pub: cloneBytes(ikKEM),
			Ed25519Pub:  cloneBytes(ikEd),
		}
		if err := idPub.Validate(); err != nil {
			return Header{}, fmt.Errorf("%w: %w", ErrInvalidHeader, err)
		}
		if len(bindingProto) == 0 {
			return Header{}, ErrMissingBinding
		}
		return Header{
			Flags: flags,
			DHPub: dhPub,
			PN:    pn,
			N:     n,
			InitExt: &InitExt{
				OneTimePreKeyID:       opkID,
				EphemeralX25519Pub:    ekAPub,
				KEMCiphertext:         kemCT,
				IdentityPub:           idPub,
				OwnerE2EEBindingProto: cloneBytes(bindingProto),
			},
		}, nil
	default:
		return Header{}, fmt.Errorf("%w: unsupported flags 0x%02x", ErrInvalidHeader, flags)
	}
}

// DoubleRatchetAAD builds the canonical AES-256-GCM AAD for pqxdh-dr-v1 and sk-dist-v1
// using stable owner E2EE identity IDs (B6).
func DoubleRatchetAAD(cipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID string, header []byte) []byte {
	aad := make([]byte, 0, len(domainDRAAD)+24+len(cipherSuite)+len(senderIdentityID)+len(recipientIdentityID)+len(conversationID)+len(messageID)+len(header))
	aad = append(aad, domainDRAAD...)
	aad = appendLPString(aad, cipherSuite)
	aad = appendLPString(aad, senderIdentityID)
	aad = appendLPString(aad, recipientIdentityID)
	aad = appendLPString(aad, conversationID)
	aad = appendLPString(aad, messageID)
	aad = appendLP(aad, header)
	return aad
}

// KDFRK computes the Double Ratchet root-chain KDF (wicket-dr-root-v1).
func KDFRK(rootKey, dhOut []byte) (newRootKey, chainKey [32]byte, err error) {
	out, err := hkdfSHA256(dhOut, rootKey, domainDRRoot, 64)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	copy(newRootKey[:], out[:32])
	copy(chainKey[:], out[32:64])
	zeroBytes(out)
	return newRootKey, chainKey, nil
}

// KDFCK computes the Double Ratchet symmetric-chain KDF (wicket-dr-chain-v1, wicket-dr-msg-v1).
func KDFCK(chainKey []byte) (newChainKey, msgKey [32]byte, err error) {
	newChainKey, err = hkdfSHA256Array32(chainKey, domainDRChain)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	msgKey, err = hkdfSHA256Array32(chainKey, domainDRMsg)
	if err != nil {
		return [32]byte{}, [32]byte{}, err
	}
	return newChainKey, msgKey, nil
}

// ShouldKeepInitiatorSession implements the simultaneous-initiation tie-break rule:
// the peer with the lexicographically smaller signing_key_id wins as the active sending session.
func ShouldKeepInitiatorSession(localSigningKeyID, remoteSigningKeyID string) bool {
	return localSigningKeyID < remoteSigningKeyID
}

func acceptedInitFingerprint(ext *InitExt) ([sha256.Size]byte, error) {
	if ext == nil || len(ext.EphemeralX25519Pub) != X25519KeySize || len(ext.KEMCiphertext) != MLKEM768CiphertextSize {
		return [sha256.Size]byte{}, ErrInvalidHeader
	}
	h := sha256.New()
	h.Write(ext.EphemeralX25519Pub)
	h.Write(ext.KEMCiphertext)
	var fp [sha256.Size]byte
	h.Sum(fp[:0])
	return fp, nil
}

type skippedKeyID struct {
	dhPub [X25519KeySize]byte
	n     uint32
}

// RatchetPhase represents the closed 3-phase lifecycle of a Double Ratchet session.
type RatchetPhase interface {
	ratchetPhase()
}

// RatchetPhaseInitiatorPendingInit is the initial initiator state before receiving
// the responder's first reply.
type RatchetPhaseInitiatorPendingInit struct {
	DHrPub      [X25519KeySize]byte
	CKs         [32]byte
	PendingInit *InitExt
}

func (*RatchetPhaseInitiatorPendingInit) ratchetPhase() {}

// RatchetPhaseResponderAwaitingFirstMsg is the initial responder state before
// receiving the initiator's first message.
type RatchetPhaseResponderAwaitingFirstMsg struct{}

func (*RatchetPhaseResponderAwaitingFirstMsg) ratchetPhase() {}

// RatchetPhaseEstablished is the steady-state ratchet phase after at least one
// DH ratchet step has established both sending and receiving chains.
type RatchetPhaseEstablished struct {
	DHrPub [X25519KeySize]byte
	CKs    [32]byte
	CKr    [32]byte
}

func (*RatchetPhaseEstablished) ratchetPhase() {}

func validateInitExt(ext *InitExt) error {
	if ext == nil {
		return fmt.Errorf("%w: missing init_ext", ErrInvalidHeader)
	}
	if len(ext.EphemeralX25519Pub) != X25519KeySize || isAllZero(ext.EphemeralX25519Pub) {
		return fmt.Errorf("%w: invalid init_ext EK_A_pub", ErrInvalidHeader)
	}
	if len(ext.KEMCiphertext) != MLKEM768CiphertextSize {
		return fmt.Errorf("%w: invalid init_ext KEM_CT length", ErrInvalidHeader)
	}
	if err := ext.IdentityPub.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}
	if len(ext.OwnerE2EEBindingProto) == 0 {
		return ErrMissingBinding
	}
	return nil
}

// DoubleRatchetSession holds the full mutable state of a pairwise Double Ratchet session.
type DoubleRatchetSession struct {
	RK                       [32]byte
	DHsPriv                  [X25519KeySize]byte
	DHsPub                   [X25519KeySize]byte
	Phase                    RatchetPhase
	Ns                       uint32
	Nr                       uint32
	PN                       uint32
	AcceptedInitOPKID        uint32
	AcceptedInitFingerprints [][sha256.Size]byte
	Skipped                  map[skippedKeyID][32]byte
	SkippedOrder             []skippedKeyID
}

func isNilRatchetPhase(phase RatchetPhase) bool {
	switch p := phase.(type) {
	case *RatchetPhaseInitiatorPendingInit:
		return p == nil
	case *RatchetPhaseResponderAwaitingFirstMsg:
		return p == nil
	case *RatchetPhaseEstablished:
		return p == nil
	default:
		return true
	}
}

// HasPendingInit reports whether s is still in the initiator pending-init phase.
func (s *DoubleRatchetSession) HasPendingInit() bool {
	p, ok := s.Phase.(*RatchetPhaseInitiatorPendingInit)
	return ok && p != nil
}

// HasReceivingChain reports whether s has an established receiving chain.
func (s *DoubleRatchetSession) HasReceivingChain() bool {
	p, ok := s.Phase.(*RatchetPhaseEstablished)
	return ok && p != nil
}

// DHrPub returns the current remote DH public key and true when set.
func (s *DoubleRatchetSession) DHrPub() ([X25519KeySize]byte, bool) {
	switch p := s.Phase.(type) {
	case *RatchetPhaseInitiatorPendingInit:
		if p == nil {
			return [X25519KeySize]byte{}, false
		}
		return p.DHrPub, true
	case *RatchetPhaseEstablished:
		if p == nil {
			return [X25519KeySize]byte{}, false
		}
		return p.DHrPub, true
	default:
		return [X25519KeySize]byte{}, false
	}
}

// NewInitiatorSession initializes Alice's Double Ratchet session after PQXDH.
func NewInitiatorSession(sk [32]byte, bobSPKX25519Pub []byte, initExt *InitExt) (*DoubleRatchetSession, error) {
	return NewInitiatorSessionWithDH(sk, bobSPKX25519Pub, nil, initExt)
}

// NewInitiatorSessionWithDH initializes Alice's session with an optional deterministic DHs private key.
func NewInitiatorSessionWithDH(sk [32]byte, bobSPKX25519Pub, dhsPrivBytes []byte, initExt *InitExt) (*DoubleRatchetSession, error) {
	if len(bobSPKX25519Pub) != X25519KeySize || isAllZero(bobSPKX25519Pub) {
		return nil, fmt.Errorf("%w: invalid bob spk x25519 pub", ErrInvalidKey)
	}
	if err := validateInitExt(initExt); err != nil {
		return nil, err
	}
	var dhsPriv *ecdh.PrivateKey
	var err error
	if len(dhsPrivBytes) > 0 {
		dhsPriv, err = x25519PrivFromBytes(dhsPrivBytes)
	} else {
		dhsPriv, err = x25519Generate()
	}
	if err != nil {
		return nil, err
	}
	dhOut, err := x25519DH(dhsPriv, bobSPKX25519Pub)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dhOut)
	rk, cks, err := KDFRK(sk[:], dhOut)
	if err != nil {
		return nil, err
	}

	var dhrPub [X25519KeySize]byte
	copy(dhrPub[:], bobSPKX25519Pub)
	s := &DoubleRatchetSession{
		RK: rk,
		Phase: &RatchetPhaseInitiatorPendingInit{
			DHrPub:      dhrPub,
			CKs:         cks,
			PendingInit: cloneInitExt(initExt),
		},
		Skipped: make(map[skippedKeyID][32]byte),
	}
	copy(s.DHsPriv[:], dhsPriv.Bytes())
	copy(s.DHsPub[:], dhsPriv.PublicKey().Bytes())
	return s, nil
}

// NewResponderSession initializes Bob's Double Ratchet session after PQXDHRespond.
func NewResponderSession(sk [32]byte, bobSPKX25519Priv *ecdh.PrivateKey) (*DoubleRatchetSession, error) {
	return NewResponderSessionWithAcceptedInit(sk, bobSPKX25519Priv, nil)
}

// NewResponderSessionWithAcceptedInit initializes Bob's Double Ratchet session after PQXDHRespond,
// optionally pre-seeding accepted init fingerprint replay state (matching Rust new_responder).
func NewResponderSessionWithAcceptedInit(sk [32]byte, bobSPKX25519Priv *ecdh.PrivateKey, acceptedInit *InitExt) (*DoubleRatchetSession, error) {
	if bobSPKX25519Priv == nil {
		return nil, fmt.Errorf("%w: nil bob spk x25519 private key", ErrInvalidKey)
	}
	s := &DoubleRatchetSession{
		RK:      sk,
		Phase:   &RatchetPhaseResponderAwaitingFirstMsg{},
		Skipped: make(map[skippedKeyID][32]byte),
	}
	copy(s.DHsPriv[:], bobSPKX25519Priv.Bytes())
	copy(s.DHsPub[:], bobSPKX25519Priv.PublicKey().Bytes())
	if acceptedInit != nil {
		if err := s.RecordAcceptedInit(acceptedInit); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Clone returns a deep copy of s so failed operations never mutate live state.
func (s *DoubleRatchetSession) Clone() *DoubleRatchetSession {
	if s == nil {
		return nil
	}
	cp := *s
	switch p := s.Phase.(type) {
	case *RatchetPhaseInitiatorPendingInit:
		if p == nil {
			cp.Phase = nil
		} else {
			cp.Phase = &RatchetPhaseInitiatorPendingInit{
				DHrPub:      p.DHrPub,
				CKs:         p.CKs,
				PendingInit: cloneInitExt(p.PendingInit),
			}
		}
	case *RatchetPhaseResponderAwaitingFirstMsg:
		if p == nil {
			cp.Phase = nil
		} else {
			cp.Phase = &RatchetPhaseResponderAwaitingFirstMsg{}
		}
	case *RatchetPhaseEstablished:
		if p == nil {
			cp.Phase = nil
		} else {
			cp.Phase = &RatchetPhaseEstablished{
				DHrPub: p.DHrPub,
				CKs:    p.CKs,
				CKr:    p.CKr,
			}
		}
	}
	cp.AcceptedInitFingerprints = slices.Clone(s.AcceptedInitFingerprints)
	cp.Skipped = make(map[skippedKeyID][32]byte, len(s.Skipped))
	maps.Copy(cp.Skipped, s.Skipped)
	cp.SkippedOrder = slices.Clone(s.SkippedOrder)
	return &cp
}

func cloneInitExt(ext *InitExt) *InitExt {
	if ext == nil {
		return nil
	}
	return &InitExt{
		OneTimePreKeyID:    ext.OneTimePreKeyID,
		EphemeralX25519Pub: cloneBytes(ext.EphemeralX25519Pub),
		KEMCiphertext:      cloneBytes(ext.KEMCiphertext),
		IdentityPub: OwnerIdentityPublic{
			X25519Pub:   cloneBytes(ext.IdentityPub.X25519Pub),
			MLKEM768Pub: cloneBytes(ext.IdentityPub.MLKEM768Pub),
			Ed25519Pub:  cloneBytes(ext.IdentityPub.Ed25519Pub),
		},
		OwnerE2EEBindingProto: cloneBytes(ext.OwnerE2EEBindingProto),
	}
}

func validateDRCipherSuite(suite string) error {
	if suite != CipherSuitePQXDHDR && suite != CipherSuiteSKDist {
		return fmt.Errorf("%w: %q", ErrInvalidCipherSuite, suite)
	}
	return nil
}

// Encrypt encrypts and pads pt using the current sending chain.
func (s *DoubleRatchetSession) Encrypt(cipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID string, pt InnerPlaintext) (EncryptedPayload, error) {
	nonce, err := randomBytes(NonceSize)
	if err != nil {
		return EncryptedPayload{}, err
	}
	return s.encryptWithNonce(cipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID, pt, nonce)
}

func (s *DoubleRatchetSession) encryptWithNonce(cipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID string, pt InnerPlaintext, nonce []byte) (EncryptedPayload, error) {
	if err := validateDRCipherSuite(cipherSuite); err != nil {
		return EncryptedPayload{}, err
	}
	var cks *[32]byte
	var pendingInit *InitExt
	switch p := s.Phase.(type) {
	case *RatchetPhaseInitiatorPendingInit:
		if p == nil {
			return EncryptedPayload{}, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		if p.PendingInit == nil {
			return EncryptedPayload{}, fmt.Errorf("%w: initiator phase missing pending_init", ErrInvalidState)
		}
		cks = &p.CKs
		pendingInit = p.PendingInit
	case *RatchetPhaseEstablished:
		if p == nil {
			return EncryptedPayload{}, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		cks = &p.CKs
	case *RatchetPhaseResponderAwaitingFirstMsg:
		if p == nil {
			return EncryptedPayload{}, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		return EncryptedPayload{}, fmt.Errorf("%w: sending chain not initialized", ErrInvalidState)
	default:
		return EncryptedPayload{}, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
	}
	if s.Ns == math.MaxUint32 {
		return EncryptedPayload{}, ErrChainExhausted
	}
	padded, err := MarshalAndPadInner(pt)
	if err != nil {
		return EncryptedPayload{}, err
	}
	defer zeroBytes(padded)

	hdr := Header{
		Flags: drHeaderFlagSteady,
		DHPub: cloneBytes(s.DHsPub[:]),
		PN:    s.PN,
		N:     s.Ns,
	}
	if pendingInit != nil {
		hdr.Flags = drHeaderFlagInit
		hdr.InitExt = cloneInitExt(pendingInit)
	}
	headerBytes, err := MarshalHeader(hdr)
	if err != nil {
		return EncryptedPayload{}, err
	}

	nextCKs, msgKey, err := KDFCK(cks[:])
	if err != nil {
		return EncryptedPayload{}, err
	}
	defer zeroBytes(msgKey[:])

	aad := DoubleRatchetAAD(cipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID, headerBytes)
	ct, err := aesGCMEncrypt(msgKey[:], nonce, aad, padded)
	if err != nil {
		return EncryptedPayload{}, err
	}

	*cks = nextCKs
	s.Ns++
	return EncryptedPayload{
		CipherSuite: cipherSuite,
		Header:      headerBytes,
		Nonce:       cloneBytes(nonce),
		Ciphertext:  ct,
	}, nil
}

// RecordAcceptedInit records an accepted INIT header's fingerprint for B2 replay protection.
func (s *DoubleRatchetSession) RecordAcceptedInit(ext *InitExt) error {
	fp, err := acceptedInitFingerprint(ext)
	if err != nil {
		return err
	}
	if !slices.Contains(s.AcceptedInitFingerprints, fp) {
		if len(s.AcceptedInitFingerprints) >= maxAcceptedInitFingerprints {
			s.AcceptedInitFingerprints = s.AcceptedInitFingerprints[1:]
		}
		s.AcceptedInitFingerprints = append(s.AcceptedInitFingerprints, fp)
	}
	if ext.OneTimePreKeyID != 0 {
		s.AcceptedInitOPKID = ext.OneTimePreKeyID
	}
	return nil
}

// Decrypt decrypts payload using s, deleting the consumed message key immediately on success.
// On any error (including MAX_SKIP, replay, AAD tamper, or padding failure), s is not mutated.
func (s *DoubleRatchetSession) Decrypt(senderIdentityID, recipientIdentityID, conversationID, messageID string, payload EncryptedPayload) (InnerPlaintext, error) {
	return s.DecryptWithDH(senderIdentityID, recipientIdentityID, conversationID, messageID, payload, nil)
}

// DecryptWithDH decrypts payload with an optional deterministic DHs private key if a DH ratchet step occurs.
func (s *DoubleRatchetSession) DecryptWithDH(senderIdentityID, recipientIdentityID, conversationID, messageID string, payload EncryptedPayload, nextDHsPrivBytes []byte) (InnerPlaintext, error) {
	if err := validateDRCipherSuite(payload.CipherSuite); err != nil {
		return InnerPlaintext{}, err
	}
	hdr, err := UnmarshalHeader(payload.Header)
	if err != nil {
		return InnerPlaintext{}, err
	}
	if isNilRatchetPhase(s.Phase) {
		return InnerPlaintext{}, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
	}
	var initFP [sha256.Size]byte
	_, hasDHr := s.DHrPub()
	if hdr.Flags == drHeaderFlagInit && hdr.InitExt != nil {
		initFP, err = acceptedInitFingerprint(hdr.InitExt)
		if err != nil {
			return InnerPlaintext{}, err
		}
		// B2: Reject unknown OPK=0 INIT headers attempting to re-initialize an established session.
		if hdr.InitExt.OneTimePreKeyID == 0 &&
			!slices.Contains(s.AcceptedInitFingerprints, initFP) &&
			(len(s.AcceptedInitFingerprints) > 0 || hasDHr) {
			return InnerPlaintext{}, ErrReplayRejected
		}
	}
	var hdrDH [X25519KeySize]byte
	copy(hdrDH[:], hdr.DHPub)
	aad := DoubleRatchetAAD(payload.CipherSuite, senderIdentityID, recipientIdentityID, conversationID, messageID, payload.Header)

	next := s.Clone()
	skID := skippedKeyID{dhPub: hdrDH, n: hdr.N}
	if mk, ok := next.Skipped[skID]; ok {
		pt, decErr := openAndUnpad(mk, payload.Nonce, aad, payload.Ciphertext)
		zeroBytes(mk[:])
		if decErr != nil {
			return InnerPlaintext{}, decErr
		}
		delete(next.Skipped, skID)
		next.SkippedOrder = slices.DeleteFunc(next.SkippedOrder, func(id skippedKeyID) bool {
			return id == skID
		})
		if hdr.Flags == drHeaderFlagInit && hdr.InitExt != nil {
			if recErr := next.RecordAcceptedInit(hdr.InitExt); recErr != nil {
				return InnerPlaintext{}, recErr
			}
		}
		*s = *next
		return pt, nil
	}

	curDHr, nextHasDHr := next.DHrPub()
	if !nextHasDHr || hdrDH != curDHr {
		if skipErr := next.skipMessageKeys(hdr.PN); skipErr != nil {
			return InnerPlaintext{}, skipErr
		}
		if dhErr := next.dhRatchet(hdrDH, nextDHsPrivBytes); dhErr != nil {
			return InnerPlaintext{}, dhErr
		}
	}

	est, ok := next.Phase.(*RatchetPhaseEstablished)
	if !ok || est == nil {
		return InnerPlaintext{}, ErrInvalidState
	}
	if hdr.N < next.Nr {
		return InnerPlaintext{}, ErrDuplicateOrStaleMessage
	}
	if skipErr := next.skipMessageKeys(hdr.N); skipErr != nil {
		return InnerPlaintext{}, skipErr
	}
	nextCKr, mk, err := KDFCK(est.CKr[:])
	if err != nil {
		return InnerPlaintext{}, err
	}
	pt, err := openAndUnpad(mk, payload.Nonce, aad, payload.Ciphertext)
	zeroBytes(mk[:])
	if err != nil {
		return InnerPlaintext{}, err
	}
	est.CKr = nextCKr
	if next.Nr == math.MaxUint32 {
		return InnerPlaintext{}, ErrChainExhausted
	}
	next.Nr++
	if hdr.Flags == drHeaderFlagInit && hdr.InitExt != nil {
		if recErr := next.RecordAcceptedInit(hdr.InitExt); recErr != nil {
			return InnerPlaintext{}, recErr
		}
	}
	*s = *next
	return pt, nil
}

func openAndUnpad(mk [32]byte, nonce, aad, ct []byte) (InnerPlaintext, error) {
	padded, err := aesGCMDecrypt(mk[:], nonce, aad, ct)
	if err != nil {
		return InnerPlaintext{}, err
	}
	defer zeroBytes(padded)
	return UnpadAndUnmarshalInner(padded)
}

func (s *DoubleRatchetSession) skipMessageKeys(until uint32) error {
	est, ok := s.Phase.(*RatchetPhaseEstablished)
	if !ok || est == nil {
		return nil
	}
	if until < s.Nr {
		return ErrDuplicateOrStaleMessage
	}
	skipCount := uint64(until) - uint64(s.Nr)
	if skipCount > MaxSkip {
		return ErrMaxSkipExceeded
	}
	for s.Nr < until {
		nextCKr, mk, err := KDFCK(est.CKr[:])
		if err != nil {
			return err
		}
		if len(s.Skipped) >= MaxSkip && len(s.SkippedOrder) > 0 {
			oldest := s.SkippedOrder[0]
			s.SkippedOrder = s.SkippedOrder[1:]
			if oldMK, exists := s.Skipped[oldest]; exists {
				zeroBytes(oldMK[:])
				delete(s.Skipped, oldest)
			}
		}
		id := skippedKeyID{dhPub: est.DHrPub, n: s.Nr}
		s.Skipped[id] = mk
		s.SkippedOrder = append(s.SkippedOrder, id)
		est.CKr = nextCKr
		s.Nr++
	}
	return nil
}

func (s *DoubleRatchetSession) dhRatchet(newDHr [X25519KeySize]byte, nextDHsPrivBytes []byte) error {
	s.PN = s.Ns
	s.Ns = 0
	s.Nr = 0

	curPriv, err := x25519PrivFromBytes(s.DHsPriv[:])
	if err != nil {
		return err
	}
	dh1, err := x25519DH(curPriv, newDHr[:])
	if err != nil {
		return err
	}
	defer zeroBytes(dh1)
	rk, ckr, err := KDFRK(s.RK[:], dh1)
	if err != nil {
		return err
	}

	var newPriv *ecdh.PrivateKey
	if len(nextDHsPrivBytes) > 0 {
		newPriv, err = x25519PrivFromBytes(nextDHsPrivBytes)
	} else {
		newPriv, err = x25519Generate()
	}
	if err != nil {
		return err
	}
	dh2, err := x25519DH(newPriv, newDHr[:])
	if err != nil {
		return err
	}
	defer zeroBytes(dh2)
	rk2, cks, err := KDFRK(rk[:], dh2)
	if err != nil {
		return err
	}
	s.RK = rk2
	copy(s.DHsPriv[:], newPriv.Bytes())
	copy(s.DHsPub[:], newPriv.PublicKey().Bytes())
	s.Phase = &RatchetPhaseEstablished{
		DHrPub: newDHr,
		CKs:    cks,
		CKr:    ckr,
	}
	return nil
}

type drSessionJSON struct {
	RK                       string            `json:"rk"`
	DHsPriv                  string            `json:"dhs_priv"`
	DHsPub                   string            `json:"dhs_pub"`
	HasDHr                   bool              `json:"has_dhr"`
	DHrPub                   string            `json:"dhr_pub,omitempty"`
	HasCKs                   bool              `json:"has_cks"`
	CKs                      string            `json:"cks,omitempty"`
	HasCKr                   bool              `json:"has_ckr"`
	CKr                      string            `json:"ckr,omitempty"`
	Ns                       uint32            `json:"ns"`
	Nr                       uint32            `json:"nr"`
	PN                       uint32            `json:"pn"`
	PendingInit              *drInitExtJSON    `json:"pending_init,omitempty"`
	AcceptedInitOPKID        uint32            `json:"accepted_init_opk_id,omitempty"`
	AcceptedInitFingerprints []string          `json:"accepted_init_fingerprints,omitempty"`
	Skipped                  []drSkippedKeyDTO `json:"skipped,omitempty"`
}

type drInitExtJSON struct {
	OneTimePreKeyID       uint32 `json:"onetime_prekey_id"`
	EphemeralX25519Pub    string `json:"ephemeral_x25519_pub"`
	KEMCiphertext         string `json:"kem_ciphertext"`
	IKX25519Pub           string `json:"ik_x25519_pub"`
	IKMLKEM768Pub         string `json:"ik_mlkem768_pub"`
	IKEd25519Pub          string `json:"ik_ed25519_pub"`
	OwnerE2EEBindingProto string `json:"owner_e2ee_binding_proto"`
}

type drSkippedKeyDTO struct {
	DHPub string `json:"dh_pub"`
	N     uint32 `json:"n"`
	Key   string `json:"key"`
}

// MarshalState serializes s to deterministic JSON bytes for storage in ratchet_states.
func (s *DoubleRatchetSession) MarshalState() ([]byte, error) {
	dto := drSessionJSON{
		RK:      hex.EncodeToString(s.RK[:]),
		DHsPriv: hex.EncodeToString(s.DHsPriv[:]),
		DHsPub:  hex.EncodeToString(s.DHsPub[:]),
		Ns:      s.Ns,
		Nr:      s.Nr,
		PN:      s.PN,
	}
	switch p := s.Phase.(type) {
	case *RatchetPhaseInitiatorPendingInit:
		if p == nil {
			return nil, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		if p.PendingInit == nil {
			return nil, fmt.Errorf("%w: initiator phase missing pending_init", ErrInvalidState)
		}
		dto.HasDHr = true
		dto.DHrPub = hex.EncodeToString(p.DHrPub[:])
		dto.HasCKs = true
		dto.CKs = hex.EncodeToString(p.CKs[:])
		dto.PendingInit = &drInitExtJSON{
			OneTimePreKeyID:       p.PendingInit.OneTimePreKeyID,
			EphemeralX25519Pub:    hex.EncodeToString(p.PendingInit.EphemeralX25519Pub),
			KEMCiphertext:         hex.EncodeToString(p.PendingInit.KEMCiphertext),
			IKX25519Pub:           hex.EncodeToString(p.PendingInit.IdentityPub.X25519Pub),
			IKMLKEM768Pub:         hex.EncodeToString(p.PendingInit.IdentityPub.MLKEM768Pub),
			IKEd25519Pub:          hex.EncodeToString(p.PendingInit.IdentityPub.Ed25519Pub),
			OwnerE2EEBindingProto: hex.EncodeToString(p.PendingInit.OwnerE2EEBindingProto),
		}
	case *RatchetPhaseResponderAwaitingFirstMsg:
		if p == nil {
			return nil, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		// All phase optionals remain false/empty.
	case *RatchetPhaseEstablished:
		if p == nil {
			return nil, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
		}
		dto.HasDHr = true
		dto.DHrPub = hex.EncodeToString(p.DHrPub[:])
		dto.HasCKs = true
		dto.CKs = hex.EncodeToString(p.CKs[:])
		dto.HasCKr = true
		dto.CKr = hex.EncodeToString(p.CKr[:])
	default:
		return nil, fmt.Errorf("%w: nil ratchet phase", ErrInvalidState)
	}
	if s.AcceptedInitOPKID != 0 {
		dto.AcceptedInitOPKID = s.AcceptedInitOPKID
	}
	if len(s.AcceptedInitFingerprints) > 0 {
		dto.AcceptedInitFingerprints = make([]string, len(s.AcceptedInitFingerprints))
		for i, fp := range s.AcceptedInitFingerprints {
			dto.AcceptedInitFingerprints[i] = hex.EncodeToString(fp[:])
		}
	}
	if len(s.Skipped) > 0 {
		dto.Skipped = make([]drSkippedKeyDTO, 0, len(s.Skipped))
		order := s.SkippedOrder
		if len(order) != len(s.Skipped) {
			order = make([]skippedKeyID, 0, len(s.Skipped))
			for k := range s.Skipped {
				order = append(order, k)
			}
		}
		for _, k := range order {
			v, ok := s.Skipped[k]
			if !ok {
				continue
			}
			dto.Skipped = append(dto.Skipped, drSkippedKeyDTO{
				DHPub: hex.EncodeToString(k.dhPub[:]),
				N:     k.n,
				Key:   hex.EncodeToString(v[:]),
			})
		}
	}
	return json.Marshal(dto)
}

// UnmarshalDoubleRatchetState deserializes a session produced by MarshalState,
// enforcing strict cross-field phase invariants.
func UnmarshalDoubleRatchetState(data []byte) (*DoubleRatchetSession, error) {
	var dto drSessionJSON
	if err := json.Unmarshal(data, &dto); err != nil {
		return nil, fmt.Errorf("%w: unmarshal ratchet state: %w", ErrInvalidKey, err)
	}
	if len(dto.Skipped) > MaxSkip {
		return nil, ErrMaxSkipExceeded
	}
	s := &DoubleRatchetSession{
		Ns:      dto.Ns,
		Nr:      dto.Nr,
		PN:      dto.PN,
		Skipped: make(map[skippedKeyID][32]byte, len(dto.Skipped)),
	}
	var err error
	if err = decodeHexInto(dto.RK, s.RK[:]); err != nil {
		return nil, err
	}
	if err = decodeHexInto(dto.DHsPriv, s.DHsPriv[:]); err != nil {
		return nil, err
	}
	if err = decodeHexInto(dto.DHsPub, s.DHsPub[:]); err != nil {
		return nil, err
	}
	if isAllZero(s.DHsPub[:]) {
		return nil, fmt.Errorf("%w: all-zero dhs_pub", ErrInvalidState)
	}

	var dhrPub [X25519KeySize]byte
	if dto.HasDHr {
		if err = decodeHexInto(dto.DHrPub, dhrPub[:]); err != nil {
			return nil, err
		}
		if isAllZero(dhrPub[:]) {
			return nil, fmt.Errorf("%w: all-zero dhr_pub", ErrInvalidState)
		}
	} else if dto.DHrPub != "" {
		return nil, fmt.Errorf("%w: dhr_pub populated when has_dhr is false", ErrInvalidState)
	}

	var cks [32]byte
	if dto.HasCKs {
		if err = decodeHexInto(dto.CKs, cks[:]); err != nil {
			return nil, err
		}
	} else if dto.CKs != "" {
		return nil, fmt.Errorf("%w: cks populated when has_cks is false", ErrInvalidState)
	}

	var ckr [32]byte
	if dto.HasCKr {
		if err = decodeHexInto(dto.CKr, ckr[:]); err != nil {
			return nil, err
		}
	} else if dto.CKr != "" {
		return nil, fmt.Errorf("%w: ckr populated when has_ckr is false", ErrInvalidState)
	}

	var pendingInit *InitExt
	if dto.PendingInit != nil {
		var ek, ct, ikX, ikKEM, ikEd []byte
		ek, err = hex.DecodeString(dto.PendingInit.EphemeralX25519Pub)
		if err != nil {
			return nil, err
		}
		ct, err = hex.DecodeString(dto.PendingInit.KEMCiphertext)
		if err != nil {
			return nil, err
		}
		ikX, err = hex.DecodeString(dto.PendingInit.IKX25519Pub)
		if err != nil {
			return nil, err
		}
		ikKEM, err = hex.DecodeString(dto.PendingInit.IKMLKEM768Pub)
		if err != nil {
			return nil, err
		}
		ikEd, err = hex.DecodeString(dto.PendingInit.IKEd25519Pub)
		if err != nil {
			return nil, err
		}
		var bindingProto []byte
		bindingProto, err = hex.DecodeString(dto.PendingInit.OwnerE2EEBindingProto)
		if err != nil {
			return nil, err
		}
		ext := &InitExt{
			OneTimePreKeyID:    dto.PendingInit.OneTimePreKeyID,
			EphemeralX25519Pub: ek,
			KEMCiphertext:      ct,
			IdentityPub: OwnerIdentityPublic{
				X25519Pub:   ikX,
				MLKEM768Pub: ikKEM,
				Ed25519Pub:  ikEd,
			},
			OwnerE2EEBindingProto: bindingProto,
		}
		if err = validateInitExt(ext); err != nil {
			return nil, err
		}
		pendingInit = ext
	}

	s.AcceptedInitOPKID = dto.AcceptedInitOPKID
	if len(dto.AcceptedInitFingerprints) > maxAcceptedInitFingerprints {
		return nil, fmt.Errorf("%w: too many accepted init fingerprints", ErrInvalidKey)
	}
	for _, fpHex := range dto.AcceptedInitFingerprints {
		var fp [sha256.Size]byte
		if err = decodeHexInto(fpHex, fp[:]); err != nil {
			return nil, err
		}
		s.AcceptedInitFingerprints = append(s.AcceptedInitFingerprints, fp)
	}
	for _, entry := range dto.Skipped {
		var k skippedKeyID
		var v [32]byte
		if err = decodeHexInto(entry.DHPub, k.dhPub[:]); err != nil {
			return nil, err
		}
		k.n = entry.N
		if err = decodeHexInto(entry.Key, v[:]); err != nil {
			return nil, err
		}
		s.Skipped[k] = v
		s.SkippedOrder = append(s.SkippedOrder, k)
	}

	switch {
	case dto.HasDHr && dto.HasCKs && !dto.HasCKr && pendingInit != nil:
		if s.Nr != 0 || s.PN != 0 || len(s.Skipped) != 0 {
			return nil, fmt.Errorf("%w: initiator pending-init phase cannot have nr, pn, or skipped keys", ErrInvalidState)
		}
		s.Phase = &RatchetPhaseInitiatorPendingInit{
			DHrPub:      dhrPub,
			CKs:         cks,
			PendingInit: pendingInit,
		}
	case !dto.HasDHr && !dto.HasCKs && !dto.HasCKr && pendingInit == nil:
		if s.Ns != 0 || s.Nr != 0 || s.PN != 0 || len(s.Skipped) != 0 {
			return nil, fmt.Errorf("%w: responder awaiting-first-msg phase cannot have counters or skipped keys", ErrInvalidState)
		}
		s.Phase = &RatchetPhaseResponderAwaitingFirstMsg{}
	case dto.HasDHr && dto.HasCKs && dto.HasCKr && pendingInit == nil:
		s.Phase = &RatchetPhaseEstablished{
			DHrPub: dhrPub,
			CKs:    cks,
			CKr:    ckr,
		}
	default:
		return nil, fmt.Errorf("%w: invalid ratchet phase combination (has_dhr=%t has_cks=%t has_ckr=%t has_pending_init=%t)",
			ErrInvalidState, dto.HasDHr, dto.HasCKs, dto.HasCKr, pendingInit != nil)
	}

	return s, nil
}

func decodeHexInto(s string, dst []byte) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return fmt.Errorf("%w: expected %d-byte hex value", ErrInvalidKey, len(dst))
	}
	copy(dst, b)
	return nil
}
