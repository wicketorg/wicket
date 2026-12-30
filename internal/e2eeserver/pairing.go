package e2eeserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/events"
)

const (
	pairingSessionTTL        = 2 * time.Minute
	pairingSweepInterval     = 30 * time.Second
	pairingSessionIDEntropy  = 16
	maxActivePairingSessions = 16
	maxPairingSessionIDLen   = 128
	maxPairingPayloadBytes   = 256
)

var (
	errPairingAlreadySubmitted = errors.New("pairing payload already submitted")
	errPairingNotSubmitted     = errors.New("pairing payload not yet submitted")
)

type pairingSessionPhase uint8

const (
	pairingAwaitingPayload pairingSessionPhase = iota
	pairingPayloadSubmitted
)

type pairingSession struct {
	phase            pairingSessionPhase
	expiresAt        time.Time
	creatorSessionID int64
	payload          []byte // non-empty iff phase == pairingPayloadSubmitted
}

func (p *pairingSession) submit(payload []byte) error {
	if p.phase != pairingAwaitingPayload {
		return errPairingAlreadySubmitted
	}
	p.payload = bytes.Clone(payload)
	p.phase = pairingPayloadSubmitted
	return nil
}

func (p *pairingSession) claim() ([]byte, error) {
	if p.phase != pairingPayloadSubmitted || len(p.payload) == 0 {
		return nil, errPairingNotSubmitted
	}
	out := bytes.Clone(p.payload)
	p.clearPayload()
	return out, nil
}

func (p *pairingSession) clearPayload() {
	if len(p.payload) > 0 {
		clear(p.payload)
		p.payload = nil
	}
	p.phase = pairingAwaitingPayload
}

// CreatePairingSession creates a single-use, 2-minute ephemeral pairing session
// in memory. The server never accepts or stores the new device's ephemeral
// public key.
func (s *Service) CreatePairingSession(
	ctx context.Context,
	_ *wicketv1.CreatePairingSessionRequest,
) (*wicketv1.CreatePairingSessionResponse, error) {
	creatorSessionID, ok := auth.SessionIDFromContext(ctx)
	if !ok || creatorSessionID <= 0 {
		s.logWarn("pairing_session_transition_rejected", "op", "create", "reason", "missing_session_id")
		return nil, connect.NewError(connect.CodeUnauthenticated, "authenticated session required")
	}

	now := s.now()
	expiresAt := now.Add(pairingSessionTTL)

	var rawID [pairingSessionIDEntropy]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return nil, connect.Errorf(connect.CodeInternal, "generate pairing session id: %v", err).WithCause(err)
	}
	sessionID := base64.RawURLEncoding.EncodeToString(rawID[:])

	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	if len(s.pairingSessions) >= maxActivePairingSessions {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeResourceExhausted, "too many active pairing sessions")
	}
	s.pairingSessions[sessionID] = &pairingSession{
		phase:            pairingAwaitingPayload,
		expiresAt:        expiresAt,
		creatorSessionID: creatorSessionID,
	}
	s.pairingMu.Unlock()

	return &wicketv1.CreatePairingSessionResponse{
		SessionId:       sessionID,
		ExpiresAtUnixMs: expiresAt.UnixMilli(),
	}, nil
}

// SubmitPairingPayload stores the sealed Master Key payload once for an active
// pairing session and broadcasts a PairingPayloadSubmitted event to live
// SubscribeEvents listeners.
func (s *Service) SubmitPairingPayload(
	_ context.Context,
	req *wicketv1.SubmitPairingPayloadRequest,
) (*wicketv1.SubmitPairingPayloadResponse, error) {
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" || len(sessionID) > maxPairingSessionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "session_id must be 1..%d bytes", maxPairingSessionIDLen)
	}
	rawPayload := req.GetSealedMkPayload()
	if len(rawPayload) == 0 || len(rawPayload) > maxPairingPayloadBytes {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "sealed_mk_payload must be 1..%d bytes", maxPairingPayloadBytes)
	}

	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	sess, ok := s.pairingSessions[sessionID]
	if !ok {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, "pairing session not found or expired")
	}
	if err := sess.submit(rawPayload); err != nil {
		s.pairingMu.Unlock()
		s.logWarn("pairing_session_transition_rejected", "op", "submit", "reason", "already_submitted")
		return nil, connect.NewError(connect.CodeFailedPrecondition, err.Error())
	}
	s.pairingMu.Unlock()

	if broker, ok := s.store.Broker().(*events.Broker); ok {
		broker.PublishEphemeral(events.PairingPayloadSubmitted(sessionID, bytes.Clone(rawPayload)))
	}

	return &wicketv1.SubmitPairingPayloadResponse{}, nil
}

// ClaimPairingSession consumes and deletes an active pairing session once and
// returns its sealed Master Key payload.
func (s *Service) ClaimPairingSession(
	ctx context.Context,
	req *wicketv1.ClaimPairingSessionRequest,
) (*wicketv1.ClaimPairingSessionResponse, error) {
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" || len(sessionID) > maxPairingSessionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "session_id must be 1..%d bytes", maxPairingSessionIDLen)
	}

	callerSessionID, ok := auth.SessionIDFromContext(ctx)
	if !ok || callerSessionID <= 0 {
		s.logWarn("pairing_session_transition_rejected", "op", "claim", "reason", "missing_session_id")
		return nil, connect.NewError(connect.CodeUnauthenticated, "authenticated session required")
	}

	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	sess, exists := s.pairingSessions[sessionID]
	if !exists {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, "pairing session not found or expired")
	}
	if callerSessionID != sess.creatorSessionID {
		s.pairingMu.Unlock()
		s.logWarn("pairing_session_transition_rejected", "op", "claim", "reason", "session_owner_mismatch")
		return nil, connect.NewError(connect.CodePermissionDenied, "pairing session can only be claimed by the creating session")
	}
	payload, err := sess.claim()
	if err != nil {
		s.pairingMu.Unlock()
		s.logWarn("pairing_session_transition_rejected", "op", "claim", "reason", "not_submitted")
		return nil, connect.NewError(connect.CodeFailedPrecondition, err.Error())
	}
	delete(s.pairingSessions, sessionID)
	s.pairingMu.Unlock()

	return &wicketv1.ClaimPairingSessionResponse{
		SealedMkPayload: payload,
	}, nil
}

// CancelPairingSession deletes and zeroizes an active pairing session if it
// exists. Cancelling an unknown, expired, or already-consumed session is a no-op.
func (s *Service) CancelPairingSession(
	ctx context.Context,
	req *wicketv1.CancelPairingSessionRequest,
) (*wicketv1.CancelPairingSessionResponse, error) {
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" || len(sessionID) > maxPairingSessionIDLen {
		return nil, connect.Errorf(connect.CodeInvalidArgument, "session_id must be 1..%d bytes", maxPairingSessionIDLen)
	}

	callerSessionID, ok := auth.SessionIDFromContext(ctx)
	if !ok || callerSessionID <= 0 {
		s.logWarn("pairing_session_transition_rejected", "op", "cancel", "reason", "missing_session_id")
		return nil, connect.NewError(connect.CodeUnauthenticated, "authenticated session required")
	}

	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	if sess, exists := s.pairingSessions[sessionID]; exists {
		if callerSessionID != sess.creatorSessionID {
			s.pairingMu.Unlock()
			s.logWarn("pairing_session_transition_rejected", "op", "cancel", "reason", "session_owner_mismatch")
			return nil, connect.NewError(connect.CodePermissionDenied, "pairing session can only be cancelled by the creating session")
		}
		sess.clearPayload()
		delete(s.pairingSessions, sessionID)
	}
	s.pairingMu.Unlock()

	return &wicketv1.CancelPairingSessionResponse{}, nil
}

// SweepExpiredPairingSessions zeroizes and removes all expired pairing sessions
// as of now, returning the number of swept sessions.
func (s *Service) SweepExpiredPairingSessions(now time.Time) int {
	s.pairingMu.Lock()
	defer s.pairingMu.Unlock()
	return s.pruneExpiredPairingSessionsLocked(now)
}

// RunPairingSweeper periodically sweeps expired pairing sessions until ctx is
// cancelled. If interval <= 0, pairingSweepInterval is used.
func (s *Service) RunPairingSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = pairingSweepInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SweepExpiredPairingSessions(s.now())
		}
	}
}

func (s *Service) pruneExpiredPairingSessionsLocked(now time.Time) int {
	swept := 0
	for id, sess := range s.pairingSessions {
		if !now.Before(sess.expiresAt) {
			sess.clearPayload()
			delete(s.pairingSessions, id)
			swept++
		}
	}
	return swept
}
