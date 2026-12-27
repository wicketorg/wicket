package e2eeserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/events"
)

const (
	pairingSessionTTL        = 2 * time.Minute
	pairingSessionIDEntropy  = 16
	maxActivePairingSessions = 16
	maxPairingSessionIDLen   = 128
	maxPairingPayloadBytes   = 256
)

type pairingSession struct {
	expiresAt        time.Time
	creatorSessionID int64
	submitted        bool
	payload          []byte
}

// CreatePairingSession creates a single-use, 2-minute ephemeral pairing session
// in memory. The server never accepts or stores the new device's ephemeral
// public key.
func (s *Service) CreatePairingSession(
	ctx context.Context,
	_ *wicketv1.CreatePairingSessionRequest,
) (*wicketv1.CreatePairingSessionResponse, error) {
	now := s.now()
	expiresAt := now.Add(pairingSessionTTL)
	creatorSessionID, _ := auth.SessionIDFromContext(ctx)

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
	payloadCopy := bytes.Clone(rawPayload)

	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	sess, ok := s.pairingSessions[sessionID]
	if !ok {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, "pairing session not found or expired")
	}
	if sess.submitted {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, "pairing payload already submitted")
	}
	sess.payload = payloadCopy
	sess.submitted = true
	s.pairingMu.Unlock()

	if broker, ok := s.store.Broker().(*events.Broker); ok {
		broker.PublishEphemeral(events.PairingPayloadSubmitted(sessionID, bytes.Clone(payloadCopy)))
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

	callerSessionID, _ := auth.SessionIDFromContext(ctx)
	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	sess, ok := s.pairingSessions[sessionID]
	if !ok {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, "pairing session not found or expired")
	}
	if sess.creatorSessionID > 0 && callerSessionID != sess.creatorSessionID {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodePermissionDenied, "pairing session can only be claimed by the creating session")
	}
	if !sess.submitted {
		s.pairingMu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, "pairing payload not yet submitted")
	}
	payload := bytes.Clone(sess.payload)
	clearPairingSessionPayload(sess)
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

	callerSessionID, _ := auth.SessionIDFromContext(ctx)
	now := s.now()
	s.pairingMu.Lock()
	s.pruneExpiredPairingSessionsLocked(now)
	if sess, ok := s.pairingSessions[sessionID]; ok {
		if sess.creatorSessionID > 0 && callerSessionID != sess.creatorSessionID {
			s.pairingMu.Unlock()
			return nil, connect.NewError(connect.CodePermissionDenied, "pairing session can only be cancelled by the creating session")
		}
		clearPairingSessionPayload(sess)
		delete(s.pairingSessions, sessionID)
	}
	s.pairingMu.Unlock()

	return &wicketv1.CancelPairingSessionResponse{}, nil
}

func clearPairingSessionPayload(sess *pairingSession) {
	if len(sess.payload) > 0 {
		clear(sess.payload)
		sess.payload = nil
	}
}

func (s *Service) pruneExpiredPairingSessionsLocked(now time.Time) {
	for id, sess := range s.pairingSessions {
		if !now.Before(sess.expiresAt) {
			clearPairingSessionPayload(sess)
			delete(s.pairingSessions, id)
		}
	}
}
