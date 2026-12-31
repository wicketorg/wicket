// Package auth implements owner authentication, bootstrap/recovery tokens,
// session validation, and passkey management. Wicket v0.1 is intentionally
// passkeys-only (no passwords) to resist phishing and credential stuffing from
// day one, paired with one-time CLI/env recovery tokens if all passkeys are lost.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/wicketorg/wicket/internal/store"
)

const (
	defaultRPDisplayName    = "Wicket"
	defaultSessionTTL       = 30 * 24 * time.Hour
	defaultChallengeTTL     = 5 * time.Minute
	defaultRecoveryTokenTTL = 15 * time.Minute // `wicket recover` tokens: shorter is safer
	bootstrapTokenTTL       = 24 * time.Hour   // env setup, env recovery, and generated setup tokens
	defaultCookieName       = "wicket_session"
	sessionTouchIntervalMs  = int64(5 * time.Minute / time.Millisecond)
	stepUpMaxAge            = 5 * time.Minute // now - session.created_at
)

var ownerWebAuthnID = []byte("wicket-owner")

// Config configures the auth Service.
type Config struct {
	// PublicURL is the external origin of this Wicket instance (e.g. "https://alice.example.com").
	// Its hostname is used as the WebAuthn RPID and scheme://host as the allowed RPOrigin.
	PublicURL string

	// RPDisplayName is shown by browsers during passkey prompts. Defaults to "Wicket".
	RPDisplayName string

	// SessionTTL controls persistent session cookie lifetime. Defaults to 30 days.
	SessionTTL time.Duration

	// ChallengeTTL controls in-memory WebAuthn ceremony lifetime. Defaults to 5 minutes.
	ChallengeTTL time.Duration

	// RecoveryTokenTTL controls CLI-generated recovery token lifetime. Defaults to 15 minutes.
	RecoveryTokenTTL time.Duration

	// CookieName sets the session cookie name. Defaults to "wicket_session".
	CookieName string

	// Now overrides time.Now for deterministic testing.
	Now func() time.Time

	// SessionChangeNotifier is invoked after commit whenever sessions are deleted.
	SessionChangeNotifier func()

	// Logger records token warnings at startup. Defaults to slog.Default().
	Logger *slog.Logger
}

// Service implements passkey authentication, bootstrap/recovery token lifecycle,
// session validation, and owner profile/passkey management.
type Service struct {
	store      *store.Store
	webauthn   *webauthn.WebAuthn
	challenges *challengeStore
	cfg        Config
	publicURL  string
}

// NewService creates a new auth Service backed by st.
func NewService(st *store.Store, cfg Config) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}

	rawURL := strings.TrimSpace(cfg.PublicURL)
	if rawURL == "" {
		return nil, errors.New("public URL is required")
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse public URL: %w", err)
	}
	if (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("public URL must include http(s) scheme and host: %q", rawURL)
	}

	scheme := strings.ToLower(parsedURL.Scheme)
	hostname := strings.ToLower(parsedURL.Hostname())
	host := hostname
	port := parsedURL.Port()
	isDefaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	if port != "" && !isDefaultPort {
		host = net.JoinHostPort(hostname, port)
	}
	origin := scheme + "://" + host

	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = defaultRPDisplayName
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = defaultChallengeTTL
	}
	if cfg.RecoveryTokenTTL <= 0 {
		cfg.RecoveryTokenTTL = defaultRecoveryTokenTTL
	}
	if cfg.CookieName == "" {
		cfg.CookieName = defaultCookieName
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          hostname,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     []string{origin},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce: false,
				Timeout: cfg.ChallengeTTL,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce: false,
				Timeout: cfg.ChallengeTTL,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("initialize webauthn: %w", err)
	}

	return &Service{
		store:      st,
		webauthn:   wa,
		challenges: newChallengeStore(cfg.ChallengeTTL, cfg.Now),
		cfg:        cfg,
		publicURL:  strings.TrimRight(rawURL, "/"),
	}, nil
}

func (s *Service) now() time.Time {
	return s.cfg.Now()
}

func (s *Service) notifySessionChange() {
	if s.cfg.SessionChangeNotifier != nil {
		s.cfg.SessionChangeNotifier()
	}
}

func requestHeader(ctx context.Context) *connect.Header {
	if info, ok := connect.CallInfoForServerContext(ctx); ok {
		return info.RequestHeader()
	}
	return nil
}

func responseHeader(ctx context.Context) *connect.Header {
	if info, ok := connect.CallInfoForServerContext(ctx); ok {
		return info.ResponseHeader()
	}
	return nil
}

func (s *Service) setSessionCookie(headers *connect.Header, token string, expiresAt time.Time) {
	if headers == nil {
		return
	}
	maxAge := int(max(0, expiresAt.Sub(s.now())/time.Second))
	cookie := &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	headers.Add("Set-Cookie", cookie.String())
}

func (s *Service) clearSessionCookie(headers *connect.Header) {
	if headers == nil {
		return
	}
	cookie := &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	}
	headers.Add("Set-Cookie", cookie.String())
}

func (s *Service) extractSessionToken(headers *connect.Header) (string, bool) {
	if headers == nil {
		return "", false
	}
	req := http.Request{Header: http.Header{"Cookie": headers.Values("Cookie")}}
	cookie, err := req.Cookie(s.cfg.CookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	return cookie.Value, true
}

func (s *Service) validateSession(ctx context.Context, headers *connect.Header) (bool, error) {
	_, ok, err := s.validateSessionWithID(ctx, headers)
	return ok, err
}

func (s *Service) validateSessionWithID(ctx context.Context, headers *connect.Header) (int64, bool, error) {
	token, ok := s.extractSessionToken(headers)
	if !ok {
		return 0, false, nil
	}

	sess, err := s.store.Reader().GetSessionByTokenHash(ctx, hashToken(token))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("lookup session: %w", err)
	}

	nowMs := s.now().UnixMilli()
	switch ClassifySession(sess, nowMs) {
	case SessionHardExpired, SessionIdleExpired:
		return 0, false, nil
	case SessionActiveStepUpFresh, SessionActiveStepUpStale:
	}

	if nowMs-sess.LastSeenAt >= sessionTouchIntervalMs {
		if touchErr := s.store.Writer().TouchSession(ctx, storeTouchSessionParams(sess.ID, nowMs)); touchErr != nil {
			s.cfg.Logger.Warn("touch session failed", "session_id", sess.ID, "error", touchErr)
		}
	}

	return sess.ID, true, nil
}

// RequireStepUp returns the caller's session ID if the session is valid and was
// created by a passkey ceremony in the last stepUpMaxAge.
func (s *Service) RequireStepUp(ctx context.Context) (int64, error) {
	return s.requireStepUp(ctx, requestHeader(ctx))
}

// requireStepUp returns the caller's session ID if the session is active (neither
// hard-expired nor idle-expired) and was created by a passkey ceremony in the
// last stepUpMaxAge. The UI re-runs the login ceremony to step up, so no RPC
// needs its own WebAuthn assertion.
func (s *Service) requireStepUp(ctx context.Context, headers *connect.Header) (int64, error) {
	token, ok := s.extractSessionToken(headers)
	if !ok {
		return 0, connect.NewError(connect.CodeUnauthenticated, "authentication required")
	}
	sess, err := s.store.Reader().GetSessionByTokenHash(ctx, hashToken(token))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, connect.NewError(connect.CodeUnauthenticated, "authentication required")
		}
		return 0, connect.Errorf(connect.CodeInternal, "lookup session: %v", err).WithCause(err)
	}
	switch state := ClassifySession(sess, s.now().UnixMilli()); state {
	case SessionHardExpired:
		s.cfg.Logger.Warn("step-up rejected for hard-expired session", "session_id", sess.ID)
		return 0, connect.NewError(connect.CodeUnauthenticated, "authentication required")
	case SessionIdleExpired:
		s.cfg.Logger.Warn("step-up rejected for idle-expired session", "session_id", sess.ID)
		return 0, connect.NewError(connect.CodeUnauthenticated, "authentication required")
	case SessionActiveStepUpStale:
		return 0, connect.NewError(connect.CodePermissionDenied, "step-up required")
	case SessionActiveStepUpFresh:
		return sess.ID, nil
	default:
		return 0, connect.NewError(connect.CodeUnauthenticated, "authentication required")
	}
}

type ownerUser struct {
	displayName string
	credentials []webauthn.Credential
}

func (u ownerUser) WebAuthnID() []byte {
	return ownerWebAuthnID
}

func (u ownerUser) WebAuthnName() string {
	if u.displayName != "" {
		return u.displayName
	}
	return "owner"
}

func (u ownerUser) WebAuthnDisplayName() string {
	if u.displayName != "" {
		return u.displayName
	}
	return "Wicket Owner"
}

func (u ownerUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func hashToken(plaintext string) []byte {
	sum := sha256.Sum256([]byte(plaintext))
	return sum[:]
}

func randomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func generateToken() (plaintext string, hash []byte, err error) {
	plaintext, err = randomBase64URL(32)
	if err != nil {
		return "", nil, err
	}
	return plaintext, hashToken(plaintext), nil
}
