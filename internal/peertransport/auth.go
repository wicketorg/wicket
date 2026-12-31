package peertransport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"time"

	"connectrpc.com/connect/v2"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	serverKeyFetchTimeout = 5 * time.Second
	finalizeDBTimeout     = 5 * time.Second
)

// AudienceMatcher reports whether an envelope audience matches this server.
type AudienceMatcher func(audience string) bool

// VerifiedPeer carries the authenticated sender metadata returned by Authenticator.
type VerifiedPeer struct {
	PeerID    int64
	KeyID     string
	SuiteID   string
	PublicKey []byte
	BaseURL   string
	IsContact bool
}

// AuthRejectReason classifies why inbound peer authentication rejected a request.
type AuthRejectReason uint8

const (
	AuthRejectMalformed AuthRejectReason = iota + 1
	AuthRejectAudience
	AuthRejectUnknownKey
	AuthRejectExpiredKey
	AuthRejectSuiteMismatch
	AuthRejectInvalidSignature
	AuthRejectBlocked
	AuthRejectForbidden
	AuthRejectUnauthorized
	AuthRejectRateLimited
	AuthRejectUnavailable
	AuthRejectInternal
)

var errUnknownSenderKey = errors.New("unknown sender key")

// InboundAuthOutcome is the closed outcome union returned by Authenticator.VerifyOutcome,
// keeping signature-verified known peers distinct from OnUnknownKey-bootstrapped peers.
type InboundAuthOutcome interface{ inboundAuthOutcome() }

// AuthVerified indicates the envelope signature was verified against a known/pinned peer key.
type AuthVerified struct{ Peer VerifiedPeer }

// AuthBootstrapped indicates an unknown sender was verified and bootstrapped via OnUnknownKey.
type AuthBootstrapped struct {
	Peer   VerifiedPeer
	Source string
}

// AuthRejected indicates inbound authentication failed.
type AuthRejected struct {
	Reason AuthRejectReason
	Err    error
}

func (AuthVerified) inboundAuthOutcome()     {}
func (AuthBootstrapped) inboundAuthOutcome() {}
func (AuthRejected) inboundAuthOutcome()     {}

type senderResolution interface{ senderResolution() }

type resolvedKnownPeer struct {
	peer    VerifiedPeer
	blocked bool
}

type resolvedBootstrappedPeer struct {
	peer   VerifiedPeer
	source string
}

type resolvedRejected struct {
	rejected AuthRejected
}

func (resolvedKnownPeer) senderResolution()        {}
func (resolvedBootstrappedPeer) senderResolution() {}
func (resolvedRejected) senderResolution()         {}

// PendingPeerPromoter promotes a group_pending_peers entry on demand via GetServerKey.
type PendingPeerPromoter interface {
	PromotePendingPeerByKeyID(ctx context.Context, expectedKeyID string) (sqlcgen.Peer, sqlcgen.PeerKey, error)
}

// VerifyOptions customizes unknown-key handling for a single RPC.
type VerifyOptions struct {
	AllowPendingPromotion bool
	// OnUnknownKey verifies and unmarshals an unknown sender's envelope (used
	// only by DeliverGroupEvent for bootstrapUnknownJoiner). A non-nil result
	// is treated as already signature-verified so Verify skips duplicate PQ
	// verification.
	OnUnknownKey func(ctx context.Context, env *wicketv1.SignedEnvelope, dst proto.Message) (*VerifiedPeer, error)
}

// AuthenticatorConfig configures an Authenticator.
type AuthenticatorConfig struct {
	Store          *store.Store
	Coder          *peercrypto.EnvelopeCoder
	Registry       *peercrypto.Registry
	PeerClient     *peerclient.Client
	PeerKeyLimiter *edge.Limiter
	PreDialLimiter *edge.Limiter
	Promoter       PendingPeerPromoter
	IsOwnAudience  AudienceMatcher
	Now            func() time.Time
	Logger         *slog.Logger
}

// Authenticator enforces audience, key lookup/deduped pending promotion (with
// pre-dial rate limiting before unauthenticated outbound GetServerKey calls),
// key-rotation grace period and offline rotation-chain catch-up, suite match,
// signature verification, block status, and post-signature peerKeyLimiter for
// the known-peer signed PeerService RPCs.
// GetServerKey (unauthenticated), AcceptInvite (invite-token bootstrap), and
// RotateKey (statement-authenticated rotation) remain in internal/peer.
type Authenticator struct {
	store          *store.Store
	coder          *peercrypto.EnvelopeCoder
	registry       *peercrypto.Registry
	peerClient     *peerclient.Client
	peerKeyLimiter *edge.Limiter
	preDialLimiter *edge.Limiter
	promoter       PendingPeerPromoter
	isOwnAudience  AudienceMatcher
	now            func() time.Time
	logger         *slog.Logger
	promoteGroup   singleflight.Group
	catchupGroup   singleflight.Group
}

type catchupResult struct {
	verified VerifiedPeer
	blocked  bool
}

type promotedPeerResult struct {
	peer sqlcgen.Peer
	key  sqlcgen.PeerKey
}

// NewAuthenticator constructs an Authenticator from cfg.
func NewAuthenticator(cfg AuthenticatorConfig) (*Authenticator, error) {
	if cfg.Store == nil {
		return nil, errors.New("store is required")
	}
	if cfg.IsOwnAudience == nil {
		return nil, errors.New("IsOwnAudience is required")
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	registry := cfg.Registry
	if registry == nil {
		registry = peercrypto.DefaultRegistry()
	}

	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(
			peercrypto.WithRegistry(registry),
			peercrypto.WithClock(nowFn),
		)
	}

	return &Authenticator{
		store:          cfg.Store,
		coder:          coder,
		registry:       registry,
		peerClient:     cfg.PeerClient,
		peerKeyLimiter: cfg.PeerKeyLimiter,
		preDialLimiter: cfg.PreDialLimiter,
		promoter:       cfg.Promoter,
		isOwnAudience:  cfg.IsOwnAudience,
		now:            nowFn,
		logger:         cmp.Or(cfg.Logger, slog.Default()),
	}, nil
}

// Verify authenticates env for procedure and unmarshals the payload into dst.
func (a *Authenticator) Verify(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	procedure string,
	opts VerifyOptions,
	dst proto.Message,
) (VerifiedPeer, error) {
	switch outcome := a.VerifyOutcome(ctx, env, procedure, opts, dst).(type) {
	case AuthVerified:
		return outcome.Peer, nil
	case AuthBootstrapped:
		return outcome.Peer, nil
	case AuthRejected:
		return VerifiedPeer{}, outcome.Err
	default:
		return VerifiedPeer{}, connect.NewError(connect.CodeInternal, "unexpected inbound auth outcome")
	}
}

// VerifyOutcome authenticates env for procedure and returns a closed
// InboundAuthOutcome distinguishing signature-verified peers from bootstrapped peers.
func (a *Authenticator) VerifyOutcome(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	procedure string,
	opts VerifyOptions,
	dst proto.Message,
) InboundAuthOutcome {
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return AuthRejected{
			Reason: AuthRejectMalformed,
			Err:    connect.NewError(connect.CodeUnauthenticated, "missing sender envelope authentication"),
		}
	}
	if !a.isOwnAudience(env.GetAudience()) {
		return AuthRejected{
			Reason: AuthRejectAudience,
			Err:    connect.NewError(connect.CodePermissionDenied, "request is for another server"),
		}
	}

	switch res := a.resolveSender(ctx, env, opts, dst).(type) {
	case resolvedRejected:
		return res.rejected
	case resolvedBootstrappedPeer:
		if a.peerKeyLimiter != nil && !a.peerKeyLimiter.Allow(env.GetKeyId(), a.now()) {
			return AuthRejected{
				Reason: AuthRejectRateLimited,
				Err:    connect.NewError(connect.CodeResourceExhausted, "too many requests from this peer; wait a minute and try again"),
			}
		}
		return AuthBootstrapped{Peer: res.peer, Source: res.source}
	case resolvedKnownPeer:
		if res.peer.SuiteID != env.GetSuiteId() {
			return AuthRejected{
				Reason: AuthRejectSuiteMismatch,
				Err:    connect.NewError(connect.CodeUnauthenticated, "sender key suite mismatch"),
			}
		}
		if verifyErr := a.coder.VerifyAndUnmarshal(
			env,
			procedure,
			peercrypto.DirectionRequest,
			res.peer.PublicKey,
			dst,
		); verifyErr != nil {
			if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
				return AuthRejected{
					Reason: AuthRejectMalformed,
					Err:    connect.NewError(connect.CodeInvalidArgument, "malformed request payload"),
				}
			}
			return AuthRejected{
				Reason: AuthRejectInvalidSignature,
				Err:    connect.NewError(connect.CodeUnauthenticated, "invalid request signature"),
			}
		}
		if res.blocked {
			return AuthRejected{
				Reason: AuthRejectBlocked,
				Err:    connect.NewError(connect.CodePermissionDenied, "peer is blocked"),
			}
		}
		if a.peerKeyLimiter != nil && !a.peerKeyLimiter.Allow(env.GetKeyId(), a.now()) {
			return AuthRejected{
				Reason: AuthRejectRateLimited,
				Err:    connect.NewError(connect.CodeResourceExhausted, "too many requests from this peer; wait a minute and try again"),
			}
		}
		return AuthVerified{Peer: res.peer}
	default:
		return AuthRejected{
			Reason: AuthRejectInternal,
			Err:    connect.NewError(connect.CodeInternal, "unexpected sender resolution state"),
		}
	}
}

func (a *Authenticator) resolveSender(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	opts VerifyOptions,
	dst proto.Message,
) senderResolution {
	peerKey, err := a.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	if err == nil {
		if !IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: peerKey.ValidUntil}, a.now().UnixMilli()) {
			return resolvedRejected{AuthRejected{
				Reason: AuthRejectExpiredKey,
				Err:    connect.NewError(connect.CodeUnauthenticated, "sender key has expired after rotation"),
			}}
		}
		vp, decErr := a.verifiedPeerFromRow(peerKey)
		if decErr != nil {
			return resolvedRejected{AuthRejected{
				Reason: AuthRejectInternal,
				Err:    connect.Errorf(connect.CodeInternal, "decrypt sender peer: %v", decErr).WithCause(decErr),
			}}
		}
		return resolvedKnownPeer{peer: vp, blocked: peerKey.IsBlocked != 0}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return resolvedRejected{AuthRejected{
			Reason: AuthRejectInternal,
			Err:    connect.Errorf(connect.CodeInternal, "lookup sender key: %v", err).WithCause(err),
		}}
	}

	if opts.AllowPendingPromotion {
		_, pendErr := a.store.Reader().GetGroupPendingPeerByKeyID(ctx, env.GetKeyId())
		switch {
		case pendErr == nil:
			if a.preDialLimiter != nil && !a.preDialLimiter.Allow(env.GetKeyId(), a.now()) {
				return resolvedRejected{AuthRejected{
					Reason: AuthRejectRateLimited,
					Err:    connect.NewError(connect.CodeResourceExhausted, "too many requests for this pending peer; wait a minute and try again"),
				}}
			}
			promoted, blocked, promErr := a.promotePendingPeer(ctx, env.GetKeyId())
			if promErr != nil {
				return resolvedRejected{rejectFromConnectErr(promErr)}
			}
			return resolvedKnownPeer{peer: promoted, blocked: blocked}
		case errors.Is(pendErr, sql.ErrNoRows):
			// Re-check peer_keys once in case a concurrent promotion completed
			// between the two reader queries.
			recheckKey, recheckErr := a.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
			switch {
			case recheckErr == nil:
				if !IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: recheckKey.ValidUntil}, a.now().UnixMilli()) {
					return resolvedRejected{AuthRejected{
						Reason: AuthRejectExpiredKey,
						Err:    connect.NewError(connect.CodeUnauthenticated, "sender key has expired after rotation"),
					}}
				}
				vp, decErr := a.verifiedPeerFromRow(recheckKey)
				if decErr != nil {
					return resolvedRejected{AuthRejected{
						Reason: AuthRejectInternal,
						Err:    connect.Errorf(connect.CodeInternal, "decrypt sender peer: %v", decErr).WithCause(decErr),
					}}
				}
				return resolvedKnownPeer{peer: vp, blocked: recheckKey.IsBlocked != 0}
			case errors.Is(recheckErr, sql.ErrNoRows):
				// Fall through to rotation catch-up / OnUnknownKey.
			default:
				return resolvedRejected{AuthRejected{
					Reason: AuthRejectInternal,
					Err:    connect.Errorf(connect.CodeInternal, "recheck sender key: %v", recheckErr).WithCause(recheckErr),
				}}
			}
		default:
			return resolvedRejected{AuthRejected{
				Reason: AuthRejectInternal,
				Err:    connect.Errorf(connect.CodeInternal, "lookup pending sender peer: %v", pendErr).WithCause(pendErr),
			}}
		}
	}

	if caughtUp, blocked, handled, catchErr := a.tryRotationCatchup(ctx, env); handled {
		if catchErr != nil {
			return resolvedRejected{rejectFromConnectErr(catchErr)}
		}
		return resolvedKnownPeer{peer: caughtUp, blocked: blocked}
	}

	if opts.OnUnknownKey == nil {
		return resolvedRejected{AuthRejected{
			Reason: AuthRejectUnknownKey,
			Err:    connect.NewError(connect.CodeUnauthenticated, "unknown sender key"),
		}}
	}
	if a.preDialLimiter != nil && !a.preDialLimiter.Allow(env.GetKeyId(), a.now()) {
		return resolvedRejected{AuthRejected{
			Reason: AuthRejectRateLimited,
			Err:    connect.NewError(connect.CodeResourceExhausted, "too many requests from this unknown key; wait a minute and try again"),
		}}
	}
	bootstrapped, bootErr := opts.OnUnknownKey(ctx, env, dst)
	if bootErr != nil {
		return resolvedRejected{rejectFromConnectErr(bootErr)}
	}
	if bootstrapped == nil {
		return resolvedRejected{AuthRejected{
			Reason: AuthRejectUnknownKey,
			Err:    connect.NewError(connect.CodeUnauthenticated, "unknown sender key"),
		}}
	}
	return resolvedBootstrappedPeer{peer: *bootstrapped, source: "on_unknown_key"}
}

func rejectFromConnectErr(err error) AuthRejected {
	switch connect.CodeOf(err) {
	case connect.CodeResourceExhausted:
		return AuthRejected{Reason: AuthRejectRateLimited, Err: err}
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeCanceled:
		return AuthRejected{Reason: AuthRejectUnavailable, Err: err}
	case connect.CodePermissionDenied:
		return AuthRejected{Reason: AuthRejectForbidden, Err: err}
	case connect.CodeInvalidArgument:
		return AuthRejected{Reason: AuthRejectMalformed, Err: err}
	case connect.CodeUnauthenticated:
		if errors.Is(err, errUnknownSenderKey) {
			return AuthRejected{Reason: AuthRejectUnknownKey, Err: err}
		}
		return AuthRejected{Reason: AuthRejectUnauthorized, Err: err}
	default:
		return AuthRejected{Reason: AuthRejectInternal, Err: err}
	}
}

func (a *Authenticator) promotePendingPeer(ctx context.Context, expectedKeyID string) (VerifiedPeer, bool, error) {
	if a.promoter == nil {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnavailable, "peer key verification unavailable")
	}

	ch := a.promoteGroup.DoChan(expectedKeyID, func() (any, error) {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), serverKeyFetchTimeout)
		defer cancel()

		promotedPeer, promotedKey, err := a.promoter.PromotePendingPeerByKeyID(fetchCtx, expectedKeyID)
		if err != nil {
			return nil, err
		}
		return promotedPeerResult{peer: promotedPeer, key: promotedKey}, nil
	})

	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeDeadlineExceeded, "request deadline exceeded").WithCause(ctx.Err())
		}
		return VerifiedPeer{}, false, connect.NewError(connect.CodeCanceled, "request canceled").WithCause(ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return a.handlePromoteError(ctx, expectedKeyID, res.Err)
		}
		r, ok := res.Val.(promotedPeerResult)
		if !ok {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeInternal, "unexpected promotion result")
		}
		baseURL, decErr := a.store.DecryptPeerBaseURL(r.peer.BaseUrlBlindIndex, r.peer.BaseUrlCiphertext, r.peer.BaseUrlNonce)
		if decErr != nil {
			return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "decrypt promoted peer base_url: %v", decErr).WithCause(decErr)
		}
		return VerifiedPeer{
			PeerID:    r.peer.ID,
			KeyID:     r.key.KeyID,
			SuiteID:   r.key.SuiteID,
			PublicKey: r.key.PublicKey,
			BaseURL:   baseURL,
			IsContact: r.peer.IsContact != 0,
		}, r.peer.IsBlocked != 0, nil
	}
}

func (a *Authenticator) handlePromoteError(ctx context.Context, expectedKeyID string, err error) (VerifiedPeer, bool, error) {
	if errors.Is(err, sql.ErrNoRows) {
		if existing, lookupErr := a.store.Reader().GetPeerWithKeyByKeyID(ctx, expectedKeyID); lookupErr == nil {
			vp, decErr := a.verifiedPeerFromRow(existing)
			if decErr != nil {
				return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "decrypt sender peer: %v", decErr).WithCause(decErr)
			}
			return vp, existing.IsBlocked != 0, nil
		}
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown sender key").WithCause(errUnknownSenderKey)
	}
	if errors.Is(err, ErrPermanent) || peerclient.IsPermanentPeerError(err) {
		return VerifiedPeer{}, false, connect.Errorf(connect.CodeUnauthenticated, "peer server key verification failed: %v", err).WithCause(err)
	}
	return VerifiedPeer{}, false, connect.Errorf(connect.CodeUnavailable, "peer server key temporarily unreachable: %v", err).WithCause(err)
}

func (a *Authenticator) tryRotationCatchup(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
) (vp VerifiedPeer, blocked bool, handled bool, err error) {
	if a.peerClient == nil || env.GetSenderBaseUrl() == "" {
		return VerifiedPeer{}, false, false, nil
	}
	normURL, normErr := peerclient.NormalizeBaseURL(env.GetSenderBaseUrl())
	if normErr != nil {
		return VerifiedPeer{}, false, false, nil //nolint:nilerr // invalid sender_base_url hint simply skips rotation catch-up
	}

	peerRow, lookupErr := a.store.Reader().GetPeerByBaseURLBlindIndex(ctx, a.store.PeerBaseURLBlindIndex(normURL))
	if lookupErr != nil {
		if errors.Is(lookupErr, sql.ErrNoRows) {
			return VerifiedPeer{}, false, false, nil
		}
		return VerifiedPeer{}, false, true, connect.Errorf(connect.CodeInternal, "lookup peer for rotation catch-up: %v", lookupErr).WithCause(lookupErr)
	}
	if peerRow.IsBlocked != 0 {
		return VerifiedPeer{}, false, true, connect.NewError(connect.CodeUnauthenticated, "unknown sender key").WithCause(errUnknownSenderKey)
	}
	if cacheErr := a.CheckPreDialCache(normURL, env.GetKeyId()); cacheErr != nil {
		return VerifiedPeer{}, false, true, cacheErr
	}

	if a.preDialLimiter != nil && !a.preDialLimiter.Allow(normURL, a.now()) {
		return VerifiedPeer{}, false, true, connect.NewError(connect.CodeResourceExhausted, "too many key catch-up requests for this peer; wait a minute and try again")
	}

	ch := a.catchupGroup.DoChan(normURL+"\x00"+env.GetKeyId(), func() (any, error) {
		return a.performRotationCatchup(context.WithoutCancel(ctx), peerRow, normURL, env.GetKeyId(), env.GetSuiteId())
	})

	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return VerifiedPeer{}, false, true, connect.NewError(connect.CodeDeadlineExceeded, "request deadline exceeded").WithCause(ctx.Err())
		}
		return VerifiedPeer{}, false, true, connect.NewError(connect.CodeCanceled, "request canceled").WithCause(ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return VerifiedPeer{}, false, true, res.Err
		}
		cr, ok := res.Val.(catchupResult)
		if !ok {
			return VerifiedPeer{}, false, true, connect.NewError(connect.CodeInternal, "unexpected key catch-up result")
		}
		return cr.verified, cr.blocked, true, nil
	}
}

// ResolveResponseKey resolves the signing key for respEnv returned by peerBaseURL
// for peerKey.PeerID. When respEnv.GetKeyId() differs from peerKey.KeyID, it
// checks peer_keys for an existing valid non-expired key belonging to the same
// peer; if unknown, it runs singleflight-deduped, active-key-anchored
// GetServerKey rotation catch-up and pins the verified rotated key(s).
func (a *Authenticator) ResolveResponseKey(
	ctx context.Context,
	peerKey sqlcgen.PeerKey,
	peerBaseURL string,
	respEnv *wicketv1.SignedEnvelope,
) (sqlcgen.PeerKey, error) {
	if subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(peerKey.KeyID)) == 1 {
		if respEnv.GetSuiteId() != peerKey.SuiteID {
			return sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnauthenticated, "peer response key suite mismatch")
		}
		return peerKey, nil
	}
	if peerKey.PeerID == 0 {
		return sqlcgen.PeerKey{}, connect.NewError(connect.CodeUnauthenticated, "peer response key did not match pinned peer key")
	}
	vp, _, err := a.ResolvePeerKeyForRotation(ctx, peerKey.PeerID, peerBaseURL, respEnv.GetKeyId(), respEnv.GetSuiteId())
	if err != nil {
		return sqlcgen.PeerKey{}, err
	}
	return sqlcgen.PeerKey{
		PeerID:    vp.PeerID,
		SuiteID:   vp.SuiteID,
		KeyID:     vp.KeyID,
		PublicKey: vp.PublicKey,
	}, nil
}

// ResolvePeerKeyForRotation looks up keyID for peerID (rejecting keys belonging
// to a different peer or expired past their rotation grace period) and, if
// unknown, runs singleflight-deduped, active-key-anchored GetServerKey catch-up
// against peerBaseURL.
func (a *Authenticator) ResolvePeerKeyForRotation(
	ctx context.Context,
	peerID int64,
	peerBaseURL string,
	keyID string,
	suiteID string,
) (VerifiedPeer, bool, error) {
	if keyID == "" || suiteID == "" {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "missing peer key metadata")
	}
	existing, err := a.store.Reader().GetPeerWithKeyByKeyID(ctx, keyID)
	if err == nil {
		if existing.PeerID != peerID {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "sender key belongs to a different peer")
		}
		if existing.SuiteID != suiteID {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "sender key suite mismatch")
		}
		if !IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: existing.ValidUntil}, a.now().UnixMilli()) {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "sender key has expired after rotation")
		}
		vp, decErr := a.verifiedPeerFromRow(existing)
		if decErr != nil {
			return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "decrypt sender peer: %v", decErr).WithCause(decErr)
		}
		return vp, existing.IsBlocked != 0, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "lookup peer key: %v", err).WithCause(err)
	}
	if a.peerClient == nil || peerBaseURL == "" {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown peer key")
	}
	normURL, normErr := peerclient.NormalizeBaseURL(peerBaseURL)
	if normErr != nil {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "invalid peer base_url for key catch-up")
	}
	peerRow, pErr := a.store.Reader().GetPeerByID(ctx, peerID)
	if pErr != nil {
		if errors.Is(pErr, sql.ErrNoRows) {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown peer")
		}
		return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "lookup peer for key catch-up: %v", pErr).WithCause(pErr)
	}
	if !bytes.Equal(peerRow.BaseUrlBlindIndex, a.store.PeerBaseURLBlindIndex(normURL)) {
		return VerifiedPeer{}, false, connect.NewError(connect.CodePermissionDenied, "peer base_url does not match pinned peer")
	}
	if peerRow.IsBlocked != 0 {
		return VerifiedPeer{}, true, connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}
	if a.preDialLimiter != nil && !a.preDialLimiter.Allow(normURL, a.now()) {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeResourceExhausted, "too many key catch-up requests for this peer; wait a minute and try again")
	}

	ch := a.catchupGroup.DoChan(normURL+"\x00"+keyID, func() (any, error) {
		return a.performRotationCatchup(context.WithoutCancel(ctx), peerRow, normURL, keyID, suiteID)
	})

	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeDeadlineExceeded, "request deadline exceeded").WithCause(ctx.Err())
		}
		return VerifiedPeer{}, false, connect.NewError(connect.CodeCanceled, "request canceled").WithCause(ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return VerifiedPeer{}, false, res.Err
		}
		cr, ok := res.Val.(catchupResult)
		if !ok {
			return VerifiedPeer{}, false, connect.NewError(connect.CodeInternal, "unexpected key catch-up result")
		}
		return cr.verified, cr.blocked, nil
	}
}

func (a *Authenticator) lookupExistingPinnedKey(
	ctx context.Context,
	peerRow sqlcgen.Peer,
	keyID string,
	suiteID string,
) (catchupResult, bool, error) {
	existing, err := a.store.Reader().GetPeerWithKeyByKeyID(ctx, keyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return catchupResult{}, false, nil
		}
		return catchupResult{}, true, connect.Errorf(connect.CodeInternal, "lookup pinned peer key: %v", err).WithCause(err)
	}
	if existing.PeerID != peerRow.ID {
		return catchupResult{}, true, connect.NewError(connect.CodeUnauthenticated, "sender key belongs to a different peer")
	}
	if existing.SuiteID != suiteID {
		return catchupResult{}, true, connect.NewError(connect.CodeUnauthenticated, "sender key suite mismatch")
	}
	if !IsPeerKeyValid(sqlcgen.PeerKey{ValidUntil: existing.ValidUntil}, a.now().UnixMilli()) {
		return catchupResult{}, true, connect.NewError(connect.CodeUnauthenticated, "sender key has expired after rotation")
	}
	vp, decErr := a.verifiedPeerFromRow(existing)
	if decErr != nil {
		return catchupResult{}, true, connect.Errorf(connect.CodeInternal, "decrypt sender peer: %v", decErr).WithCause(decErr)
	}
	return catchupResult{verified: vp, blocked: existing.IsBlocked != 0}, true, nil
}

func (a *Authenticator) performRotationCatchup(
	parentCtx context.Context,
	peerRow sqlcgen.Peer,
	normURL string,
	keyID string,
	suiteID string,
) (catchupResult, error) {
	// Re-check in case RotateKey or another catch-up pinned this key concurrently.
	if res, found, err := a.lookupExistingPinnedKey(parentCtx, peerRow, keyID, suiteID); found {
		return res, err
	}

	fetchCtx, cancel := context.WithTimeout(parentCtx, serverKeyFetchTimeout)
	defer cancel()

	verified, fetchErr := a.peerClient.FetchVerifiedServerKey(fetchCtx, normURL, "")
	if fetchErr != nil {
		a.logger.Warn("rotate_key_catchup_result",
			"outcome", "rejected",
			"peer_id", peerRow.PublicID,
			"new_key_id", keyID,
			"error", peerclient.LocalErrorMessage(fetchErr),
		)
		if peerclient.IsPermanentPeerError(fetchErr) {
			return catchupResult{}, connect.NewError(connect.CodeUnauthenticated, "key rotation catch-up verification failed")
		}
		return catchupResult{}, connect.NewError(connect.CodeUnavailable, "peer server key temporarily unreachable")
	}
	if verified.OwnerE2EEBinding != nil {
		if bindErr := peercrypto.VerifyOwnerE2EEBinding(a.registry, verified.SuiteID, verified.PublicKey, verified.OwnerE2EEBinding); bindErr != nil {
			a.logger.Warn("rotate_key_catchup_result",
				"outcome", "rejected",
				"peer_id", peerRow.PublicID,
				"new_key_id", keyID,
				"reason", "invalid_owner_e2ee_binding",
			)
			return catchupResult{}, connect.NewError(connect.CodeUnauthenticated, "invalid owner E2EE binding in GetServerKey response")
		}
	}

	// Re-check after the network fetch in case an inbound RotateKey pinned this key concurrently.
	if res, found, err := a.lookupExistingPinnedKey(fetchCtx, peerRow, keyID, suiteID); found {
		return res, err
	}

	pinnedKeys, listErr := a.store.Reader().ListPeerKeysByPeerID(fetchCtx, peerRow.ID)
	if listErr != nil {
		return catchupResult{}, connect.Errorf(connect.CodeInternal, "list pinned peer keys: %v", listErr).WithCause(listErr)
	}

	var hops []peercrypto.VerifiedRotation
	for _, pk := range slices.Backward(pinnedKeys) {
		if pk.ValidUntil.Valid {
			continue
		}
		candidate, verifyErr := peercrypto.VerifyRotationChain(a.registry, pk.SuiteID, pk.PublicKey, verified.RotationChain, keyID)
		if verifyErr == nil {
			hops = candidate
			break
		}
	}
	if len(hops) == 0 {
		// Re-check in case RotateKey committed between the pre-list check and ListPeerKeysByPeerID.
		if res, found, err := a.lookupExistingPinnedKey(fetchCtx, peerRow, keyID, suiteID); found {
			return res, err
		}
		a.logger.Warn("rotate_key_catchup_result",
			"outcome", "rejected",
			"peer_id", peerRow.PublicID,
			"new_key_id", keyID,
			"reason", "unlinked_or_invalid_chain",
		)
		return catchupResult{}, connect.NewError(connect.CodeUnauthenticated, "rotation chain does not link active peer key")
	}

	targetHop := hops[len(hops)-1]
	if targetHop.SuiteID != suiteID {
		a.logger.Warn("rotate_key_catchup_result",
			"outcome", "rejected",
			"peer_id", peerRow.PublicID,
			"new_key_id", keyID,
			"reason", "suite_mismatch",
		)
		return catchupResult{}, connect.NewError(connect.CodeUnauthenticated, "sender key suite mismatch")
	}

	nowMs := a.now().UnixMilli()
	var applyRes ApplyVerifiedRotationResult
	dbCtx, dbCancel := context.WithTimeout(parentCtx, finalizeDBTimeout)
	defer dbCancel()
	txErr := a.store.WithTx(dbCtx, func(q *sqlcgen.Queries) error {
		var err error
		applyRes, err = ApplyVerifiedRotationTx(dbCtx, a.store, q, peerRow.ID, peerRow.PublicID, hops, nowMs)
		return err
	})
	if txErr != nil {
		if errors.Is(txErr, ErrRotationOldKeyRetired) {
			if res, found, err := a.lookupExistingPinnedKey(dbCtx, peerRow, keyID, suiteID); found {
				return res, err
			}
		}
		if errors.Is(txErr, ErrRotationPeerConflict) || errors.Is(txErr, ErrRotationOldKeyRetired) {
			return catchupResult{}, connect.NewError(connect.CodeUnauthenticated, "rotation chain does not link active peer key")
		}
		return catchupResult{}, connect.Errorf(connect.CodeInternal, "persist rotated peer key: %v", txErr).WithCause(txErr)
	}
	if applyRes.BrokerEventID > 0 {
		a.store.Broker().Notify(applyRes.BrokerEventID)
	}
	a.logger.Info("rotate_key_catchup_result",
		"outcome", "accepted",
		"peer_id", peerRow.PublicID,
		"old_key_id", applyRes.OldKeyID,
		"new_key_id", applyRes.NewKeyID,
		"hops", len(hops),
		"newly_pinned", applyRes.NewlyPinned,
	)

	return catchupResult{
		verified: VerifiedPeer{
			PeerID:    peerRow.ID,
			KeyID:     targetHop.NewKeyID,
			SuiteID:   targetHop.SuiteID,
			PublicKey: targetHop.NewPublicKey,
			BaseURL:   verified.BaseURL,
			IsContact: peerRow.IsContact != 0,
		},
		blocked: peerRow.IsBlocked != 0,
	}, nil
}

// CheckPreDialCache checks the peer client's negative, mismatch, and positive
// server-key caches before consuming preDialLimiter for an unauthenticated
// sender_base_url hint. Negative cache hits and stale positive-cache misses
// return retryable CodeUnavailable so legitimate key rotations within the
// positive cache TTL are never permanently dropped; confirmed dial mismatches
// return CodeUnauthenticated.
func (a *Authenticator) CheckPreDialCache(normURL, keyID string) error {
	if a.peerClient == nil || normURL == "" {
		return nil
	}
	entry, ok := a.peerClient.LookupServerKeyCache(normURL, keyID)
	if !ok {
		return nil
	}
	switch entry.Kind {
	case peerclient.ServerKeyCacheNegative:
		return connect.NewError(connect.CodeUnavailable, "peer server key fetch failed recently; retry later")
	case peerclient.ServerKeyCacheMismatch:
		return connect.NewError(connect.CodeUnauthenticated, "sender key did not match peer server key")
	case peerclient.ServerKeyCachePositive:
		if keyID != "" && entry.Key != nil && !cachedKeyMatchesOrLinks(*entry.Key, keyID) {
			return connect.NewError(connect.CodeUnavailable, "sender key not matched by cached peer server key; retry later")
		}
		return nil
	default:
		return nil
	}
}

// IsCachedKeyMismatch reports whether normURL has a fresh cached verified
// server key that neither matches keyID nor references it in its rotation
// chain. Callers handling unauthenticated sender_base_url hints check this
// before consuming preDialLimiter so spoofed hints cannot exhaust a peer's
// catch-up budget.
func (a *Authenticator) IsCachedKeyMismatch(normURL, keyID string) bool {
	if a.peerClient == nil || keyID == "" {
		return false
	}
	cached, ok := a.peerClient.CachedServerKey(normURL)
	if !ok {
		return false
	}
	return !cachedKeyMatchesOrLinks(cached, keyID)
}

func cachedKeyMatchesOrLinks(cached peerclient.VerifiedServerKey, keyID string) bool {
	if subtle.ConstantTimeCompare([]byte(cached.KeyID), []byte(keyID)) == 1 {
		return true
	}
	for _, stmt := range cached.RotationChain {
		if stmt == nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(stmt.GetOldKeyId()), []byte(keyID)) == 1 {
			return true
		}
		if len(stmt.GetNewPublicKey()) > 0 && stmt.GetSuiteId() != "" {
			if subtle.ConstantTimeCompare([]byte(peercrypto.KeyID(stmt.GetSuiteId(), stmt.GetNewPublicKey())), []byte(keyID)) == 1 {
				return true
			}
		}
	}
	return false
}

func (a *Authenticator) verifiedPeerFromRow(row sqlcgen.GetPeerWithKeyByKeyIDRow) (VerifiedPeer, error) {
	baseURL, err := a.store.DecryptPeerBaseURL(row.BaseUrlBlindIndex, row.BaseUrlCiphertext, row.BaseUrlNonce)
	if err != nil {
		return VerifiedPeer{}, err
	}
	return VerifiedPeer{
		PeerID:    row.PeerID,
		KeyID:     row.KeyID,
		SuiteID:   row.SuiteID,
		PublicKey: row.PublicKey,
		BaseURL:   baseURL,
		IsContact: row.IsContact != 0,
	}, nil
}
