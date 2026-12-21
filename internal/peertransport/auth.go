package peertransport

import (
	"context"
	"database/sql"
	"errors"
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

const serverKeyFetchTimeout = 5 * time.Second

// AudienceMatcher reports whether an envelope audience matches this server.
type AudienceMatcher func(audience string) bool

// VerifiedPeer carries the authenticated sender metadata returned by Authenticator.Verify.
type VerifiedPeer struct {
	PeerID       int64
	KeyID        string
	SuiteID      string
	PublicKey    []byte
	BaseURL      string
	IsContact    bool
	Bootstrapped bool // true when verified via OnUnknownKey (skipping duplicate signature verification)
}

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
	PeerKeyLimiter *edge.Limiter
	PreDialLimiter *edge.Limiter
	Promoter       PendingPeerPromoter
	IsOwnAudience  AudienceMatcher
	Now            func() time.Time
	// IsPermanentPromotionError reports whether an error returned by Promoter
	// is permanent and should map to CodeUnauthenticated instead of CodeUnavailable.
	IsPermanentPromotionError func(error) bool
}

// Authenticator enforces audience, key lookup/deduped pending promotion (with
// pre-dial rate limiting before unauthenticated outbound GetServerKey calls),
// suite match, signature verification, block status, and post-signature
// peerKeyLimiter for the 6 known-peer signed PeerService RPCs.
// GetServerKey (unauthenticated) and AcceptInvite (invite-token bootstrap)
// remain in internal/peer.
type Authenticator struct {
	store                     *store.Store
	coder                     *peercrypto.EnvelopeCoder
	peerKeyLimiter            *edge.Limiter
	preDialLimiter            *edge.Limiter
	promoter                  PendingPeerPromoter
	isOwnAudience             AudienceMatcher
	now                       func() time.Time
	isPermanentPromotionError func(error) bool
	promoteGroup              singleflight.Group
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

	coder := cfg.Coder
	if coder == nil {
		coder = peercrypto.NewEnvelopeCoder(peercrypto.WithClock(nowFn))
	}

	return &Authenticator{
		store:                     cfg.Store,
		coder:                     coder,
		peerKeyLimiter:            cfg.PeerKeyLimiter,
		preDialLimiter:            cfg.PreDialLimiter,
		promoter:                  cfg.Promoter,
		isOwnAudience:             cfg.IsOwnAudience,
		now:                       nowFn,
		isPermanentPromotionError: cfg.IsPermanentPromotionError,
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
	if env == nil || env.GetKeyId() == "" || env.GetSuiteId() == "" || len(env.GetSignature()) == 0 {
		return VerifiedPeer{}, connect.NewError(connect.CodeUnauthenticated, "missing sender envelope authentication")
	}
	if !a.isOwnAudience(env.GetAudience()) {
		return VerifiedPeer{}, connect.NewError(connect.CodePermissionDenied, "request is for another server")
	}

	sender, senderBlocked, err := a.resolveSender(ctx, env, opts, dst)
	if err != nil {
		return VerifiedPeer{}, err
	}

	if !sender.Bootstrapped {
		if sender.SuiteID != env.GetSuiteId() {
			return VerifiedPeer{}, connect.NewError(connect.CodeUnauthenticated, "sender key suite mismatch")
		}
		if verifyErr := a.coder.VerifyAndUnmarshal(
			env,
			procedure,
			peercrypto.DirectionRequest,
			sender.PublicKey,
			dst,
		); verifyErr != nil {
			if errors.Is(verifyErr, peercrypto.ErrInvalidEnvelope) {
				return VerifiedPeer{}, connect.NewError(connect.CodeInvalidArgument, "malformed request payload")
			}
			return VerifiedPeer{}, connect.NewError(connect.CodeUnauthenticated, "invalid request signature")
		}
	}

	if senderBlocked {
		return VerifiedPeer{}, connect.NewError(connect.CodePermissionDenied, "peer is blocked")
	}
	if a.peerKeyLimiter != nil && !a.peerKeyLimiter.Allow(env.GetKeyId(), a.now()) {
		return VerifiedPeer{}, connect.NewError(connect.CodeResourceExhausted, "too many requests from this peer; wait a minute and try again")
	}

	return sender, nil
}

func (a *Authenticator) resolveSender(
	ctx context.Context,
	env *wicketv1.SignedEnvelope,
	opts VerifyOptions,
	dst proto.Message,
) (VerifiedPeer, bool, error) {
	peerKey, err := a.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
	if err == nil {
		return verifiedPeerFromRow(peerKey), peerKey.IsBlocked != 0, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "lookup sender key: %v", err).WithCause(err)
	}

	if opts.AllowPendingPromotion {
		_, pendErr := a.store.Reader().GetGroupPendingPeerByKeyID(ctx, env.GetKeyId())
		switch {
		case pendErr == nil:
			if a.preDialLimiter != nil && !a.preDialLimiter.Allow(env.GetKeyId(), a.now()) {
				return VerifiedPeer{}, false, connect.NewError(connect.CodeResourceExhausted, "too many requests for this pending peer; wait a minute and try again")
			}
			promoted, blocked, promErr := a.promotePendingPeer(ctx, env.GetKeyId())
			if promErr != nil {
				return VerifiedPeer{}, false, promErr
			}
			return promoted, blocked, nil
		case errors.Is(pendErr, sql.ErrNoRows):
			// Re-check peer_keys once in case a concurrent promotion completed
			// between the two reader queries.
			recheckKey, recheckErr := a.store.Reader().GetPeerWithKeyByKeyID(ctx, env.GetKeyId())
			switch {
			case recheckErr == nil:
				return verifiedPeerFromRow(recheckKey), recheckKey.IsBlocked != 0, nil
			case errors.Is(recheckErr, sql.ErrNoRows):
				// Fall through to OnUnknownKey / unknown sender key.
			default:
				return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "recheck sender key: %v", recheckErr).WithCause(recheckErr)
			}
		default:
			return VerifiedPeer{}, false, connect.Errorf(connect.CodeInternal, "lookup pending sender peer: %v", pendErr).WithCause(pendErr)
		}
	}

	if opts.OnUnknownKey == nil {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
	}
	if a.preDialLimiter != nil && !a.preDialLimiter.Allow(env.GetKeyId(), a.now()) {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeResourceExhausted, "too many requests from this unknown key; wait a minute and try again")
	}
	bootstrapped, bootErr := opts.OnUnknownKey(ctx, env, dst)
	if bootErr != nil {
		return VerifiedPeer{}, false, bootErr
	}
	if bootstrapped == nil {
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
	}
	bootstrapped.Bootstrapped = true
	return *bootstrapped, false, nil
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
		return VerifiedPeer{
			PeerID:    r.peer.ID,
			KeyID:     r.key.KeyID,
			SuiteID:   r.key.SuiteID,
			PublicKey: r.key.PublicKey,
			BaseURL:   r.peer.BaseUrl,
			IsContact: r.peer.IsContact != 0,
		}, r.peer.IsBlocked != 0, nil
	}
}

func (a *Authenticator) handlePromoteError(ctx context.Context, expectedKeyID string, err error) (VerifiedPeer, bool, error) {
	if errors.Is(err, sql.ErrNoRows) {
		if existing, lookupErr := a.store.Reader().GetPeerWithKeyByKeyID(ctx, expectedKeyID); lookupErr == nil {
			return verifiedPeerFromRow(existing), existing.IsBlocked != 0, nil
		}
		return VerifiedPeer{}, false, connect.NewError(connect.CodeUnauthenticated, "unknown sender key")
	}
	if peerclient.IsPermanentPeerError(err) || (a.isPermanentPromotionError != nil && a.isPermanentPromotionError(err)) {
		return VerifiedPeer{}, false, connect.Errorf(connect.CodeUnauthenticated, "peer server key verification failed: %v", err).WithCause(err)
	}
	return VerifiedPeer{}, false, connect.Errorf(connect.CodeUnavailable, "peer server key temporarily unreachable: %v", err).WithCause(err)
}

func verifiedPeerFromRow(row sqlcgen.GetPeerWithKeyByKeyIDRow) VerifiedPeer {
	return VerifiedPeer{
		PeerID:    row.PeerID,
		KeyID:     row.KeyID,
		SuiteID:   row.SuiteID,
		PublicKey: row.PublicKey,
		BaseURL:   row.BaseUrl,
		IsContact: row.IsContact != 0,
	}
}
