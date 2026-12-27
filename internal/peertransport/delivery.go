package peertransport

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	// DefaultMaxWorkers bounds concurrent outbound peer deliveries.
	DefaultMaxWorkers = 8

	// DefaultMaxInFlightPerPeer caps concurrent deliveries to a single peer.
	DefaultMaxInFlightPerPeer = 2

	// DefaultBaseBackoff is the initial retry delay after a transient failure.
	DefaultBaseBackoff = 2 * time.Second

	// DefaultMaxBackoff caps the exponential retry delay.
	DefaultMaxBackoff = 15 * time.Minute

	// DefaultPollInterval is the upper bound between idle queue checks.
	DefaultPollInterval = 5 * time.Second

	maxBackoffShiftBits = 30
)

// ErrPermanent wraps delivery errors that must fail immediately without retry.
var ErrPermanent = errors.New("permanent peer delivery failure")

// Permanent wraps err so outbound delivery workers treat it as a permanent failure.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrPermanent, err)
}

// PendingPeerMaterializer materializes matching group_pending_peers rows into
// conversation_members inside an active transaction when a peer is verified,
// and wakes the control outbox worker when follow-up fan-out is enqueued.
type PendingPeerMaterializer interface {
	MaterializePendingPeersTx(
		ctx context.Context,
		q *sqlcgen.Queries,
		peerID int64,
		keyID string,
		baseURL string,
		nowMs int64,
	) (brokerEventIDs []int64, wakeOutbox bool, err error)
	Wake()
}

// NewAudienceMatcher returns an AudienceMatcher matching normalized HTTPS
// equality with publicURL. An invalid publicURL produces a matcher that always
// returns false.
func NewAudienceMatcher(publicURL string) AudienceMatcher {
	normOwn, err := peerclient.NormalizeBaseURL(publicURL)
	if err != nil {
		return func(string) bool { return false }
	}
	return func(audience string) bool {
		if audience == normOwn {
			return true
		}
		normAud, audErr := peerclient.NormalizeBaseURL(audience)
		return audErr == nil && normAud == normOwn
	}
}

// EqualJitterBackoff returns an equal-jitter exponential backoff delay in
// [delay/2, delay) for a 1-indexed attempt, capped at maxBackoff.
func EqualJitterBackoff(attempt int64, baseBackoff, maxBackoff time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}
	if maxBackoff <= 0 {
		maxBackoff = DefaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	shift := min(attempt-1, maxBackoffShiftBits)
	delay := baseBackoff
	for range shift {
		if delay >= maxBackoff/2 {
			delay = maxBackoff
			break
		}
		delay *= 2
	}
	delay = min(delay, maxBackoff)

	// Equal jitter spreads retries across [delay/2, delay) without exceeding maxBackoff.
	half := delay / 2
	if half <= 0 {
		return delay
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(half)))
	if err != nil {
		return delay
	}
	return half + time.Duration(n.Int64())
}

// DeliveryEngineConfig configures a DeliveryEngine.
type DeliveryEngineConfig[Row any] struct {
	// Name identifies this queue in log messages (e.g. "outbox", "control_outbox").
	Name string

	// MaxWorkers bounds concurrent deliveries. Defaults to DefaultMaxWorkers (8).
	MaxWorkers int

	// MaxInFlightPerPeer caps concurrent deliveries per peer.
	// Defaults to DefaultMaxInFlightPerPeer (2).
	MaxInFlightPerPeer int

	// BaseBackoff sets the initial exponential backoff delay.
	// Defaults to DefaultBaseBackoff (2s).
	BaseBackoff time.Duration

	// MaxBackoff caps exponential backoff. Defaults to DefaultMaxBackoff (15m).
	MaxBackoff time.Duration

	// PollInterval caps how long the engine sleeps between idle checks.
	// Defaults to DefaultPollInterval (5s).
	PollInterval time.Duration

	// Now overrides time.Now for deterministic tests.
	Now func() time.Time

	// Backoff optionally overrides retry delay calculation for deterministic tests.
	// attempt is 1-indexed (1 after the first failed attempt).
	Backoff func(attempt int64) time.Duration

	// Logger records unexpected list errors. Defaults to slog.Default().
	Logger *slog.Logger

	// ListDue returns due rows fairly ordered up to rowLimit with at most perPeerLimit per peer. Required.
	ListDue func(ctx context.Context, nowMs int64, perPeerLimit int64, rowLimit int64) ([]Row, error)

	// NextAttemptAt returns the earliest scheduled attempt timestamp (Unix ms).
	// ok is false when the queue is empty or lookup fails. Required.
	NextAttemptAt func(ctx context.Context) (nextMs int64, ok bool)

	// RowID returns the unique row identifier for in-flight deduplication. Required.
	RowID func(row Row) int64

	// PeerID returns the destination peer identifier for per-peer capping. Required.
	PeerID func(row Row) int64

	// Deliver processes one due row and reports whether queue state progressed. Required.
	Deliver func(ctx context.Context, row Row) bool
}

// DeliveryEngine runs a fair-scheduled outbound worker loop with bounded total
// and per-peer concurrency, wake/done signaling, and equal-jitter backoff.
type DeliveryEngine[Row any] struct {
	name               string
	maxWorkers         int
	maxInFlightPerPeer int
	baseBackoff        time.Duration
	maxBackoff         time.Duration
	pollInterval       time.Duration
	now                func() time.Time
	backoffFn          func(attempt int64) time.Duration
	logger             *slog.Logger

	listDue       func(ctx context.Context, nowMs int64, perPeerLimit int64, rowLimit int64) ([]Row, error)
	nextAttemptAt func(ctx context.Context) (nextMs int64, ok bool)
	rowID         func(row Row) int64
	peerID        func(row Row) int64
	deliver       func(ctx context.Context, row Row) bool

	wakeCh chan struct{}
	doneCh chan struct{}

	mu              sync.Mutex
	inFlight        map[int64]struct{}
	inFlightPerPeer map[int64]int
}

// NewDeliveryEngine constructs a DeliveryEngine from cfg.
func NewDeliveryEngine[Row any](cfg DeliveryEngineConfig[Row]) (*DeliveryEngine[Row], error) {
	if cfg.ListDue == nil {
		return nil, errors.New("listDue is required")
	}
	if cfg.NextAttemptAt == nil {
		return nil, errors.New("nextAttemptAt is required")
	}
	if cfg.RowID == nil {
		return nil, errors.New("rowID is required")
	}
	if cfg.PeerID == nil {
		return nil, errors.New("peerID is required")
	}
	if cfg.Deliver == nil {
		return nil, errors.New("deliver is required")
	}

	name := cfg.Name
	if name == "" {
		name = "delivery"
	}

	maxWorkers := cfg.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}

	maxInFlightPerPeer := cfg.MaxInFlightPerPeer
	if maxInFlightPerPeer <= 0 {
		maxInFlightPerPeer = DefaultMaxInFlightPerPeer
	}

	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = DefaultBaseBackoff
	}

	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = DefaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}

	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	backoffFn := cfg.Backoff
	if backoffFn == nil {
		backoffFn = func(attempt int64) time.Duration {
			return EqualJitterBackoff(attempt, baseBackoff, maxBackoff)
		}
	}

	return &DeliveryEngine[Row]{
		name:               name,
		maxWorkers:         maxWorkers,
		maxInFlightPerPeer: maxInFlightPerPeer,
		baseBackoff:        baseBackoff,
		maxBackoff:         maxBackoff,
		pollInterval:       pollInterval,
		now:                nowFn,
		backoffFn:          backoffFn,
		logger:             logger,
		listDue:            cfg.ListDue,
		nextAttemptAt:      cfg.NextAttemptAt,
		rowID:              cfg.RowID,
		peerID:             cfg.PeerID,
		deliver:            cfg.Deliver,
		wakeCh:             make(chan struct{}, 1),
		doneCh:             make(chan struct{}, 1),
		inFlight:           make(map[int64]struct{}, maxWorkers),
		inFlightPerPeer:    make(map[int64]int, maxWorkers),
	}, nil
}

// Backoff returns the retry delay for a 1-indexed failed attempt.
func (e *DeliveryEngine[Row]) Backoff(attempt int64) time.Duration {
	return e.backoffFn(attempt)
}

// Wake signals the engine loop to inspect the queue immediately.
func (e *DeliveryEngine[Row]) Wake() {
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

// Run executes the delivery loop until ctx is canceled, then waits for all
// in-flight deliveries to finish before returning.
func (e *DeliveryEngine[Row]) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		if ctx.Err() != nil {
			return
		}

		e.dispatchDue(ctx, &wg)

		delay := e.nextSleepDelay(ctx)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-e.wakeCh:
			timer.Stop()
		case <-e.doneCh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// DrainDue synchronously dispatches all currently due rows and waits for them
// to finish, repeating until no due rows remain or ctx is canceled. It returns
// the total number of rows dispatched. Intended for deterministic tests.
func (e *DeliveryEngine[Row]) DrainDue(ctx context.Context) int {
	total := 0
	for ctx.Err() == nil {
		var wg sync.WaitGroup
		dispatched := e.dispatchDue(ctx, &wg)
		wg.Wait()
		total += dispatched
		if dispatched == 0 {
			return total
		}
	}
	return total
}

func (e *DeliveryEngine[Row]) dispatchDue(ctx context.Context, wg *sync.WaitGroup) int {
	e.mu.Lock()
	inFlightCount := len(e.inFlight)
	e.mu.Unlock()

	if inFlightCount >= e.maxWorkers {
		return 0
	}

	limit := int64(e.maxWorkers + inFlightCount)
	rows, err := e.listDue(ctx, e.now().UnixMilli(), int64(e.maxInFlightPerPeer), limit)
	if err != nil {
		if ctx.Err() == nil {
			e.logger.Error(e.name+": list due rows failed", "error", err)
		}
		return 0
	}

	dispatched := 0
	for _, row := range rows {
		if ctx.Err() != nil {
			return dispatched
		}

		id := e.rowID(row)
		peerID := e.peerID(row)

		e.mu.Lock()
		if len(e.inFlight) >= e.maxWorkers {
			e.mu.Unlock()
			return dispatched
		}
		if _, busy := e.inFlight[id]; busy {
			e.mu.Unlock()
			continue
		}
		if e.inFlightPerPeer[peerID] >= e.maxInFlightPerPeer {
			e.mu.Unlock()
			continue
		}
		e.inFlight[id] = struct{}{}
		e.inFlightPerPeer[peerID]++
		e.mu.Unlock()
		dispatched++

		wg.Go(func() {
			progressed := false
			defer func() {
				e.mu.Lock()
				delete(e.inFlight, id)
				if e.inFlightPerPeer[peerID] <= 1 {
					delete(e.inFlightPerPeer, peerID)
				} else {
					e.inFlightPerPeer[peerID]--
				}
				e.mu.Unlock()
				if progressed {
					select {
					case e.doneCh <- struct{}{}:
					default:
					}
				}
			}()
			progressed = e.deliver(ctx, row)
		})
	}
	return dispatched
}

func (e *DeliveryEngine[Row]) nextSleepDelay(ctx context.Context) time.Duration {
	nextAttemptMs, ok := e.nextAttemptAt(ctx)
	if !ok {
		return e.pollInterval
	}

	diffMs := nextAttemptMs - e.now().UnixMilli()
	if diffMs <= 0 {
		// Any due rows are either in-flight or waiting on worker slots; wait for
		// doneCh/wakeCh or pollInterval instead of busy-spinning.
		return e.pollInterval
	}

	return min(time.Duration(diffMs)*time.Millisecond, e.pollInterval)
}

// ResponseKeyResolver resolves an alternate peer signing key when a signed
// PeerService response arrives signed by a rotated key for the same peer.
type ResponseKeyResolver func(
	ctx context.Context,
	peerKey sqlcgen.PeerKey,
	peerBaseURL string,
	respEnv *wicketv1.SignedEnvelope,
) (sqlcgen.PeerKey, error)

// SignedPeerCall signs reqPayload, invokes call against a PeerServiceClient for
// peerBaseURL, and verifies the signed response into respDst.
func SignedPeerCall(
	ctx context.Context,
	pc *peerclient.Client,
	coder *peercrypto.EnvelopeCoder,
	isOwnAudience AudienceMatcher,
	peerBaseURL string,
	peerKey sqlcgen.PeerKey,
	localKey store.ServerKey,
	procedure string,
	reqPayload proto.Message,
	respDst proto.Message,
	call func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
) error {
	return SignedPeerCallWithResolver(
		ctx,
		pc,
		coder,
		isOwnAudience,
		peerBaseURL,
		peerKey,
		localKey,
		procedure,
		reqPayload,
		respDst,
		call,
		nil,
	)
}

// SignedPeerCallWithResolver signs reqPayload, invokes call against a
// PeerServiceClient for peerBaseURL, and verifies the signed response into
// respDst. When the response key_id differs from peerKey.KeyID and resolveKey
// is non-nil, it resolves (and if needed catches up) the peer's rotated key
// before verifying the response signature.
func SignedPeerCallWithResolver(
	ctx context.Context,
	pc *peerclient.Client,
	coder *peercrypto.EnvelopeCoder,
	isOwnAudience AudienceMatcher,
	peerBaseURL string,
	peerKey sqlcgen.PeerKey,
	localKey store.ServerKey,
	procedure string,
	reqPayload proto.Message,
	respDst proto.Message,
	call func(wicketv1connect.PeerServiceClient, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	resolveKey ResponseKeyResolver,
) error {
	signedReq, err := coder.SignMessage(
		procedure,
		peercrypto.DirectionRequest,
		localKey.SuiteID,
		localKey.KeyID,
		localKey.PrivateKey,
		peerBaseURL,
		nil,
		reqPayload,
	)
	if err != nil {
		return Permanent(fmt.Errorf("sign %s request: %w", procedure, err))
	}
	reqHash, err := peercrypto.RequestHash(signedReq, procedure)
	if err != nil {
		return Permanent(fmt.Errorf("hash %s request: %w", procedure, err))
	}

	remoteClient, err := pc.PeerServiceClient(peerBaseURL)
	if err != nil {
		return fmt.Errorf("create peer client: %w", err)
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}

	respEnv, err := call(remoteClient, signedReq)
	if err != nil {
		return err
	}

	if respEnv == nil {
		return Permanent(fmt.Errorf("%w: peer returned empty signed response", peerclient.ErrInvalidResponse))
	}
	verifyKey := peerKey
	if respEnv.GetSuiteId() != peerKey.SuiteID ||
		subtle.ConstantTimeCompare([]byte(respEnv.GetKeyId()), []byte(peerKey.KeyID)) != 1 {
		if resolveKey == nil {
			return Permanent(fmt.Errorf("%w: peer response key did not match pinned peer key", peerclient.ErrInvalidResponse))
		}
		resolved, resErr := resolveKey(ctx, peerKey, peerBaseURL, respEnv)
		if resErr != nil {
			if cErr, ok := errors.AsType[*connect.Error](resErr); ok {
				switch cErr.Code() {
				case connect.CodeUnavailable, connect.CodeDeadlineExceeded, connect.CodeCanceled, connect.CodeResourceExhausted, connect.CodeInternal:
					return resErr
				case connect.CodeUnknown, connect.CodeInvalidArgument, connect.CodeNotFound, connect.CodeAlreadyExists,
					connect.CodePermissionDenied, connect.CodeFailedPrecondition, connect.CodeAborted,
					connect.CodeOutOfRange, connect.CodeUnimplemented, connect.CodeDataLoss, connect.CodeUnauthenticated:
					// Permanent rejection: wrap with ErrPermanent + ErrInvalidResponse below.
				}
			}
			if errors.Is(resErr, context.DeadlineExceeded) || errors.Is(resErr, context.Canceled) {
				return resErr
			}
			return Permanent(fmt.Errorf("%w: peer response key did not match pinned peer key: %w", peerclient.ErrInvalidResponse, resErr))
		}
		verifyKey = resolved
	}
	if !isOwnAudience(respEnv.GetAudience()) || subtle.ConstantTimeCompare(respEnv.GetRequestHash(), reqHash) != 1 {
		return Permanent(fmt.Errorf("%w: peer response does not match request", peerclient.ErrInvalidResponse))
	}

	if err := coder.VerifyAndUnmarshal(
		respEnv,
		procedure,
		peercrypto.DirectionResponse,
		verifyKey.PublicKey,
		respDst,
	); err != nil {
		if errors.Is(err, peercrypto.ErrTimestampOutOfWindow) {
			return fmt.Errorf("verify peer response timestamp: %w", err)
		}
		return Permanent(fmt.Errorf("%w: verify peer response: %w", peerclient.ErrInvalidResponse, err))
	}

	return nil
}
