package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/e2eeserver"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/peertransport"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/web"
)

// AppConfig configures a composed Wicket application instance.
type AppConfig struct {
	// DataDir holds wicket.db and certs/. Required.
	DataDir string

	// KEK is the 32-byte key encryption key for at-rest SQLite encryption. Required.
	KEK []byte

	// PreviousKEK is an optional previous 32-byte KEK used on startup to
	// automatically re-wrap server_dek under KEK.
	PreviousKEK []byte

	// PublicURL is this instance's canonical external HTTPS origin (e.g. "https://alice.example.com").
	PublicURL string

	// AllowPrivatePeers permits loopback and RFC 1918/ULA HTTPS peers.
	AllowPrivatePeers bool

	// SetupToken is the optional WICKET_SETUP_TOKEN bootstrap token.
	SetupToken string

	// RecoveryToken is the optional WICKET_RECOVERY_TOKEN one-time recovery token.
	RecoveryToken string

	// ClientIPHeader names the proxy header that holds the client IP
	// (WICKET_CLIENT_IP_HEADER). Empty means use the connection's remote address.
	ClientIPHeader string

	// TrustedProxies lists proxy IPs or CIDRs allowed to supply ClientIPHeader
	// (WICKET_TRUSTED_PROXIES). When empty, ClientIPHeader is trusted from any remote address.
	TrustedProxies []netip.Prefix

	// PeerClientConfig optionally overrides the outbound peer client configuration
	// (for injecting test transports or custom CAs).
	PeerClientConfig *peerclient.Config

	// StaticFS optionally overrides the embedded SPA filesystem (expects a "dist"
	// subdirectory or direct index.html). Defaults to web.DistFS.
	StaticFS fs.FS

	// PruneConfig optionally overrides periodic events pruning settings.
	PruneConfig *store.PruneConfig

	// OutboxConfig optionally overrides outbox delivery worker settings.
	OutboxConfig *messaging.OutboxConfig

	// ControlOutboxConfig optionally overrides control_outbox worker settings.
	ControlOutboxConfig *controloutbox.Config

	// Now optionally overrides time.Now for deterministic tests.
	Now func() time.Time

	// Logger records server operational logs. Defaults to slog.Default().
	Logger *slog.Logger
}

// BackgroundState describes the lifecycle state of App's background workers.
type BackgroundState uint8

const (
	BgNotStarted BackgroundState = iota
	BgRunning
	BgStoppedBeforeStart
	BgStopping
	BgStoppedClean
	BgStopTimedOut
)

// String returns a human-readable representation of BackgroundState.
func (s BackgroundState) String() string {
	switch s {
	case BgNotStarted:
		return "not_started"
	case BgRunning:
		return "running"
	case BgStoppedBeforeStart:
		return "stopped_before_start"
	case BgStopping:
		return "stopping"
	case BgStoppedClean:
		return "stopped_clean"
	case BgStopTimedOut:
		return "stop_timed_out"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

// App owns the SQLite store, services, event broker, background workers, and
// composed HTTP handler for a Wicket server instance.
type App struct {
	Store                   *store.Store
	Broker                  *events.Broker
	Auth                    *auth.Service
	Peer                    *peer.Service
	E2EE                    *e2eeserver.Service
	Messaging               *messaging.Service
	Group                   *group.Service
	Events                  *events.Service
	Outbox                  *messaging.OutboxWorker
	ControlOutbox           *controloutbox.Worker
	PublicURL               string
	BootstrapToken          string
	BootstrapTokenGenerated bool

	handler    http.Handler
	peerClient *peerclient.Client
	pruneCfg   store.PruneConfig
	logger     *slog.Logger
	bgMu       sync.Mutex
	bgState    BackgroundState
	bgCancel   context.CancelFunc
	bgWG       sync.WaitGroup
	bgWaitDone chan struct{}
	closeOnce  func() error
}

// NewApp initializes the SQLite store, server signing keys, bootstrap/recovery
// tokens, Connect services, outbox worker, and HTTP handler.
func NewApp(ctx context.Context, cfg AppConfig) (app *App, retErr error) {
	if cfg.DataDir == "" {
		return nil, errors.New("data directory is required")
	}

	publicURL, err := peerclient.NormalizeBaseURL(cfg.PublicURL)
	if err != nil {
		return nil, fmt.Errorf("invalid public URL: %w", err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	if cfg.ClientIPHeader != "" && len(cfg.TrustedProxies) == 0 {
		logger.Warn("client IP header is configured without trusted proxies; trusting header from any remote address",
			"header", cfg.ClientIPHeader,
			"hint", "set --trusted-proxies or WICKET_TRUSTED_PROXIES",
		)
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	broker := events.NewBrokerWithLogger(logger)
	dbPath := filepath.Join(cfg.DataDir, "wicket.db")
	st, err := store.Open(ctx, dbPath,
		store.WithEventBroker(broker),
		store.WithKEK(cfg.KEK),
		store.WithPreviousKEK(cfg.PreviousKEK),
		store.WithLogger(logger),
	)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	defer func() {
		if retErr != nil {
			broker.Close()
			_ = st.Close()
		}
	}()

	registry := peercrypto.DefaultRegistry()
	if _, err = peer.EnsureServerKeys(ctx, st, registry, nowFn); err != nil {
		return nil, fmt.Errorf("ensure server keys: %w", err)
	}

	authSvc, err := auth.NewService(st, auth.Config{
		PublicURL:             publicURL,
		SessionChangeNotifier: broker.NotifySessionChange,
		Now:                   nowFn,
		Logger:                logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize auth service: %w", err)
	}

	bootstrapToken, generated, err := authSvc.EnsureBootstrapToken(ctx, cfg.SetupToken)
	if err != nil {
		return nil, fmt.Errorf("ensure bootstrap token: %w", err)
	}
	if err = authSvc.EnsureEnvRecoveryToken(ctx, cfg.RecoveryToken); err != nil {
		return nil, fmt.Errorf("ensure env recovery token: %w", err)
	}

	var peerClientCfg peerclient.Config
	if cfg.PeerClientConfig != nil {
		peerClientCfg = *cfg.PeerClientConfig
	} else {
		peerClientCfg = peerclient.Config{
			AllowPrivatePeers: cfg.AllowPrivatePeers,
		}
	}
	pc := peerclient.New(peerClientCfg)

	coder := peercrypto.NewEnvelopeCoder(
		peercrypto.WithRegistry(registry),
		peercrypto.WithClock(nowFn),
		peercrypto.WithSenderBaseURL(publicURL),
	)

	peerKeyLimiter := edge.NewLimiter(peerKeyRate, peerKeyBurst)
	preDialLimiter := edge.NewLimiter(preDialRate, preDialBurst)
	groupEventLimiter := edge.NewLimiter(groupEventRate, groupEventBurst)
	isOwnAudience := peertransport.NewAudienceMatcher(publicURL)

	var controlOutboxCfg controloutbox.Config
	if cfg.ControlOutboxConfig != nil {
		controlOutboxCfg = *cfg.ControlOutboxConfig
	}
	if controlOutboxCfg.PeerClient == nil {
		controlOutboxCfg.PeerClient = pc
	}
	if controlOutboxCfg.Registry == nil {
		controlOutboxCfg.Registry = registry
	}
	if controlOutboxCfg.Coder == nil {
		controlOutboxCfg.Coder = coder
	}
	if controlOutboxCfg.IsOwnAudience == nil {
		controlOutboxCfg.IsOwnAudience = isOwnAudience
	}
	if controlOutboxCfg.Now == nil {
		controlOutboxCfg.Now = nowFn
	}
	if controlOutboxCfg.Logger == nil {
		controlOutboxCfg.Logger = logger
	}
	controlOutboxWorker, err := controloutbox.NewWorker(st, controlOutboxCfg)
	if err != nil {
		return nil, fmt.Errorf("initialize control outbox worker: %w", err)
	}

	peerAuth, err := peertransport.NewAuthenticator(peertransport.AuthenticatorConfig{
		Store:          st,
		Coder:          coder,
		Registry:       registry,
		PeerClient:     pc,
		PeerKeyLimiter: peerKeyLimiter,
		PreDialLimiter: preDialLimiter,
		Promoter:       controlOutboxWorker,
		IsOwnAudience:  isOwnAudience,
		Now:            nowFn,
		Logger:         logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize peer authenticator: %w", err)
	}
	controlOutboxWorker.SetPeerAuth(peerAuth)

	peerSvc, err := peer.NewService(st, peer.Config{
		PublicURL:               publicURL,
		Registry:                registry,
		Coder:                   coder,
		PeerClient:              pc,
		PeerKeyLimiter:          peerKeyLimiter,
		PreDialLimiter:          preDialLimiter,
		PeerAuth:                peerAuth,
		IsOwnAudience:           isOwnAudience,
		PendingPeerMaterializer: controlOutboxWorker,
		ControlOutbox:           controlOutboxWorker,
		RequireStepUp: func(ctx context.Context) error {
			_, stepErr := authSvc.RequireStepUp(ctx)
			return stepErr
		},
		ResignOwnerE2EEBinding: e2eeserver.ResignOwnerE2EEBindingFunc(registry),
		GetOwnerE2EEBinding:    e2eeserver.GetOwnerE2EEBindingFunc(st),
		Now:                    nowFn,
		Logger:                 logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize peer service: %w", err)
	}

	e2eeSvc, err := e2eeserver.NewService(e2eeserver.Config{
		Store:         st,
		Registry:      registry,
		Coder:         coder,
		PeerClient:    pc,
		PeerAuth:      peerAuth,
		ControlOutbox: controlOutboxWorker,
		IsOwnAudience: isOwnAudience,
		RequireStepUp: func(ctx context.Context) error {
			_, stepErr := authSvc.RequireStepUp(ctx)
			return stepErr
		},
		Now:    nowFn,
		Logger: logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize e2ee service: %w", err)
	}

	var outboxCfg messaging.OutboxConfig
	if cfg.OutboxConfig != nil {
		outboxCfg = *cfg.OutboxConfig
	}
	if outboxCfg.PeerClient == nil {
		outboxCfg.PeerClient = pc
	}
	if outboxCfg.Registry == nil {
		outboxCfg.Registry = registry
	}
	if outboxCfg.Coder == nil {
		outboxCfg.Coder = coder
	}
	if outboxCfg.IsOwnAudience == nil {
		outboxCfg.IsOwnAudience = isOwnAudience
	}
	if outboxCfg.PeerAuth == nil {
		outboxCfg.PeerAuth = peerAuth
	}
	if outboxCfg.Now == nil {
		outboxCfg.Now = nowFn
	}
	if outboxCfg.Logger == nil {
		outboxCfg.Logger = logger
	}
	outboxWorker, err := messaging.NewOutboxWorker(st, outboxCfg)
	if err != nil {
		return nil, fmt.Errorf("initialize outbox worker: %w", err)
	}

	msgSvc, err := messaging.NewService(st, messaging.Config{
		Registry: registry,
		Coder:    coder,
		Waker:    outboxWorker,
		PeerAuth: peerAuth,
		Now:      nowFn,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize messaging service: %w", err)
	}

	groupSvc, err := group.NewService(st, group.Config{
		PublicURL:         publicURL,
		Registry:          registry,
		Coder:             coder,
		PeerClient:        pc,
		ControlOutbox:     controlOutboxWorker,
		PeerAuth:          peerAuth,
		GroupEventLimiter: groupEventLimiter,
		IsOwnAudience:     isOwnAudience,
		Now:               nowFn,
		Logger:            logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize group service: %w", err)
	}

	eventsSvc, err := events.NewService(st, broker)
	if err != nil {
		return nil, fmt.Errorf("initialize events service: %w", err)
	}

	pruneCfg := store.DefaultPruneConfig()
	pruneCfg.AckedSKDistRetention = controloutbox.DefaultMaxRetryWindow + 7*24*time.Hour
	if cfg.PruneConfig != nil {
		pruneCfg = *cfg.PruneConfig
		if pruneCfg.AckedSKDistRetention <= 0 {
			pruneCfg.AckedSKDistRetention = controloutbox.DefaultMaxRetryWindow + 7*24*time.Hour
		}
	}
	if pruneCfg.Now == nil {
		pruneCfg.Now = nowFn
	}
	if pruneCfg.OnError == nil {
		pruneCfg.OnError = func(pruneErr error) {
			logger.Error("prune events failed", "err", pruneErr)
		}
	}

	staticFS := resolveStaticFS(cfg.StaticFS)

	a := &App{
		Store:                   st,
		Broker:                  broker,
		Auth:                    authSvc,
		Peer:                    peerSvc,
		E2EE:                    e2eeSvc,
		Messaging:               msgSvc,
		Group:                   groupSvc,
		Events:                  eventsSvc,
		Outbox:                  outboxWorker,
		ControlOutbox:           controlOutboxWorker,
		PublicURL:               publicURL,
		BootstrapToken:          bootstrapToken,
		BootstrapTokenGenerated: generated,
		peerClient:              pc,
		pruneCfg:                pruneCfg,
		logger:                  logger,
	}
	a.handler = buildHTTPHandler(a, staticFS, cfg.ClientIPHeader, cfg.TrustedProxies)
	a.closeOnce = sync.OnceValue(a.close)

	return a, nil
}

// Handler returns the composed HTTP handler serving AuthService, ClientService,
// PeerService, /invite, /healthz, and the embedded SPA.
func (a *App) Handler() http.Handler {
	return a.handler
}

// BackgroundState returns the current lifecycle state of background workers.
func (a *App) BackgroundState() BackgroundState {
	a.bgMu.Lock()
	defer a.bgMu.Unlock()
	return a.bgState
}

func (a *App) ensureBgWaitDoneLocked() chan struct{} {
	if a.bgWaitDone != nil {
		return a.bgWaitDone
	}
	done := make(chan struct{})
	a.bgWaitDone = done
	go func() {
		a.bgWG.Wait()
		a.bgMu.Lock()
		if a.bgState == BgRunning || a.bgState == BgStopping || a.bgState == BgStopTimedOut {
			a.bgState = BgStoppedClean
		}
		a.bgMu.Unlock()
		close(done)
	}()
	return done
}

// StartBackground starts the outbox delivery worker and periodic event pruner.
// Calling StartBackground more than once or after StopBackground/Close is a no-op.
func (a *App) StartBackground(ctx context.Context) {
	a.bgMu.Lock()
	defer a.bgMu.Unlock()

	if a.bgState != BgNotStarted {
		a.logger.Warn("app: StartBackground ignored in current state", "state", a.bgState.String())
		return
	}
	bgCtx, cancel := context.WithCancel(ctx)
	a.bgCancel = cancel
	a.bgState = BgRunning

	a.bgWG.Go(func() {
		a.Store.RunEventPruner(bgCtx, a.pruneCfg)
	})
	a.bgWG.Go(func() {
		a.Outbox.Run(bgCtx)
	})
	a.bgWG.Go(func() {
		a.ControlOutbox.Run(bgCtx)
	})
	a.bgWG.Go(func() {
		a.E2EE.RunPairingSweeper(bgCtx, 0)
	})
	a.ensureBgWaitDoneLocked()
}

// SignalBackgroundStop immediately cancels background workers and closes the
// event broker so active event streams exit. SignalBackgroundStop is idempotent.
func (a *App) SignalBackgroundStop() {
	a.bgMu.Lock()
	var cancel context.CancelFunc
	switch a.bgState {
	case BgNotStarted:
		a.bgState = BgStoppedBeforeStart
	case BgRunning:
		a.bgState = BgStopping
		cancel = a.bgCancel
	case BgStoppedBeforeStart, BgStopping, BgStoppedClean, BgStopTimedOut:
	}
	a.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.Broker.Close()
}

// WaitBackground waits for background workers to exit or returns ctx.Err() if
// ctx expires first. If WaitBackground times out after SignalBackgroundStop,
// Close skips waiting again unless workers exit in the meantime.
func (a *App) WaitBackground(ctx context.Context) error {
	a.bgMu.Lock()
	switch a.bgState {
	case BgNotStarted, BgStoppedBeforeStart, BgStoppedClean:
		a.bgMu.Unlock()
		return nil
	case BgRunning, BgStopping, BgStopTimedOut:
	}
	done := a.ensureBgWaitDoneLocked()
	a.bgMu.Unlock()

	select {
	case <-done:
		return nil
	default:
	}

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		a.bgMu.Lock()
		defer a.bgMu.Unlock()
		select {
		case <-done:
			return nil
		default:
		}
		switch a.bgState {
		case BgStopping:
			a.bgState = BgStopTimedOut
		case BgRunning:
			a.logger.Warn("app: WaitBackground timed out before SignalBackgroundStop", "state", a.bgState.String())
		case BgNotStarted, BgStoppedBeforeStart, BgStoppedClean, BgStopTimedOut:
		}
		return ctx.Err()
	}
}

// StopBackground signals background workers and active event streams to stop
// and waits up to defaultShutdownTimeout for workers to exit without closing
// the SQLite store.
func (a *App) StopBackground() {
	a.SignalBackgroundStop()
	ctx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
	defer cancel()
	_ = a.WaitBackground(ctx)
}

// Close stops background workers, terminates active event streams, closes idle
// peer connections, and closes the SQLite store. Close is idempotent.
func (a *App) Close() error {
	return a.closeOnce()
}

func (a *App) close() error {
	a.SignalBackgroundStop()
	a.bgMu.Lock()
	timedOut := a.bgState == BgStopTimedOut
	a.bgMu.Unlock()
	if !timedOut {
		waitCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		_ = a.WaitBackground(waitCtx)
		cancel()
	}
	if a.peerClient != nil {
		a.peerClient.CloseIdleConnections()
	}
	return a.Store.Close()
}

func resolveStaticFS(override fs.FS) fs.FS {
	src := cmp.Or[fs.FS](override, web.DistFS)
	if sub, err := fs.Sub(src, "dist"); err == nil {
		if _, statErr := fs.Stat(sub, "index.html"); statErr == nil {
			return sub
		}
	}
	return src
}

const (
	authRate        = 20 // per minute
	authBurst       = 10
	peerRate        = 60 // per minute
	peerBurst       = 30
	peerKeyRate     = 30 // per minute per verified sender key_id
	peerKeyBurst    = 15
	preDialRate     = 10 // per minute per unverified key_id before outbound GetServerKey
	preDialBurst    = 5
	groupEventRate  = 10 // per minute per (group_id, actor_key_id)
	groupEventBurst = 5
	authMaxBody     = 64 << 10
	clientMaxBody   = 256 << 10
	readDeadline    = 30 * time.Second
)

func buildHTTPHandler(app *App, staticFS fs.FS, clientIPHeader string, trustedProxies []netip.Prefix) http.Handler {
	withClientKey := edge.WithClientKey(clientIPHeader, trustedProxies...)
	withReadDeadline := edge.ReadDeadline(readDeadline)
	mux := http.NewServeMux()
	// Body limits are per route; never one global MaxBytesReader on the mux.

	authSrv := connect.NewServer()
	wicketv1connect.RegisterAuthServiceHandler(authSrv, app.Auth)
	authMux := http.NewServeMux()
	connecthttp.Mount(authMux, authSrv, connecthttp.WithReadMaxBytes(authMaxBody))
	mux.Handle("/"+wicketv1connect.AuthServiceName+"/", withClientKey(
		edge.NewLimiter(authRate, authBurst).Middleware(
			peerclient.MaxBytesMiddleware(authMaxBody)(
				withReadDeadline(auth.ProtectAuthHandler(authMux))))))

	clientSrv := connect.NewServer(app.Auth.SessionInterceptor())
	wicketv1connect.RegisterClientServiceHandler(clientSrv, &clientServiceAdapter{
		auth:      app.Auth,
		peer:      app.Peer,
		e2ee:      app.E2EE,
		messaging: app.Messaging,
		group:     app.Group,
		events:    app.Events,
	})
	clientMux := http.NewServeMux()
	connecthttp.Mount(clientMux, clientSrv, connecthttp.WithReadMaxBytes(clientMaxBody))
	mux.Handle("/"+wicketv1connect.ClientServiceName+"/", withClientKey(
		peerclient.MaxBytesMiddleware(clientMaxBody)(
			withReadDeadline(auth.CSRFMiddleware(clientMux)))))

	// NewPeerServiceHandler applies the peerclient.MaxBodyBytes limit.
	// Requests are rate-limited per client key (60/min, burst 30) at the edge,
	// per verified sender key_id (30/min, burst 15) across peer/messaging/group
	// handlers, and per (group_id, actor_key_id) (10/min, burst 5) for group
	// events. RemoveContact or SetPeerBlocked stops traffic from blocked peers.
	peerPath, peerHandler := peerclient.NewPeerServiceHandler(&peerServiceAdapter{
		peer:      app.Peer,
		e2ee:      app.E2EE,
		messaging: app.Messaging,
		group:     app.Group,
	})
	mux.Handle(peerPath, withClientKey(
		edge.NewLimiter(peerRate, peerBurst).Middleware(
			withReadDeadline(peerHandler))))

	mux.HandleFunc("GET /invite", handleInvitePage)
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.Handle("/", newSPAHandler(staticFS))

	return edge.SecurityHeaders(!isLocalURL(app.PublicURL))(mux)
}

// isLocalURL reports a localhost public URL. WebAuthn refuses IP addresses as
// the RP ID, so the public URL host is never an IP address.
func isLocalURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

type clientServiceAdapter struct {
	wicketv1connect.UnimplementedClientServiceHandler
	auth      *auth.Service
	peer      *peer.Service
	e2ee      *e2eeserver.Service
	messaging *messaging.Service
	group     *group.Service
	events    *events.Service
}

var _ wicketv1connect.ClientServiceHandler = (*clientServiceAdapter)(nil)

func (c *clientServiceAdapter) GetProfile(ctx context.Context, req *wicketv1.GetProfileRequest) (*wicketv1.GetProfileResponse, error) {
	return c.auth.GetProfile(ctx, req)
}

func (c *clientServiceAdapter) UpdateDisplayName(ctx context.Context, req *wicketv1.UpdateDisplayNameRequest) (*wicketv1.UpdateDisplayNameResponse, error) {
	return c.auth.UpdateDisplayName(ctx, req)
}

func (c *clientServiceAdapter) ListPasskeys(ctx context.Context, req *wicketv1.ListPasskeysRequest) (*wicketv1.ListPasskeysResponse, error) {
	return c.auth.ListPasskeys(ctx, req)
}

func (c *clientServiceAdapter) BeginAddPasskey(ctx context.Context, req *wicketv1.BeginAddPasskeyRequest) (*wicketv1.BeginAddPasskeyResponse, error) {
	return c.auth.BeginAddPasskey(ctx, req)
}

func (c *clientServiceAdapter) FinishAddPasskey(ctx context.Context, req *wicketv1.FinishAddPasskeyRequest) (*wicketv1.FinishAddPasskeyResponse, error) {
	return c.auth.FinishAddPasskey(ctx, req)
}

func (c *clientServiceAdapter) DeletePasskey(ctx context.Context, req *wicketv1.DeletePasskeyRequest) (*wicketv1.DeletePasskeyResponse, error) {
	return c.auth.DeletePasskey(ctx, req)
}

func (c *clientServiceAdapter) SignOutEverywhere(ctx context.Context, req *wicketv1.SignOutEverywhereRequest) (*wicketv1.SignOutEverywhereResponse, error) {
	return c.auth.SignOutEverywhere(ctx, req)
}

func (c *clientServiceAdapter) CreateInvite(ctx context.Context, req *wicketv1.CreateInviteRequest) (*wicketv1.CreateInviteResponse, error) {
	return c.peer.CreateInvite(ctx, req)
}

func (c *clientServiceAdapter) ListInvites(ctx context.Context, req *wicketv1.ListInvitesRequest) (*wicketv1.ListInvitesResponse, error) {
	return c.peer.ListInvites(ctx, req)
}

func (c *clientServiceAdapter) RevokeInvite(ctx context.Context, req *wicketv1.RevokeInviteRequest) (*wicketv1.RevokeInviteResponse, error) {
	return c.peer.RevokeInvite(ctx, req)
}

func (c *clientServiceAdapter) RedeemInvite(ctx context.Context, req *wicketv1.RedeemInviteRequest) (*wicketv1.RedeemInviteResponse, error) {
	return c.peer.RedeemInvite(ctx, req)
}

func (c *clientServiceAdapter) ListContacts(ctx context.Context, req *wicketv1.ListContactsRequest) (*wicketv1.ListContactsResponse, error) {
	return c.peer.ListContacts(ctx, req)
}

func (c *clientServiceAdapter) RemoveContact(ctx context.Context, req *wicketv1.RemoveContactRequest) (*wicketv1.RemoveContactResponse, error) {
	return c.peer.RemoveContact(ctx, req)
}

func (c *clientServiceAdapter) ListConversations(ctx context.Context, req *wicketv1.ListConversationsRequest) (*wicketv1.ListConversationsResponse, error) {
	return c.messaging.ListConversations(ctx, req)
}

func (c *clientServiceAdapter) ListMessages(ctx context.Context, req *wicketv1.ListMessagesRequest) (*wicketv1.ListMessagesResponse, error) {
	return c.messaging.ListMessages(ctx, req)
}

func (c *clientServiceAdapter) SendMessage(ctx context.Context, req *wicketv1.SendMessageRequest) (*wicketv1.SendMessageResponse, error) {
	return c.messaging.SendMessage(ctx, req)
}

func (c *clientServiceAdapter) RetryMessage(ctx context.Context, req *wicketv1.RetryMessageRequest) (*wicketv1.RetryMessageResponse, error) {
	return c.messaging.RetryMessage(ctx, req)
}

func (c *clientServiceAdapter) GetMessageDeliveries(ctx context.Context, req *wicketv1.GetMessageDeliveriesRequest) (*wicketv1.GetMessageDeliveriesResponse, error) {
	return c.messaging.GetMessageDeliveries(ctx, req)
}

func (c *clientServiceAdapter) SubscribeEvents(ctx context.Context, req *wicketv1.SubscribeEventsRequest, stream wicketv1connect.ClientServiceSubscribeEventsServerStream) error {
	return c.events.SubscribeEvents(ctx, req, stream)
}

func (c *clientServiceAdapter) CreateGroup(ctx context.Context, req *wicketv1.CreateGroupRequest) (*wicketv1.CreateGroupResponse, error) {
	return c.group.CreateGroup(ctx, req)
}

func (c *clientServiceAdapter) ListGroupMembers(ctx context.Context, req *wicketv1.ListGroupMembersRequest) (*wicketv1.ListGroupMembersResponse, error) {
	return c.group.ListGroupMembers(ctx, req)
}

func (c *clientServiceAdapter) RenameGroup(ctx context.Context, req *wicketv1.RenameGroupRequest) (*wicketv1.RenameGroupResponse, error) {
	return c.group.RenameGroup(ctx, req)
}

func (c *clientServiceAdapter) InviteToGroup(ctx context.Context, req *wicketv1.InviteToGroupRequest) (*wicketv1.InviteToGroupResponse, error) {
	return c.group.InviteToGroup(ctx, req)
}

func (c *clientServiceAdapter) ListGroupInvites(ctx context.Context, req *wicketv1.ListGroupInvitesRequest) (*wicketv1.ListGroupInvitesResponse, error) {
	return c.group.ListGroupInvites(ctx, req)
}

func (c *clientServiceAdapter) RevokeGroupInvite(ctx context.Context, req *wicketv1.RevokeGroupInviteRequest) (*wicketv1.RevokeGroupInviteResponse, error) {
	return c.group.RevokeGroupInvite(ctx, req)
}

func (c *clientServiceAdapter) RespondGroupInvite(ctx context.Context, req *wicketv1.RespondGroupInviteRequest) (*wicketv1.RespondGroupInviteResponse, error) {
	return c.group.RespondGroupInvite(ctx, req)
}

func (c *clientServiceAdapter) PromoteGroupMember(ctx context.Context, req *wicketv1.PromoteGroupMemberRequest) (*wicketv1.PromoteGroupMemberResponse, error) {
	return c.group.PromoteGroupMember(ctx, req)
}

func (c *clientServiceAdapter) DemoteGroupAdmin(ctx context.Context, req *wicketv1.DemoteGroupAdminRequest) (*wicketv1.DemoteGroupAdminResponse, error) {
	return c.group.DemoteGroupAdmin(ctx, req)
}

func (c *clientServiceAdapter) StepDownGroupAdmin(ctx context.Context, req *wicketv1.StepDownGroupAdminRequest) (*wicketv1.StepDownGroupAdminResponse, error) {
	return c.group.StepDownGroupAdmin(ctx, req)
}

func (c *clientServiceAdapter) RemoveGroupMember(ctx context.Context, req *wicketv1.RemoveGroupMemberRequest) (*wicketv1.RemoveGroupMemberResponse, error) {
	return c.group.RemoveGroupMember(ctx, req)
}

func (c *clientServiceAdapter) LeaveGroup(ctx context.Context, req *wicketv1.LeaveGroupRequest) (*wicketv1.LeaveGroupResponse, error) {
	return c.group.LeaveGroup(ctx, req)
}

func (c *clientServiceAdapter) SendDMRequest(ctx context.Context, req *wicketv1.SendDMRequestRequest) (*wicketv1.SendDMRequestResponse, error) {
	return c.group.SendDMRequest(ctx, req)
}

func (c *clientServiceAdapter) ListDMRequests(ctx context.Context, req *wicketv1.ListDMRequestsRequest) (*wicketv1.ListDMRequestsResponse, error) {
	return c.group.ListDMRequests(ctx, req)
}

func (c *clientServiceAdapter) RespondDMRequest(ctx context.Context, req *wicketv1.RespondDMRequestRequest) (*wicketv1.RespondDMRequestResponse, error) {
	return c.group.RespondDMRequest(ctx, req)
}

func (c *clientServiceAdapter) CancelDMRequest(ctx context.Context, req *wicketv1.CancelDMRequestRequest) (*wicketv1.CancelDMRequestResponse, error) {
	return c.group.CancelDMRequest(ctx, req)
}

func (c *clientServiceAdapter) SetPeerBlocked(ctx context.Context, req *wicketv1.SetPeerBlockedRequest) (*wicketv1.SetPeerBlockedResponse, error) {
	return c.group.SetPeerBlocked(ctx, req)
}

func (c *clientServiceAdapter) RotateServerKey(ctx context.Context, req *wicketv1.RotateServerKeyRequest) (*wicketv1.RotateServerKeyResponse, error) {
	return c.peer.RotateServerKey(ctx, req)
}

func (c *clientServiceAdapter) PutKeyVault(ctx context.Context, req *wicketv1.PutKeyVaultRequest) (*wicketv1.PutKeyVaultResponse, error) {
	return c.e2ee.PutKeyVault(ctx, req)
}

func (c *clientServiceAdapter) GetKeyVault(ctx context.Context, req *wicketv1.GetKeyVaultRequest) (*wicketv1.GetKeyVaultResponse, error) {
	return c.e2ee.GetKeyVault(ctx, req)
}

func (c *clientServiceAdapter) UploadPreKeyBundle(ctx context.Context, req *wicketv1.UploadPreKeyBundleRequest) (*wicketv1.UploadPreKeyBundleResponse, error) {
	return c.e2ee.UploadPreKeyBundle(ctx, req)
}

func (c *clientServiceAdapter) FetchPeerPreKeyBundle(ctx context.Context, req *wicketv1.FetchPeerPreKeyBundleRequest) (*wicketv1.FetchPeerPreKeyBundleResponse, error) {
	return c.e2ee.FetchPeerPreKeyBundle(ctx, req)
}

func (c *clientServiceAdapter) GetRatchetState(ctx context.Context, req *wicketv1.GetRatchetStateRequest) (*wicketv1.GetRatchetStateResponse, error) {
	return c.e2ee.GetRatchetState(ctx, req)
}

func (c *clientServiceAdapter) PutRatchetState(ctx context.Context, req *wicketv1.PutRatchetStateRequest) (*wicketv1.PutRatchetStateResponse, error) {
	return c.e2ee.PutRatchetState(ctx, req)
}

func (c *clientServiceAdapter) SaveMessageVaultCiphertext(ctx context.Context, req *wicketv1.SaveMessageVaultCiphertextRequest) (*wicketv1.SaveMessageVaultCiphertextResponse, error) {
	return c.e2ee.SaveMessageVaultCiphertext(ctx, req)
}

func (c *clientServiceAdapter) SendSenderKeyDistribution(ctx context.Context, req *wicketv1.SendSenderKeyDistributionRequest) (*wicketv1.SendSenderKeyDistributionResponse, error) {
	return c.e2ee.SendSenderKeyDistribution(ctx, req)
}

func (c *clientServiceAdapter) ListPendingSenderKeyDistributions(ctx context.Context, req *wicketv1.ListPendingSenderKeyDistributionsRequest) (*wicketv1.ListPendingSenderKeyDistributionsResponse, error) {
	return c.e2ee.ListPendingSenderKeyDistributions(ctx, req)
}

func (c *clientServiceAdapter) AckSenderKeyDistribution(ctx context.Context, req *wicketv1.AckSenderKeyDistributionRequest) (*wicketv1.AckSenderKeyDistributionResponse, error) {
	return c.e2ee.AckSenderKeyDistribution(ctx, req)
}

func (c *clientServiceAdapter) UpdateEncryptedContactName(ctx context.Context, req *wicketv1.UpdateEncryptedContactNameRequest) (*wicketv1.UpdateEncryptedContactNameResponse, error) {
	return c.e2ee.UpdateEncryptedContactName(ctx, req)
}

func (c *clientServiceAdapter) CreatePairingSession(ctx context.Context, req *wicketv1.CreatePairingSessionRequest) (*wicketv1.CreatePairingSessionResponse, error) {
	return c.e2ee.CreatePairingSession(ctx, req)
}

func (c *clientServiceAdapter) SubmitPairingPayload(ctx context.Context, req *wicketv1.SubmitPairingPayloadRequest) (*wicketv1.SubmitPairingPayloadResponse, error) {
	return c.e2ee.SubmitPairingPayload(ctx, req)
}

func (c *clientServiceAdapter) ClaimPairingSession(ctx context.Context, req *wicketv1.ClaimPairingSessionRequest) (*wicketv1.ClaimPairingSessionResponse, error) {
	return c.e2ee.ClaimPairingSession(ctx, req)
}

func (c *clientServiceAdapter) CancelPairingSession(ctx context.Context, req *wicketv1.CancelPairingSessionRequest) (*wicketv1.CancelPairingSessionResponse, error) {
	return c.e2ee.CancelPairingSession(ctx, req)
}

type peerServiceAdapter struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	peer      *peer.Service
	e2ee      *e2eeserver.Service
	messaging *messaging.Service
	group     *group.Service
}

var _ wicketv1connect.PeerServiceHandler = (*peerServiceAdapter)(nil)

func (p *peerServiceAdapter) AcceptInvite(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.peer.AcceptInvite(ctx, req)
}

func (p *peerServiceAdapter) DeliverMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.messaging.DeliverMessage(ctx, req)
}

func (p *peerServiceAdapter) GetServerKey(ctx context.Context, req *wicketv1.GetServerKeyRequest) (*wicketv1.GetServerKeyResponse, error) {
	return p.peer.GetServerKey(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupInvite(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.group.DeliverGroupInvite(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupEvent(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.group.DeliverGroupEvent(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.messaging.DeliverGroupMessage(ctx, req)
}

func (p *peerServiceAdapter) RequestDirectMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.group.RequestDirectMessage(ctx, req)
}

func (p *peerServiceAdapter) RespondDirectMessage(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.group.RespondDirectMessage(ctx, req)
}

func (p *peerServiceAdapter) RotateKey(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.peer.RotateKey(ctx, req)
}

func (p *peerServiceAdapter) FetchPreKeyBundle(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.e2ee.FetchPreKeyBundle(ctx, req)
}

func (p *peerServiceAdapter) DeliverSenderKeyDistribution(ctx context.Context, req *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error) {
	return p.e2ee.DeliverSenderKeyDistribution(ctx, req)
}
