package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/edge"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/group"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/web"
)

// AppConfig configures a composed Wicket application instance.
type AppConfig struct {
	// DataDir holds wicket.db and certs/. Required.
	DataDir string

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

// App owns the SQLite store, services, event broker, background workers, and
// composed HTTP handler for a Wicket server instance.
type App struct {
	Store                   *store.Store
	Broker                  *events.Broker
	Auth                    *auth.Service
	Peer                    *peer.Service
	Messaging               *messaging.Service
	Group                   *group.Service
	Events                  *events.Service
	Outbox                  *messaging.OutboxWorker
	ControlOutbox           *controloutbox.Worker
	PublicURL               string
	BootstrapToken          string
	BootstrapTokenGenerated bool

	handler   http.Handler
	pruneCfg  store.PruneConfig
	logger    *slog.Logger
	bgMu      sync.Mutex
	bgCancel  context.CancelFunc
	bgWG      sync.WaitGroup
	bgStarted bool
	bgStopped bool
	closeOnce func() error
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

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	broker := events.NewBroker()
	dbPath := filepath.Join(cfg.DataDir, "wicket.db")
	st, err := store.Open(ctx, dbPath, store.WithEventBroker(broker))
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
		PublicURL: publicURL,
		Now:       nowFn,
		Logger:    logger,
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
	)

	peerKeyLimiter := edge.NewLimiter(peerKeyRate, peerKeyBurst)
	groupEventLimiter := edge.NewLimiter(groupEventRate, groupEventBurst)

	peerSvc, err := peer.NewService(st, peer.Config{
		PublicURL:      publicURL,
		Registry:       registry,
		Coder:          coder,
		PeerClient:     pc,
		PeerKeyLimiter: peerKeyLimiter,
		Now:            nowFn,
		Logger:         logger,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize peer service: %w", err)
	}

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
		controlOutboxCfg.IsOwnAudience = peerSvc.IsOwnAudience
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
	peerSvc.SetPendingPeerMaterializer(controlOutboxWorker.MaterializePendingPeersTx, controlOutboxWorker.Wake)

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
		outboxCfg.IsOwnAudience = peerSvc.IsOwnAudience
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
		Registry:        registry,
		Coder:           coder,
		Waker:           outboxWorker,
		PeerKeyVerifier: controlOutboxWorker,
		PeerKeyLimiter:  peerKeyLimiter,
		IsOwnAudience:   peerSvc.IsOwnAudience,
		Now:             nowFn,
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
		PeerKeyLimiter:    peerKeyLimiter,
		GroupEventLimiter: groupEventLimiter,
		IsOwnAudience:     peerSvc.IsOwnAudience,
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
	if cfg.PruneConfig != nil {
		pruneCfg = *cfg.PruneConfig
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
		Messaging:               msgSvc,
		Group:                   groupSvc,
		Events:                  eventsSvc,
		Outbox:                  outboxWorker,
		ControlOutbox:           controlOutboxWorker,
		PublicURL:               publicURL,
		BootstrapToken:          bootstrapToken,
		BootstrapTokenGenerated: generated,
		pruneCfg:                pruneCfg,
		logger:                  logger,
	}
	a.handler = buildHTTPHandler(a, staticFS, cfg.ClientIPHeader)
	a.closeOnce = sync.OnceValue(func() error {
		a.StopBackground()
		return a.Store.Close()
	})

	return a, nil
}

// Handler returns the composed HTTP handler serving AuthService, ClientService,
// PeerService, /invite, /healthz, and the embedded SPA.
func (a *App) Handler() http.Handler {
	return a.handler
}

// StartBackground starts the outbox delivery worker and periodic event pruner.
// Calling StartBackground more than once or after StopBackground/Close is a no-op.
func (a *App) StartBackground(ctx context.Context) {
	a.bgMu.Lock()
	defer a.bgMu.Unlock()

	if a.bgStarted || a.bgStopped {
		return
	}
	bgCtx, cancel := context.WithCancel(ctx)
	a.bgCancel = cancel
	a.bgStarted = true

	a.bgWG.Go(func() {
		a.Store.RunEventPruner(bgCtx, a.pruneCfg)
	})
	a.bgWG.Go(func() {
		a.Outbox.Run(bgCtx)
	})
	a.bgWG.Go(func() {
		a.ControlOutbox.Run(bgCtx)
	})
}

// StopBackground cancels background workers and signals active event streams to
// exit without closing the SQLite store yet (used during graceful HTTP drain).
func (a *App) StopBackground() {
	a.bgMu.Lock()
	a.bgStopped = true
	cancel := a.bgCancel
	a.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
	a.Broker.Close()
	a.bgWG.Wait()
}

// Close stops background workers, terminates active event streams, and closes
// the SQLite store. Close is idempotent.
func (a *App) Close() error {
	return a.closeOnce()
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
	groupEventRate  = 10 // per minute per (group_id, actor_key_id)
	groupEventBurst = 5
	authMaxBody     = 64 << 10
	clientMaxBody   = 256 << 10
	readDeadline    = 30 * time.Second
)

func buildHTTPHandler(app *App, staticFS fs.FS, clientIPHeader string) http.Handler {
	withClientKey := edge.WithClientKey(clientIPHeader)
	withReadDeadline := edge.ReadDeadline(readDeadline)
	mux := http.NewServeMux()
	// Body limits are per route; never one global MaxBytesReader on the mux.

	authPath, authHandler := wicketv1connect.NewAuthServiceHandler(app.Auth, connect.WithReadMaxBytes(authMaxBody))
	mux.Handle(authPath, withClientKey(
		edge.NewLimiter(authRate, authBurst).Middleware(
			peerclient.MaxBytesMiddleware(authMaxBody)(
				withReadDeadline(auth.ProtectAuthHandler(authHandler))))))

	clientPath, clientHandler := wicketv1connect.NewClientServiceHandler(
		&clientServiceAdapter{
			auth:      app.Auth,
			peer:      app.Peer,
			messaging: app.Messaging,
			group:     app.Group,
			events:    app.Events,
		},
		connect.WithInterceptors(app.Auth.SessionInterceptor()),
		connect.WithReadMaxBytes(clientMaxBody),
	)
	mux.Handle(clientPath, withClientKey(
		peerclient.MaxBytesMiddleware(clientMaxBody)(
			withReadDeadline(auth.CSRFMiddleware(clientHandler)))))

	// NewPeerServiceHandler applies the peerclient.MaxBodyBytes limit.
	// Requests are rate-limited per client key (60/min, burst 30) at the edge,
	// per verified sender key_id (30/min, burst 15) across peer/messaging/group
	// handlers, and per (group_id, actor_key_id) (10/min, burst 5) for group
	// events. RemoveContact or SetPeerBlocked stops traffic from blocked peers.
	peerPath, peerHandler := peerclient.NewPeerServiceHandler(&peerServiceAdapter{
		peer:      app.Peer,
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
	messaging *messaging.Service
	group     *group.Service
	events    *events.Service
}

var _ wicketv1connect.ClientServiceHandler = (*clientServiceAdapter)(nil)

func (c *clientServiceAdapter) GetProfile(ctx context.Context, req *connect.Request[wicketv1.GetProfileRequest]) (*connect.Response[wicketv1.GetProfileResponse], error) {
	return c.auth.GetProfile(ctx, req)
}

func (c *clientServiceAdapter) UpdateDisplayName(ctx context.Context, req *connect.Request[wicketv1.UpdateDisplayNameRequest]) (*connect.Response[wicketv1.UpdateDisplayNameResponse], error) {
	return c.auth.UpdateDisplayName(ctx, req)
}

func (c *clientServiceAdapter) ListPasskeys(ctx context.Context, req *connect.Request[wicketv1.ListPasskeysRequest]) (*connect.Response[wicketv1.ListPasskeysResponse], error) {
	return c.auth.ListPasskeys(ctx, req)
}

func (c *clientServiceAdapter) BeginAddPasskey(ctx context.Context, req *connect.Request[wicketv1.BeginAddPasskeyRequest]) (*connect.Response[wicketv1.BeginAddPasskeyResponse], error) {
	return c.auth.BeginAddPasskey(ctx, req)
}

func (c *clientServiceAdapter) FinishAddPasskey(ctx context.Context, req *connect.Request[wicketv1.FinishAddPasskeyRequest]) (*connect.Response[wicketv1.FinishAddPasskeyResponse], error) {
	return c.auth.FinishAddPasskey(ctx, req)
}

func (c *clientServiceAdapter) DeletePasskey(ctx context.Context, req *connect.Request[wicketv1.DeletePasskeyRequest]) (*connect.Response[wicketv1.DeletePasskeyResponse], error) {
	return c.auth.DeletePasskey(ctx, req)
}

func (c *clientServiceAdapter) SignOutEverywhere(ctx context.Context, req *connect.Request[wicketv1.SignOutEverywhereRequest]) (*connect.Response[wicketv1.SignOutEverywhereResponse], error) {
	return c.auth.SignOutEverywhere(ctx, req)
}

func (c *clientServiceAdapter) CreateInvite(ctx context.Context, req *connect.Request[wicketv1.CreateInviteRequest]) (*connect.Response[wicketv1.CreateInviteResponse], error) {
	return c.peer.CreateInvite(ctx, req)
}

func (c *clientServiceAdapter) ListInvites(ctx context.Context, req *connect.Request[wicketv1.ListInvitesRequest]) (*connect.Response[wicketv1.ListInvitesResponse], error) {
	return c.peer.ListInvites(ctx, req)
}

func (c *clientServiceAdapter) RevokeInvite(ctx context.Context, req *connect.Request[wicketv1.RevokeInviteRequest]) (*connect.Response[wicketv1.RevokeInviteResponse], error) {
	return c.peer.RevokeInvite(ctx, req)
}

func (c *clientServiceAdapter) RedeemInvite(ctx context.Context, req *connect.Request[wicketv1.RedeemInviteRequest]) (*connect.Response[wicketv1.RedeemInviteResponse], error) {
	return c.peer.RedeemInvite(ctx, req)
}

func (c *clientServiceAdapter) ListContacts(ctx context.Context, req *connect.Request[wicketv1.ListContactsRequest]) (*connect.Response[wicketv1.ListContactsResponse], error) {
	return c.peer.ListContacts(ctx, req)
}

func (c *clientServiceAdapter) RemoveContact(ctx context.Context, req *connect.Request[wicketv1.RemoveContactRequest]) (*connect.Response[wicketv1.RemoveContactResponse], error) {
	return c.peer.RemoveContact(ctx, req)
}

func (c *clientServiceAdapter) ListConversations(ctx context.Context, req *connect.Request[wicketv1.ListConversationsRequest]) (*connect.Response[wicketv1.ListConversationsResponse], error) {
	return c.messaging.ListConversations(ctx, req)
}

func (c *clientServiceAdapter) ListMessages(ctx context.Context, req *connect.Request[wicketv1.ListMessagesRequest]) (*connect.Response[wicketv1.ListMessagesResponse], error) {
	return c.messaging.ListMessages(ctx, req)
}

func (c *clientServiceAdapter) SendMessage(ctx context.Context, req *connect.Request[wicketv1.SendMessageRequest]) (*connect.Response[wicketv1.SendMessageResponse], error) {
	return c.messaging.SendMessage(ctx, req)
}

func (c *clientServiceAdapter) RetryMessage(ctx context.Context, req *connect.Request[wicketv1.RetryMessageRequest]) (*connect.Response[wicketv1.RetryMessageResponse], error) {
	return c.messaging.RetryMessage(ctx, req)
}

func (c *clientServiceAdapter) GetMessageDeliveries(ctx context.Context, req *connect.Request[wicketv1.GetMessageDeliveriesRequest]) (*connect.Response[wicketv1.GetMessageDeliveriesResponse], error) {
	return c.messaging.GetMessageDeliveries(ctx, req)
}

func (c *clientServiceAdapter) SubscribeEvents(ctx context.Context, req *connect.Request[wicketv1.SubscribeEventsRequest], stream *connect.ServerStream[wicketv1.SubscribeEventsResponse]) error {
	return c.events.SubscribeEvents(ctx, req, stream)
}

func (c *clientServiceAdapter) CreateGroup(ctx context.Context, req *connect.Request[wicketv1.CreateGroupRequest]) (*connect.Response[wicketv1.CreateGroupResponse], error) {
	return c.group.CreateGroup(ctx, req)
}

func (c *clientServiceAdapter) ListGroupMembers(ctx context.Context, req *connect.Request[wicketv1.ListGroupMembersRequest]) (*connect.Response[wicketv1.ListGroupMembersResponse], error) {
	return c.group.ListGroupMembers(ctx, req)
}

func (c *clientServiceAdapter) RenameGroup(ctx context.Context, req *connect.Request[wicketv1.RenameGroupRequest]) (*connect.Response[wicketv1.RenameGroupResponse], error) {
	return c.group.RenameGroup(ctx, req)
}

func (c *clientServiceAdapter) InviteToGroup(ctx context.Context, req *connect.Request[wicketv1.InviteToGroupRequest]) (*connect.Response[wicketv1.InviteToGroupResponse], error) {
	return c.group.InviteToGroup(ctx, req)
}

func (c *clientServiceAdapter) ListGroupInvites(ctx context.Context, req *connect.Request[wicketv1.ListGroupInvitesRequest]) (*connect.Response[wicketv1.ListGroupInvitesResponse], error) {
	return c.group.ListGroupInvites(ctx, req)
}

func (c *clientServiceAdapter) RevokeGroupInvite(ctx context.Context, req *connect.Request[wicketv1.RevokeGroupInviteRequest]) (*connect.Response[wicketv1.RevokeGroupInviteResponse], error) {
	return c.group.RevokeGroupInvite(ctx, req)
}

func (c *clientServiceAdapter) RespondGroupInvite(ctx context.Context, req *connect.Request[wicketv1.RespondGroupInviteRequest]) (*connect.Response[wicketv1.RespondGroupInviteResponse], error) {
	return c.group.RespondGroupInvite(ctx, req)
}

func (c *clientServiceAdapter) PromoteGroupMember(ctx context.Context, req *connect.Request[wicketv1.PromoteGroupMemberRequest]) (*connect.Response[wicketv1.PromoteGroupMemberResponse], error) {
	return c.group.PromoteGroupMember(ctx, req)
}

func (c *clientServiceAdapter) DemoteGroupAdmin(ctx context.Context, req *connect.Request[wicketv1.DemoteGroupAdminRequest]) (*connect.Response[wicketv1.DemoteGroupAdminResponse], error) {
	return c.group.DemoteGroupAdmin(ctx, req)
}

func (c *clientServiceAdapter) StepDownGroupAdmin(ctx context.Context, req *connect.Request[wicketv1.StepDownGroupAdminRequest]) (*connect.Response[wicketv1.StepDownGroupAdminResponse], error) {
	return c.group.StepDownGroupAdmin(ctx, req)
}

func (c *clientServiceAdapter) RemoveGroupMember(ctx context.Context, req *connect.Request[wicketv1.RemoveGroupMemberRequest]) (*connect.Response[wicketv1.RemoveGroupMemberResponse], error) {
	return c.group.RemoveGroupMember(ctx, req)
}

func (c *clientServiceAdapter) LeaveGroup(ctx context.Context, req *connect.Request[wicketv1.LeaveGroupRequest]) (*connect.Response[wicketv1.LeaveGroupResponse], error) {
	return c.group.LeaveGroup(ctx, req)
}

func (c *clientServiceAdapter) SendDMRequest(ctx context.Context, req *connect.Request[wicketv1.SendDMRequestRequest]) (*connect.Response[wicketv1.SendDMRequestResponse], error) {
	return c.group.SendDMRequest(ctx, req)
}

func (c *clientServiceAdapter) ListDMRequests(ctx context.Context, req *connect.Request[wicketv1.ListDMRequestsRequest]) (*connect.Response[wicketv1.ListDMRequestsResponse], error) {
	return c.group.ListDMRequests(ctx, req)
}

func (c *clientServiceAdapter) RespondDMRequest(ctx context.Context, req *connect.Request[wicketv1.RespondDMRequestRequest]) (*connect.Response[wicketv1.RespondDMRequestResponse], error) {
	return c.group.RespondDMRequest(ctx, req)
}

func (c *clientServiceAdapter) CancelDMRequest(ctx context.Context, req *connect.Request[wicketv1.CancelDMRequestRequest]) (*connect.Response[wicketv1.CancelDMRequestResponse], error) {
	return c.group.CancelDMRequest(ctx, req)
}

func (c *clientServiceAdapter) SetPeerBlocked(ctx context.Context, req *connect.Request[wicketv1.SetPeerBlockedRequest]) (*connect.Response[wicketv1.SetPeerBlockedResponse], error) {
	return c.group.SetPeerBlocked(ctx, req)
}

type peerServiceAdapter struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	peer      *peer.Service
	messaging *messaging.Service
	group     *group.Service
}

var _ wicketv1connect.PeerServiceHandler = (*peerServiceAdapter)(nil)

func (p *peerServiceAdapter) AcceptInvite(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.peer.AcceptInvite(ctx, req)
}

func (p *peerServiceAdapter) DeliverMessage(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.messaging.DeliverMessage(ctx, req)
}

func (p *peerServiceAdapter) GetServerKey(ctx context.Context, req *connect.Request[wicketv1.GetServerKeyRequest]) (*connect.Response[wicketv1.GetServerKeyResponse], error) {
	return p.peer.GetServerKey(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupInvite(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.group.DeliverGroupInvite(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupEvent(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.group.DeliverGroupEvent(ctx, req)
}

func (p *peerServiceAdapter) DeliverGroupMessage(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.messaging.DeliverGroupMessage(ctx, req)
}

func (p *peerServiceAdapter) RequestDirectMessage(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.group.RequestDirectMessage(ctx, req)
}

func (p *peerServiceAdapter) RespondDirectMessage(ctx context.Context, req *connect.Request[wicketv1.SignedEnvelope]) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return p.group.RespondDirectMessage(ctx, req)
}
