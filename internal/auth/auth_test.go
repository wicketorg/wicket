package auth_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	json "encoding/json/v2"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/go-webauthn/webauthn/webauthn"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/auth"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
	"github.com/wicketchat/wicket/internal/webauthntest"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(start time.Time) *testClock {
	return &testClock{now: start}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type stubClientHandler struct {
	wicketv1connect.UnimplementedClientServiceHandler
	authSvc *auth.Service
}

func (h *stubClientHandler) GetProfile(
	ctx context.Context,
	req *connect.Request[wicketv1.GetProfileRequest],
) (*connect.Response[wicketv1.GetProfileResponse], error) {
	return h.authSvc.GetProfile(ctx, req)
}

func (h *stubClientHandler) UpdateDisplayName(
	ctx context.Context,
	req *connect.Request[wicketv1.UpdateDisplayNameRequest],
) (*connect.Response[wicketv1.UpdateDisplayNameResponse], error) {
	return h.authSvc.UpdateDisplayName(ctx, req)
}

func (h *stubClientHandler) ListPasskeys(
	ctx context.Context,
	req *connect.Request[wicketv1.ListPasskeysRequest],
) (*connect.Response[wicketv1.ListPasskeysResponse], error) {
	return h.authSvc.ListPasskeys(ctx, req)
}

func (h *stubClientHandler) BeginAddPasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.BeginAddPasskeyRequest],
) (*connect.Response[wicketv1.BeginAddPasskeyResponse], error) {
	return h.authSvc.BeginAddPasskey(ctx, req)
}

func (h *stubClientHandler) FinishAddPasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.FinishAddPasskeyRequest],
) (*connect.Response[wicketv1.FinishAddPasskeyResponse], error) {
	return h.authSvc.FinishAddPasskey(ctx, req)
}

func (h *stubClientHandler) DeletePasskey(
	ctx context.Context,
	req *connect.Request[wicketv1.DeletePasskeyRequest],
) (*connect.Response[wicketv1.DeletePasskeyResponse], error) {
	return h.authSvc.DeletePasskey(ctx, req)
}

func (h *stubClientHandler) SignOutEverywhere(
	ctx context.Context,
	req *connect.Request[wicketv1.SignOutEverywhereRequest],
) (*connect.Response[wicketv1.SignOutEverywhereResponse], error) {
	return h.authSvc.SignOutEverywhere(ctx, req)
}

func (h *stubClientHandler) SubscribeEvents(
	_ context.Context,
	_ *connect.Request[wicketv1.SubscribeEventsRequest],
	stream *connect.ServerStream[wicketv1.SubscribeEventsResponse],
) error {
	return stream.Send(&wicketv1.SubscribeEventsResponse{EventId: 1})
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "example.com:443" }

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.ch:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) Dial(ctx context.Context) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case l.ch <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

type testHarness struct {
	st         *store.Store
	svc        *auth.Service
	clock      *testClock
	server     *httptest.Server
	listener   *pipeListener
	baseURL    string
	authClient wicketv1connect.AuthServiceClient
	clientAPI  wicketv1connect.ClientServiceClient
	httpClient *http.Client
	auth       *webauthntest.Authenticator
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	clock := newTestClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	const baseURL = "https://example.com"

	svc, err := auth.NewService(st, auth.Config{
		PublicURL: baseURL,
		Now:       clock.Now,
	})
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}

	mux := http.NewServeMux()
	authPath, authHandler := wicketv1connect.NewAuthServiceHandler(svc)
	mux.Handle(authPath, auth.ProtectAuthHandler(authHandler))

	clientPath, clientHandler := wicketv1connect.NewClientServiceHandler(
		&stubClientHandler{authSvc: svc},
		connect.WithInterceptors(svc.SessionInterceptor()),
	)
	mux.Handle(clientPath, auth.CSRFMiddleware(clientHandler))

	// Use an in-memory net.Pipe listener with httptest's built-in TLS cert
	// (which includes DNS SAN "example.com") so tests run with real TLS,
	// Secure cookies, and streaming without binding local TCP ports.
	listener := newPipeListener()
	server := httptest.NewUnstartedServer(mux)
	_ = server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)

	httpClient := newCookieHTTPClient(t, server, listener)

	return &testHarness{
		st:         st,
		svc:        svc,
		clock:      clock,
		server:     server,
		listener:   listener,
		baseURL:    baseURL,
		authClient: wicketv1connect.NewAuthServiceClient(httpClient, baseURL),
		clientAPI:  wicketv1connect.NewClientServiceClient(httpClient, baseURL),
		httpClient: httpClient,
		auth:       webauthntest.NewAuthenticator(baseURL),
	}
}

func newCookieHTTPClient(t *testing.T, server *httptest.Server, listener *pipeListener) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookiejar: %v", err)
	}
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return listener.Dial(ctx)
	}
	return &http.Client{
		Transport: tr,
		Jar:       jar,
	}
}

func (h *testHarness) setupFirstRun(t *testing.T, displayName, passkeyName string) *webauthntest.Credential {
	t.Helper()
	token, generated, err := h.svc.EnsureBootstrapToken(t.Context(), "")
	if err != nil {
		t.Fatalf("ensure bootstrap token: %v", err)
	}
	if !generated || token == "" {
		t.Fatalf("expected generated bootstrap token, got generated=%v token=%q", generated, token)
	}

	beginResp, err := h.authClient.BeginSetup(t.Context(), connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: displayName,
	}))
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	if beginResp.Msg.GetIsRecovery() {
		t.Fatal("expected is_recovery=false for first-run setup")
	}

	credJSON, cred, err := h.auth.CreateCredential(beginResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("virtual CreateCredential: %v", err)
	}

	finishResp, err := h.authClient.FinishSetup(t.Context(), connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.Msg.GetChallengeId(),
		PasskeyName:    passkeyName,
		CredentialJson: credJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.Msg.GetDisplayName() != displayName {
		t.Fatalf("expected display_name %q, got %q", displayName, finishResp.Msg.GetDisplayName())
	}
	return cred
}

func TestFirstRunBootstrapAutoGeneratedAndCookieAttributes(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	// Initial state: needs setup, not authenticated, no recovery available.
	status, err := h.authClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus: %v", err)
	}
	if !status.Msg.GetNeedsSetup() || status.Msg.GetRecoveryAvailable() || status.Msg.GetAuthenticated() {
		t.Fatalf("unexpected initial status: %+v", status.Msg)
	}

	// Unauthenticated ClientService call is blocked.
	_, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated, got %v", err)
	}

	// Generate bootstrap token, then simulate a restart before setup completes.
	// The prior unused setup token must be invalidated when a new one is generated.
	staleToken, staleGen, err := h.svc.EnsureBootstrapToken(ctx, "")
	if err != nil {
		t.Fatalf("EnsureBootstrapToken (stale): %v", err)
	}
	if !staleGen || staleToken == "" {
		t.Fatalf("expected generated stale token, got generated=%v", staleGen)
	}

	token, generated, err := h.svc.EnsureBootstrapToken(ctx, "")
	if err != nil {
		t.Fatalf("EnsureBootstrapToken: %v", err)
	}
	if !generated || token == "" {
		t.Fatalf("expected generated token, got generated=%v", generated)
	}

	// Prior unused setup token is invalidated.
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       staleToken,
		DisplayName: "Alice",
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for invalidated prior setup token, got %v", err)
	}

	// Wrong token rejected.
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       "wrong-token",
		DisplayName: "Alice",
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for wrong token, got %v", err)
	}

	// Empty display name rejected.
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "   ",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for empty display name, got %v", err)
	}

	// Valid setup flow.
	beginResp, err := h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Alice",
	}))
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	credJSON, _, err := h.auth.CreateCredential(beginResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	finishResp, err := h.authClient.FinishSetup(ctx, connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.Msg.GetChallengeId(),
		PasskeyName:    "Alice MacBook",
		CredentialJson: credJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.Msg.GetDisplayName() != "Alice" {
		t.Fatalf("expected Alice, got %q", finishResp.Msg.GetDisplayName())
	}

	// Verify cookie attributes on Set-Cookie header.
	setCookie := finishResp.Header().Get("Set-Cookie")
	if setCookie == "" {
		t.Fatal("expected Set-Cookie header on FinishSetup response")
	}
	for _, want := range []string{"wicket_session=", "HttpOnly", "Secure", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(setCookie, want) {
			t.Errorf("Set-Cookie %q missing %q", setCookie, want)
		}
	}

	// Reusing the same bootstrap token fails.
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Mallory",
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for consumed token, got %v", err)
	}

	// WICKET_SETUP_TOKEN is ignored once initialized.
	ignoredTok, ignoredGen, err := h.svc.EnsureBootstrapToken(ctx, "post-init-env-token")
	if err != nil {
		t.Fatalf("EnsureBootstrapToken after init: %v", err)
	}
	if ignoredTok != "" || ignoredGen {
		t.Fatalf("expected empty/false after init, got %q/%v", ignoredTok, ignoredGen)
	}
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       "post-init-env-token",
		DisplayName: "Mallory",
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for ignored env setup token, got %v", err)
	}

	// GetAuthStatus now reports authenticated and initialized.
	status, err = h.authClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after setup: %v", err)
	}
	if status.Msg.GetNeedsSetup() || status.Msg.GetRecoveryAvailable() || !status.Msg.GetAuthenticated() {
		t.Fatalf("unexpected post-setup status: %+v", status.Msg)
	}
}

func TestEnvSetupTokenBootstrap(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	const envToken = "my-custom-setup-token-123"
	tok, gen, err := h.svc.EnsureBootstrapToken(ctx, envToken)
	if err != nil {
		t.Fatalf("EnsureBootstrapToken(env): %v", err)
	}
	if tok != "" || gen {
		t.Fatalf("expected empty plaintext and generated=false for env setup token, got %q/%v", tok, gen)
	}

	// Idempotent across restarts before setup completes.
	tok, gen, err = h.svc.EnsureBootstrapToken(ctx, envToken)
	if err != nil {
		t.Fatalf("EnsureBootstrapToken(env) repeat: %v", err)
	}
	if tok != "" || gen {
		t.Fatalf("expected empty plaintext and generated=false on repeat, got %q/%v", tok, gen)
	}

	beginResp, err := h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       envToken,
		DisplayName: "Bob",
	}))
	if err != nil {
		t.Fatalf("BeginSetup with env token: %v", err)
	}
	credJSON, _, err := h.auth.CreateCredential(beginResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	finishResp, err := h.authClient.FinishSetup(ctx, connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.Msg.GetChallengeId(),
		PasskeyName:    "Bob Phone",
		CredentialJson: credJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.Msg.GetDisplayName() != "Bob" {
		t.Fatalf("expected Bob, got %q", finishResp.Msg.GetDisplayName())
	}
}

func TestLoginLogoutAndSignCountUpdate(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	cred := h.setupFirstRun(t, "Alice", "Primary Key")

	// Logout clears session.
	logoutResp, err := h.authClient.Logout(ctx, connect.NewRequest(&wicketv1.LogoutRequest{}))
	if err != nil {
		t.Fatalf("Logout: %v", err)
	}
	clearCookie := logoutResp.Header().Get("Set-Cookie")
	if !strings.Contains(clearCookie, "Max-Age=0") && !strings.Contains(clearCookie, "Max-Age=-1") {
		t.Errorf("expected cleared cookie header, got %q", clearCookie)
	}

	status, err := h.authClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after logout: %v", err)
	}
	if status.Msg.GetAuthenticated() {
		t.Fatal("expected authenticated=false after logout")
	}

	// ClientService is rejected after logout.
	_, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated after logout, got %v", err)
	}

	// Login twice and verify sign count increments and persists.
	for attempt := uint32(1); attempt <= 2; attempt++ {
		h.clock.Advance(time.Minute)

		beginLogin, loginErr := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
		if loginErr != nil {
			t.Fatalf("BeginLogin attempt %d: %v", attempt, loginErr)
		}

		assertionJSON, assertErr := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), cred)
		if assertErr != nil {
			t.Fatalf("Assert attempt %d: %v", attempt, assertErr)
		}

		finishLogin, finishErr := h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
			ChallengeId:    beginLogin.Msg.GetChallengeId(),
			CredentialJson: assertionJSON,
		}))
		if finishErr != nil {
			t.Fatalf("FinishLogin attempt %d: %v", attempt, finishErr)
		}
		if finishLogin.Msg.GetDisplayName() != "Alice" {
			t.Fatalf("expected Alice, got %q", finishLogin.Msg.GetDisplayName())
		}

		// Replaying the same challenge ID fails.
		_, replayErr := h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
			ChallengeId:    beginLogin.Msg.GetChallengeId(),
			CredentialJson: assertionJSON,
		}))
		if connect.CodeOf(replayErr) != connect.CodeInvalidArgument {
			t.Fatalf("expected InvalidArgument on challenge replay, got %v", replayErr)
		}

		// Check stored sign count and last_used_at in SQLite.
		rows, listErr := h.st.Reader().ListPasskeys(ctx)
		if listErr != nil {
			t.Fatalf("ListPasskeys: %v", listErr)
		}
		if len(rows) != 1 {
			t.Fatalf("expected 1 passkey, got %d", len(rows))
		}
		if !rows[0].LastUsedAt.Valid || rows[0].LastUsedAt.Int64 != h.clock.Now().UnixMilli() {
			t.Fatalf("expected last_used_at=%d, got %+v", h.clock.Now().UnixMilli(), rows[0].LastUsedAt)
		}
		var storedCred webauthn.Credential
		if unmarshalErr := json.Unmarshal(rows[0].CredentialJson, &storedCred); unmarshalErr != nil {
			t.Fatalf("unmarshal stored credential: %v", unmarshalErr)
		}
		if storedCred.Authenticator.SignCount != attempt {
			t.Fatalf("expected stored SignCount=%d, got %d", attempt, storedCred.Authenticator.SignCount)
		}
	}

	// Clone warning: resetting authenticator sign count so it does not advance
	// above stored SignCount (2) must be rejected with Unauthenticated.
	beginClone, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin for clone check: %v", err)
	}
	cred.SignCount = 1 // Assert increments to 2, matching stored SignCount=2.
	cloneAssertion, err := h.auth.Assert(beginClone.Msg.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert for clone check: %v", err)
	}
	_, err = h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginClone.Msg.GetChallengeId(),
		CredentialJson: cloneAssertion,
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated on clone warning, got %v", err)
	}

	// Challenge expiry test.
	beginLogin, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin for expiry: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert for expiry: %v", err)
	}
	h.clock.Advance(6 * time.Minute)
	_, err = h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for expired challenge, got %v", err)
	}
}

func TestBootstrapTokensExpireAfter24h(t *testing.T) {
	// beginSetupAtExpiry checks that token works 1 minute before the 24 h
	// expiry and fails at expiry, also after ensure (a restart) runs again.
	beginSetupAtExpiry := func(t *testing.T, h *testHarness, token string, ensure func() error) {
		t.Helper()
		ctx := t.Context()
		h.clock.Advance(24*time.Hour - time.Minute)
		if _, err := h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
			Token:       token,
			DisplayName: "Alice",
		})); err != nil {
			t.Fatalf("BeginSetup before expiry: %v", err)
		}
		h.clock.Advance(time.Minute)
		if err := ensure(); err != nil {
			t.Fatalf("ensure token after expiry: %v", err)
		}
		_, err := h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
			Token:       token,
			DisplayName: "Alice",
		}))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("expected Unauthenticated after expiry, got %v", err)
		}
	}

	t.Run("generated setup token", func(t *testing.T) {
		h := newTestHarness(t)
		token, _, err := h.svc.EnsureBootstrapToken(t.Context(), "")
		if err != nil {
			t.Fatalf("EnsureBootstrapToken: %v", err)
		}
		beginSetupAtExpiry(t, h, token, func() error { return nil })
	})

	t.Run("env setup token", func(t *testing.T) {
		h := newTestHarness(t)
		const envToken = "env-setup-token-0123456789abcdef"
		ensure := func() error {
			_, _, err := h.svc.EnsureBootstrapToken(t.Context(), envToken)
			return err
		}
		if err := ensure(); err != nil {
			t.Fatalf("EnsureBootstrapToken(env): %v", err)
		}
		beginSetupAtExpiry(t, h, envToken, ensure)
	})

	t.Run("env recovery token", func(t *testing.T) {
		h := newTestHarness(t)
		h.setupFirstRun(t, "Alice", "Key")
		const envToken = "env-recovery-token-0123456789abc"
		ensure := func() error { return h.svc.EnsureEnvRecoveryToken(t.Context(), envToken) }
		if err := ensure(); err != nil {
			t.Fatalf("EnsureEnvRecoveryToken: %v", err)
		}
		beginSetupAtExpiry(t, h, envToken, ensure)
	})
}

func TestRecoveryFlowCLITokenAndEnvToken(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	// Env recovery token is ignored before initialization, and CLI recovery token
	// creation fails before initialization.
	if err := h.svc.EnsureEnvRecoveryToken(ctx, "pre-init-recovery"); err != nil {
		t.Fatalf("EnsureEnvRecoveryToken before init: %v", err)
	}
	if _, _, err := h.svc.CreateRecoveryToken(ctx); err == nil {
		t.Fatal("expected CreateRecoveryToken to fail before server is initialized")
	}

	oldCred := h.setupFirstRun(t, "Alice", "Lost Key")

	// Keep a separate client holding the old session cookie to verify invalidation.
	oldClientHTTP := newCookieHTTPClient(t, h.server, h.listener)
	oldAuthClient := wicketv1connect.NewAuthServiceClient(oldClientHTTP, h.baseURL)
	oldClientAPI := wicketv1connect.NewClientServiceClient(oldClientHTTP, h.baseURL)

	// Log in with oldClientHTTP so it holds a valid session.
	beginLogin, err := oldAuthClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("old BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), oldCred)
	if err != nil {
		t.Fatalf("old Assert: %v", err)
	}
	if _, err = oldAuthClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	})); err != nil {
		t.Fatalf("old FinishLogin: %v", err)
	}

	// Sanity check: oldClientAPI works before recovery.
	if _, err = oldClientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{})); err != nil {
		t.Fatalf("old GetProfile before recovery: %v", err)
	}

	// 1. CLI recovery token: verify expiry works.
	expiredTok, expAt, err := h.svc.CreateRecoveryToken(ctx)
	if err != nil {
		t.Fatalf("CreateRecoveryToken: %v", err)
	}
	if expAt.Sub(h.clock.Now()) != 15*time.Minute {
		t.Fatalf("expected 15m TTL, got %v", expAt.Sub(h.clock.Now()))
	}

	status, err := h.authClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus: %v", err)
	}
	if !status.Msg.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=true")
	}

	h.clock.Advance(16 * time.Minute)
	status, err = h.authClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after expiry: %v", err)
	}
	if status.Msg.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=false after token expiry")
	}
	_, err = h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token: expiredTok,
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for expired recovery token, got %v", err)
	}

	// 2. Active CLI recovery token completes recovery.
	recTok, _, err := h.svc.CreateRecoveryToken(ctx)
	if err != nil {
		t.Fatalf("CreateRecoveryToken active: %v", err)
	}

	newAuthClientHTTP := newCookieHTTPClient(t, h.server, h.listener)
	newAuthClient := wicketv1connect.NewAuthServiceClient(newAuthClientHTTP, h.baseURL)
	newClientAPI := wicketv1connect.NewClientServiceClient(newAuthClientHTTP, h.baseURL)
	newDevice := webauthntest.NewAuthenticator(h.baseURL)

	beginRec, err := newAuthClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       recTok,
		DisplayName: "", // Must keep existing display_name "Alice".
	}))
	if err != nil {
		t.Fatalf("BeginSetup recovery: %v", err)
	}
	if !beginRec.Msg.GetIsRecovery() {
		t.Fatal("expected is_recovery=true")
	}
	newCredJSON, newCred, err := newDevice.CreateCredential(beginRec.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("newDevice CreateCredential: %v", err)
	}
	finishRec, err := newAuthClient.FinishSetup(ctx, connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginRec.Msg.GetChallengeId(),
		PasskeyName:    "Replacement Key",
		CredentialJson: newCredJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup recovery: %v", err)
	}
	if finishRec.Msg.GetDisplayName() != "Alice" {
		t.Fatalf("expected preserved display_name 'Alice', got %q", finishRec.Msg.GetDisplayName())
	}

	// Old sessions are invalidated!
	_, err = oldClientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected old session to be invalidated, got %v", err)
	}
	_, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected original session to be invalidated, got %v", err)
	}

	// New session works and only the replacement passkey exists.
	passkeysResp, err := newClientAPI.ListPasskeys(ctx, connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys after recovery: %v", err)
	}
	if len(passkeysResp.Msg.GetPasskeys()) != 1 || passkeysResp.Msg.GetPasskeys()[0].GetName() != "Replacement Key" {
		t.Fatalf("unexpected passkeys after recovery: %+v", passkeysResp.Msg.GetPasskeys())
	}

	// Old passkey can no longer log in; new passkey can.
	beginLogin2, err := newAuthClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin after recovery: %v", err)
	}
	oldAssertion, err := h.auth.Assert(beginLogin2.Msg.GetRequestOptionsJson(), oldCred)
	if err != nil {
		t.Fatalf("Assert with oldCred: %v", err)
	}
	_, err = newAuthClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin2.Msg.GetChallengeId(),
		CredentialJson: oldAssertion,
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for deleted old passkey, got %v", err)
	}

	beginLogin3, err := newAuthClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin with newCred: %v", err)
	}
	newAssertion, err := newDevice.Assert(beginLogin3.Msg.GetRequestOptionsJson(), newCred)
	if err != nil {
		t.Fatalf("Assert with newCred: %v", err)
	}
	if _, err = newAuthClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin3.Msg.GetChallengeId(),
		CredentialJson: newAssertion,
	})); err != nil {
		t.Fatalf("FinishLogin with newCred: %v", err)
	}

	// 3. WICKET_RECOVERY_TOKEN ignored across restarts once consumed.
	const envRec = "env-recovery-token-xyz"
	if err = h.svc.EnsureEnvRecoveryToken(ctx, envRec); err != nil {
		t.Fatalf("EnsureEnvRecoveryToken: %v", err)
	}
	// Idempotent call while unused.
	if err = h.svc.EnsureEnvRecoveryToken(ctx, envRec); err != nil {
		t.Fatalf("EnsureEnvRecoveryToken duplicate: %v", err)
	}

	beginEnvRec, err := newAuthClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token: envRec,
	}))
	if err != nil {
		t.Fatalf("BeginSetup env recovery: %v", err)
	}
	envCredJSON, _, err := newDevice.CreateCredential(beginEnvRec.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential env recovery: %v", err)
	}
	if _, err = newAuthClient.FinishSetup(ctx, connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginEnvRec.Msg.GetChallengeId(),
		PasskeyName:    "Env Recovery Key",
		CredentialJson: envCredJSON,
	})); err != nil {
		t.Fatalf("FinishSetup env recovery: %v", err)
	}

	// Simulate server restart with same WICKET_RECOVERY_TOKEN set: must be ignored!
	if err = h.svc.EnsureEnvRecoveryToken(ctx, envRec); err != nil {
		t.Fatalf("EnsureEnvRecoveryToken after consume: %v", err)
	}
	status, err = newAuthClient.GetAuthStatus(ctx, connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after env recovery: %v", err)
	}
	if status.Msg.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=false when consumed WICKET_RECOVERY_TOKEN is re-supplied")
	}
	_, err = newAuthClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token: envRec,
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for consumed env recovery token, got %v", err)
	}
}

func TestProfileAndPasskeyManagement(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	h.setupFirstRun(t, "Alice", "Laptop")

	// Insert an active server key so GetProfile returns key_id too.
	if _, err := h.st.Writer().InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
		SuiteID:    "mldsa65-ed25519-v1",
		KeyID:      "test-key-fingerprint",
		PublicKey:  []byte("pub"),
		PrivateKey: []byte("priv"),
		IsActive:   1,
		CreatedAt:  h.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("InsertServerKey: %v", err)
	}

	profile, err := h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if profile.Msg.GetDisplayName() != "Alice" ||
		profile.Msg.GetPublicUrl() != h.baseURL ||
		profile.Msg.GetKeyId() != "test-key-fingerprint" {
		t.Fatalf("unexpected profile: %+v", profile.Msg)
	}

	// UpdateDisplayName rejects empty and updates valid name.
	_, err = h.clientAPI.UpdateDisplayName(ctx, connect.NewRequest(&wicketv1.UpdateDisplayNameRequest{
		DisplayName: "   ",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for blank display name, got %v", err)
	}

	upd, err := h.clientAPI.UpdateDisplayName(ctx, connect.NewRequest(&wicketv1.UpdateDisplayNameRequest{
		DisplayName: "  Alice Smith  ",
	}))
	if err != nil {
		t.Fatalf("UpdateDisplayName: %v", err)
	}
	if upd.Msg.GetDisplayName() != "Alice Smith" {
		t.Fatalf("expected trimmed display name, got %q", upd.Msg.GetDisplayName())
	}

	// ListPasskeys has 1 passkey; deleting it must fail with FailedPrecondition.
	list1, err := h.clientAPI.ListPasskeys(ctx, connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	if len(list1.Msg.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey, got %d", len(list1.Msg.GetPasskeys()))
	}
	firstID := list1.Msg.GetPasskeys()[0].GetId()

	_, err = h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: firstID,
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition deleting last passkey, got %v", err)
	}

	// Deleting nonexistent passkey returns NotFound.
	_, err = h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: "nonexistent-id",
	}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound for nonexistent passkey, got %v", err)
	}

	// Add a second passkey.
	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	secondDevice := webauthntest.NewAuthenticator(h.baseURL)
	secondCredJSON, secondCred, err := secondDevice.CreateCredential(beginAdd.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("secondDevice CreateCredential: %v", err)
	}
	finishAdd, err := h.clientAPI.FinishAddPasskey(ctx, connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.Msg.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: secondCredJSON,
	}))
	if err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	if finishAdd.Msg.GetPasskey().GetName() != "Phone" {
		t.Fatalf("expected Phone, got %q", finishAdd.Msg.GetPasskey().GetName())
	}

	list2, err := h.clientAPI.ListPasskeys(ctx, connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys(2): %v", err)
	}
	if len(list2.Msg.GetPasskeys()) != 2 {
		t.Fatalf("expected 2 passkeys, got %d", len(list2.Msg.GetPasskeys()))
	}

	// Delete the first passkey now succeeds.
	if _, err = h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: firstID,
	})); err != nil {
		t.Fatalf("DeletePasskey(first): %v", err)
	}

	// Deleting the remaining second passkey now fails with FailedPrecondition.
	_, err = h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: finishAdd.Msg.GetPasskey().GetId(),
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition deleting remaining passkey, got %v", err)
	}

	// Duplicate credential ID on FinishAddPasskey returns AlreadyExists.
	beginDup, err := h.clientAPI.BeginAddPasskey(ctx, connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
	if err != nil {
		t.Fatalf("BeginAddPasskey(dup): %v", err)
	}
	dupCredJSON, dupCred, err := secondDevice.CreateCredential(beginDup.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential(dup): %v", err)
	}
	if _, err = h.st.Writer().InsertPasskey(ctx, sqlcgen.InsertPasskeyParams{
		PublicID:       "dup-placeholder-id",
		Name:           "Existing",
		CredentialID:   dupCred.ID,
		CredentialJson: []byte(`{}`),
		CreatedAt:      h.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("pre-insert duplicate credential: %v", err)
	}
	_, err = h.clientAPI.FinishAddPasskey(ctx, connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginDup.Msg.GetChallengeId(),
		Name:           "Duplicate",
		CredentialJson: dupCredJSON,
	}))
	if connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected AlreadyExists for duplicate credential, got %v", err)
	}
	if _, err = h.st.Writer().DeletePasskeyByPublicID(ctx, "dup-placeholder-id"); err != nil {
		t.Fatalf("cleanup duplicate placeholder: %v", err)
	}

	// Verify we can log in with the second passkey.
	beginLogin, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin(second): %v", err)
	}
	assertionJSON, err := secondDevice.Assert(beginLogin.Msg.GetRequestOptionsJson(), secondCred)
	if err != nil {
		t.Fatalf("Assert(second): %v", err)
	}
	loginResp, err := h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	}))
	if err != nil {
		t.Fatalf("FinishLogin(second): %v", err)
	}
	if loginResp.Msg.GetDisplayName() != "Alice Smith" {
		t.Fatalf("expected Alice Smith, got %q", loginResp.Msg.GetDisplayName())
	}
}

func TestSessionInterceptorStreamingAndExpiry(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	// Unauthenticated streaming RPC is rejected.
	stream, err := h.clientAPI.SubscribeEvents(ctx, connect.NewRequest(&wicketv1.SubscribeEventsRequest{}))
	if err == nil {
		if stream.Receive() {
			t.Fatal("expected unauthenticated stream to fail")
		}
		err = stream.Err()
	}
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for streaming RPC, got %v", err)
	}

	// Authenticate via first-run setup.
	h.setupFirstRun(t, "Carol", "Laptop")

	// Authenticated streaming RPC succeeds.
	stream, err = h.clientAPI.SubscribeEvents(ctx, connect.NewRequest(&wicketv1.SubscribeEventsRequest{}))
	if err != nil {
		t.Fatalf("SubscribeEvents authenticated: %v", err)
	}
	if !stream.Receive() {
		t.Fatalf("expected event on stream, err=%v", stream.Err())
	}
	if stream.Msg().GetEventId() != 1 {
		t.Fatalf("expected event_id=1, got %d", stream.Msg().GetEventId())
	}
	_ = stream.Close()

	// Advance past 30-day session TTL: both unary and streaming RPCs are rejected.
	h.clock.Advance(31 * 24 * time.Hour)

	_, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for expired session, got %v", err)
	}
}

func TestCrossOriginProtection(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	h.setupFirstRun(t, "Alice", "Laptop")

	// Cross-site POST to ClientService is blocked with 403 Forbidden.
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		h.baseURL+wicketv1connect.ClientServiceGetProfileProcedure,
		strings.NewReader("{}"),
	)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Origin", "https://evil.example.com")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		t.Fatalf("do cross-site ClientService request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-site ClientService request, got %d", resp.StatusCode)
	}

	// Cross-site POST to AuthService/Logout is blocked with 403 Forbidden.
	logoutReq, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		h.baseURL+wicketv1connect.AuthServiceLogoutProcedure,
		strings.NewReader("{}"),
	)
	if err != nil {
		t.Fatalf("new logout request: %v", err)
	}
	logoutReq.Header.Set("Content-Type", "application/json")
	logoutReq.Header.Set("Sec-Fetch-Site", "cross-site")
	logoutReq.Header.Set("Origin", "https://evil.example.com")

	logoutResp, err := h.httpClient.Do(logoutReq)
	if err != nil {
		t.Fatalf("do cross-site Logout request: %v", err)
	}
	_ = logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-site Logout request, got %d", logoutResp.StatusCode)
	}

	// Session is still valid because cross-site Logout was blocked.
	if _, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{})); err != nil {
		t.Fatalf("expected session to remain valid after blocked cross-site logout: %v", err)
	}

	// Same-origin POST to ClientService succeeds.
	sameOriginReq, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		h.baseURL+wicketv1connect.ClientServiceGetProfileProcedure,
		strings.NewReader("{}"),
	)
	if err != nil {
		t.Fatalf("new same-origin request: %v", err)
	}
	sameOriginReq.Header.Set("Content-Type", "application/json")
	sameOriginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameOriginReq.Header.Set("Origin", h.baseURL)

	sameResp, err := h.httpClient.Do(sameOriginReq)
	if err != nil {
		t.Fatalf("do same-origin ClientService request: %v", err)
	}
	_ = sameResp.Body.Close()
	if sameResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK for same-origin ClientService request, got %d", sameResp.StatusCode)
	}
}

func TestUserVerificationRequired(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	token, _, err := h.svc.EnsureBootstrapToken(ctx, "")
	if err != nil {
		t.Fatalf("ensure bootstrap token: %v", err)
	}
	beginSetup, err := h.authClient.BeginSetup(ctx, connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Alice",
	}))
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	if !strings.Contains(string(beginSetup.Msg.GetCreationOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("setup options do not require UV: %s", beginSetup.Msg.GetCreationOptionsJson())
	}
	noUV := webauthntest.NewAuthenticator(h.baseURL)
	noUV.SkipUserVerification = true
	credJSON, _, err := noUV.CreateCredential(beginSetup.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	_, err = h.authClient.FinishSetup(ctx, connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginSetup.Msg.GetChallengeId(),
		CredentialJson: credJSON,
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishSetup without UV: expected InvalidArgument, got %v", err)
	}

	cred := h.setupFirstRun(t, "Alice", "Laptop")

	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	if !strings.Contains(string(beginAdd.Msg.GetCreationOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("add passkey options do not require UV: %s", beginAdd.Msg.GetCreationOptionsJson())
	}
	addJSON, _, err := noUV.CreateCredential(beginAdd.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential(add): %v", err)
	}
	_, err = h.clientAPI.FinishAddPasskey(ctx, connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.Msg.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: addJSON,
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishAddPasskey without UV: expected InvalidArgument, got %v", err)
	}

	beginLogin, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if !strings.Contains(string(beginLogin.Msg.GetRequestOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("login options do not require UV: %s", beginLogin.Msg.GetRequestOptionsJson())
	}
	h.auth.SkipUserVerification = true
	assertionJSON, err := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	_, err = h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("FinishLogin without UV: expected Unauthenticated, got %v", err)
	}
}

func TestSessionIdleTimeout(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	h.setupFirstRun(t, "Alice", "Laptop")

	for range 2 {
		h.clock.Advance(6 * 24 * time.Hour)
		if _, err := h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{})); err != nil {
			t.Fatalf("GetProfile within idle limit: %v", err)
		}
	}

	h.clock.Advance(7*24*time.Hour + time.Minute)
	_, err := h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for idle session, got %v", err)
	}
}

func TestFinishLoginDeletesOldSession(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	cred := h.setupFirstRun(t, "Alice", "Laptop")

	baseURL, err := url.Parse(h.baseURL)
	if err != nil {
		t.Fatalf("parse base URL: %v", err)
	}
	var oldToken string
	for _, c := range h.httpClient.Jar.Cookies(baseURL) {
		if c.Name == "wicket_session" {
			oldToken = c.Value
		}
	}
	if oldToken == "" {
		t.Fatal("no session cookie after setup")
	}

	beginLogin, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	})); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}

	oldHash := sha256.Sum256([]byte(oldToken))
	if _, err = h.st.Reader().GetSessionByTokenHash(ctx, oldHash[:]); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old session lookup: expected sql.ErrNoRows, got %v", err)
	}
	if _, err = h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{})); err != nil {
		t.Fatalf("GetProfile with new session: %v", err)
	}
}

func TestStepUpAndOtherSessionRevocation(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	cred := h.setupFirstRun(t, "Alice", "Laptop")

	list, err := h.clientAPI.ListPasskeys(ctx, connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	firstID := list.Msg.GetPasskeys()[0].GetId()

	otherHash := sha256.Sum256([]byte("other-device"))
	insertOther := func() {
		t.Helper()
		nowMs := h.clock.Now().UnixMilli()
		if _, insertErr := h.st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
			TokenHash:  otherHash[:],
			CreatedAt:  nowMs,
			ExpiresAt:  nowMs + time.Hour.Milliseconds(),
			LastSeenAt: nowMs,
		}); insertErr != nil {
			t.Fatalf("InsertSession: %v", insertErr)
		}
	}
	requireOtherGone := func(step string) {
		t.Helper()
		if _, lookupErr := h.st.Reader().GetSessionByTokenHash(ctx, otherHash[:]); !errors.Is(lookupErr, sql.ErrNoRows) {
			t.Fatalf("%s: other session lookup: expected sql.ErrNoRows, got %v", step, lookupErr)
		}
		if _, profileErr := h.clientAPI.GetProfile(ctx, connect.NewRequest(&wicketv1.GetProfileRequest{})); profileErr != nil {
			t.Fatalf("%s: caller session must stay valid: %v", step, profileErr)
		}
	}

	insertOther()
	h.clock.Advance(5*time.Minute + time.Second)
	stepUpCalls := map[string]func() error{
		"BeginAddPasskey": func() error {
			_, callErr := h.clientAPI.BeginAddPasskey(ctx, connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
			return callErr
		},
		"FinishAddPasskey": func() error {
			_, callErr := h.clientAPI.FinishAddPasskey(ctx, connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
				ChallengeId: "x", CredentialJson: []byte("{}"),
			}))
			return callErr
		},
		"DeletePasskey": func() error {
			_, callErr := h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{Id: firstID}))
			return callErr
		},
		"SignOutEverywhere": func() error {
			_, callErr := h.clientAPI.SignOutEverywhere(ctx, connect.NewRequest(&wicketv1.SignOutEverywhereRequest{}))
			return callErr
		},
	}
	for name, call := range stepUpCalls {
		callErr := call()
		if connect.CodeOf(callErr) != connect.CodePermissionDenied || !strings.Contains(callErr.Error(), "step-up required") {
			t.Fatalf("%s with old session: expected PermissionDenied step-up required, got %v", name, callErr)
		}
	}

	// A new login gives a fresh session that passes step-up.
	beginLogin, err := h.authClient.BeginLogin(ctx, connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.Msg.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	})); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}

	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	credJSON, _, err := webauthntest.NewAuthenticator(h.baseURL).CreateCredential(beginAdd.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if _, err = h.clientAPI.FinishAddPasskey(ctx, connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.Msg.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: credJSON,
	})); err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	requireOtherGone("FinishAddPasskey")

	insertOther()
	if _, err = h.clientAPI.DeletePasskey(ctx, connect.NewRequest(&wicketv1.DeletePasskeyRequest{Id: firstID})); err != nil {
		t.Fatalf("DeletePasskey: %v", err)
	}
	requireOtherGone("DeletePasskey")

	insertOther()
	if _, err = h.clientAPI.SignOutEverywhere(ctx, connect.NewRequest(&wicketv1.SignOutEverywhereRequest{})); err != nil {
		t.Fatalf("SignOutEverywhere: %v", err)
	}
	requireOtherGone("SignOutEverywhere")
}
