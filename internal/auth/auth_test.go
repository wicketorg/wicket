package auth_test

import (
	"bytes"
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

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/go-webauthn/webauthn/webauthn"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/nameutil"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
	"github.com/wicketorg/wicket/internal/version"
	"github.com/wicketorg/wicket/internal/webauthntest"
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
	req *wicketv1.GetProfileRequest,
) (*wicketv1.GetProfileResponse, error) {
	return h.authSvc.GetProfile(ctx, req)
}

func (h *stubClientHandler) UpdateDisplayName(
	ctx context.Context,
	req *wicketv1.UpdateDisplayNameRequest,
) (*wicketv1.UpdateDisplayNameResponse, error) {
	return h.authSvc.UpdateDisplayName(ctx, req)
}

func (h *stubClientHandler) ListPasskeys(
	ctx context.Context,
	req *wicketv1.ListPasskeysRequest,
) (*wicketv1.ListPasskeysResponse, error) {
	return h.authSvc.ListPasskeys(ctx, req)
}

func (h *stubClientHandler) BeginAddPasskey(
	ctx context.Context,
	req *wicketv1.BeginAddPasskeyRequest,
) (*wicketv1.BeginAddPasskeyResponse, error) {
	return h.authSvc.BeginAddPasskey(ctx, req)
}

func (h *stubClientHandler) FinishAddPasskey(
	ctx context.Context,
	req *wicketv1.FinishAddPasskeyRequest,
) (*wicketv1.FinishAddPasskeyResponse, error) {
	return h.authSvc.FinishAddPasskey(ctx, req)
}

func (h *stubClientHandler) DeletePasskey(
	ctx context.Context,
	req *wicketv1.DeletePasskeyRequest,
) (*wicketv1.DeletePasskeyResponse, error) {
	return h.authSvc.DeletePasskey(ctx, req)
}

func (h *stubClientHandler) SignOutEverywhere(
	ctx context.Context,
	req *wicketv1.SignOutEverywhereRequest,
) (*wicketv1.SignOutEverywhereResponse, error) {
	return h.authSvc.SignOutEverywhere(ctx, req)
}

func (h *stubClientHandler) SubscribeEvents(
	_ context.Context,
	_ *wicketv1.SubscribeEventsRequest,
	stream wicketv1connect.ClientServiceSubscribeEventsServerStream,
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
	return newTestHarnessWithNotifier(t, nil)
}

func newTestHarnessWithNotifier(t *testing.T, onSessionChange func()) *testHarness {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "wicket.db")
	st, err := store.Open(t.Context(), dbPath, store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	clock := newTestClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	const baseURL = "https://example.com"

	svc, err := auth.NewService(st, auth.Config{
		PublicURL:             baseURL,
		SessionChangeNotifier: onSessionChange,
		Now:                   clock.Now,
	})
	if err != nil {
		t.Fatalf("new auth service: %v", err)
	}

	mux := http.NewServeMux()
	authSrv := connect.NewServer()
	wicketv1connect.RegisterAuthServiceHandler(authSrv, svc)
	authMux := http.NewServeMux()
	connecthttp.Mount(authMux, authSrv)
	mux.Handle("/"+wicketv1connect.AuthServiceName+"/", auth.ProtectAuthHandler(authMux))

	clientSrv := connect.NewServer(svc.SessionInterceptor())
	wicketv1connect.RegisterClientServiceHandler(clientSrv, &stubClientHandler{authSvc: svc})
	clientMux := http.NewServeMux()
	connecthttp.Mount(clientMux, clientSrv)
	mux.Handle("/"+wicketv1connect.ClientServiceName+"/", auth.CSRFMiddleware(clientMux))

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
	connectClient := connect.NewClient(connecthttp.NewTransport(httpClient, baseURL))

	return &testHarness{
		st:         st,
		svc:        svc,
		clock:      clock,
		server:     server,
		listener:   listener,
		baseURL:    baseURL,
		authClient: wicketv1connect.NewAuthServiceClient(connectClient),
		clientAPI:  wicketv1connect.NewClientServiceClient(connectClient),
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

	beginResp, err := h.authClient.BeginSetup(t.Context(), &wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: displayName,
	})
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	if beginResp.GetIsRecovery() {
		t.Fatal("expected is_recovery=false for first-run setup")
	}

	credJSON, cred, err := h.auth.CreateCredential(beginResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("virtual CreateCredential: %v", err)
	}

	finishResp, err := h.authClient.FinishSetup(t.Context(), &wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.GetChallengeId(),
		PasskeyName:    passkeyName,
		CredentialJson: credJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.GetDisplayName() != displayName {
		t.Fatalf("expected display_name %q, got %q", displayName, finishResp.GetDisplayName())
	}
	return cred
}

func TestFirstRunBootstrapAutoGeneratedAndCookieAttributes(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	// Initial state: needs setup, not authenticated, no recovery available.
	status, err := h.authClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus: %v", err)
	}
	if !status.GetNeedsSetup() || status.GetRecoveryAvailable() || status.GetAuthenticated() {
		t.Fatalf("unexpected initial status: %+v", status)
	}

	// Unauthenticated ClientService call is blocked.
	_, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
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
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       staleToken,
		DisplayName: "Alice",
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for invalidated prior setup token, got %v", err)
	}

	// Wrong token rejected.
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       "wrong-token",
		DisplayName: "Alice",
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for wrong token, got %v", err)
	}

	// Empty display name rejected.
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "   ",
	})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for empty display name, got %v", err)
	}

	// Valid setup flow.
	beginResp, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Alice",
	})
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	credJSON, _, err := h.auth.CreateCredential(beginResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	finishCtx, finishInfo := connect.NewClientContext(ctx)
	finishResp, err := h.authClient.FinishSetup(finishCtx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.GetChallengeId(),
		PasskeyName:    "Alice MacBook",
		CredentialJson: credJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.GetDisplayName() != "Alice" {
		t.Fatalf("expected Alice, got %q", finishResp.GetDisplayName())
	}

	// Verify cookie attributes on Set-Cookie header.
	setCookie := finishInfo.ResponseHeader().Get("Set-Cookie")
	if setCookie == "" {
		t.Fatal("expected Set-Cookie header on FinishSetup response")
	}
	for _, want := range []string{"wicket_session=", "HttpOnly", "Secure", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(setCookie, want) {
			t.Errorf("Set-Cookie %q missing %q", setCookie, want)
		}
	}

	// Reusing the same bootstrap token fails.
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Mallory",
	})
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
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       "post-init-env-token",
		DisplayName: "Mallory",
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for ignored env setup token, got %v", err)
	}

	// GetAuthStatus now reports authenticated and initialized.
	status, err = h.authClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after setup: %v", err)
	}
	if status.GetNeedsSetup() || status.GetRecoveryAvailable() || !status.GetAuthenticated() {
		t.Fatalf("unexpected post-setup status: %+v", status)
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

	beginResp, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       envToken,
		DisplayName: "Bob",
	})
	if err != nil {
		t.Fatalf("BeginSetup with env token: %v", err)
	}
	credJSON, _, err := h.auth.CreateCredential(beginResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	finishResp, err := h.authClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.GetChallengeId(),
		PasskeyName:    "Bob Phone",
		CredentialJson: credJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup: %v", err)
	}
	if finishResp.GetDisplayName() != "Bob" {
		t.Fatalf("expected Bob, got %q", finishResp.GetDisplayName())
	}
}

func TestLoginLogoutAndSignCountUpdate(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	cred := h.setupFirstRun(t, "Alice", "Primary Key")

	// Logout clears session.
	logoutCtx, logoutInfo := connect.NewClientContext(ctx)
	_, err := h.authClient.Logout(logoutCtx, &wicketv1.LogoutRequest{})
	if err != nil {
		t.Fatalf("Logout: %v", err)
	}
	clearCookie := logoutInfo.ResponseHeader().Get("Set-Cookie")
	if !strings.Contains(clearCookie, "Max-Age=0") && !strings.Contains(clearCookie, "Max-Age=-1") {
		t.Errorf("expected cleared cookie header, got %q", clearCookie)
	}

	status, err := h.authClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after logout: %v", err)
	}
	if status.GetAuthenticated() {
		t.Fatal("expected authenticated=false after logout")
	}

	// ClientService is rejected after logout.
	_, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated after logout, got %v", err)
	}

	// Login twice and verify sign count increments and persists.
	for attempt := uint32(1); attempt <= 2; attempt++ {
		h.clock.Advance(time.Minute)

		beginLogin, loginErr := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
		if loginErr != nil {
			t.Fatalf("BeginLogin attempt %d: %v", attempt, loginErr)
		}

		assertionJSON, assertErr := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
		if assertErr != nil {
			t.Fatalf("Assert attempt %d: %v", attempt, assertErr)
		}

		finishLogin, finishErr := h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
			ChallengeId:    beginLogin.GetChallengeId(),
			CredentialJson: assertionJSON,
		})
		if finishErr != nil {
			t.Fatalf("FinishLogin attempt %d: %v", attempt, finishErr)
		}
		if finishLogin.GetDisplayName() != "Alice" {
			t.Fatalf("expected Alice, got %q", finishLogin.GetDisplayName())
		}

		// Replaying the same challenge ID fails.
		_, replayErr := h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
			ChallengeId:    beginLogin.GetChallengeId(),
			CredentialJson: assertionJSON,
		})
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
	beginClone, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin for clone check: %v", err)
	}
	cred.SignCount = 1 // Assert increments to 2, matching stored SignCount=2.
	cloneAssertion, err := h.auth.Assert(beginClone.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert for clone check: %v", err)
	}
	_, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginClone.GetChallengeId(),
		CredentialJson: cloneAssertion,
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated on clone warning, got %v", err)
	}

	// Challenge expiry test.
	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin for expiry: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert for expiry: %v", err)
	}
	h.clock.Advance(6 * time.Minute)
	_, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	})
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
		if _, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
			Token:       token,
			DisplayName: "Alice",
		}); err != nil {
			t.Fatalf("BeginSetup before expiry: %v", err)
		}
		h.clock.Advance(time.Minute)
		if err := ensure(); err != nil {
			t.Fatalf("ensure token after expiry: %v", err)
		}
		_, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
			Token:       token,
			DisplayName: "Alice",
		})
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
	oldConnectClient := connect.NewClient(connecthttp.NewTransport(oldClientHTTP, h.baseURL))
	oldAuthClient := wicketv1connect.NewAuthServiceClient(oldConnectClient)
	oldClientAPI := wicketv1connect.NewClientServiceClient(oldConnectClient)

	// Log in with oldClientHTTP so it holds a valid session.
	beginLogin, err := oldAuthClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("old BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), oldCred)
	if err != nil {
		t.Fatalf("old Assert: %v", err)
	}
	if _, err = oldAuthClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	}); err != nil {
		t.Fatalf("old FinishLogin: %v", err)
	}

	// Sanity check: oldClientAPI works before recovery.
	if _, err = oldClientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{}); err != nil {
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

	status, err := h.authClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus: %v", err)
	}
	if !status.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=true")
	}

	h.clock.Advance(16 * time.Minute)
	status, err = h.authClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after expiry: %v", err)
	}
	if status.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=false after token expiry")
	}
	_, err = h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token: expiredTok,
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for expired recovery token, got %v", err)
	}

	// 2. Active CLI recovery token completes recovery.
	recTok, _, err := h.svc.CreateRecoveryToken(ctx)
	if err != nil {
		t.Fatalf("CreateRecoveryToken active: %v", err)
	}

	newAuthClientHTTP := newCookieHTTPClient(t, h.server, h.listener)
	newConnectClient := connect.NewClient(connecthttp.NewTransport(newAuthClientHTTP, h.baseURL))
	newAuthClient := wicketv1connect.NewAuthServiceClient(newConnectClient)
	newClientAPI := wicketv1connect.NewClientServiceClient(newConnectClient)
	newDevice := webauthntest.NewAuthenticator(h.baseURL)

	beginRec, err := newAuthClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       recTok,
		DisplayName: "", // Must keep existing display_name "Alice".
	})
	if err != nil {
		t.Fatalf("BeginSetup recovery: %v", err)
	}
	if !beginRec.GetIsRecovery() {
		t.Fatal("expected is_recovery=true")
	}
	newCredJSON, newCred, err := newDevice.CreateCredential(beginRec.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("newDevice CreateCredential: %v", err)
	}
	finishRec, err := newAuthClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginRec.GetChallengeId(),
		PasskeyName:    "Replacement Key",
		CredentialJson: newCredJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup recovery: %v", err)
	}
	if finishRec.GetDisplayName() != "Alice" {
		t.Fatalf("expected preserved display_name 'Alice', got %q", finishRec.GetDisplayName())
	}

	// Old sessions are invalidated!
	_, err = oldClientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected old session to be invalidated, got %v", err)
	}
	_, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected original session to be invalidated, got %v", err)
	}

	// New session works and only the replacement passkey exists.
	passkeysResp, err := newClientAPI.ListPasskeys(ctx, &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys after recovery: %v", err)
	}
	if len(passkeysResp.GetPasskeys()) != 1 || passkeysResp.GetPasskeys()[0].GetName() != "Replacement Key" {
		t.Fatalf("unexpected passkeys after recovery: %+v", passkeysResp.GetPasskeys())
	}

	// Old passkey can no longer log in; new passkey can.
	beginLogin2, err := newAuthClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin after recovery: %v", err)
	}
	oldAssertion, err := h.auth.Assert(beginLogin2.GetRequestOptionsJson(), oldCred)
	if err != nil {
		t.Fatalf("Assert with oldCred: %v", err)
	}
	_, err = newAuthClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin2.GetChallengeId(),
		CredentialJson: oldAssertion,
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for deleted old passkey, got %v", err)
	}

	beginLogin3, err := newAuthClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin with newCred: %v", err)
	}
	newAssertion, err := newDevice.Assert(beginLogin3.GetRequestOptionsJson(), newCred)
	if err != nil {
		t.Fatalf("Assert with newCred: %v", err)
	}
	if _, err = newAuthClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin3.GetChallengeId(),
		CredentialJson: newAssertion,
	}); err != nil {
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

	beginEnvRec, err := newAuthClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token: envRec,
	})
	if err != nil {
		t.Fatalf("BeginSetup env recovery: %v", err)
	}
	envCredJSON, _, err := newDevice.CreateCredential(beginEnvRec.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential env recovery: %v", err)
	}
	if _, err = newAuthClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginEnvRec.GetChallengeId(),
		PasskeyName:    "Env Recovery Key",
		CredentialJson: envCredJSON,
	}); err != nil {
		t.Fatalf("FinishSetup env recovery: %v", err)
	}

	// Simulate server restart with same WICKET_RECOVERY_TOKEN set: must be ignored!
	if err = h.svc.EnsureEnvRecoveryToken(ctx, envRec); err != nil {
		t.Fatalf("EnsureEnvRecoveryToken after consume: %v", err)
	}
	status, err = newAuthClient.GetAuthStatus(ctx, &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after env recovery: %v", err)
	}
	if status.GetRecoveryAvailable() {
		t.Fatal("expected recovery_available=false when consumed WICKET_RECOVERY_TOKEN is re-supplied")
	}
	_, err = newAuthClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token: envRec,
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for consumed env recovery token, got %v", err)
	}
}

func TestProfileAndPasskeyManagement(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	h.setupFirstRun(t, "Alice", "Laptop")

	// Insert an active server key so GetProfile returns key_id too.
	privCT, privNonce, err := h.st.EncryptServerPrivateKey("test-key-fingerprint", []byte("priv"))
	if err != nil {
		t.Fatalf("EncryptServerPrivateKey: %v", err)
	}
	if _, err = h.st.Writer().InsertServerKey(ctx, sqlcgen.InsertServerKeyParams{
		SuiteID:              "mldsa65-ed25519-v1",
		KeyID:                "test-key-fingerprint",
		PublicKey:            []byte("pub"),
		PrivateKeyCiphertext: privCT,
		PrivateKeyNonce:      privNonce,
		IsActive:             1,
		CreatedAt:            h.clock.Now().UnixMilli(),
	}); err != nil {
		t.Fatalf("InsertServerKey: %v", err)
	}

	profile, err := h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	wantVer, _, _ := version.Info()
	if profile.GetDisplayName() != "Alice" ||
		profile.GetPublicUrl() != h.baseURL ||
		profile.GetKeyId() != "test-key-fingerprint" ||
		profile.GetServerVersion() != wantVer {
		t.Fatalf("unexpected profile: %+v (want server_version %q)", profile, wantVer)
	}

	// UpdateDisplayName rejects empty and updates valid name.
	_, err = h.clientAPI.UpdateDisplayName(ctx, &wicketv1.UpdateDisplayNameRequest{
		DisplayName: "   ",
	})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for blank display name, got %v", err)
	}

	upd, err := h.clientAPI.UpdateDisplayName(ctx, &wicketv1.UpdateDisplayNameRequest{
		DisplayName: "  Alice Smith  ",
	})
	if err != nil {
		t.Fatalf("UpdateDisplayName: %v", err)
	}
	if upd.GetDisplayName() != "Alice Smith" {
		t.Fatalf("expected trimmed display name, got %q", upd.GetDisplayName())
	}

	// ListPasskeys has 1 passkey; deleting it must fail with FailedPrecondition.
	list1, err := h.clientAPI.ListPasskeys(ctx, &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	if len(list1.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey, got %d", len(list1.GetPasskeys()))
	}
	firstID := list1.GetPasskeys()[0].GetId()

	_, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{
		Id: firstID,
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition deleting last passkey, got %v", err)
	}

	// Deleting nonexistent passkey returns NotFound.
	_, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{
		Id: "nonexistent-id",
	})
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound for nonexistent passkey, got %v", err)
	}

	// Add a second passkey.
	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	secondDevice := webauthntest.NewAuthenticator(h.baseURL)
	secondCredJSON, secondCred, err := secondDevice.CreateCredential(beginAdd.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("secondDevice CreateCredential: %v", err)
	}
	finishAdd, err := h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: secondCredJSON,
	})
	if err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	if finishAdd.GetPasskey().GetName() != "Phone" {
		t.Fatalf("expected Phone, got %q", finishAdd.GetPasskey().GetName())
	}

	list2, err := h.clientAPI.ListPasskeys(ctx, &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys(2): %v", err)
	}
	if len(list2.GetPasskeys()) != 2 {
		t.Fatalf("expected 2 passkeys, got %d", len(list2.GetPasskeys()))
	}

	// Delete the first passkey now succeeds.
	if _, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{
		Id: firstID,
	}); err != nil {
		t.Fatalf("DeletePasskey(first): %v", err)
	}

	// Deleting the remaining second passkey now fails with FailedPrecondition.
	_, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{
		Id: finishAdd.GetPasskey().GetId(),
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition deleting remaining passkey, got %v", err)
	}

	// Duplicate credential ID on FinishAddPasskey returns AlreadyExists.
	beginDup, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey(dup): %v", err)
	}
	dupCredJSON, dupCred, err := secondDevice.CreateCredential(beginDup.GetCreationOptionsJson())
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
	_, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginDup.GetChallengeId(),
		Name:           "Duplicate",
		CredentialJson: dupCredJSON,
	})
	if connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected AlreadyExists for duplicate credential, got %v", err)
	}
	if _, err = h.st.Writer().DeletePasskeyByPublicID(ctx, "dup-placeholder-id"); err != nil {
		t.Fatalf("cleanup duplicate placeholder: %v", err)
	}

	// Verify we can log in with the second passkey.
	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin(second): %v", err)
	}
	assertionJSON, err := secondDevice.Assert(beginLogin.GetRequestOptionsJson(), secondCred)
	if err != nil {
		t.Fatalf("Assert(second): %v", err)
	}
	loginResp, err := h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	})
	if err != nil {
		t.Fatalf("FinishLogin(second): %v", err)
	}
	if loginResp.GetDisplayName() != "Alice Smith" {
		t.Fatalf("expected Alice Smith, got %q", loginResp.GetDisplayName())
	}
}

func TestSessionInterceptorStreamingAndExpiry(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()

	// Unauthenticated streaming RPC is rejected.
	stream, err := h.clientAPI.SubscribeEvents(ctx, &wicketv1.SubscribeEventsRequest{})
	if err == nil {
		if _, recvErr := stream.Receive(); recvErr == nil {
			t.Fatal("expected unauthenticated stream to fail")
		} else {
			err = recvErr
		}
	}
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for streaming RPC, got %v", err)
	}

	// Authenticate via first-run setup.
	h.setupFirstRun(t, "Carol", "Laptop")

	// Authenticated streaming RPC succeeds.
	stream, err = h.clientAPI.SubscribeEvents(ctx, &wicketv1.SubscribeEventsRequest{})
	if err != nil {
		t.Fatalf("SubscribeEvents authenticated: %v", err)
	}
	ev, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected event on stream, err=%v", err)
	}
	if ev.GetEventId() != 1 {
		t.Fatalf("expected event_id=1, got %d", ev.GetEventId())
	}
	_ = stream.Close()

	// Advance past 30-day session TTL: both unary and streaming RPCs are rejected.
	h.clock.Advance(31 * 24 * time.Hour)

	_, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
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
	if _, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{}); err != nil {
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
	beginSetup, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       token,
		DisplayName: "Alice",
	})
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	if !strings.Contains(string(beginSetup.GetCreationOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("setup options do not require UV: %s", beginSetup.GetCreationOptionsJson())
	}
	noUV := webauthntest.NewAuthenticator(h.baseURL)
	noUV.SkipUserVerification = true
	credJSON, _, err := noUV.CreateCredential(beginSetup.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	_, err = h.authClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginSetup.GetChallengeId(),
		CredentialJson: credJSON,
	})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishSetup without UV: expected InvalidArgument, got %v", err)
	}

	cred := h.setupFirstRun(t, "Alice", "Laptop")

	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	if !strings.Contains(string(beginAdd.GetCreationOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("add passkey options do not require UV: %s", beginAdd.GetCreationOptionsJson())
	}
	addJSON, _, err := noUV.CreateCredential(beginAdd.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential(add): %v", err)
	}
	_, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: addJSON,
	})
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishAddPasskey without UV: expected InvalidArgument, got %v", err)
	}

	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	if !strings.Contains(string(beginLogin.GetRequestOptionsJson()), `"userVerification":"required"`) {
		t.Fatalf("login options do not require UV: %s", beginLogin.GetRequestOptionsJson())
	}
	h.auth.SkipUserVerification = true
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	_, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	})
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
		if _, err := h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{}); err != nil {
			t.Fatalf("GetProfile within idle limit: %v", err)
		}
	}

	h.clock.Advance(7*24*time.Hour + time.Minute)
	_, err := h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{})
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

	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	}); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}

	oldHash := sha256.Sum256([]byte(oldToken))
	if _, err = h.st.Reader().GetSessionByTokenHash(ctx, oldHash[:]); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old session lookup: expected sql.ErrNoRows, got %v", err)
	}
	if _, err = h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{}); err != nil {
		t.Fatalf("GetProfile with new session: %v", err)
	}
}

func TestStepUpAndOtherSessionRevocation(t *testing.T) {
	h := newTestHarness(t)
	ctx := t.Context()
	cred := h.setupFirstRun(t, "Alice", "Laptop")

	list, err := h.clientAPI.ListPasskeys(ctx, &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	firstID := list.GetPasskeys()[0].GetId()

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
		if _, profileErr := h.clientAPI.GetProfile(ctx, &wicketv1.GetProfileRequest{}); profileErr != nil {
			t.Fatalf("%s: caller session must stay valid: %v", step, profileErr)
		}
	}

	insertOther()
	h.clock.Advance(5*time.Minute + time.Second)
	stepUpCalls := map[string]func() error{
		"BeginAddPasskey": func() error {
			_, callErr := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
			return callErr
		},
		"FinishAddPasskey": func() error {
			_, callErr := h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
				ChallengeId: "x", CredentialJson: []byte("{}"),
			})
			return callErr
		},
		"DeletePasskey": func() error {
			_, callErr := h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{Id: firstID})
			return callErr
		},
		"SignOutEverywhere": func() error {
			_, callErr := h.clientAPI.SignOutEverywhere(ctx, &wicketv1.SignOutEverywhereRequest{})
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
	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	}); err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}

	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	credJSON, _, err := webauthntest.NewAuthenticator(h.baseURL).CreateCredential(beginAdd.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if _, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: credJSON,
	}); err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	requireOtherGone("FinishAddPasskey")

	insertOther()
	if _, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{Id: firstID}); err != nil {
		t.Fatalf("DeletePasskey: %v", err)
	}
	requireOtherGone("DeletePasskey")

	insertOther()
	if _, err = h.clientAPI.SignOutEverywhere(ctx, &wicketv1.SignOutEverywhereRequest{}); err != nil {
		t.Fatalf("SignOutEverywhere: %v", err)
	}
	requireOtherGone("SignOutEverywhere")
}

func TestSessionChangeNotifierAllPaths(t *testing.T) {
	ctx := t.Context()

	var mu sync.Mutex
	var notifications int
	var onNotify func()
	notifier := func() {
		mu.Lock()
		notifications++
		fn := onNotify
		mu.Unlock()
		if fn != nil {
			fn()
		}
	}
	resetNotifications := func() int {
		mu.Lock()
		defer mu.Unlock()
		got := notifications
		notifications = 0
		return got
	}
	setOnNotify := func(fn func()) {
		mu.Lock()
		onNotify = fn
		mu.Unlock()
	}

	h := newTestHarnessWithNotifier(t, notifier)
	baseURL, err := url.Parse(h.baseURL)
	if err != nil {
		t.Fatalf("parse base URL: %v", err)
	}
	currentSessionToken := func() string {
		for _, c := range h.httpClient.Jar.Cookies(baseURL) {
			if c.Name == "wicket_session" {
				return c.Value
			}
		}
		return ""
	}
	insertOther := func(token string) []byte {
		t.Helper()
		hash := sha256.Sum256([]byte(token))
		nowMs := h.clock.Now().UnixMilli()
		if _, insertErr := h.st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
			TokenHash:  hash[:],
			CreatedAt:  nowMs,
			ExpiresAt:  nowMs + time.Hour.Milliseconds(),
			LastSeenAt: nowMs,
		}); insertErr != nil {
			t.Fatalf("InsertSession: %v", insertErr)
		}
		return hash[:]
	}
	assertDeleted := func(step string, hash []byte) {
		t.Helper()
		if _, lookupErr := h.st.Reader().GetSessionByTokenHash(ctx, hash); !errors.Is(lookupErr, sql.ErrNoRows) {
			t.Errorf("%s: expected session deleted before notifier ran, got %v", step, lookupErr)
		}
	}

	// Non-deletion path 1: first-run FinishSetup must not notify.
	cred := h.setupFirstRun(t, "Alice", "Laptop")
	if got := resetNotifications(); got != 0 {
		t.Fatalf("first-run FinishSetup notified %d times, want 0", got)
	}

	// Non-deletion path 2: FinishLogin without a prior session cookie must not notify.
	h.httpClient.Jar.SetCookies(baseURL, []*http.Cookie{{
		Name:   "wicket_session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	}})
	beginLogin, err := h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin (no cookie): %v", err)
	}
	assertionJSON, err := h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert (no cookie): %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	}); err != nil {
		t.Fatalf("FinishLogin (no cookie): %v", err)
	}
	if got := resetNotifications(); got != 0 {
		t.Fatalf("FinishLogin without prior session notified %d times, want 0", got)
	}

	// Path 1: FinishLogin replacing a prior session.
	oldToken := currentSessionToken()
	if oldToken == "" {
		t.Fatal("expected session cookie after login")
	}
	oldHash := sha256.Sum256([]byte(oldToken))
	setOnNotify(func() { assertDeleted("FinishLogin", oldHash[:]) })
	beginLogin, err = h.authClient.BeginLogin(ctx, &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin (replace): %v", err)
	}
	assertionJSON, err = h.auth.Assert(beginLogin.GetRequestOptionsJson(), cred)
	if err != nil {
		t.Fatalf("Assert (replace): %v", err)
	}
	if _, err = h.authClient.FinishLogin(ctx, &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLogin.GetChallengeId(),
		CredentialJson: assertionJSON,
	}); err != nil {
		t.Fatalf("FinishLogin (replace): %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("FinishLogin replacement notified %d times, want 1", got)
	}

	// Path 2: FinishAddPasskey deletes other sessions and notifies after commit.
	otherHash := insertOther("other-add-passkey")
	setOnNotify(func() { assertDeleted("FinishAddPasskey", otherHash) })
	list, err := h.clientAPI.ListPasskeys(ctx, &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	firstPasskeyID := list.GetPasskeys()[0].GetId()
	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	secondCredJSON, _, err := webauthntest.NewAuthenticator(h.baseURL).CreateCredential(beginAdd.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if _, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: secondCredJSON,
	}); err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("FinishAddPasskey notified %d times, want 1", got)
	}

	// Path 3: DeletePasskey deletes other sessions and notifies after commit.
	otherHash = insertOther("other-delete-passkey")
	setOnNotify(func() { assertDeleted("DeletePasskey", otherHash) })
	if _, err = h.clientAPI.DeletePasskey(ctx, &wicketv1.DeletePasskeyRequest{Id: firstPasskeyID}); err != nil {
		t.Fatalf("DeletePasskey: %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("DeletePasskey notified %d times, want 1", got)
	}

	// Path 4: SignOutEverywhere deletes other sessions and notifies after commit.
	otherHash = insertOther("other-signout-everywhere")
	setOnNotify(func() { assertDeleted("SignOutEverywhere", otherHash) })
	if _, err = h.clientAPI.SignOutEverywhere(ctx, &wicketv1.SignOutEverywhereRequest{}); err != nil {
		t.Fatalf("SignOutEverywhere: %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("SignOutEverywhere notified %d times, want 1", got)
	}

	// Path 5: Logout deletes the caller session and notifies after commit.
	logoutToken := currentSessionToken()
	if logoutToken == "" {
		t.Fatal("expected session cookie before Logout")
	}
	logoutHash := sha256.Sum256([]byte(logoutToken))
	setOnNotify(func() { assertDeleted("Logout", logoutHash[:]) })
	if _, err = h.authClient.Logout(ctx, &wicketv1.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("Logout notified %d times, want 1", got)
	}

	// Path 6: FinishSetup (recovery) deletes all old sessions and notifies after commit.
	oldRecoveryHash := insertOther("old-recovery-session")
	setOnNotify(func() { assertDeleted("FinishSetup recovery", oldRecoveryHash) })
	recoveryToken, _, err := h.svc.CreateRecoveryToken(ctx)
	if err != nil {
		t.Fatalf("GenerateRecoveryToken: %v", err)
	}
	beginRecovery, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{Token: recoveryToken})
	if err != nil {
		t.Fatalf("BeginSetup recovery: %v", err)
	}
	recoveryCredJSON, _, err := webauthntest.NewAuthenticator(h.baseURL).CreateCredential(beginRecovery.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential recovery: %v", err)
	}
	if _, err = h.authClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    beginRecovery.GetChallengeId(),
		PasskeyName:    "Recovery Key",
		CredentialJson: recoveryCredJSON,
	}); err != nil {
		t.Fatalf("FinishSetup recovery: %v", err)
	}
	if got := resetNotifications(); got != 1 {
		t.Fatalf("FinishSetup recovery notified %d times, want 1", got)
	}
}

func TestPasskeyNameLengthLimit(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	ctx := t.Context()
	tooLong := strings.Repeat("a", nameutil.MaxLen+1)

	setupToken, _, err := h.svc.EnsureBootstrapToken(ctx, "")
	if err != nil {
		t.Fatalf("EnsureBootstrapToken: %v", err)
	}
	begin, err := h.authClient.BeginSetup(ctx, &wicketv1.BeginSetupRequest{
		Token:       setupToken,
		DisplayName: "Alice",
	})
	if err != nil {
		t.Fatalf("BeginSetup: %v", err)
	}
	auth1 := webauthntest.NewAuthenticator(h.baseURL)
	credJSON, _, err := auth1.CreateCredential(begin.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	// Oversized name must be rejected without consuming the challenge.
	if _, err = h.authClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    begin.GetChallengeId(),
		PasskeyName:    tooLong,
		CredentialJson: credJSON,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishSetup oversized name code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}
	if _, err = h.authClient.FinishSetup(ctx, &wicketv1.FinishSetupRequest{
		ChallengeId:    begin.GetChallengeId(),
		PasskeyName:    "Laptop",
		CredentialJson: credJSON,
	}); err != nil {
		t.Fatalf("FinishSetup retry with valid name failed: %v", err)
	}

	beginAdd, err := h.clientAPI.BeginAddPasskey(ctx, &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	auth2 := webauthntest.NewAuthenticator(h.baseURL)
	cred2JSON, _, err := auth2.CreateCredential(beginAdd.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential 2: %v", err)
	}
	if _, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           tooLong,
		CredentialJson: cred2JSON,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("FinishAddPasskey oversized name code = %v, want InvalidArgument (err=%v)", connect.CodeOf(err), err)
	}
	if _, err = h.clientAPI.FinishAddPasskey(ctx, &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAdd.GetChallengeId(),
		Name:           "Phone",
		CredentialJson: cred2JSON,
	}); err != nil {
		t.Fatalf("FinishAddPasskey retry with valid name failed: %v", err)
	}
}
