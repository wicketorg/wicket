package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/server"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
	"github.com/wicketorg/wicket/internal/version"
	"github.com/wicketorg/wicket/web"
)

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080},
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return l.addr
}

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

func newH2CClient(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Client{
		Transport: &http.Transport{
			DialContext: dial,
			Protocols:   protocols,
		},
	}
}

func newPipeHTTPServer(t *testing.T, handler http.Handler) (*pipeListener, *http.Client) {
	t.Helper()
	pl := newPipeListener()
	srv := &httptest.Server{
		Listener: pl,
		Config: &http.Server{
			Handler: handler,
		},
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = protocols
	srv.Start()
	t.Cleanup(srv.Close)

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: pl.DialContext,
		},
	}
	return pl, httpClient
}

func insertTestSession(t *testing.T, st *store.Store, token string) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	nowMs := time.Now().UnixMilli()
	_, err := st.Writer().InsertSession(t.Context(), sqlcgen.InsertSessionParams{
		TokenHash:  sum[:],
		CreatedAt:  nowMs,
		ExpiresAt:  nowMs + int64(time.Hour/time.Millisecond),
		LastSeenAt: nowMs,
	})
	if err != nil {
		t.Fatalf("InsertSession: %v", err)
	}
}

func insertTestPasskey(t *testing.T, st *store.Store) {
	t.Helper()
	nowMs := time.Now().UnixMilli()
	_, err := st.Writer().InsertPasskey(t.Context(), sqlcgen.InsertPasskeyParams{
		PublicID:       "pk-test-1",
		Name:           "Test Key",
		CredentialID:   []byte("cred-id-1"),
		CredentialJson: []byte(`{"id":"Y3JlZC1pZC0x"}`),
		CreatedAt:      nowMs,
		LastUsedAt:     sql.NullInt64{Int64: nowMs, Valid: true},
	})
	if err != nil {
		t.Fatalf("InsertPasskey: %v", err)
	}
}

func TestHTTPRoutesInviteHealthzSPAAndRPCIsolation(t *testing.T) {
	t.Parallel()

	staticFS := fstest.MapFS{
		"dist/index.html":    &fstest.MapFile{Data: []byte("<!doctype html><html><body>Wicket SPA</body></html>")},
		"dist/assets/app.js": &fstest.MapFile{Data: []byte("console.log('wicket');")},
		"dist/manifest.json": &fstest.MapFile{Data: []byte(`{"name":"Wicket"}`)},
	}

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   t.TempDir(),
		KEK:       bytes.Repeat([]byte{0x42}, 32),
		PublicURL: "https://alice.example.com",
		StaticFS:  staticFS,
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	_, httpClient := newPipeHTTPServer(t, app.Handler())
	baseURL := "http://wicket.local"

	t.Run("GET and HEAD /healthz", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req, err := http.NewRequestWithContext(t.Context(), method, baseURL+"/healthz", http.NoBody)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("%s /healthz: %v", method, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s /healthz status = %d, want 200", method, resp.StatusCode)
			}
			if method == http.MethodGet && string(body) != "ok\n" {
				t.Fatalf("GET /healthz body = %q, want %q", string(body), "ok\n")
			}
		}
	})

	t.Run("GET and HEAD /invite", func(t *testing.T) {
		const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req, err := http.NewRequestWithContext(t.Context(), method, baseURL+"/invite", http.NoBody)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("%s /invite: %v", method, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s /invite status = %d, want 200", method, resp.StatusCode)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
				t.Fatalf("%s /invite Content-Type = %q, want text/html", method, ct)
			}
			if csp := resp.Header.Get("Content-Security-Policy"); csp != wantCSP {
				t.Fatalf("%s /invite Content-Security-Policy = %q, want %q", method, csp, wantCSP)
			}
			if method == http.MethodGet {
				html := string(body)
				for _, want := range []string{
					"window.location.hash",
					"Add Contact",
					"Copy invite code",
					"missing or malformed",
					"--wk-bg: #FFFFFF",
					"--wk-side: #F2F6F9",
					"--wk-own: #23709B",
					"--wk-bg: #0C151B",
					"--wk-accent: #72B3DD",
					`<meta name="theme-color" content="#F2F6F9" media="(prefers-color-scheme: light)">`,
					`<meta name="theme-color" content="#0C151B" media="(prefers-color-scheme: dark)">`,
					`viewBox="0 0 97.440 62.340"`,
					`fill="currentColor"`,
					`aria-hidden="true"`,
					`<span class="wordmark" translate="no">wicket</span>`,
					"min-height: 44px",
					":focus-visible",
				} {
					if !strings.Contains(html, want) {
						t.Fatalf("GET /invite missing %q", want)
					}
				}
				for _, forbidden := range []string{"<link ", "<img ", "<script src=", "@import", "url("} {
					if strings.Contains(html, forbidden) {
						t.Fatalf("GET /invite must not contain external asset reference %q", forbidden)
					}
				}
			}
		}
	})

	t.Run("SPA root, static files, and client-side route fallback", func(t *testing.T) {
		cases := []struct {
			path       string
			wantStatus int
			wantBody   string
		}{
			{path: "/", wantStatus: http.StatusOK, wantBody: "Wicket SPA"},
			{path: "/assets/app.js", wantStatus: http.StatusOK, wantBody: "console.log('wicket');"},
			{path: "/manifest.json", wantStatus: http.StatusOK, wantBody: `"Wicket"`},
			{path: "/chat/conv-123", wantStatus: http.StatusOK, wantBody: "Wicket SPA"},
			{path: "/settings/passkeys", wantStatus: http.StatusOK, wantBody: "Wicket SPA"},
			{path: "/assets/missing.js", wantStatus: http.StatusNotFound, wantBody: ""},
			{path: "/wicket.v1.UnknownService/UnknownMethod", wantStatus: http.StatusNotFound, wantBody: ""},
		}

		for _, tc := range cases {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+tc.path, http.NoBody)
			if err != nil {
				t.Fatalf("new request %s: %v", tc.path, err)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("GET %s status = %d, want %d", tc.path, resp.StatusCode, tc.wantStatus)
			}
			if tc.wantBody != "" && !strings.Contains(string(body), tc.wantBody) {
				t.Fatalf("GET %s body = %q, want substring %q", tc.path, string(body), tc.wantBody)
			}
		}
	})

	t.Run("Embedded web.DistFS serves default index.html", func(t *testing.T) {
		if _, err := fs.Stat(web.DistFS, "dist/index.html"); err != nil {
			t.Skip("dist/index.html not built")
		}
		defaultApp, err := server.NewApp(t.Context(), server.AppConfig{
			DataDir:   t.TempDir(),
			KEK:       bytes.Repeat([]byte{0x42}, 32),
			PublicURL: "https://bob.example.com",
		})
		if err != nil {
			t.Fatalf("NewApp default: %v", err)
		}
		t.Cleanup(func() { _ = defaultApp.Close() })

		_, defaultClient := newPipeHTTPServer(t, defaultApp.Handler())

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://wicket.local/", http.NoBody)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := defaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
		}
		if !strings.Contains(string(body), "<title>Wicket</title>") {
			t.Fatalf("GET / did not return embedded index.html: %q", string(body))
		}
	})
}

func TestSubscribeEventsAuthAndH2CStreaming(t *testing.T) {
	t.Parallel()

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   t.TempDir(),
		KEK:       bytes.Repeat([]byte{0x42}, 32),
		PublicURL: "https://alice.example.com",
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	pl, _ := newPipeHTTPServer(t, app.Handler())

	h2cClient := newH2CClient(pl.DialContext)
	client := wicketv1connect.NewClientServiceClient(connect.NewClient(connecthttp.NewTransport(h2cClient, "http://wicket.local")))

	// 1. Unauthenticated stream must be rejected with CodeUnauthenticated.
	unauthStream, err := client.SubscribeEvents(t.Context(), &wicketv1.SubscribeEventsRequest{})
	if err != nil {
		t.Fatalf("SubscribeEvents unauth call: %v", err)
	}
	if msg, recvErr := unauthStream.Receive(); recvErr == nil {
		t.Fatalf("expected unauthenticated error, got event %v", msg)
	} else if got := connect.CodeOf(recvErr); got != connect.CodeUnauthenticated {
		t.Fatalf("unauth code = %v, want %v (err: %v)", got, connect.CodeUnauthenticated, recvErr)
	}
	_ = unauthStream.Close()

	// 2. Authenticated h2c stream receives live events.
	const sessionToken = "test-session-token-123"
	insertTestSession(t, app.Store, sessionToken)

	streamCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	callCtx, callInfo := connect.NewClientContext(streamCtx)
	callInfo.RequestHeader().Set("Cookie", "wicket_session="+sessionToken)

	stream, err := client.SubscribeEvents(callCtx, &wicketv1.SubscribeEventsRequest{AfterEventId: 0})
	if err != nil {
		t.Fatalf("SubscribeEvents auth call: %v", err)
	}
	defer func() { _ = stream.Close() }()

	gotCh := make(chan *wicketv1.SubscribeEventsResponse, 2)
	errCh := make(chan error, 1)
	go func() {
		for {
			msg, recvErr := stream.Receive()
			if recvErr != nil {
				errCh <- recvErr
				return
			}
			gotCh <- msg
		}
	}()

	select {
	case ready := <-gotCh:
		if ready.GetEventId() != 0 || ready.GetStreamReady() == nil || ready.GetStreamReady().GetCursor() != 0 {
			t.Fatalf("expected StreamReady{cursor:0}, got %v", ready)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for h2c StreamReady")
	}

	if app.Broker.SubscriberCount() != 1 {
		t.Fatalf("SubscriberCount = %d, want 1", app.Broker.SubscriberCount())
	}

	ev, err := events.Append(t.Context(), app.Store, events.ContactRemoved("peer-h2c", "conv-h2c"), time.Now().UnixMilli())
	if err != nil {
		t.Fatalf("events.Append: %v", err)
	}

	select {
	case got := <-gotCh:
		if got.GetEventId() != ev.ID || got.GetContactRemoved().GetContactId() != "peer-h2c" {
			t.Fatalf("unexpected h2c event: %v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for h2c streamed event")
	}

	cancel()
	<-errCh
}

func TestSubscribeEventsRevokedImmediatelyOnLogout(t *testing.T) {
	t.Parallel()

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   t.TempDir(),
		KEK:       bytes.Repeat([]byte{0x42}, 32),
		PublicURL: "https://alice.example.com",
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	pl, _ := newPipeHTTPServer(t, app.Handler())
	h2cClient := newH2CClient(pl.DialContext)
	transport := connecthttp.NewTransport(h2cClient, "http://wicket.local")
	clientAPI := wicketv1connect.NewClientServiceClient(connect.NewClient(transport))
	authAPI := wicketv1connect.NewAuthServiceClient(connect.NewClient(transport))

	const sessionToken = "logout-stream-token"
	insertTestSession(t, app.Store, sessionToken)

	streamCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	callCtx, callInfo := connect.NewClientContext(streamCtx)
	callInfo.RequestHeader().Set("Cookie", "wicket_session="+sessionToken)
	stream, err := clientAPI.SubscribeEvents(callCtx, &wicketv1.SubscribeEventsRequest{})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	ready, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected StreamReady, got err: %v", err)
	}
	if ready.GetStreamReady() == nil {
		t.Fatalf("expected StreamReady frame, got %v", ready)
	}

	errCh := make(chan error, 1)
	go func() {
		for {
			if _, recvErr := stream.Receive(); recvErr != nil {
				errCh <- recvErr
				return
			}
		}
	}()

	logoutCtx, logoutInfo := connect.NewClientContext(t.Context())
	logoutInfo.RequestHeader().Set("Cookie", "wicket_session="+sessionToken)
	if _, err := authAPI.Logout(logoutCtx, &wicketv1.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}

	select {
	case err := <-errCh:
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("expected Unauthenticated after Logout, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not terminate immediately after Logout")
	}
}

func TestParseServeConfigPrecedenceAndValidation(t *testing.T) {
	t.Parallel()

	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	const (
		setupToken    = "env-setup-token-0123456789abcdef"
		recoveryToken = "env-recovery-token-0123456789abc"
	)

	t.Run("env vars populate defaults and flags override env", func(t *testing.T) {
		env := envMap(map[string]string{
			"WICKET_DATA_DIR":            "/env/data",
			"WICKET_LISTEN":              ":9090",
			"WICKET_PUBLIC_URL":          "https://env.example.com/",
			"WICKET_ALLOW_PRIVATE_PEERS": "true",
			"WICKET_SETUP_TOKEN":         setupToken,
			"WICKET_RECOVERY_TOKEN":      recoveryToken,
			"WICKET_CLIENT_IP_HEADER":    "Fly-Client-IP",
			"WICKET_TRUSTED_PROXIES":     "127.0.0.1, 10.0.0.1/8, ::1, fd00::/8",
		})

		cfg, err := server.ParseServeConfig(nil, env, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig env: %v", err)
		}
		wantEnvProxies := []netip.Prefix{
			netip.MustParsePrefix("127.0.0.1/32"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("::1/128"),
			netip.MustParsePrefix("fd00::/8"),
		}
		if cfg.DataDir != "/env/data" || cfg.Listener != (server.PlainHTTPListener{Addr: ":9090"}) || cfg.PublicURL != "https://env.example.com" || !cfg.AllowPrivatePeers || cfg.SetupToken != setupToken || cfg.RecoveryToken != recoveryToken || cfg.ClientIPHeader != "Fly-Client-IP" || !slices.Equal(cfg.TrustedProxies, wantEnvProxies) {
			t.Fatalf("unexpected env cfg: %+v", cfg)
		}

		// Flags override env vars.
		cfg2, err := server.ParseServeConfig([]string{
			"--data-dir", "/flag/data",
			"--listen", "127.0.0.1:8443",
			"--public-url", "https://flag.example.com:8443",
			"--allow-private-peers=false",
			"--client-ip-header", "X-Real-IP",
			"--trusted-proxies", "192.168.1.10,::ffff:192.0.2.5,::ffff:10.0.0.0/104,::ffff:192.0.2.5/128",
		}, env, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig flags: %v", err)
		}
		wantFlagProxies := []netip.Prefix{
			netip.MustParsePrefix("192.168.1.10/32"),
			netip.MustParsePrefix("192.0.2.5/32"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.0.2.5/32"),
		}
		if cfg2.DataDir != "/flag/data" || cfg2.Listener != (server.PlainHTTPListener{Addr: "127.0.0.1:8443"}) || cfg2.PublicURL != "https://flag.example.com:8443" || cfg2.AllowPrivatePeers || cfg2.ClientIPHeader != "X-Real-IP" || !slices.Equal(cfg2.TrustedProxies, wantFlagProxies) {
			t.Fatalf("unexpected flag override cfg: %+v", cfg2)
		}

		// Explicit empty flag clears env var.
		cfg3, err := server.ParseServeConfig([]string{"--trusted-proxies="}, env, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig clear trusted-proxies: %v", err)
		}
		if len(cfg3.TrustedProxies) != 0 {
			t.Fatalf("expected empty TrustedProxies, got %v", cfg3.TrustedProxies)
		}
	})

	t.Run("invalid trusted proxies fail naming bad entry", func(t *testing.T) {
		cases := []struct {
			name    string
			args    []string
			env     map[string]string
			wantBad string
		}{
			{
				name:    "invalid IP via flag",
				args:    []string{"--public-url", "https://example.com", "--trusted-proxies", "127.0.0.1,not-an-ip"},
				wantBad: "not-an-ip",
			},
			{
				name:    "invalid CIDR via env",
				args:    []string{"--public-url", "https://example.com"},
				env:     map[string]string{"WICKET_TRUSTED_PROXIES": "10.0.0.0/99"},
				wantBad: "10.0.0.0/99",
			},
			{
				name:    "empty entry in list",
				args:    []string{"--public-url", "https://example.com", "--trusted-proxies", "127.0.0.1,,10.0.0.0/8"},
				wantBad: `""`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := server.ParseServeConfig(tc.args, envMap(tc.env), io.Discard)
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantBad) {
					t.Fatalf("error %q does not name invalid entry %q", err.Error(), tc.wantBad)
				}
			})
		}
	})

	t.Run("domain defaults public-url to https://<domain>", func(t *testing.T) {
		cfg, err := server.ParseServeConfig([]string{"--domain", "Chat.Example.COM"}, nil, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig domain: %v", err)
		}
		wantListener := server.ACMEListener{Domain: "chat.example.com"}
		if cfg.Listener != wantListener || cfg.PublicURL != "https://chat.example.com" || cfg.DataDir != "./data" {
			t.Fatalf("unexpected domain cfg: %+v", cfg)
		}
	})

	t.Run("listener config resolved for plain HTTP and manual TLS", func(t *testing.T) {
		plainCfg, err := server.ParseServeConfig([]string{"--public-url", "https://example.com"}, nil, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig plain: %v", err)
		}
		wantPlain := server.PlainHTTPListener{Addr: ":8080"}
		if plainCfg.Listener != wantPlain {
			t.Fatalf("plainCfg.Listener = %#v, want %#v", plainCfg.Listener, wantPlain)
		}

		tlsCfg, err := server.ParseServeConfig([]string{
			"--public-url", "https://example.com",
			"--listen", ":8443",
			"--tls-cert", "/etc/wicket/cert.pem",
			"--tls-key", "/etc/wicket/key.pem",
		}, nil, io.Discard)
		if err != nil {
			t.Fatalf("ParseServeConfig manual TLS: %v", err)
		}
		wantTLS := server.ManualTLSListener{
			Addr:     ":8443",
			CertFile: "/etc/wicket/cert.pem",
			KeyFile:  "/etc/wicket/key.pem",
		}
		if tlsCfg.Listener != wantTLS {
			t.Fatalf("tlsCfg.Listener = %#v, want %#v", tlsCfg.Listener, wantTLS)
		}
	})

	t.Run("short env tokens fail", func(t *testing.T) {
		for _, name := range []string{"WICKET_SETUP_TOKEN", "WICKET_RECOVERY_TOKEN"} {
			env := envMap(map[string]string{name: strings.Repeat("x", 31)})
			_, err := server.ParseServeConfig([]string{"--public-url", "https://example.com"}, env, io.Discard)
			want := name + " must be at least 32 characters"
			if err == nil || err.Error() != want {
				t.Fatalf("%s: got error %v, want %q", name, err, want)
			}
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
			env  map[string]string
		}{
			{
				name: "missing public-url without domain",
				args: nil,
			},
			{
				name: "http public-url rejected",
				args: []string{"--public-url", "http://example.com"},
			},
			{
				name: "tls-cert without tls-key",
				args: []string{"--public-url", "https://example.com", "--tls-cert", "/tmp/cert.pem"},
			},
			{
				name: "tls-key without tls-cert",
				args: []string{"--public-url", "https://example.com", "--tls-key", "/tmp/key.pem"},
			},
			{
				name: "domain combined with tls-cert and tls-key",
				args: []string{"--domain", "chat.example.com", "--tls-cert", "a.pem", "--tls-key", "b.pem"},
			},
			{
				name: "domain with scheme",
				args: []string{"--domain", "https://chat.example.com"},
			},
			{
				name: "invalid WICKET_ALLOW_PRIVATE_PEERS",
				args: []string{"--public-url", "https://example.com"},
				env:  map[string]string{"WICKET_ALLOW_PRIVATE_PEERS": "not-a-bool"},
			},
			{
				name: "empty listen without domain",
				args: []string{"--public-url", "https://example.com", "--listen="},
			},
			{
				name: "unexpected positional arg",
				args: []string{"--public-url", "https://example.com", "extra"},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := server.ParseServeConfig(tc.args, envMap(tc.env), io.Discard); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}

func TestCLIRecoverSubcommand(t *testing.T) {
	t.Parallel()

	// 1. Non-existent data-dir fails without creating a database.
	emptyDir := filepath.Join(t.TempDir(), "missing")
	var stdout bytes.Buffer
	err := server.RunCLI(t.Context(), []string{"recover", "--data-dir", emptyDir}, server.CLIOptions{
		Getenv: func(string) string { return "" },
		Stdout: &stdout,
		Stderr: io.Discard,
	})
	if err == nil {
		t.Fatal("expected error for missing database, got nil")
	}

	// 2. Uninitialized DB (no passkeys) fails.
	dataDir := t.TempDir()
	testKEKEnv := func(k string) string {
		if k == "WICKET_KEY_ENCRYPTION_KEY" {
			return strings.Repeat("42", 32)
		}
		return ""
	}
	st, err := store.Open(t.Context(), filepath.Join(dataDir, "wicket.db"), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	err = server.RunCLI(t.Context(), []string{"recover", "--data-dir", dataDir}, server.CLIOptions{
		Getenv: testKEKEnv,
		Stdout: &stdout,
		Stderr: io.Discard,
	})
	if err == nil {
		t.Fatal("expected error for uninitialized server, got nil")
	}

	// 3. Initialized DB succeeds and prints recovery token + expiry.
	insertTestPasskey(t, st)
	_ = st.Close()

	stdout.Reset()
	err = server.RunCLI(t.Context(), []string{"recover", "--data-dir", dataDir}, server.CLIOptions{
		Getenv: testKEKEnv,
		Stdout: &stdout,
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatalf("wicket recover initialized: %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "Recovery token: ") || !strings.Contains(out, "Expires at:") {
		t.Fatalf("unexpected recover output: %q", out)
	}

	// Unknown subcommand returns error.
	if err := server.RunCLI(t.Context(), []string{"bogus"}, server.CLIOptions{
		Getenv: func(string) string { return "" },
	}); err == nil {
		t.Fatal("expected error for unknown subcommand, got nil")
	}
}

func TestCLIServeStartupAndGracefulShutdown(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	serveCtx, cancelServe := context.WithCancel(t.Context())
	defer cancelServe()

	pl := newPipeListener()
	readyCh := make(chan string, 1)
	var stdout, logs bytes.Buffer
	errCh := make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	go func() {
		errCh <- server.RunCLI(serveCtx, []string{
			"--data-dir", dataDir,
			"--listen", "127.0.0.1:0",
			"--public-url", "https://serve.example.com",
		}, server.CLIOptions{
			Getenv: func(k string) string {
				if k == "WICKET_KEY_ENCRYPTION_KEY" {
					return strings.Repeat("42", 32)
				}
				return ""
			},
			Stdout: &stdout,
			Stderr: io.Discard,
			Logger: logger,
			Listen: func(context.Context, string, string) (net.Listener, error) {
				return pl, nil
			},
			OnReady: func(addr string) {
				readyCh <- addr
			},
		})
	}()

	select {
	case <-readyCh:
	case err := <-errCh:
		t.Fatalf("serve exited early: %v", err)
	case <-t.Context().Done():
		t.Fatalf("test canceled waiting for server ready: %v", t.Context().Err())
	}

	// Generated bootstrap token should have been printed to stdout.
	if !strings.Contains(stdout.String(), "First-run setup token: ") {
		t.Fatalf("expected bootstrap token in stdout, got %q", stdout.String())
	}

	// Verify /healthz and AuthService.GetAuthStatus over h2c work.
	h2cClient := newH2CClient(pl.DialContext)

	authClient := wicketv1connect.NewAuthServiceClient(connect.NewClient(connecthttp.NewTransport(h2cClient, "http://wicket.local")))
	statusResp, err := authClient.GetAuthStatus(t.Context(), &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus over h2c: %v", err)
	}
	if !statusResp.GetNeedsSetup() {
		t.Fatalf("NeedsSetup = false, want true")
	}

	// Trigger graceful shutdown and ensure RunCLI returns nil cleanly.
	cancelServe()
	if err := <-errCh; err != nil {
		t.Fatalf("serve shutdown returned error: %v", err)
	}

	wantVer, wantCommit, _ := version.Info()
	logOut := logs.String()
	if !strings.Contains(logOut, "version="+wantVer) || !strings.Contains(logOut, "commit="+wantCommit) {
		t.Fatalf("startup logs missing version/commit (%q, %q): %s", wantVer, wantCommit, logOut)
	}
}

func TestCLIHealthcheckSubcommand(t *testing.T) {
	t.Parallel()

	status := func(code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(code)
		})
	}
	healthcheck := func(listen string, tlsMode bool) error {
		env := map[string]string{"WICKET_LISTEN": listen}
		if tlsMode {
			env["WICKET_TLS_CERT"], env["WICKET_TLS_KEY"] = "cert.pem", "key.pem"
		}
		return server.RunCLI(t.Context(), []string{"healthcheck"}, server.CLIOptions{
			Getenv: func(k string) string { return env[k] },
		})
	}

	plain := httptest.NewServer(status(http.StatusOK))
	defer plain.Close()
	if err := healthcheck(plain.Listener.Addr().String(), false); err != nil {
		t.Fatalf("plain healthcheck: %v", err)
	}

	tlsSrv := httptest.NewTLSServer(status(http.StatusOK))
	defer tlsSrv.Close()
	if err := healthcheck(tlsSrv.Listener.Addr().String(), true); err != nil {
		t.Fatalf("TLS healthcheck: %v", err)
	}
	if err := healthcheck(tlsSrv.Listener.Addr().String(), false); err == nil {
		t.Fatal("plain HTTP healthcheck to TLS listener: want error")
	}

	failing := httptest.NewServer(status(http.StatusServiceUnavailable))
	defer failing.Close()
	if err := healthcheck(failing.Listener.Addr().String(), false); err == nil {
		t.Fatal("healthcheck with 503: want error")
	}

	var usage bytes.Buffer
	if err := server.RunCLI(t.Context(), []string{"healthcheck", "--bogus"}, server.CLIOptions{
		Getenv: func(string) string { return "" },
		Stderr: &usage,
	}); err == nil {
		t.Fatal("healthcheck --bogus: want error")
	}
	if out := usage.String(); !strings.Contains(out, "Usage of wicket healthcheck") || !strings.Contains(out, "env only") {
		t.Fatalf("healthcheck usage = %q", out)
	}

	closed := httptest.NewServer(status(http.StatusOK))
	addr := closed.Listener.Addr().String()
	closed.Close()
	if err := healthcheck(addr, false); err == nil {
		t.Fatal("healthcheck with no listener: want error")
	}
}

func TestCLIHealthcheckListenerConfigValidation(t *testing.T) {
	t.Parallel()

	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	cases := []struct {
		name       string
		args       []string
		env        map[string]string
		wantErrSub string
	}{
		{
			name:       "tls-cert without tls-key via flags",
			args:       []string{"healthcheck", "--tls-cert", "cert.pem"},
			wantErrSub: "--tls-cert and --tls-key must both be provided",
		},
		{
			name:       "tls-key without tls-cert via flags",
			args:       []string{"healthcheck", "--tls-key", "key.pem"},
			wantErrSub: "--tls-cert and --tls-key must both be provided",
		},
		{
			name:       "tls-cert without tls-key via env",
			args:       []string{"healthcheck"},
			env:        map[string]string{"WICKET_TLS_CERT": "cert.pem"},
			wantErrSub: "--tls-cert and --tls-key must both be provided",
		},
		{
			name:       "domain combined with tls-cert and tls-key via flags",
			args:       []string{"healthcheck", "--domain", "chat.example.com", "--tls-cert", "cert.pem", "--tls-key", "key.pem"},
			wantErrSub: "--domain cannot be combined with --tls-cert or --tls-key",
		},
		{
			name:       "domain combined with tls-cert and tls-key via env",
			args:       []string{"healthcheck"},
			env:        map[string]string{"WICKET_DOMAIN": "chat.example.com", "WICKET_TLS_CERT": "cert.pem", "WICKET_TLS_KEY": "key.pem"},
			wantErrSub: "--domain cannot be combined with --tls-cert or --tls-key",
		},
		{
			name:       "domain combined with tls-cert only",
			args:       []string{"healthcheck", "--domain", "chat.example.com", "--tls-cert", "cert.pem"},
			wantErrSub: "--tls-cert and --tls-key must both be provided",
		},
		{
			name:       "domain with scheme",
			args:       []string{"healthcheck", "--domain", "https://chat.example.com"},
			wantErrSub: "--domain must be a bare hostname",
		},
		{
			name:       "empty listen without domain",
			args:       []string{"healthcheck", "--listen="},
			wantErrSub: "--listen must not be empty",
		},
		{
			name:       "invalid listen without port",
			args:       []string{"healthcheck", "--listen", "no-port"},
			wantErrSub: "invalid listen address",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := server.RunCLI(t.Context(), tc.args, server.CLIOptions{
				Getenv: envMap(tc.env),
				Stderr: io.Discard,
			})
			if err == nil {
				t.Fatalf("RunCLI(%v): want error containing %q, got nil", tc.args, tc.wantErrSub)
			}
			if !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("RunCLI(%v): error = %q, want substring %q", tc.args, err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestCLIVersionSubcommand(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := server.RunCLI(t.Context(), []string{"version"}, server.CLIOptions{
		Getenv: func(string) string { return "" },
		Stdout: &stdout,
		Stderr: &stderr,
	}); err != nil {
		t.Fatalf("wicket version: %v", err)
	}
	if got, want := stdout.String(), version.String()+"\n"; got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}

	t.Run("help flag", func(t *testing.T) {
		t.Parallel()
		var outBuf, errBuf bytes.Buffer
		err := server.RunCLI(t.Context(), []string{"version", "--help"}, server.CLIOptions{
			Getenv: func(string) string { return "" },
			Stdout: &outBuf,
			Stderr: &errBuf,
		})
		if !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("version --help: err = %v, want flag.ErrHelp", err)
		}
		if outBuf.Len() != 0 {
			t.Fatalf("version --help: expected empty stdout, got %q", outBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Usage:\n  wicket version\n") {
			t.Fatalf("version --help: stderr missing usage, got %q", errBuf.String())
		}
	})

	cases := []struct {
		name string
		args []string
	}{
		{name: "extra positional arg", args: []string{"version", "extra"}},
		{name: "unknown flag", args: []string{"version", "--bogus"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var outBuf, errBuf bytes.Buffer
			err := server.RunCLI(t.Context(), tc.args, server.CLIOptions{
				Getenv: func(string) string { return "" },
				Stdout: &outBuf,
				Stderr: &errBuf,
			})
			if err == nil {
				t.Fatalf("%v: expected error, got nil", tc.args)
			}
			if outBuf.Len() != 0 {
				t.Fatalf("%v: expected empty stdout, got %q", tc.args, outBuf.String())
			}
			if !strings.Contains(errBuf.String(), "Usage:\n  wicket version\n") {
				t.Fatalf("%v: stderr missing usage, got %q", tc.args, errBuf.String())
			}
		})
	}
}

func TestCLIServeACMEStartupLogsVersionAndCommit(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	serveCtx, cancelServe := context.WithCancel(t.Context())
	defer cancelServe()

	httpLn := newPipeListener()
	httpsLn := newPipeListener()
	readyCh := make(chan string, 1)
	var logs bytes.Buffer
	errCh := make(chan error, 1)
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	go func() {
		errCh <- server.RunCLI(serveCtx, []string{
			"--data-dir", dataDir,
			"--domain", "acme.example.com",
		}, server.CLIOptions{
			Getenv: func(k string) string {
				if k == "WICKET_KEY_ENCRYPTION_KEY" {
					return strings.Repeat("42", 32)
				}
				return ""
			},
			Stdout: io.Discard,
			Stderr: io.Discard,
			Logger: logger,
			Listen: func(_ context.Context, _, addr string) (net.Listener, error) {
				if addr == ":80" {
					return httpLn, nil
				}
				return httpsLn, nil
			},
			OnReady: func(addr string) {
				readyCh <- addr
			},
		})
	}()

	select {
	case <-readyCh:
	case err := <-errCh:
		t.Fatalf("serve ACME exited early: %v", err)
	case <-t.Context().Done():
		t.Fatalf("test canceled waiting for ACME server ready: %v", t.Context().Err())
	}

	cancelServe()
	if err := <-errCh; err != nil {
		t.Fatalf("serve ACME shutdown returned error: %v", err)
	}

	wantVer, wantCommit, _ := version.Info()
	logOut := logs.String()
	if !strings.Contains(logOut, "version="+wantVer) || !strings.Contains(logOut, "commit="+wantCommit) {
		t.Fatalf("ACME startup logs missing version/commit (%q, %q): %s", wantVer, wantCommit, logOut)
	}
}
