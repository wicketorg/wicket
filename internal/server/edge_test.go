package server_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/server"
)

const testClientIPHeader = "X-Test-Client-IP"

func newEdgeTestApp(t *testing.T) *http.Client {
	t.Helper()
	return newEdgeTestAppAt(t, "https://alice.example.com")
}

func newEdgeTestAppAt(t *testing.T, publicURL string) *http.Client {
	t.Helper()
	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:        t.TempDir(),
		PublicURL:      publicURL,
		ClientIPHeader: testClientIPHeader,
		StaticFS: fstest.MapFS{
			"dist/index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>Wicket</title>")},
		},
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	_, httpClient := newPipeHTTPServer(t, app.Handler())
	return httpClient
}

func getAuthStatus(t *testing.T, client wicketv1connect.AuthServiceClient, ip string) (*connect.CallInfo, error) {
	t.Helper()
	callCtx, callInfo := connect.NewClientContext(t.Context())
	callInfo.RequestHeader().Set(testClientIPHeader, ip)
	_, err := client.GetAuthStatus(callCtx, &wicketv1.GetAuthStatusRequest{})
	return callInfo, err
}

func TestAuthRateLimitPerClientKey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, ip, sameKey, otherKey string }{
		{name: "IPv4", ip: "203.0.113.1", sameKey: "203.0.113.1", otherKey: "203.0.113.2"},
		{name: "IPv6 /64", ip: "2001:db8:0:1::1", sameKey: "2001:db8:0:1:ffff::2", otherKey: "2001:db8:0:2::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client := wicketv1connect.NewAuthServiceClient(connect.NewClient(connecthttp.NewTransport(newEdgeTestApp(t), "http://wicket.local")))

			for i := range 10 {
				if _, err := getAuthStatus(t, client, tc.ip); err != nil {
					t.Fatalf("call %d: %v", i+1, err)
				}
			}
			callInfo, err := getAuthStatus(t, client, tc.sameKey)
			if got := connect.CodeOf(err); got != connect.CodeResourceExhausted {
				t.Fatalf("11th call code = %v, want resource_exhausted (err: %v)", got, err)
			}
			if callInfo.ResponseHeader().Get("Content-Security-Policy") == "" {
				t.Fatal("refused call has no security headers")
			}
			if _, err := getAuthStatus(t, client, tc.otherKey); err != nil {
				t.Fatalf("other client key: %v", err)
			}
		})
	}
}

func TestRPCBodyLimits(t *testing.T) {
	t.Parallel()

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:        t.TempDir(),
		PublicURL:      "https://alice.example.com",
		ClientIPHeader: testClientIPHeader,
		StaticFS: fstest.MapFS{
			"dist/index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>Wicket</title>")},
		},
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	_, httpClient := newPipeHTTPServer(t, app.Handler())

	const sessionToken = "body-limit-test-session"
	insertTestSession(t, app.Store, sessionToken)

	connectClient := connect.NewClient(connecthttp.NewTransport(httpClient, "http://wicket.local"))
	authClient := wicketv1connect.NewAuthServiceClient(connectClient)
	clientClient := wicketv1connect.NewClientServiceClient(connectClient)

	finishLogin := func(size int) error {
		_, err := authClient.FinishLogin(t.Context(), &wicketv1.FinishLoginRequest{
			ChallengeId:    "missing",
			CredentialJson: make([]byte, size),
		})
		return err
	}
	updateDisplayName := func(size int) error {
		callCtx, callInfo := connect.NewClientContext(t.Context())
		callInfo.RequestHeader().Set("Cookie", "wicket_session="+sessionToken)
		_, err := clientClient.UpdateDisplayName(callCtx, &wicketv1.UpdateDisplayNameRequest{
			DisplayName: strings.Repeat("x", size),
		})
		return err
	}

	cases := []struct {
		name     string
		call     func(int) error
		size     int
		wantCode connect.Code
	}{
		{name: "auth 63 KB passes the limit", call: finishLogin, size: 63 << 10, wantCode: connect.CodeInvalidArgument},
		{name: "auth 65 KB refused", call: finishLogin, size: 65 << 10, wantCode: connect.CodeResourceExhausted},
		{name: "client 255 KB passes the limit", call: updateDisplayName, size: 255 << 10, wantCode: connect.CodeInvalidArgument},
		{name: "client 257 KB refused", call: updateDisplayName, size: 257 << 10, wantCode: connect.CodeResourceExhausted},
	}
	for _, tc := range cases {
		err := tc.call(tc.size)
		if got := connect.CodeOf(err); got != tc.wantCode {
			t.Fatalf("%s: code = %v, want %v (err: %v)", tc.name, got, tc.wantCode, err)
		}
	}
}

func TestSecurityHeadersOnAllRoutes(t *testing.T) {
	t.Parallel()

	httpClient := newEdgeTestApp(t)
	const (
		appCSP    = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
		inviteCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
	)

	cases := []struct {
		method, path, wantCSP string
	}{
		{http.MethodGet, "/", appCSP},
		{http.MethodGet, "/chat/conv-1", appCSP},
		{http.MethodGet, "/assets/missing.js", appCSP},
		{http.MethodGet, "/healthz", appCSP},
		{http.MethodGet, "/invite", inviteCSP},
		{http.MethodPost, wicketv1connect.AuthServiceGetAuthStatusProcedure, appCSP},
		{http.MethodPost, wicketv1connect.ClientServiceGetProfileProcedure, appCSP},
		{http.MethodPost, wicketv1connect.PeerServiceDeliverMessageProcedure, appCSP},
		{http.MethodPost, "/wicket.v1.UnknownService/UnknownMethod", appCSP},
	}
	for _, tc := range cases {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, "http://wicket.local"+tc.path, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		for name, want := range map[string]string{
			"Content-Security-Policy":   tc.wantCSP,
			"Strict-Transport-Security": "max-age=63072000",
			"X-Content-Type-Options":    "nosniff",
			"Referrer-Policy":           "no-referrer",
		} {
			if got := resp.Header.Get(name); got != want {
				t.Fatalf("%s %s: %s = %q, want %q", tc.method, tc.path, name, got, want)
			}
		}
	}
}

func TestHSTSOffForLocalPublicURL(t *testing.T) {
	t.Parallel()

	for publicURL, want := range map[string]string{
		"https://alice.example.com":         "max-age=63072000",
		"https://localhost:5173":            "",
		"https://dev.wicket.localhost:5173": "",
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://wicket.local/healthz", http.NoBody)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := newEdgeTestAppAt(t, publicURL).Do(req)
		if err != nil {
			t.Fatalf("GET /healthz: %v", err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Strict-Transport-Security"); got != want {
			t.Fatalf("%s: Strict-Transport-Security = %q, want %q", publicURL, got, want)
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("%s: no Content-Security-Policy", publicURL)
		}
	}
}
