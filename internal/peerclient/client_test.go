package peerclient_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peerclient"
)

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(port int) *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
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

func startPipeTLSServer(t *testing.T, port int, h http.Handler) (*httptest.Server, *pipeListener, *tls.Config) {
	t.Helper()

	ln := newPipeListener(port)
	ts := httptest.NewUnstartedServer(h)
	ts.Listener = ln
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)

	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	tlsCfg := &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}
	return ts, ln, tlsCfg
}

func TestValidateAddr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		addr          string
		wantDefault   bool
		wantAllowPriv bool
	}{
		// Public addresses
		{"93.184.216.34", true, true},
		{"1.1.1.1", true, true},
		{"2606:2800:220:1:248:1893:25c8:1946", true, true},
		{"::ffff:93.184.216.34", true, true},

		// Loopback
		{"127.0.0.1", false, true},
		{"127.255.255.254", false, true},
		{"::1", false, true},
		{"::ffff:127.0.0.1", false, true},

		// Private RFC 1918 & ULA
		{"10.0.0.1", false, true},
		{"172.16.0.1", false, true},
		{"192.168.1.10", false, true},
		{"fc00::1", false, true},
		{"fd12:3456:789a::1", false, true},
		{"::ffff:10.0.0.1", false, true},
		{"::ffff:192.168.1.1", false, true},

		// CGNAT (Tailscale)
		{"100.64.0.1", false, true},
		{"100.127.255.254", false, true},
		{"::ffff:100.64.0.1", false, true},

		// NAT64 IPv6 prefixes (RFC 6052 / RFC 8215)
		{"64:ff9b::127.0.0.1", false, true},
		{"64:ff9b::10.0.0.1", false, true},
		{"64:ff9b::93.184.216.34", false, true},
		{"64:ff9b::169.254.169.254", false, false},
		{"64:ff9b:1::1", false, true},

		// Link-local / cloud metadata (always blocked)
		{"169.254.169.254", false, false},
		{"fe80::1", false, false},
		{"::ffff:169.254.169.254", false, false},

		// Unspecified & multicast (always blocked)
		{"0.0.0.0", false, false},
		{"::", false, false},
		{"224.0.0.1", false, false},
		{"ff02::1", false, false},
		{"255.255.255.255", false, false},
	}

	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		errDefault := peerclient.ValidateAddr(addr, false)
		if tc.wantDefault && errDefault != nil {
			t.Errorf("ValidateAddr(%s, false) = %v, want nil", tc.addr, errDefault)
		}
		if !tc.wantDefault && !errors.Is(errDefault, peerclient.ErrBlockedAddress) {
			t.Errorf("ValidateAddr(%s, false) = %v, want ErrBlockedAddress", tc.addr, errDefault)
		}

		errAllow := peerclient.ValidateAddr(addr, true)
		if tc.wantAllowPriv && errAllow != nil {
			t.Errorf("ValidateAddr(%s, true) = %v, want nil", tc.addr, errAllow)
		}
		if !tc.wantAllowPriv && !errors.Is(errAllow, peerclient.ErrBlockedAddress) {
			t.Errorf("ValidateAddr(%s, true) = %v, want ErrBlockedAddress", tc.addr, errAllow)
		}
	}
}

func TestSSRFBlocksLoopbackAndAllowsOverride(t *testing.T) {
	t.Parallel()

	ts, ln, tlsCfg := startPipeTLSServer(t, 14443, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// Default client blocks loopback TLS server before dialing.
	strict := peerclient.New(peerclient.Config{
		TLSClientConfig: tlsCfg,
		DialContext:     ln.DialContext,
	})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := strict.HTTPClient().Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, peerclient.ErrBlockedAddress) {
		t.Fatalf("strict loopback request err = %v, want ErrBlockedAddress", err)
	}

	// AllowPrivatePeers permits loopback TLS server.
	permissive := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		TLSClientConfig:   tlsCfg,
		DialContext:       ln.DialContext,
	})
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp2, err := permissive.HTTPClient().Do(req2)
	if err != nil {
		t.Fatalf("AllowPrivatePeers loopback request failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
}

func TestSSRFLocalhostClientResolutionAndBlocking(t *testing.T) {
	t.Parallel()

	_, ln, tlsCfg := startPipeTLSServer(t, 14448, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	tlsCfg.ServerName = "127.0.0.1"

	t.Run("blocked_by_default_without_lookup", func(t *testing.T) {
		t.Parallel()

		var lookupCalled atomic.Bool
		var dialCalled atomic.Bool
		client := peerclient.New(peerclient.Config{
			TLSClientConfig: tlsCfg,
			LookupNetIP: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				lookupCalled.Store(true)
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			},
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialCalled.Store(true)
				return nil, errors.New("should not dial")
			},
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://alice.localhost:14448/test", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := client.HTTPClient().Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, peerclient.ErrBlockedAddress) {
			t.Fatalf("err = %v, want ErrBlockedAddress", err)
		}
		if lookupCalled.Load() {
			t.Fatal("LookupNetIP was called for *.localhost when AllowPrivatePeers=false")
		}
		if dialCalled.Load() {
			t.Fatal("DialContext was called for *.localhost when AllowPrivatePeers=false")
		}
	})

	t.Run("allowed_resolves_ipv4_then_falls_back_to_ipv6", func(t *testing.T) {
		t.Parallel()

		var lookupCalled atomic.Bool
		var dialed []string
		client := peerclient.New(peerclient.Config{
			AllowPrivatePeers: true,
			TLSClientConfig:   tlsCfg,
			LookupNetIP: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				lookupCalled.Store(true)
				return nil, errors.New("LookupNetIP should not be called")
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				if addr == "127.0.0.1:14448" {
					return nil, errors.New("ipv4 unavailable")
				}
				return ln.DialContext(ctx, network, addr)
			},
		})

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://alice.localhost:14448/test", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := client.HTTPClient().Do(req)
		if err != nil {
			t.Fatalf("AllowPrivatePeers *.localhost request failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if lookupCalled.Load() {
			t.Fatal("LookupNetIP was called for *.localhost when AllowPrivatePeers=true")
		}
		wantDialed := []string{"127.0.0.1:14448", "[::1]:14448"}
		if !slices.Equal(dialed, wantDialed) {
			t.Fatalf("dialed %v, want %v", dialed, wantDialed)
		}
	})
}

func TestSSRFBlocksDNSResolvedPrivateAndMappedIPs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		ips  []netip.Addr
	}{
		{"private", []netip.Addr{netip.MustParseAddr("10.0.0.5")}},
		{"metadata", []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		{"ipv4_mapped_v6", []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}},
		{"mixed_public_and_private", []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("192.168.1.5"),
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var dialed atomic.Bool
			client := peerclient.New(peerclient.Config{
				LookupNetIP: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					return tc.ips, nil
				},
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					dialed.Store(true)
					return nil, errors.New("should not dial")
				},
			})

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://peer.example.com/test", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := client.HTTPClient().Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(err, peerclient.ErrBlockedAddress) {
				t.Fatalf("err = %v, want ErrBlockedAddress", err)
			}
			if dialed.Load() {
				t.Fatal("base DialContext was called despite SSRF block")
			}
		})
	}
}

func TestRejectsHTTPAndRedirects(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	target, targetLn, _ := startPipeTLSServer(t, 14444, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	redirector, redirLn, _ := startPipeTLSServer(t, 14445, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/secret", http.StatusFound)
	}))

	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())
	pool.AddCert(redirector.Certificate())

	client := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case targetLn.Addr().String():
				return targetLn.DialContext(ctx, network, addr)
			case redirLn.Addr().String():
				return redirLn.DialContext(ctx, network, addr)
			default:
				return nil, fmt.Errorf("unexpected dial address %s", addr)
			}
		},
	})

	// Reject http:// in PeerServiceClient.
	if _, err := client.PeerServiceClient("http://alice.example.com"); !errors.Is(err, peerclient.ErrInsecureScheme) {
		t.Fatalf("PeerServiceClient(http://) err = %v, want ErrInsecureScheme", err)
	}

	// Reject http:// in HTTPClient directly.
	httpReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://alice.example.com/test", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if resp, doErr := client.HTTPClient().Do(httpReq); !errors.Is(doErr, peerclient.ErrInsecureScheme) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("HTTPClient.Do(http://) err = %v, want ErrInsecureScheme", doErr)
	}

	// Reject redirects.
	redirReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, redirector.URL+"/start", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.HTTPClient().Do(redirReq)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, peerclient.ErrRedirectBlocked) {
		t.Fatalf("redirect request err = %v, want ErrRedirectBlocked", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
	}
}

func TestOutboundResponseBodyCap(t *testing.T) {
	t.Parallel()

	ts, ln, tlsCfg := startPipeTLSServer(t, 14446, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = w.Write(bytes.Repeat([]byte("a"), peerclient.MaxBodyBytes))
		case "/over-known":
			payload := bytes.Repeat([]byte("b"), peerclient.MaxBodyBytes+1)
			_, _ = w.Write(payload)
		case "/over-chunked":
			flusher, ok := w.(http.Flusher)
			chunk := bytes.Repeat([]byte("c"), 32*1024)
			for range 5 {
				_, _ = w.Write(chunk)
				if ok {
					flusher.Flush()
				}
			}
		}
	}))

	client := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		TLSClientConfig:   tlsCfg,
		DialContext:       ln.DialContext,
	})

	// Exact 128 KB succeeds.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/exact", nil)
	resp, err := client.HTTPClient().Do(req)
	if err != nil {
		t.Fatalf("exact request failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read exact body: %v", err)
	}
	if len(body) != peerclient.MaxBodyBytes {
		t.Fatalf("len(body) = %d, want %d", len(body), peerclient.MaxBodyBytes)
	}

	// Over 128 KB with known Content-Length fails immediately or on read.
	reqOver, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/over-known", nil)
	respOver, err := client.HTTPClient().Do(reqOver)
	if err == nil {
		_, err = io.ReadAll(respOver.Body)
		_ = respOver.Body.Close()
	}
	if !errors.Is(err, peerclient.ErrResponseTooLarge) {
		t.Fatalf("over-known err = %v, want ErrResponseTooLarge", err)
	}

	// Over 128 KB streamed/chunked fails with ErrResponseTooLarge.
	reqChunked, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/over-chunked", nil)
	respChunked, err := client.HTTPClient().Do(reqChunked)
	if err != nil {
		t.Fatalf("over-chunked Do err = %v, want read error", err)
	}
	_, err = io.ReadAll(respChunked.Body)
	_ = respChunked.Body.Close()
	if !errors.Is(err, peerclient.ErrResponseTooLarge) {
		t.Fatalf("over-chunked read err = %v, want ErrResponseTooLarge", err)
	}
}

type stubPeerHandler struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	called atomic.Int32
}

func (h *stubPeerHandler) AcceptInvite(
	_ context.Context,
	_ *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	h.called.Add(1)
	return &wicketv1.SignedEnvelope{}, nil
}

func TestInboundPeerServiceBodyCap(t *testing.T) {
	t.Parallel()

	stub := &stubPeerHandler{}
	path, handler := peerclient.NewPeerServiceHandler(stub)
	mux := http.NewServeMux()
	mux.Handle(path, handler)

	ts, ln, tlsCfg := startPipeTLSServer(t, 14447, mux)

	// Inject custom test transport directly to verify Transport injection too.
	customTransport := &http.Transport{
		DialContext:       ln.DialContext,
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(customTransport.CloseIdleConnections)

	client := peerclient.New(peerclient.Config{
		Transport: customTransport,
	})
	rpcClient, err := client.PeerServiceClient(ts.URL)
	if err != nil {
		t.Fatalf("PeerServiceClient: %v", err)
	}

	// Oversized request (> 128 KB) must be rejected before AcceptInvite runs.
	oversized := &wicketv1.SignedEnvelope{
		SuiteId: "mldsa65-ed25519-v1",
		KeyId:   "k",
		Payload: bytes.Repeat([]byte("x"), peerclient.MaxBodyBytes+1024),
	}
	_, err = rpcClient.AcceptInvite(t.Context(), oversized)
	if err == nil {
		t.Fatal("expected oversized AcceptInvite to fail")
	}
	if stub.called.Load() != 0 {
		t.Fatalf("AcceptInvite handler was invoked %d times for oversized request, want 0", stub.called.Load())
	}

	// Small request passes through cleanly.
	small := &wicketv1.SignedEnvelope{
		SuiteId: "mldsa65-ed25519-v1",
		KeyId:   "k",
		Payload: []byte("ok"),
	}
	if _, err := rpcClient.AcceptInvite(t.Context(), small); err != nil {
		t.Fatalf("small AcceptInvite failed: %v", err)
	}
	if stub.called.Load() != 1 {
		t.Fatalf("AcceptInvite handler called %d times, want 1", stub.called.Load())
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		want    string
		wantErr error
	}{
		{"https://Alice.Example.COM/", "https://alice.example.com", nil},
		{"https://alice.example.com:443", "https://alice.example.com", nil},
		{"https://alice.example.com:8443/", "https://alice.example.com:8443", nil},
		{"https://[2001:0db8::1]:8443", "https://[2001:db8::1]:8443", nil},
		{"http://alice.example.com", "", peerclient.ErrInsecureScheme},
		{"https://user@alice.example.com", "", peerclient.ErrInvalidPeerURL},
		{"https://alice.example.com/path", "", peerclient.ErrInvalidPeerURL},
		{"https://alice.example.com?a=1", "", peerclient.ErrInvalidPeerURL},
		{"https://alice.example.com:", "", peerclient.ErrInvalidPeerURL},
		{"https://alice..example.com", "", peerclient.ErrInvalidPeerURL},
		{"https://alice.example.com.", "", peerclient.ErrInvalidPeerURL},
		{"https://bad_host.example.com", "", peerclient.ErrInvalidPeerURL},
		{"", "", peerclient.ErrInvalidPeerURL},
	}

	for _, tc := range cases {
		got, err := peerclient.NormalizeBaseURL(tc.raw)
		if tc.wantErr != nil {
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("NormalizeBaseURL(%q) err = %v, want %v", tc.raw, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeBaseURL(%q) unexpected err: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeBaseURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// Ensure custom transport still blocks non-https schemes.
	c := peerclient.New(peerclient.Config{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://example.com", nil)
	if resp, err := c.HTTPClient().Do(req); !errors.Is(err, peerclient.ErrInsecureScheme) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("custom transport http:// err = %v, want ErrInsecureScheme", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type closeIdleTrackingTransport struct {
	closed atomic.Int32
}

func (t *closeIdleTrackingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func (t *closeIdleTrackingTransport) CloseIdleConnections() {
	t.closed.Add(1)
}

func TestCloseIdleConnections(t *testing.T) {
	t.Parallel()

	t.Run("forwards_to_transport_implementing_CloseIdleConnections", func(t *testing.T) {
		t.Parallel()
		tr := &closeIdleTrackingTransport{}
		client := peerclient.New(peerclient.Config{Transport: tr})
		client.CloseIdleConnections()
		if got := tr.closed.Load(); got != 1 {
			t.Fatalf("CloseIdleConnections called %d times via Client, want 1", got)
		}
		client.HTTPClient().CloseIdleConnections()
		if got := tr.closed.Load(); got != 2 {
			t.Fatalf("CloseIdleConnections called %d times via HTTPClient, want 2", got)
		}
	})

	t.Run("custom_transport_without_CloseIdleConnections_is_safe", func(t *testing.T) {
		t.Parallel()
		client := peerclient.New(peerclient.Config{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			}),
		})
		client.CloseIdleConnections()
	})

	t.Run("default_transport_is_safe", func(t *testing.T) {
		t.Parallel()
		client := peerclient.New(peerclient.Config{})
		client.CloseIdleConnections()
	})
}
