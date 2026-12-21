// Package peerclient provides the shared SSRF-checked HTTPS-only client and
// body-capped handler wrapper for server-to-server PeerService RPCs. Peer
// transport is strictly HTTPS-only with no --allow-insecure-peers flag: mkcert
// for local development and TLS httptest servers in tests keep peer traffic
// encrypted everywhere.
package peerclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/peercrypto"
)

const (
	// MaxBodyBytes is the maximum allowed inbound and outbound PeerService body size (128 KB).
	MaxBodyBytes = 128 * 1024

	// DefaultTimeout is the per-request timeout for peer RPCs.
	DefaultTimeout = 10 * time.Second

	// DefaultMaxIdleConns bounds total idle connections across all peers.
	DefaultMaxIdleConns = 64

	// DefaultMaxIdleConnsPerHost bounds idle connections per peer host.
	DefaultMaxIdleConnsPerHost = 2

	// DefaultIdleConnTimeout closes idle peer connections after 60 seconds.
	DefaultIdleConnTimeout = 60 * time.Second
)

var (
	// ErrInsecureScheme is returned when a peer URL does not use https://.
	ErrInsecureScheme = errors.New("peer URL must use https")

	// ErrInvalidPeerURL is returned when a peer base URL is malformed.
	ErrInvalidPeerURL = errors.New("invalid peer URL")

	// ErrRedirectBlocked is returned when a peer responds with an HTTP redirect.
	ErrRedirectBlocked = errors.New("HTTP redirects are not allowed for peer requests")

	// ErrResponseTooLarge is returned when a peer response exceeds MaxBodyBytes.
	ErrResponseTooLarge = errors.New("peer response body exceeds maximum size")
)

// Config configures the shared peer HTTP client.
type Config struct {
	// AllowPrivatePeers permits loopback, RFC 1918, ULA, and CGNAT HTTPS peers
	// (mirrors --allow-private-peers).
	AllowPrivatePeers bool

	// Timeout sets the per-request timeout. Defaults to DefaultTimeout (10s).
	Timeout time.Duration

	// MaxResponseBytes caps peer response bodies. Defaults to MaxBodyBytes (128 KB).
	MaxResponseBytes int64

	// Transport overrides the underlying HTTP RoundTripper (primarily for tests).
	// HTTPS-only enforcement, redirect blocking, and response size capping still apply.
	Transport http.RoundTripper

	// TLSClientConfig customizes TLS for the default transport (e.g. custom test CAs).
	TLSClientConfig *tls.Config

	// LookupNetIP overrides DNS resolution for the SSRF-checked dialer in tests.
	LookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)

	// DialContext overrides the underlying socket dialer inside the SSRF-checked dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// Registry provides supported cryptographic suites for GetServerKey proof
	// verification. Defaults to peercrypto.DefaultRegistry().
	Registry *peercrypto.Registry

	// Now overrides time.Now for the GetServerKey negative cache.
	Now func() time.Time

	// NegativeCacheTTL sets how long failed GetServerKey fetches are cached.
	// Defaults to DefaultNegativeCacheTTL (30s).
	NegativeCacheTTL time.Duration
}

// Client is a shared, bounded, SSRF-checked HTTPS-only client for PeerService RPCs.
type Client struct {
	httpClient       *http.Client
	maxResponseBytes int64
	serverKeys       *serverKeyFetcher
}

// New constructs a new peer Client from cfg.
func New(cfg Config) *Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxResp := cfg.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = MaxBodyBytes
	}

	baseTransport := cfg.Transport
	if baseTransport == nil {
		var tlsCfg *tls.Config
		if cfg.TLSClientConfig != nil {
			tlsCfg = cfg.TLSClientConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}

		baseTransport = &http.Transport{
			DialContext:           newSSRFDialContext(cfg.DialContext, cfg.LookupNetIP, cfg.AllowPrivatePeers),
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          DefaultMaxIdleConns,
			MaxIdleConnsPerHost:   DefaultMaxIdleConnsPerHost,
			IdleConnTimeout:       DefaultIdleConnTimeout,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: timeout,
		}
	}

	httpClient := &http.Client{
		Transport: &peerRoundTripper{
			base:             baseTransport,
			maxResponseBytes: maxResp,
		},
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}

	c := &Client{
		httpClient:       httpClient,
		maxResponseBytes: maxResp,
	}
	c.serverKeys = newServerKeyFetcher(c, cfg, timeout)
	return c
}

// HTTPClient returns the underlying guarded *http.Client.
func (c *Client) HTTPClient() *http.Client {
	return c.httpClient
}

// CloseIdleConnections closes any idle connections held by the underlying transport.
func (c *Client) CloseIdleConnections() {
	c.httpClient.CloseIdleConnections()
}

// PeerServiceClient creates a Connect PeerServiceClient targeting baseURL.
// baseURL must be a valid https:// origin without path, query, fragment, or userinfo.
func (c *Client) PeerServiceClient(baseURL string, opts ...connecthttp.Option) (wicketv1connect.PeerServiceClient, error) {
	normalized, err := NormalizeBaseURL(baseURL)
	if err != nil {
		return nil, err
	}

	allOpts := make([]connecthttp.Option, 0, len(opts)+1)
	allOpts = append(allOpts, connecthttp.WithReadMaxBytes(int(c.maxResponseBytes)))
	allOpts = append(allOpts, opts...)

	client := connect.NewClient(connecthttp.NewTransport(c.httpClient, normalized, allOpts...))
	return wicketv1connect.NewPeerServiceClient(client), nil
}

// NormalizeBaseURL validates and canonicalizes a peer's HTTPS base URL.
// It requires https://, rejects userinfo/query/fragment/non-root paths,
// lowercases hostnames, canonicalizes IPv6 literals, and strips default :443.
func NormalizeBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsFunc(trimmed, unicode.IsSpace) {
		return "", fmt.Errorf("%w: empty or contains whitespace", ErrInvalidPeerURL)
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidPeerURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("%w: got %q", ErrInsecureScheme, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: must not contain userinfo, query, or fragment", ErrInvalidPeerURL)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: must not contain a path", ErrInvalidPeerURL)
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("%w: empty port", ErrInvalidPeerURL)
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", fmt.Errorf("%w: missing host", ErrInvalidPeerURL)
	}
	if addr, parseErr := netip.ParseAddr(hostname); parseErr == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("%w: IPv6 zone is not allowed", ErrInvalidPeerURL)
		}
		hostname = addr.String()
	} else if err := validateHostname(hostname); err != nil {
		return "", err
	}

	port := u.Port()
	if port != "" {
		p, convErr := strconv.Atoi(port)
		if convErr != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
			return "", fmt.Errorf("%w: invalid port %q", ErrInvalidPeerURL, port)
		}
		if port == "443" {
			port = ""
		}
	}

	var hostPort string
	switch {
	case port != "":
		hostPort = net.JoinHostPort(hostname, port)
	case strings.Contains(hostname, ":"):
		hostPort = "[" + hostname + "]"
	default:
		hostPort = hostname
	}
	return "https://" + hostPort, nil
}

func validateHostname(host string) error {
	if len(host) == 0 || len(host) > 253 {
		return fmt.Errorf("%w: invalid hostname %q", ErrInvalidPeerURL, host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("%w: invalid hostname %q", ErrInvalidPeerURL, host)
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%w: invalid hostname label in %q", ErrInvalidPeerURL, host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: invalid hostname label in %q", ErrInvalidPeerURL, host)
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%w: invalid character in hostname %q", ErrInvalidPeerURL, host)
			}
		}
		lastLabel = label
	}
	if isAllASCIIDigits(lastLabel) {
		return fmt.Errorf("%w: invalid IPv4 address %q", ErrInvalidPeerURL, host)
	}
	return nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// MaxBytesMiddleware caps the size of every HTTP request body passing through it.
func MaxBytesMiddleware(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// NewPeerServiceHandler mounts a PeerServiceHandler with both the HTTP-level
// MaxBytesReader cap and Connect's WithReadMaxBytes cap set to MaxBodyBytes (128 KB).
func NewPeerServiceHandler(svc wicketv1connect.PeerServiceHandler, opts ...connecthttp.Option) (string, http.Handler) {
	allOpts := make([]connecthttp.Option, 0, len(opts)+1)
	allOpts = append(allOpts, connecthttp.WithReadMaxBytes(MaxBodyBytes))
	allOpts = append(allOpts, opts...)

	srv := connect.NewServer()
	wicketv1connect.RegisterPeerServiceHandler(srv, svc)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv, allOpts...)
	return "/" + wicketv1connect.PeerServiceName + "/", MaxBytesMiddleware(MaxBodyBytes)(mux)
}

type peerRoundTripper struct {
	base             http.RoundTripper
	maxResponseBytes int64
}

func (rt *peerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, fmt.Errorf("%w: %v", ErrInsecureScheme, req.URL)
	}

	resp, err := rt.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Body == nil {
		return resp, nil
	}

	if resp.ContentLength > rt.maxResponseBytes {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: content-length %d exceeds %d", ErrResponseTooLarge, resp.ContentLength, rt.maxResponseBytes)
	}

	resp.Body = &cappedReadCloser{
		rc:        resp.Body,
		remaining: rt.maxResponseBytes,
	}
	return resp, nil
}

func (rt *peerRoundTripper) CloseIdleConnections() {
	if tr, ok := rt.base.(interface{ CloseIdleConnections() }); ok {
		tr.CloseIdleConnections()
	}
}

type cappedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	exceeded  bool
}

func (c *cappedReadCloser) Read(p []byte) (int, error) {
	if c.exceeded {
		return 0, ErrResponseTooLarge
	}
	if len(p) == 0 {
		return 0, nil
	}

	buf := p
	if int64(len(buf)) > c.remaining+1 {
		buf = p[:c.remaining+1]
	}

	n, err := c.rc.Read(buf)
	if int64(n) > c.remaining {
		c.exceeded = true
		return int(c.remaining), ErrResponseTooLarge
	}
	c.remaining -= int64(n)
	return n, err
}

func (c *cappedReadCloser) Close() error {
	return c.rc.Close()
}
