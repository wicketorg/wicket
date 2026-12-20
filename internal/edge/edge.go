// Package edge holds the HTTP middleware that protects public routes:
// client keys, per-client rate limits, read deadlines, and security headers.
package edge

import (
	"context"
	"maps"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"golang.org/x/time/rate"

	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
)

const limiterIdle = 10 * time.Minute

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// SecurityHeaders sets the browser security headers on every response.
// A handler can replace them with its own Header().Set.
// hsts is false for local hosts, so that browsers do not pin HTTPS for localhost.
func SecurityHeaders(hsts bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Security-Policy", contentSecurityPolicy)
			if hsts {
				h.Set("Strict-Transport-Security", "max-age=63072000")
			}
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			next.ServeHTTP(w, r)
		})
	}
}

type clientKeyCtx struct{}

// ClientKey returns the client key that WithClientKey put into ctx.
func ClientKey(ctx context.Context) string {
	key, _ := ctx.Value(clientKeyCtx{}).(string)
	return key
}

// WithClientKey puts the request's client key into the request context.
// header names the proxy header that holds the client IP. Empty means RemoteAddr.
func WithClientKey(header string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), clientKeyCtx{}, clientKey(r, header))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// clientKey returns the IPv4 address or the IPv6 /64 prefix of the client.
// If the header is empty or not an IP address, it uses RemoteAddr.
func clientKey(r *http.Request, header string) string {
	var addr netip.Addr
	if header != "" {
		value := strings.TrimSpace(r.Header.Get(header))
		addr, _ = netip.ParseAddr(value)
		if !addr.IsValid() {
			ap, _ := netip.ParseAddrPort(value)
			addr = ap.Addr()
		}
	}
	if !addr.IsValid() {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			return r.RemoteAddr
		}
		addr = ap.Addr()
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

// Limiter is a per-client-key token bucket rate limiter.
type Limiter struct {
	limit     rate.Limit
	burst     int
	mu        sync.Mutex
	clients   map[string]*clientLimiter
	lastPrune time.Time
}

type clientLimiter struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

// NewLimiter allows perMinute requests per minute for each client key, with burst.
func NewLimiter(perMinute, burst int) *Limiter {
	return &Limiter{
		limit:   rate.Every(time.Minute / time.Duration(perMinute)),
		burst:   burst,
		clients: make(map[string]*clientLimiter),
	}
}

// Middleware refuses requests over the limit with Connect resource_exhausted.
// It reads the client key that WithClientKey put into the context.
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	errWriter := connecthttp.NewErrorWriter()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(ClientKey(r.Context()), time.Now()) {
			_ = errWriter.Write(w, r, connect.NewError(connect.CodeResourceExhausted, "too many requests; wait a minute and try again"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Allow reports whether key may perform one request at now, evicting idle
// entries after limiterIdle has elapsed.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.lastPrune.IsZero() {
		l.lastPrune = now
	} else if now.Sub(l.lastPrune) >= limiterIdle {
		maps.DeleteFunc(l.clients, func(_ string, c *clientLimiter) bool {
			return now.Sub(c.lastSeen) >= limiterIdle
		})
		l.lastPrune = now
	}

	c, ok := l.clients[key]
	if !ok {
		c = &clientLimiter{lim: rate.NewLimiter(l.limit, l.burst)}
		l.clients[key] = c
	}
	c.lastSeen = now
	return c.lim.AllowN(now, 1)
}

// ReadDeadline sets a read deadline of d on each request, except
// SubscribeEvents, which can run for a long time. It is per request, not
// http.Server.ReadTimeout, so that SubscribeEvents can skip it.
func ReadDeadline(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wicketv1connect.ClientServiceSubscribeEventsProcedure {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(d))
			}
			next.ServeHTTP(w, r)
		})
	}
}
