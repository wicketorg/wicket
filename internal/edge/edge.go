// Package edge holds the HTTP middleware that protects public routes:
// client keys, per-client rate limits, read deadlines, and security headers.
package edge

import (
	"container/list"
	"context"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"golang.org/x/time/rate"

	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
)

const (
	limiterIdle       = 10 * time.Minute
	limiterMaxEntries = 10_000
)

const contentSecurityPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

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
// When trustedProxies is non-empty, header is trusted only when RemoteAddr matches
// one of the trusted prefixes; otherwise RemoteAddr is used.
func WithClientKey(header string, trustedProxies ...netip.Prefix) func(http.Handler) http.Handler {
	proxies := slices.Clone(trustedProxies)
	for i, p := range proxies {
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		proxies[i] = p
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), clientKeyCtx{}, clientKey(r, header, proxies))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// clientKey returns the IPv4 address or the IPv6 /64 prefix of the client.
// If the header is empty, untrusted, or not an IP address, it uses RemoteAddr.
func clientKey(r *http.Request, header string, trustedProxies []netip.Prefix) string {
	remoteAddr, remoteOK := parseRemoteAddr(r.RemoteAddr)
	trustHeader := header != "" && (len(trustedProxies) == 0 || (remoteOK && isTrustedProxy(remoteAddr, trustedProxies)))
	var addr netip.Addr
	if trustHeader {
		value := strings.TrimSpace(r.Header.Get(header))
		addr, _ = netip.ParseAddr(value)
		if !addr.IsValid() {
			ap, _ := netip.ParseAddrPort(value)
			addr = ap.Addr()
		}
	}
	if !addr.IsValid() {
		if !remoteOK {
			return r.RemoteAddr
		}
		addr = remoteAddr
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	return netip.PrefixFrom(addr, 64).Masked().String()
}

func parseRemoteAddr(raw string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

func isTrustedProxy(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Limiter is a per-client-key token bucket rate limiter bounded by maxEntries
// with least-recently-seen eviction.
type Limiter struct {
	limit      rate.Limit
	burst      int
	maxEntries int
	mu         sync.Mutex
	clients    map[string]*clientLimiter
	order      list.List // front is most recently seen; back is least recently seen
	lastPrune  time.Time
}

type clientLimiter struct {
	key      string
	lim      *rate.Limiter
	lastSeen time.Time
	elem     *list.Element
}

// NewLimiter allows perMinute requests per minute for each client key, with burst,
// keeping at most 10,000 entries.
func NewLimiter(perMinute, burst int) *Limiter {
	return newLimiter(perMinute, burst, limiterMaxEntries)
}

func newLimiter(perMinute, burst, maxEntries int) *Limiter {
	return &Limiter{
		limit:      rate.Every(time.Minute / time.Duration(perMinute)),
		burst:      burst,
		maxEntries: maxEntries,
		clients:    make(map[string]*clientLimiter),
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
// entries after limiterIdle has elapsed and least-recently-seen entries when full.
func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.lastPrune.IsZero() {
		l.lastPrune = now
	} else if now.Sub(l.lastPrune) >= limiterIdle {
		maps.DeleteFunc(l.clients, func(_ string, c *clientLimiter) bool {
			if now.Sub(c.lastSeen) >= limiterIdle {
				l.order.Remove(c.elem)
				return true
			}
			return false
		})
		l.lastPrune = now
	}

	c, ok := l.clients[key]
	if ok {
		l.order.MoveToFront(c.elem)
	} else {
		if l.maxEntries > 0 && len(l.clients) >= l.maxEntries {
			if oldest := l.order.Back(); oldest != nil {
				if oldClient, ok := oldest.Value.(*clientLimiter); ok {
					delete(l.clients, oldClient.key)
				}
				l.order.Remove(oldest)
			}
		}
		c = &clientLimiter{
			key: key,
			lim: rate.NewLimiter(l.limit, l.burst),
		}
		c.elem = l.order.PushFront(c)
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
