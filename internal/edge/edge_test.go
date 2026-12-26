package edge

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
)

func TestClientKey(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name, remote, header, value, want string
	}{
		{name: "IPv4 remote", remote: "192.0.2.1:1234", want: "192.0.2.1"},
		{name: "IPv6 remote uses /64", remote: "[2001:db8:1:2:3:4:5:6]:443", want: "2001:db8:1:2::/64"},
		{name: "IPv4-mapped IPv6", remote: "[::ffff:192.0.2.1]:1234", want: "192.0.2.1"},
		{name: "header IPv4", remote: "10.0.0.1:1", header: "Fly-Client-IP", value: "198.51.100.7", want: "198.51.100.7"},
		{name: "header IPv6", remote: "10.0.0.1:1", header: "Fly-Client-IP", value: "2001:db8::abcd", want: "2001:db8::/64"},
		{name: "header IPv4 with port", remote: "10.0.0.1:1", header: "Fly-Client-IP", value: "1.2.3.4:5678", want: "1.2.3.4"},
		{name: "header IPv6 with port", remote: "10.0.0.1:1", header: "Fly-Client-IP", value: "[2001:db8::1]:443", want: "2001:db8::/64"},
		{name: "header ignored when unset", remote: "10.0.0.1:1", value: "198.51.100.7", want: "10.0.0.1"},
		{name: "missing header uses remote", remote: "10.0.0.1:1", header: "Fly-Client-IP", want: "10.0.0.1"},
		{name: "invalid header uses remote", remote: "10.0.0.1:1", header: "Fly-Client-IP", value: "a, b", want: "10.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
			r.RemoteAddr = tc.remote
			if tc.value != "" {
				r.Header.Set("Fly-Client-IP", tc.value)
			}
			if got := clientKey(r, tc.header, nil); got != tc.want {
				t.Fatalf("clientKey = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClientKeyTrustedProxies(t *testing.T) {
	t.Parallel()

	p := netip.MustParsePrefix
	cases := []struct {
		name           string
		remote         string
		header         string
		value          string
		trustedProxies []netip.Prefix
		want           string
	}{
		{
			name:           "trusted proxy IPv4 exact prefix",
			remote:         "127.0.0.1:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("127.0.0.1/32")},
			want:           "198.51.100.7",
		},
		{
			name:           "trusted proxy CIDR",
			remote:         "10.2.3.4:4321",
			header:         "Fly-Client-IP",
			value:          "2001:db8:1:2::abcd",
			trustedProxies: []netip.Prefix{p("127.0.0.1/32"), p("10.0.0.0/8")},
			want:           "2001:db8:1:2::/64",
		},
		{
			name:           "untrusted proxy falls back to remote",
			remote:         "203.0.113.9:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("127.0.0.1/32"), p("10.0.0.0/8")},
			want:           "203.0.113.9",
		},
		{
			name:           "empty trusted proxies keeps trusting header",
			remote:         "203.0.113.9:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: nil,
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4-mapped IPv6 remote matches IPv4 trusted prefix",
			remote:         "[::ffff:10.0.0.5]:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("10.0.0.0/8")},
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4-mapped IPv6 remote untrusted falls back unmapped",
			remote:         "[::ffff:203.0.113.9]:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("10.0.0.0/8")},
			want:           "203.0.113.9",
		},
		{
			name:           "IPv4-mapped IPv6 header value normalized",
			remote:         "10.0.0.1:4321",
			header:         "Fly-Client-IP",
			value:          "::ffff:198.51.100.7",
			trustedProxies: []netip.Prefix{p("10.0.0.0/8")},
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4 remote matches IPv4-mapped IPv6 trusted CIDR",
			remote:         "10.2.3.4:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("::ffff:10.0.0.0/104")},
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4 remote matches unmasked IPv4-mapped IPv6 trusted CIDR",
			remote:         "10.9.8.7:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("::ffff:10.0.0.5/104")},
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4 remote matches IPv4-mapped IPv6 /128 trusted prefix",
			remote:         "192.0.2.5:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("::ffff:192.0.2.5/128")},
			want:           "198.51.100.7",
		},
		{
			name:           "IPv4 remote outside IPv4-mapped IPv6 trusted CIDR falls back",
			remote:         "11.0.0.1:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("::ffff:10.0.0.0/104")},
			want:           "11.0.0.1",
		},
		{
			name:           "trusted IPv6 remote",
			remote:         "[fd00::1]:4321",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("fd00::/8")},
			want:           "198.51.100.7",
		},
		{
			name:           "unparseable remote ignores header when trusted proxies set",
			remote:         "not-an-addr",
			header:         "Fly-Client-IP",
			value:          "198.51.100.7",
			trustedProxies: []netip.Prefix{p("10.0.0.0/8")},
			want:           "not-an-addr",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			mw := WithClientKey(tc.header, tc.trustedProxies...)
			handler := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = ClientKey(r.Context())
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
			req.RemoteAddr = tc.remote
			if tc.value != "" {
				req.Header.Set("Fly-Client-IP", tc.value)
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.want {
				t.Fatalf("ClientKey = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWithClientKeyCopiesTrustedProxies(t *testing.T) {
	t.Parallel()

	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	mw := WithClientKey("Fly-Client-IP", proxies...)
	proxies[0] = netip.MustParsePrefix("192.0.2.0/24")

	var got string
	handler := mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = ClientKey(r.Context())
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", http.NoBody)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("Fly-Client-IP", "198.51.100.7")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if got != "198.51.100.7" {
		t.Fatalf("ClientKey = %q, want %q (slice mutation leaked)", got, "198.51.100.7")
	}
}

func TestLimiterPrunesIdleClients(t *testing.T) {
	t.Parallel()

	l := NewLimiter(20, 10)
	start := time.Now()
	l.Allow("a", start)
	l.Allow("b", start.Add(limiterIdle/2))
	l.Allow("b", start.Add(limiterIdle))

	if _, ok := l.clients["a"]; ok {
		t.Fatal("idle client a was not pruned")
	}
	if _, ok := l.clients["b"]; !ok {
		t.Fatal("active client b was pruned")
	}
	if got, want := l.order.Len(), len(l.clients); got != want {
		t.Fatalf("order.Len() = %d, want %d", got, want)
	}
}

func TestLimiterLRUEviction(t *testing.T) {
	t.Parallel()

	l := newLimiter(20, 1, 3)
	now := time.Now()

	for _, k := range []string{"a", "b", "c"} {
		if !l.Allow(k, now) {
			t.Fatalf("initial Allow(%q) = false, want true", k)
		}
		now = now.Add(time.Second)
	}
	// Touch "a" so "b" becomes least recently seen.
	l.Allow("a", now)
	now = now.Add(time.Second)

	// Exhausted "a" must remain tracked; inserting "d" must evict "b".
	if !l.Allow("d", now) {
		t.Fatal("Allow(d) = false, want true")
	}
	if got := len(l.clients); got != 3 {
		t.Fatalf("len(clients) = %d, want 3", got)
	}
	if got := l.order.Len(); got != 3 {
		t.Fatalf("order.Len() = %d, want 3", got)
	}
	if _, ok := l.clients["b"]; ok {
		t.Fatal("least-recently-seen client b was not evicted")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := l.clients[k]; !ok {
			t.Fatalf("active client %q was unexpectedly evicted", k)
		}
	}
	// "a" kept its exhausted bucket, while evicted "b" starts fresh.
	if l.Allow("a", now) {
		t.Fatal("active exhausted client a should still be rate limited")
	}
	if !l.Allow("b", now) {
		t.Fatal("evicted client b should get a fresh bucket")
	}
}

func TestLimiterDefaultMaxEntries(t *testing.T) {
	t.Parallel()

	l := NewLimiter(20, 10)
	if l.maxEntries != 10_000 {
		t.Fatalf("default maxEntries = %d, want 10000", l.maxEntries)
	}

	now := time.Now()
	const total = 10_050
	for i := range total {
		l.Allow(fmt.Sprintf("198.51.100.%d", i), now)
	}
	if got := len(l.clients); got != 10_000 {
		t.Fatalf("len(clients) = %d, want 10000", got)
	}
	if got := l.order.Len(); got != 10_000 {
		t.Fatalf("order.Len() = %d, want 10000", got)
	}
	if _, ok := l.clients["198.51.100.0"]; ok {
		t.Fatal("oldest entry 198.51.100.0 was not evicted")
	}
	if _, ok := l.clients["198.51.100.10049"]; !ok {
		t.Fatal("newest entry 198.51.100.10049 was evicted")
	}
}

func TestReadDeadlineSkipsSubscribeEvents(t *testing.T) {
	t.Parallel()

	const d = 50 * time.Millisecond
	srv := httptest.NewServer(ReadDeadline(d)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			_, _ = io.WriteString(w, "timeout")
			return
		}
		_, _ = io.WriteString(w, "open")
	})))
	t.Cleanup(srv.Close)

	// post sends its body only after the deadline has passed.
	post := func(path string) string {
		pr, pw := io.Pipe()
		go func() {
			time.Sleep(4 * d) //nolint:forbidigo // real TCP socket read deadline test
			_, _ = pw.Write([]byte("{}"))
			_ = pw.Close()
		}()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+path, pr)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	if got := post(wicketv1connect.ClientServiceSubscribeEventsProcedure); got != "open" {
		t.Fatalf("SubscribeEvents = %q, want open past the read deadline", got)
	}
	if got := post(wicketv1connect.ClientServiceListMessagesProcedure); got == "open" {
		t.Fatal("ListMessages read its body past the read deadline")
	}
}
