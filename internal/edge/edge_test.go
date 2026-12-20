package edge

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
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
			if got := clientKey(r, tc.header); got != tc.want {
				t.Fatalf("clientKey = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLimiterPrunesIdleClients(t *testing.T) {
	t.Parallel()

	l := NewLimiter(20, 10)
	start := time.Now()
	l.allow("a", start)
	l.allow("b", start.Add(limiterIdle/2))
	l.allow("b", start.Add(limiterIdle))

	if _, ok := l.clients["a"]; ok {
		t.Fatal("idle client a was not pruned")
	}
	if _, ok := l.clients["b"]; !ok {
		t.Fatal("active client b was pruned")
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
			time.Sleep(4 * d)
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
