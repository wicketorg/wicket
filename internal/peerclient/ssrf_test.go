package peerclient

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
)

func TestIsLocalhostName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		host string
		want bool
	}{
		// Matches
		{"localhost", true},
		{"LOCALHOST", true},
		{"LocalHost", true},
		{"localhost.", true},
		{"alice.localhost", true},
		{"a.b.localhost", true},
		{"ALICE.LOCALHOST", true},
		{"alice.localhost.", true},

		// Non-matches
		{"", false},
		{".", false},
		{".localhost", false},
		{".localhost.", false},
		{"..localhost", false},
		{".alice.localhost", false},
		{"alice..localhost", false},
		{"a..b.localhost", false},
		{"localhost..", false},
		{"notlocalhost", false},
		{"evil-localhost", false},
		{"localhost.example.com", false},
		{"127.0.0.1", false},
		{"::1", false},
	}

	for _, tc := range cases {
		if got := isLocalhostName(tc.host); got != tc.want {
			t.Errorf("isLocalhostName(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestSSRFDialContextLocalhostAllowed(t *testing.T) {
	t.Parallel()

	hosts := []string{
		"localhost",
		"alice.localhost",
		"a.b.localhost",
		"ALICE.LOCALHOST",
		"alice.localhost.",
	}

	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			t.Parallel()

			var lookupCalled atomic.Bool
			var dialed []string
			dial := newSSRFDialContext(
				func(_ context.Context, _, addr string) (net.Conn, error) {
					dialed = append(dialed, addr)
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				},
				func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					lookupCalled.Store(true)
					return nil, errors.New("lookupIP should not be called")
				},
				true,
			)

			conn, err := dial(t.Context(), "tcp", net.JoinHostPort(host, "8441"))
			if err != nil {
				t.Fatalf("dial(%q) unexpected error: %v", host, err)
			}
			_ = conn.Close()

			if lookupCalled.Load() {
				t.Fatalf("dial(%q) called lookupIP; want direct loopback resolution", host)
			}
			wantDialed := []string{"127.0.0.1:8441"}
			if !slices.Equal(dialed, wantDialed) {
				t.Fatalf("dial(%q) dialed %v, want %v", host, dialed, wantDialed)
			}
		})
	}
}

func TestSSRFDialContextLocalhostIPv6Fallback(t *testing.T) {
	t.Parallel()

	var lookupCalled atomic.Bool
	var dialed []string
	dial := newSSRFDialContext(
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == "127.0.0.1:8441" {
				return nil, errors.New("ipv4 refused")
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			lookupCalled.Store(true)
			return nil, errors.New("lookupIP should not be called")
		},
		true,
	)

	conn, err := dial(t.Context(), "tcp", "alice.localhost:8441")
	if err != nil {
		t.Fatalf("dial with IPv6 fallback failed: %v", err)
	}
	_ = conn.Close()

	if lookupCalled.Load() {
		t.Fatal("lookupIP was called; want direct loopback resolution")
	}
	wantDialed := []string{"127.0.0.1:8441", "[::1]:8441"}
	if !slices.Equal(dialed, wantDialed) {
		t.Fatalf("dialed %v, want %v", dialed, wantDialed)
	}
}

func TestSSRFDialContextLocalhostBlocked(t *testing.T) {
	t.Parallel()

	hosts := []string{
		"localhost",
		"alice.localhost",
		"a.b.localhost",
		"ALICE.LOCALHOST",
		"alice.localhost.",
	}

	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			t.Parallel()

			var lookupCalled atomic.Bool
			var dialCalled atomic.Bool
			dial := newSSRFDialContext(
				func(_ context.Context, _, _ string) (net.Conn, error) {
					dialCalled.Store(true)
					return nil, errors.New("should not dial")
				},
				func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					lookupCalled.Store(true)
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				},
				false,
			)

			conn, err := dial(t.Context(), "tcp", net.JoinHostPort(host, "8441"))
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, ErrBlockedAddress) {
				t.Fatalf("dial(%q) err = %v, want ErrBlockedAddress", host, err)
			}
			if lookupCalled.Load() {
				t.Fatalf("dial(%q) called lookupIP despite localhost block", host)
			}
			if dialCalled.Load() {
				t.Fatalf("dial(%q) called baseDial despite localhost block", host)
			}
		})
	}
}

func TestSSRFDialContextNonLocalhostUsesLookup(t *testing.T) {
	t.Parallel()

	hosts := []string{
		"notlocalhost",
		"evil-localhost",
		"localhost.example.com",
		".localhost",
	}

	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			t.Parallel()

			var lookedUpHost string
			var dialed []string
			dial := newSSRFDialContext(
				func(_ context.Context, _, addr string) (net.Conn, error) {
					dialed = append(dialed, addr)
					c1, c2 := net.Pipe()
					_ = c2.Close()
					return c1, nil
				},
				func(_ context.Context, _, h string) ([]netip.Addr, error) {
					lookedUpHost = h
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				},
				false,
			)

			conn, err := dial(t.Context(), "tcp", net.JoinHostPort(host, "8441"))
			if err != nil {
				t.Fatalf("dial(%q) unexpected error: %v", host, err)
			}
			_ = conn.Close()

			if lookedUpHost != host {
				t.Fatalf("lookupIP host = %q, want %q", lookedUpHost, host)
			}
			wantDialed := []string{"93.184.216.34:8441"}
			if !slices.Equal(dialed, wantDialed) {
				t.Fatalf("dialed %v, want %v", dialed, wantDialed)
			}
		})
	}
}
