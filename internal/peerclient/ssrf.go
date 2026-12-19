package peerclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	// ErrBlockedAddress is returned when a peer host resolves to an IP address
	// disallowed by the SSRF policy.
	ErrBlockedAddress = errors.New("peer address is blocked by SSRF policy")

	cgnatPrefix          = netip.MustParsePrefix("100.64.0.0/10")
	thisNetworkPrefix    = netip.MustParsePrefix("0.0.0.0/8")
	benchmarkPrefix      = netip.MustParsePrefix("198.18.0.0/15")
	reservedIPv4Prefix   = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix     = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv4Broadcast        = netip.MustParseAddr("255.255.255.255")
	ipv4Loopback         = netip.MustParseAddr("127.0.0.1")
	ipv6Loopback         = netip.MustParseAddr("::1")
)

// isLocalhostName reports whether host is "localhost" or a subdomain of
// ".localhost" (case-insensitive, ignoring a single trailing dot), per RFC 6761.
func isLocalhostName(host string) bool {
	trimmed := strings.TrimSuffix(strings.ToLower(host), ".")
	if trimmed == "localhost" {
		return true
	}
	prefix, ok := strings.CutSuffix(trimmed, ".localhost")
	if !ok || prefix == "" {
		return false
	}
	return prefix[0] != '.' && prefix[len(prefix)-1] != '.' && !strings.Contains(prefix, "..")
}

// ValidateAddr checks whether addr is permitted for outbound peer dialing.
// IPv4-mapped IPv6 addresses are unmapped before evaluation.
func ValidateAddr(addr netip.Addr, allowPrivatePeers bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrBlockedAddress)
	}

	unmapped := addr.Unmap()

	// Always block non-unicast, unspecified, and link-local/metadata addresses.
	if unmapped.IsUnspecified() ||
		unmapped.IsMulticast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsInterfaceLocalMulticast() ||
		unmapped.IsLinkLocalUnicast() ||
		thisNetworkPrefix.Contains(unmapped) ||
		unmapped == ipv4Broadcast {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, unmapped)
	}

	if nat64WellKnownPrefix.Contains(unmapped) {
		if !allowPrivatePeers {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, unmapped)
		}
		a16 := unmapped.As16()
		embedded := netip.AddrFrom4([4]byte(a16[12:16]))
		if err := ValidateAddr(embedded, true); err != nil {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, unmapped)
		}
		return nil
	}

	if allowPrivatePeers {
		return nil
	}

	if unmapped.IsLoopback() ||
		unmapped.IsPrivate() ||
		cgnatPrefix.Contains(unmapped) ||
		benchmarkPrefix.Contains(unmapped) ||
		reservedIPv4Prefix.Contains(unmapped) ||
		nat64LocalPrefix.Contains(unmapped) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, unmapped)
	}

	return nil
}

type lookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)
type dialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func newSSRFDialContext(
	baseDial dialContextFunc,
	lookupIP lookupNetIPFunc,
	allowPrivatePeers bool,
) dialContextFunc {
	if baseDial == nil {
		d := &net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		baseDial = d.DialContext
	}
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupNetIP
	}

	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("split peer address %q: %w", address, err)
		}

		var addrs []netip.Addr
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			addrs = []netip.Addr{parsed}
		} else if isLocalhostName(host) {
			if !allowPrivatePeers {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, host)
			}
			addrs = []netip.Addr{ipv4Loopback, ipv6Loopback}
		} else {
			addrs, err = lookupIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve peer host %q: %w", host, err)
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("resolve peer host %q: no IP addresses returned", host)
			}
		}

		// Validate every resolved address before dialing any of them so a
		// multi-record response cannot sneak a blocked address past the check.
		validated := make([]netip.Addr, 0, len(addrs))
		for _, addr := range addrs {
			if err := ValidateAddr(addr, allowPrivatePeers); err != nil {
				return nil, err
			}
			validated = append(validated, addr.Unmap())
		}

		var lastErr error
		for _, ip := range validated {
			conn, dialErr := baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}
