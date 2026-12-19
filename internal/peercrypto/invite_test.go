package peercrypto_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/wicketchat/wicket/internal/peercrypto"
)

func TestInviteFormatAndParse(t *testing.T) {
	t.Parallel()

	sum := sha256.Sum256([]byte("alice-canonical-pubkey"))
	validFP := base64.RawURLEncoding.EncodeToString(sum[:])
	validToken := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	t.Run("format and parse canonical URL", func(t *testing.T) {
		t.Parallel()

		gotURL, err := peercrypto.FormatInviteURL("https://Alice.Example.COM:8443/", validToken, validFP)
		if err != nil {
			t.Fatalf("FormatInviteURL() error: %v", err)
		}
		wantURL := "https://alice.example.com:8443/invite#" + validToken + ":" + validFP
		if gotURL != wantURL {
			t.Fatalf("FormatInviteURL() = %q, want %q", gotURL, wantURL)
		}

		parsed, err := peercrypto.ParseInvite("  \t" + gotURL + "\n ")
		if err != nil {
			t.Fatalf("ParseInvite(URL) error: %v", err)
		}
		if parsed.BaseURL != "https://alice.example.com:8443" {
			t.Errorf("BaseURL = %q, want %q", parsed.BaseURL, "https://alice.example.com:8443")
		}
		if parsed.Token != validToken {
			t.Errorf("Token = %q, want %q", parsed.Token, validToken)
		}
		if parsed.Fingerprint != validFP {
			t.Errorf("Fingerprint = %q, want %q", parsed.Fingerprint, validFP)
		}
	})

	t.Run("format and parse raw code", func(t *testing.T) {
		t.Parallel()

		gotCode, err := peercrypto.FormatInviteCode("https://alice.example.com", validToken, validFP)
		if err != nil {
			t.Fatalf("FormatInviteCode() error: %v", err)
		}
		wantCode := "alice.example.com#" + validToken + ":" + validFP
		if gotCode != wantCode {
			t.Fatalf("FormatInviteCode() = %q, want %q", gotCode, wantCode)
		}

		parsed, err := peercrypto.ParseInvite("  " + gotCode + "  ")
		if err != nil {
			t.Fatalf("ParseInvite(code) error: %v", err)
		}
		if parsed.BaseURL != "https://alice.example.com" {
			t.Errorf("BaseURL = %q, want %q", parsed.BaseURL, "https://alice.example.com")
		}
		if parsed.Token != validToken || parsed.Fingerprint != validFP {
			t.Errorf("parsed token/fp mismatch: got (%q, %q)", parsed.Token, parsed.Fingerprint)
		}
	})

	t.Run("IPv6 host with port", func(t *testing.T) {
		t.Parallel()

		gotURL, err := peercrypto.FormatInviteURL("https://[2001:db8::1]:8443", validToken, validFP)
		if err != nil {
			t.Fatalf("FormatInviteURL(IPv6) error: %v", err)
		}
		parsed, err := peercrypto.ParseInvite(gotURL)
		if err != nil {
			t.Fatalf("ParseInvite(IPv6 URL) error: %v", err)
		}
		if parsed.BaseURL != "https://[2001:db8::1]:8443" {
			t.Fatalf("BaseURL = %q, want %q", parsed.BaseURL, "https://[2001:db8::1]:8443")
		}

		parsedCode, err := peercrypto.ParseInvite("[2001:db8::1]:8443#" + validToken + ":" + validFP)
		if err != nil {
			t.Fatalf("ParseInvite(IPv6 code) error: %v", err)
		}
		if parsedCode.BaseURL != "https://[2001:db8::1]:8443" {
			t.Fatalf("BaseURL = %q, want %q", parsedCode.BaseURL, "https://[2001:db8::1]:8443")
		}
	})

	t.Run("IPv6 host without port and IPv4 with port and uppercase HTTPS", func(t *testing.T) {
		t.Parallel()

		parsedV6, err := peercrypto.ParseInvite("HTTPS://[2001:db8::1]/invite#" + validToken + ":" + validFP)
		if err != nil {
			t.Fatalf("ParseInvite(IPv6 no port) error: %v", err)
		}
		if parsedV6.BaseURL != "https://[2001:db8::1]" {
			t.Fatalf("BaseURL = %q, want %q", parsedV6.BaseURL, "https://[2001:db8::1]")
		}

		parsedV4, err := peercrypto.ParseInvite("192.0.2.10:8443#" + validToken + ":" + validFP)
		if err != nil {
			t.Fatalf("ParseInvite(IPv4 code) error: %v", err)
		}
		if parsedV4.BaseURL != "https://192.0.2.10:8443" {
			t.Fatalf("BaseURL = %q, want %q", parsedV4.BaseURL, "https://192.0.2.10:8443")
		}
	})

	t.Run("invalid invites rejected", func(t *testing.T) {
		t.Parallel()

		shortFP := base64.RawURLEncoding.EncodeToString([]byte("too-short"))
		paddedToken := base64.URLEncoding.EncodeToString([]byte("abc1"))
		stdB64Token := "abcd+efg/hij"

		invalidCases := []struct {
			name  string
			input string
		}{
			{"empty", ""},
			{"whitespace only", "   \n\t  "},
			{"http scheme", "http://alice.example.com/invite#" + validToken + ":" + validFP},
			{"ftp scheme", "ftp://alice.example.com/invite#" + validToken + ":" + validFP},
			{"wrong path root", "https://alice.example.com/#" + validToken + ":" + validFP},
			{"wrong path other", "https://alice.example.com/join#" + validToken + ":" + validFP},
			{"extra path segment", "https://alice.example.com/invite/extra#" + validToken + ":" + validFP},
			{"query string", "https://alice.example.com/invite?foo=bar#" + validToken + ":" + validFP},
			{"userinfo in URL", "https://user:pass@alice.example.com/invite#" + validToken + ":" + validFP},
			{"userinfo in raw code", "user@alice.example.com#" + validToken + ":" + validFP},
			{"path in raw code", "alice.example.com/invite#" + validToken + ":" + validFP},
			{"missing fragment", "https://alice.example.com/invite"},
			{"missing colon in fragment", "https://alice.example.com/invite#" + validToken},
			{"extra colon in fragment", "https://alice.example.com/invite#" + validToken + ":" + validFP + ":extra"},
			{"empty token", "https://alice.example.com/invite#:" + validFP},
			{"empty fingerprint", "https://alice.example.com/invite#" + validToken + ":"},
			{"padded token", "https://alice.example.com/invite#" + paddedToken + ":" + validFP},
			{"non-base64url token", "https://alice.example.com/invite#" + stdB64Token + ":" + validFP},
			{"wrong-length fingerprint", "https://alice.example.com/invite#" + validToken + ":" + shortFP},
			{"non-base64url fingerprint", "https://alice.example.com/invite#" + validToken + ":not!valid!base64!fingerprint!123456789012345"},
			{"invalid port zero", "https://alice.example.com:0/invite#" + validToken + ":" + validFP},
			{"invalid port overflow", "https://alice.example.com:70000/invite#" + validToken + ":" + validFP},
			{"invalid port non-numeric", "https://alice.example.com:abc/invite#" + validToken + ":" + validFP},
			{"invalid port leading zero", "https://alice.example.com:08443/invite#" + validToken + ":" + validFP},
			{"empty port", "https://alice.example.com:/invite#" + validToken + ":" + validFP},
			{"zoned IPv6 URL", "https://[fe80::1%25eth0]/invite#" + validToken + ":" + validFP},
			{"zoned IPv6 raw code", "[fe80::1%eth0]#" + validToken + ":" + validFP},
			{"zoned IPv6 raw code with port", "[fe80::1%25eth0]:8443#" + validToken + ":" + validFP},
			{"invalid all-numeric TLD", "https://example.123/invite#" + validToken + ":" + validFP},
			{"invalid IPv4 octets", "https://999.999.999.999/invite#" + validToken + ":" + validFP},
			{"missing host", "https:///invite#" + validToken + ":" + validFP},
			{"raw code missing host", "#" + validToken + ":" + validFP},
			{"internal whitespace", "https://alice.example.com/invite#" + validToken + " :" + validFP},
			{"percent encoded colon", "https://alice.example.com/invite#" + validToken + "%3A" + validFP},
		}

		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if _, err := peercrypto.ParseInvite(tc.input); !errors.Is(err, peercrypto.ErrInvalidInvite) {
					t.Errorf("ParseInvite(%q) error = %v, want ErrInvalidInvite", tc.input, err)
				}
			})
		}
	})

	t.Run("FormatInviteURL rejects invalid inputs", func(t *testing.T) {
		t.Parallel()

		if _, err := peercrypto.FormatInviteURL("http://alice.example.com", validToken, validFP); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("http baseURL error = %v, want ErrInvalidInvite", err)
		}
		if _, err := peercrypto.FormatInviteURL("https://alice.example.com/path", validToken, validFP); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("baseURL with path error = %v, want ErrInvalidInvite", err)
		}
		if _, err := peercrypto.FormatInviteURL("https://alice.example.com", "", validFP); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("empty token error = %v, want ErrInvalidInvite", err)
		}
		if _, err := peercrypto.FormatInviteURL("https://alice.example.com", validToken, "short"); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("short fingerprint error = %v, want ErrInvalidInvite", err)
		}
		if _, err := peercrypto.FormatInviteURL("https://alice.example.com#", validToken, validFP); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("bare trailing # error = %v, want ErrInvalidInvite", err)
		}
		if _, err := peercrypto.FormatInviteURL("https://[fe80::1%25eth0]", validToken, validFP); !errors.Is(err, peercrypto.ErrInvalidInvite) {
			t.Errorf("zoned IPv6 baseURL error = %v, want ErrInvalidInvite", err)
		}
	})
}
