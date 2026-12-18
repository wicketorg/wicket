package peercrypto

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

const invitePath = "/invite"

type InviteLink struct {
	BaseURL     string
	Token       string
	Fingerprint string
}

func FormatInviteURL(baseURL, token, fingerprint string) (string, error) {
	hostPort, err := normalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	if err := validateToken(token); err != nil {
		return "", err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return "", err
	}
	return "https://" + hostPort + invitePath + "#" + token + ":" + fingerprint, nil
}

func FormatInviteCode(baseURL, token, fingerprint string) (string, error) {
	hostPort, err := normalizeBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	if err := validateToken(token); err != nil {
		return "", err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return "", err
	}
	return hostPort + "#" + token + ":" + fingerprint, nil
}

func ParseInvite(raw string) (InviteLink, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return InviteLink{}, fmt.Errorf("%w: empty input", ErrInvalidInvite)
	}
	if strings.ContainsFunc(trimmed, unicode.IsSpace) {
		return InviteLink{}, fmt.Errorf("%w: contains whitespace", ErrInvalidInvite)
	}

	beforeFrag, frag, hasFrag := strings.Cut(trimmed, "#")
	if !hasFrag || frag == "" || strings.Contains(frag, "#") {
		return InviteLink{}, fmt.Errorf("%w: missing or malformed fragment", ErrInvalidInvite)
	}

	token, fingerprint, hasColon := strings.Cut(frag, ":")
	if !hasColon || strings.Contains(fingerprint, ":") {
		return InviteLink{}, fmt.Errorf("%w: fragment must be <token>:<fingerprint>", ErrInvalidInvite)
	}
	if err := validateToken(token); err != nil {
		return InviteLink{}, err
	}
	if err := validateFingerprint(fingerprint); err != nil {
		return InviteLink{}, err
	}

	var hostPort string
	var err error
	if strings.Contains(beforeFrag, "://") {
		hostPort, err = parseInviteURLPrefix(beforeFrag)
	} else {
		hostPort, err = parseInviteCodePrefix(beforeFrag)
	}
	if err != nil {
		return InviteLink{}, err
	}

	return InviteLink{
		BaseURL:     "https://" + hostPort,
		Token:       token,
		Fingerprint: fingerprint,
	}, nil
}

func normalizeBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsFunc(trimmed, unicode.IsSpace) || strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("%w: invalid base URL", ErrInvalidInvite)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: parse base URL: %w", ErrInvalidInvite, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%w: base URL must use https", ErrInvalidInvite)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: base URL must not contain userinfo, query, or fragment", ErrInvalidInvite)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("%w: base URL must not contain a path", ErrInvalidInvite)
	}
	return normalizeHostPort(u.Host)
}

func parseInviteURLPrefix(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: parse invite URL: %w", ErrInvalidInvite, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("%w: invite URL must use https", ErrInvalidInvite)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("%w: invite URL must not contain userinfo or query", ErrInvalidInvite)
	}
	if u.Path != invitePath {
		return "", fmt.Errorf("%w: invite URL path must be %s", ErrInvalidInvite, invitePath)
	}
	return normalizeHostPort(u.Host)
}

func parseInviteCodePrefix(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: missing host", ErrInvalidInvite)
	}
	u, err := url.Parse("https://" + raw)
	if err != nil {
		return "", fmt.Errorf("%w: parse invite host: %w", ErrInvalidInvite, err)
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery {
		return "", fmt.Errorf("%w: raw invite code must only contain <host[:port]>", ErrInvalidInvite)
	}
	return normalizeHostPort(u.Host)
}

func normalizeHostPort(hostPort string) (string, error) {
	if hostPort == "" {
		return "", fmt.Errorf("%w: empty host", ErrInvalidInvite)
	}

	var host, port string
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			host = hostPort[1 : len(hostPort)-1]
		} else {
			var err error
			host, port, err = net.SplitHostPort(hostPort)
			if err != nil {
				return "", fmt.Errorf("%w: invalid IPv6 host: %w", ErrInvalidInvite, err)
			}
			if port == "" {
				return "", fmt.Errorf("%w: empty port", ErrInvalidInvite)
			}
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", fmt.Errorf("%w: invalid IPv6 address %q", ErrInvalidInvite, host)
		}
		host = addr.String()
	} else {
		if strings.Contains(hostPort, ":") {
			var err error
			host, port, err = net.SplitHostPort(hostPort)
			if err != nil {
				return "", fmt.Errorf("%w: invalid host/port: %w", ErrInvalidInvite, err)
			}
			if port == "" {
				return "", fmt.Errorf("%w: empty port", ErrInvalidInvite)
			}
		} else {
			host = hostPort
		}
		host = strings.ToLower(host)
		if err := validateHostname(host); err != nil {
			return "", err
		}
	}

	if port != "" {
		if err := validatePort(port); err != nil {
			return "", err
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]", nil
	}
	return host, nil
}

func validateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%w: invalid hostname %q", ErrInvalidInvite, host)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("%w: invalid hostname %q", ErrInvalidInvite, host)
	}
	var lastLabel string
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("%w: invalid hostname label in %q", ErrInvalidInvite, host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: invalid hostname label in %q", ErrInvalidInvite, host)
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%w: invalid character in hostname %q", ErrInvalidInvite, host)
			}
		}
		lastLabel = label
	}
	if isAllASCIIDigits(lastLabel) {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("%w: invalid IPv4 address %q", ErrInvalidInvite, host)
		}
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

func validatePort(port string) error {
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return fmt.Errorf("%w: invalid port %q", ErrInvalidInvite, port)
	}
	return nil
}

func validateToken(token string) error {
	if token == "" {
		return fmt.Errorf("%w: empty token", ErrInvalidInvite)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) == 0 {
		return fmt.Errorf("%w: token must be unpadded base64url", ErrInvalidInvite)
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != token {
		return fmt.Errorf("%w: token is not canonical unpadded base64url", ErrInvalidInvite)
	}
	return nil
}

func validateFingerprint(fp string) error {
	if fp == "" {
		return fmt.Errorf("%w: empty fingerprint", ErrInvalidInvite)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(fp)
	if err != nil || len(decoded) != sha256.Size {
		return fmt.Errorf("%w: fingerprint must be unpadded base64url SHA-256", ErrInvalidInvite)
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != fp {
		return fmt.Errorf("%w: fingerprint is not canonical unpadded base64url", ErrInvalidInvite)
	}
	return nil
}
