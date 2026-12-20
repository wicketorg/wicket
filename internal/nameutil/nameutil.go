// Package nameutil normalizes, sanitizes, and validates display and group names.
package nameutil

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxLen is the maximum allowed length of a display or group name in runes.
const MaxLen = 120

// Sanitize strips Unicode control (Cc) and format (Cf) characters, normalizes
// the string to Unicode NFC, and trims surrounding whitespace.
func Sanitize(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(norm.NFC.String(b.String()))
}

// Validate sanitizes raw and rejects values longer than MaxLen runes.
func Validate(raw, field string) (string, error) {
	clean := Sanitize(raw)
	if utf8.RuneCountInString(clean) > MaxLen {
		return "", fmt.Errorf("%s must be at most %d characters", field, MaxLen)
	}
	return clean, nil
}

// ValidateRequired sanitizes raw and rejects empty values or values longer than
// MaxLen runes.
func ValidateRequired(raw, field string) (string, error) {
	clean, err := Validate(raw, field)
	if err != nil {
		return "", err
	}
	if clean == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	return clean, nil
}

// SanitizeTruncate sanitizes raw and truncates it to at most MaxLen runes.
func SanitizeTruncate(raw string) string {
	clean := Sanitize(raw)
	if utf8.RuneCountInString(clean) <= MaxLen {
		return clean
	}
	count := 0
	for i := range clean {
		if count == MaxLen {
			return strings.TrimSpace(clean[:i])
		}
		count++
	}
	return clean
}
