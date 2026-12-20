package nameutil_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wicketchat/wicket/internal/nameutil"
)

func TestSanitizeNormalizesAndStripsControls(t *testing.T) {
	t.Parallel()

	// NFD "e" + combining acute accent -> NFC "é", with Cc (\x00, \n) and Cf (ZWSP, RLO, BOM).
	raw := " \u202e\ufeffCafe\u0301\x00\u200b\n  Team\u200d "
	got := nameutil.Sanitize(raw)
	want := "Caf\u00e9  Team"
	if got != want {
		t.Fatalf("Sanitize = %q (%x), want %q (%x)", got, got, want, want)
	}
}

func TestValidateEnforcesRuneCapAndRequired(t *testing.T) {
	t.Parallel()

	// Exactly 120 multibyte runes (each 2 bytes -> 240 bytes) must pass.
	exact120 := strings.Repeat("\u00e9", nameutil.MaxLen)
	got, err := nameutil.ValidateRequired(exact120, "display name")
	if err != nil {
		t.Fatalf("ValidateRequired(120 runes): %v", err)
	}
	if utf8.RuneCountInString(got) != nameutil.MaxLen {
		t.Fatalf("rune count = %d, want %d", utf8.RuneCountInString(got), nameutil.MaxLen)
	}

	// 121 runes must fail.
	over := exact120 + "a"
	if _, err := nameutil.Validate(over, "display name"); err == nil {
		t.Fatal("expected error for 121 runes")
	}

	// String of only Cc/Cf/whitespace must fail ValidateRequired.
	if _, err := nameutil.ValidateRequired(" \u202e\u200b\x00\t ", "group name"); err == nil {
		t.Fatal("expected error for empty-after-sanitize name")
	}

	// SanitizeTruncate caps cleanly at 120 runes without splitting UTF-8.
	truncated := nameutil.SanitizeTruncate(exact120 + "\u00e9\u00e9")
	if !utf8.ValidString(truncated) || utf8.RuneCountInString(truncated) != nameutil.MaxLen {
		t.Fatalf("SanitizeTruncate invalid result: valid=%v runes=%d", utf8.ValidString(truncated), utf8.RuneCountInString(truncated))
	}
}
