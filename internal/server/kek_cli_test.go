package server_test

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/server"
	"github.com/wicketorg/wicket/internal/store"
)

func TestCLIKeygenAndRotateKEK(t *testing.T) {
	t.Parallel()

	genKEK := func() string {
		t.Helper()
		var out bytes.Buffer
		if err := server.RunCLI(t.Context(), []string{"keygen"}, server.CLIOptions{Stdout: &out}); err != nil {
			t.Fatalf("wicket keygen: %v", err)
		}
		hexKey := strings.TrimSpace(out.String())
		if _, err := atrest.ParseKEKHex(hexKey); err != nil {
			t.Fatalf("keygen output %q invalid: %v", hexKey, err)
		}
		return hexKey
	}

	oldHex := genKEK()
	newHex := genKEK()
	if oldHex == newHex {
		t.Fatal("expected two distinct KEKs from keygen")
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wicket.db")
	oldFile := filepath.Join(dir, "old.kek")
	newFile := filepath.Join(dir, "new.kek")
	if err := os.WriteFile(oldFile, []byte(oldHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte(newHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	oldKEK, err := atrest.ParseKEKHex(oldHex)
	if err != nil {
		t.Fatal(err)
	}
	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dir,
		KEK:       oldKEK,
		PublicURL: "https://rotate-cli.example.com",
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	keyBefore, err := app.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatalf("GetActiveServerKey: %v", err)
	}
	decBefore, err := app.Store.DecryptServerKey(keyBefore)
	if err != nil {
		t.Fatalf("DecryptServerKey before: %v", err)
	}
	if err = app.Close(); err != nil {
		t.Fatal(err)
	}

	var rotOut bytes.Buffer
	if err = server.RunCLI(t.Context(), []string{
		"rotate-kek",
		"--db", dbPath,
		"--old-key-file", oldFile,
		"--new-key-file", newFile,
	}, server.CLIOptions{Stdout: &rotOut}); err != nil {
		t.Fatalf("wicket rotate-kek: %v", err)
	}
	if !strings.Contains(rotOut.String(), "KEK rotated successfully.") {
		t.Fatalf("unexpected rotate-kek output: %q", rotOut.String())
	}

	// Old KEK must now fail startup and log kek_startup_error.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	if _, err = server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dir,
		KEK:       oldKEK,
		PublicURL: "https://rotate-cli.example.com",
		Logger:    logger,
	}); !errors.Is(err, atrest.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with old KEK, got %v", err)
	}
	if !strings.Contains(logBuf.String(), "kek_startup_error") {
		t.Fatalf("expected kek_startup_error in logs, got %q", logBuf.String())
	}

	// New KEK must open DB and decrypt the original server key intact.
	newKEK, err := atrest.ParseKEKHex(newHex)
	if err != nil {
		t.Fatal(err)
	}
	app2, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dir,
		KEK:       newKEK,
		PublicURL: "https://rotate-cli.example.com",
	})
	if err != nil {
		t.Fatalf("NewApp with new KEK: %v", err)
	}
	t.Cleanup(func() { _ = app2.Close() })

	keyAfter, err := app2.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	decAfter, err := app2.Store.DecryptServerKey(keyAfter)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decAfter.PrivateKey, decBefore.PrivateKey) {
		t.Fatal("server private key changed across rotate-kek")
	}
}

func TestCLIServeFailsFastWithoutOrWrongKEK(t *testing.T) {
	t.Parallel()

	t.Run("missing KEK logs kek_startup_error", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		err := server.RunCLI(t.Context(), []string{
			"--data-dir", t.TempDir(),
			"--public-url", "https://nokek.example.com",
		}, server.CLIOptions{
			Getenv: func(string) string { return "" },
			Logger: logger,
		})
		if !errors.Is(err, atrest.ErrMissingKEK) {
			t.Fatalf("expected ErrMissingKEK, got %v", err)
		}
		if !strings.Contains(logs.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", logs.String())
		}
	})

	t.Run("both env vars set fails", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		err := server.RunCLI(t.Context(), []string{
			"--data-dir", t.TempDir(),
			"--public-url", "https://bothkek.example.com",
		}, server.CLIOptions{
			Getenv: func(k string) string {
				if k == atrest.EnvKEK {
					return strings.Repeat("aa", 32)
				}
				if k == atrest.EnvKEKFile {
					return "/tmp/does-not-matter"
				}
				return ""
			},
			Logger: logger,
		})
		if !errors.Is(err, atrest.ErrConflictingKEK) {
			t.Fatalf("expected ErrConflictingKEK, got %v", err)
		}
		if !strings.Contains(logs.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", logs.String())
		}
	})

	t.Run("malformed KEK logs kek_startup_error", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		err := server.RunCLI(t.Context(), []string{
			"--data-dir", t.TempDir(),
			"--public-url", "https://badkek.example.com",
		}, server.CLIOptions{
			Getenv: func(k string) string {
				if k == atrest.EnvKEK {
					return "not-hex"
				}
				return ""
			},
			Logger: logger,
		})
		if !errors.Is(err, atrest.ErrInvalidKEK) {
			t.Fatalf("expected ErrInvalidKEK, got %v", err)
		}
		if !strings.Contains(logs.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", logs.String())
		}
	})

	t.Run("wrong KEK on existing DB logs kek_startup_error", func(t *testing.T) {
		dir := t.TempDir()
		kek1 := bytes.Repeat([]byte{0x11}, atrest.KEKSize)
		st, err := store.Open(t.Context(), filepath.Join(dir, "wicket.db"), store.WithKEK(kek1))
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		err = server.RunCLI(t.Context(), []string{
			"--data-dir", dir,
			"--public-url", "https://wrongkek.example.com",
		}, server.CLIOptions{
			Getenv: func(k string) string {
				if k == atrest.EnvKEK {
					return strings.Repeat("22", 32)
				}
				return ""
			},
			Logger: logger,
		})
		if !errors.Is(err, atrest.ErrDecryptFailed) {
			t.Fatalf("expected ErrDecryptFailed, got %v", err)
		}
		if !strings.Contains(logs.String(), "kek_startup_error") {
			t.Fatalf("expected kek_startup_error log, got %q", logs.String())
		}
	})
}
