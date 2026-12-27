package server_test

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/server"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

func TestCLIRotateKey(t *testing.T) {
	t.Parallel()

	kekHex, err := atrest.GenerateKEKHex()
	if err != nil {
		t.Fatal(err)
	}
	kek, err := atrest.ParseKEKHex(kekHex)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wicket.db")

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dir,
		KEK:       kek,
		PublicURL: "https://rotate-key-cli.example.com",
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	oldKey, err := app.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// Seed one contact and one group-only peer.
	seedPeer := func(url string, isContact bool) int64 {
		urlCT, urlNonce, urlIdx, encErr := app.Store.EncryptPeerBaseURL(url)
		if encErr != nil {
			t.Fatal(encErr)
		}
		nameCT, nameNonce, encErr := app.Store.EncryptPeerDisplayName(urlIdx, "Peer")
		if encErr != nil {
			t.Fatal(encErr)
		}
		var id int64
		txErr := app.Store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
			if isContact {
				p, pErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
					PublicID:              uuid.NewV7().String(),
					BaseUrlCiphertext:     urlCT,
					BaseUrlNonce:          urlNonce,
					BaseUrlBlindIndex:     urlIdx,
					DisplayNameCiphertext: nameCT,
					DisplayNameNonce:      nameNonce,
					SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
					CreatedAt:             1000,
					UpdatedAt:             1000,
				})
				id = p.ID
				return pErr
			}
			p, pErr := q.InsertVerifiedGroupPeer(t.Context(), sqlcgen.InsertVerifiedGroupPeerParams{
				PublicID:              uuid.NewV7().String(),
				BaseUrlCiphertext:     urlCT,
				BaseUrlNonce:          urlNonce,
				BaseUrlBlindIndex:     urlIdx,
				DisplayNameCiphertext: nameCT,
				DisplayNameNonce:      nameNonce,
				SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
				CreatedAt:             1000,
				UpdatedAt:             1000,
			})
			id = p.ID
			return pErr
		})
		if txErr != nil {
			t.Fatal(txErr)
		}
		return id
	}
	contactID := seedPeer("https://contact.example.com", true)
	groupOnlyID := seedPeer("https://grouponly.example.com", false)

	if err = app.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	if err = server.RunCLI(t.Context(), []string{"rotate-key", "--db", dbPath}, server.CLIOptions{
		Getenv: func(k string) string {
			if k == atrest.EnvKEK {
				return kekHex
			}
			return ""
		},
		Stdout: &out,
		Logger: logger,
	}); err != nil {
		t.Fatalf("wicket rotate-key: %v", err)
	}
	if !strings.Contains(out.String(), "queued 2 peer notification(s)") {
		t.Fatalf("unexpected CLI output: %q", out.String())
	}
	if !strings.Contains(logs.String(), "rotate_key_triggered") {
		t.Fatalf("expected rotate_key_triggered log, got %q", logs.String())
	}

	app2, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:   dir,
		KEK:       kek,
		PublicURL: "https://rotate-key-cli.example.com",
	})
	if err != nil {
		t.Fatalf("reopen NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app2.Close() })

	newKey, err := app2.Store.Reader().GetActiveServerKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if newKey.KeyID == oldKey.KeyID {
		t.Fatal("active server key did not change")
	}
	rots, err := app2.Store.Reader().ListServerKeyRotations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(rots) != 1 || rots[0].OldKeyID != oldKey.KeyID || rots[0].NewKeyID != newKey.KeyID {
		t.Fatalf("unexpected server_key_rotations rows: %+v", rots)
	}
	for _, pid := range []int64{contactID, groupOnlyID} {
		tasks, listErr := app2.Store.Reader().ListControlOutboxByPeerID(t.Context(), pid)
		if listErr != nil {
			t.Fatal(listErr)
		}
		if len(tasks) != 1 || tasks[0].RpcType != controloutbox.RPCTypeRotateKey {
			t.Fatalf("peer %d tasks = %+v, want 1 rotate_key task", pid, tasks)
		}
	}
}
