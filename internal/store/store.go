package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"uuid"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO).

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Option configures Store creation in Open.
type Option func(*openConfig)

type openConfig struct {
	broker          EventBroker
	kek             []byte
	kekSet          bool
	prevKEK         []byte
	logger          *slog.Logger
	afterCommitHook func()
}

func withAfterCommitHook(fn func()) Option {
	return func(cfg *openConfig) {
		cfg.afterCommitHook = fn
	}
}

// WithEventBroker sets the EventBroker used by the Store.
func WithEventBroker(broker EventBroker) Option {
	return func(cfg *openConfig) {
		if broker != nil {
			cfg.broker = broker
		}
	}
}

// WithKEK sets the 32-byte key encryption key used to unwrap or initialize server_dek.
func WithKEK(kek []byte) Option {
	return func(cfg *openConfig) {
		cfg.kekSet = true
		cfg.kek = kek
	}
}

// WithPreviousKEK sets an optional previous 32-byte KEK used on startup to
// unwrap server_dek and automatically re-wrap it under the current KEK.
func WithPreviousKEK(prevKEK []byte) Option {
	return func(cfg *openConfig) {
		cfg.prevKEK = prevKEK
	}
}

// WithLogger sets the structured logger used by Open for startup events.
func WithLogger(logger *slog.Logger) Option {
	return func(cfg *openConfig) {
		if logger != nil {
			cfg.logger = logger
		}
	}
}

// Store manages separate SQLite writer and reader connection pools and binds
// type-safe sqlc queries to each pool.
type Store struct {
	writer *sql.DB
	reader *sql.DB
	readQ  *sqlcgen.Queries
	writeQ *sqlcgen.Queries
	broker EventBroker
	cipher *atrest.Cipher
}

// Open initializes the SQLite database at dbPath in WAL mode, applies embedded
// Goose migrations, loads or initializes server_dek using the configured KEK,
// and configures separate single-writer and multi-reader connection pools.
func Open(ctx context.Context, dbPath string, opts ...Option) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("database path is required")
	}

	cfg := openConfig{
		broker: NoopEventBroker{},
		logger: slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if !cfg.kekSet || len(cfg.kek) == 0 {
		cfg.logger.Error("kek_startup_error", "reason", "missing")
		return nil, atrest.ErrMissingKEK
	}
	if len(cfg.kek) != atrest.KEKSize {
		cfg.logger.Error("kek_startup_error", "reason", "invalid_length")
		return nil, atrest.ErrInvalidKEK
	}
	if len(cfg.prevKEK) > 0 && len(cfg.prevKEK) != atrest.KEKSize {
		cfg.logger.Error("kek_startup_error", "reason", "invalid_previous_length")
		return nil, fmt.Errorf("previous KEK: %w", atrest.ErrInvalidKEK)
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	dir := filepath.Dir(absPath)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	if err = os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory needs the execute bit
		return nil, fmt.Errorf("make database directory %s private (use a dedicated directory owned by the server user): %w", dir, err)
	}
	f, err := os.OpenFile(absPath, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // operator-configured database path
	if err != nil {
		return nil, fmt.Errorf("create database file: %w", err)
	}
	if err = errors.Join(f.Chmod(0o600), f.Close()); err != nil {
		return nil, fmt.Errorf("chmod database file: %w", err)
	}
	if err = chmodSidecars(absPath); err != nil {
		return nil, err
	}

	writer, err := sql.Open("sqlite", buildDSN(absPath, true))
	if err != nil {
		return nil, fmt.Errorf("open writer pool: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	if err = writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("ping writer pool: %w", err)
	}

	if err = runMigrations(ctx, writer); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("apply migrations: %w", err)
	}

	cipher, err := loadOrInitDEKCipher(ctx, writer, cfg.kek, cfg.prevKEK, cfg.logger)
	if err != nil {
		_ = writer.Close()
		return nil, err
	}

	reader, err := sql.Open("sqlite", buildDSN(absPath, false))
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open reader pool: %w", err)
	}
	maxReaders := max(4, runtime.GOMAXPROCS(0))
	reader.SetMaxOpenConns(maxReaders)
	reader.SetMaxIdleConns(maxReaders)

	if err = reader.PingContext(ctx); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("ping reader pool: %w", err)
	}

	return &Store{
		writer: writer,
		reader: reader,
		readQ:  sqlcgen.New(reader),
		writeQ: sqlcgen.New(writer),
		broker: cfg.broker,
		cipher: cipher,
	}, nil
}

// DEKState represents the state of server_dek relative to a target KEK and an
// optional source KEK.
type DEKState uint8

const (
	DEKStateUnknown DEKState = iota
	DEKStateUninitialized
	DEKStateActive
	DEKStateNeedsRotation
	DEKStateMismatch
)

// String returns a human-readable representation of DEKState.
func (s DEKState) String() string {
	switch s {
	case DEKStateUnknown:
		return "unknown"
	case DEKStateUninitialized:
		return "uninitialized"
	case DEKStateActive:
		return "active"
	case DEKStateNeedsRotation:
		return "needs_rotation"
	case DEKStateMismatch:
		return "mismatch"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

type dekClassification struct {
	state DEKState
	row   sqlcgen.ServerDek
	dek   []byte
	err   error
}

func formatKEKMismatchError(kek []byte, expectedFP string, cause error) error {
	return fmt.Errorf(
		"configured KEK (fingerprint %s) does not match the database KEK (expected fingerprint %s): %w",
		atrest.KEKFingerprint(kek),
		expectedFP,
		cause,
	)
}

func classifyServerDEK(ctx context.Context, q *sqlcgen.Queries, targetKEK, sourceKEK []byte) (dekClassification, error) {
	row, err := q.GetServerDEK(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return dekClassification{state: DEKStateUninitialized}, nil
		}
		return dekClassification{}, fmt.Errorf("load server DEK: %w", err)
	}

	dek, err := atrest.UnwrapDEK(targetKEK, row.WrappedDek, row.Nonce)
	if err == nil {
		return dekClassification{
			state: DEKStateActive,
			row:   row,
			dek:   dek,
		}, nil
	}
	if !errors.Is(err, atrest.ErrDecryptFailed) {
		return dekClassification{
			state: DEKStateMismatch,
			row:   row,
			err:   err,
		}, nil
	}

	if len(sourceKEK) == atrest.KEKSize {
		if sourceDEK, srcErr := atrest.UnwrapDEK(sourceKEK, row.WrappedDek, row.Nonce); srcErr == nil {
			return dekClassification{
				state: DEKStateNeedsRotation,
				row:   row,
				dek:   sourceDEK,
			}, nil
		}
	}

	return dekClassification{
		state: DEKStateMismatch,
		row:   row,
		err:   err,
	}, nil
}

func loadOrInitDEKCipher(ctx context.Context, writer *sql.DB, kek, prevKEK []byte, logger *slog.Logger) (*atrest.Cipher, error) {
	q := sqlcgen.New(writer)
	res, err := classifyServerDEK(ctx, q, kek, prevKEK)
	if err != nil {
		return nil, err
	}

	if res.state == DEKStateUninitialized {
		cipher, insertErr, initErr := initServerDEK(ctx, writer, kek)
		if initErr != nil {
			return nil, initErr
		}
		if insertErr == nil {
			return cipher, nil
		}
		// Concurrent initializer may have won the primary key insert; re-classify against the stored row.
		res, err = classifyServerDEK(ctx, q, kek, prevKEK)
		if err != nil {
			return nil, err
		}
		if res.state == DEKStateUninitialized {
			return nil, fmt.Errorf("load server DEK after conflict: %w", insertErr)
		}
	}

	switch res.state {
	case DEKStateActive:
		if len(prevKEK) == atrest.KEKSize {
			logger.Info("kek_previous_unused",
				"msg", "server DEK already uses the current KEK; you can remove WICKET_PREVIOUS_KEY_ENCRYPTION_KEY or WICKET_PREVIOUS_KEY_ENCRYPTION_KEY_FILE",
			)
		}
		return atrest.NewCipher(res.dek)
	case DEKStateNeedsRotation:
		if err = rewrapServerDEK(ctx, writer, res.dek, kek); err != nil {
			return nil, err
		}
		logger.Info("kek_startup_rotated",
			"old_kek_fingerprint", res.row.KekFingerprint,
			"new_kek_fingerprint", atrest.KEKFingerprint(kek),
		)
		return atrest.NewCipher(res.dek)
	case DEKStateMismatch:
		logger.Error("kek_startup_error",
			"reason", "mismatch",
			"expected_kek_fingerprint", res.row.KekFingerprint,
			"provided_kek_fingerprint", atrest.KEKFingerprint(kek),
		)
		return nil, formatKEKMismatchError(kek, res.row.KekFingerprint, res.err)
	case DEKStateUnknown, DEKStateUninitialized:
		return nil, fmt.Errorf("unexpected server DEK state: %s", res.state)
	default:
		return nil, fmt.Errorf("unexpected server DEK state: %s", res.state)
	}
}

func initServerDEK(ctx context.Context, writer *sql.DB, kek []byte) (cipher *atrest.Cipher, insertErr, err error) {
	newDEK, err := atrest.GenerateDEK()
	if err != nil {
		return nil, nil, err
	}
	wrapped, nonce, err := atrest.WrapDEK(kek, newDEK)
	if err != nil {
		return nil, nil, err
	}
	fp := atrest.KEKFingerprint(kek)
	nowMs := time.Now().UnixMilli()

	tx, err := writer.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin init DEK tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, insertErr = sqlcgen.New(tx).InsertServerDEK(ctx, sqlcgen.InsertServerDEKParams{
		WrappedDek:     wrapped,
		Nonce:          nonce,
		KekFingerprint: fp,
		UpdatedAt:      nowMs,
	}); insertErr != nil {
		_ = tx.Rollback()
		return nil, insertErr, nil
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("commit init DEK tx: %w", err)
	}
	cipher, err = atrest.NewCipher(newDEK)
	if err != nil {
		return nil, nil, err
	}
	return cipher, nil, nil
}

func rewrapServerDEK(ctx context.Context, writer *sql.DB, dek, newKEK []byte) error {
	// Perform re-wrap strictly outside BEGIN IMMEDIATE.
	newWrapped, newNonce, err := atrest.WrapDEK(newKEK, dek)
	if err != nil {
		return fmt.Errorf("wrap server DEK with new KEK: %w", err)
	}
	newFP := atrest.KEKFingerprint(newKEK)
	nowMs := time.Now().UnixMilli()

	tx, err := writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin re-wrap server DEK tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	updated, err := sqlcgen.New(tx).UpdateServerDEK(ctx, sqlcgen.UpdateServerDEKParams{
		WrappedDek:     newWrapped,
		Nonce:          newNonce,
		KekFingerprint: newFP,
		UpdatedAt:      nowMs,
	})
	if err != nil {
		return fmt.Errorf("update server DEK: %w", err)
	}
	if updated != 1 {
		return errors.New("server DEK row not found")
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit re-wrap server DEK tx: %w", err)
	}
	return nil
}

// RotateKEK verifies oldKEK against server_dek in dbPath, re-wraps the existing
// DEK with newKEK outside the write transaction, and atomically updates
// server_dek without re-encrypting any data rows.
//
// If the database is already rotated to newKEK, RotateKEK reports that fact,
// runs post-commit cleanup, and returns nil. Post-commit WAL checkpoint or
// sidecar chmod failures are logged as warnings rather than returned as errors,
// because the new KEK is already active once the transaction commits.
func RotateKEK(ctx context.Context, dbPath string, oldKEK, newKEK []byte, opts ...Option) error {
	cfg := openConfig{
		logger: slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if dbPath == "" {
		return errors.New("database path is required")
	}
	if len(oldKEK) != atrest.KEKSize {
		return fmt.Errorf("old KEK: %w", atrest.ErrInvalidKEK)
	}
	if len(newKEK) != atrest.KEKSize {
		return fmt.Errorf("new KEK: %w", atrest.ErrInvalidKEK)
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return fmt.Errorf("resolve database path: %w", err)
	}
	if _, err = os.Stat(absPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("database not found at %s", absPath)
		}
		return fmt.Errorf("stat database: %w", err)
	}

	writer, err := sql.Open("sqlite", buildDSN(absPath, true))
	if err != nil {
		return fmt.Errorf("open writer pool: %w", err)
	}
	defer func() { _ = writer.Close() }()
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	if err = writer.PingContext(ctx); err != nil {
		return fmt.Errorf("ping writer pool: %w", err)
	}

	_, version, err := checkSchemaVersion(ctx, writer)
	if err != nil {
		return err
	}
	if version == 0 {
		return errors.New("database is not initialized (no schema migrations applied); start the server first before rotating the KEK")
	}

	q := sqlcgen.New(writer)
	res, err := classifyServerDEK(ctx, q, newKEK, oldKEK)
	if err != nil {
		return err
	}

	switch res.state {
	case DEKStateUninitialized:
		return errors.New("server DEK is not initialized; start the server first before rotating the KEK")
	case DEKStateActive:
		cfg.logger.Info("kek_already_rotated",
			"msg", "database is already rotated to the new KEK",
			"kek_fingerprint", res.row.KekFingerprint,
		)
		runPostCommitKEKCleanup(ctx, writer, absPath, cfg.logger)
		return nil
	case DEKStateNeedsRotation:
		// Verify no reader holds a WAL snapshot before mutating server_dek so a
		// busy checkpoint leaves the row untouched and retrying succeeds cleanly.
		if err = checkpointWALTruncate(ctx, writer, "before"); err != nil {
			return err
		}
		if err = rewrapServerDEK(ctx, writer, res.dek, newKEK); err != nil {
			return err
		}
		if cfg.afterCommitHook != nil {
			cfg.afterCommitHook()
		}
		runPostCommitKEKCleanup(ctx, writer, absPath, cfg.logger)
		return nil
	case DEKStateMismatch:
		return formatKEKMismatchError(oldKEK, res.row.KekFingerprint, res.err)
	case DEKStateUnknown:
		return fmt.Errorf("unexpected server DEK state: %s", res.state)
	default:
		return fmt.Errorf("unexpected server DEK state: %s", res.state)
	}
}

func runPostCommitKEKCleanup(ctx context.Context, writer *sql.DB, absPath string, logger *slog.Logger) {
	if err := checkpointWALTruncate(ctx, writer, "after"); err != nil {
		logger.Warn("kek_rotate_post_commit_warning",
			"msg", "KEK rotation committed and the new KEK is now in use, but post-commit WAL checkpoint did not complete",
			"error", err,
		)
	}
	if err := chmodSidecars(absPath); err != nil {
		logger.Warn("kek_rotate_post_commit_warning",
			"msg", "KEK rotation committed and the new KEK is now in use, but sidecar permission enforcement failed",
			"error", err,
		)
	}
}

func checkpointWALTruncate(ctx context.Context, writer *sql.DB, phase string) error {
	var busy, logFrames, checkpointed int
	if err := writer.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("checkpoint WAL %s KEK rotation: %w", phase, err)
	}
	if busy != 0 {
		if phase == "after" {
			return fmt.Errorf("WAL checkpoint busy %s KEK rotation (busy=%d, log=%d, checkpointed=%d)", phase, busy, logFrames, checkpointed)
		}
		return fmt.Errorf("WAL checkpoint busy %s KEK rotation (busy=%d, log=%d, checkpointed=%d): stop the running server and retry", phase, busy, logFrames, checkpointed)
	}
	return nil
}

func chmodSidecars(absPath string) error {
	for _, sidecar := range []string{absPath + "-wal", absPath + "-shm"} {
		if err := os.Chmod(sidecar, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("chmod database file: %w", err)
		}
	}
	return nil
}

func buildDSN(absPath string, isWriter bool) string {
	params := url.Values{}
	params.Set("_busy_timeout", "5000")
	params.Set("_foreign_keys", "on")
	if isWriter {
		params.Set("_journal_mode", "WAL")
		params.Set("_synchronous", "NORMAL")
		params.Set("_txlock", "immediate")
	} else {
		params.Set("_query_only", "on")
	}

	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: params.Encode(),
	}
	return u.String()
}

func checkSchemaVersion(ctx context.Context, db *sql.DB) (*goose.Provider, int64, error) {
	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return nil, 0, fmt.Errorf("load embedded migrations: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS)
	if err != nil {
		return nil, 0, fmt.Errorf("create goose provider: %w", err)
	}
	version, err := provider.GetDBVersion(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("read database migration version: %w", err)
	}
	if version == 1 || version == 2 {
		return nil, version, errors.New("this database is from v0.1.x; v0.2.0 requires a fresh database (see CHANGELOG)")
	}
	return provider, version, nil
}

func runMigrations(ctx context.Context, db *sql.DB) error {
	provider, _, err := checkSchemaVersion(ctx, db)
	if err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("run goose up: %w", err)
	}
	return nil
}

// Close closes both the reader and writer connection pools.
func (s *Store) Close() error {
	return errors.Join(s.reader.Close(), s.writer.Close())
}

// Reader returns sqlc queries bound to the read-only connection pool.
func (s *Store) Reader() *sqlcgen.Queries {
	return s.readQ
}

// Writer returns sqlc queries bound to the single-writer connection pool.
func (s *Store) Writer() *sqlcgen.Queries {
	return s.writeQ
}

// Broker returns the EventBroker configured on this Store.
func (s *Store) Broker() EventBroker {
	return s.broker
}

// WithReadTx executes fn inside a read-only transaction on the reader pool so
// multiple queries observe a consistent WAL snapshot.
func (s *Store) WithReadTx(ctx context.Context, fn func(q *sqlcgen.Queries) error) error {
	tx, err := s.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin read tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	return fn(sqlcgen.New(tx))
}

// WithTx executes fn inside a BEGIN IMMEDIATE write transaction on the writer
// pool. It commits if fn returns nil and rolls back otherwise.
func (s *Store) WithTx(ctx context.Context, fn func(q *sqlcgen.Queries) error) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin write tx: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := fn(sqlcgen.New(tx)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit write tx: %w", err)
	}
	return nil
}

// AppendEvent encrypts payload under the Server DEK outside the write
// transaction, inserts the event, and notifies the EventBroker after commit.
func (s *Store) AppendEvent(ctx context.Context, eventType string, payload []byte, createdAtMs int64) (sqlcgen.Event, error) {
	eventUID := uuid.NewV7().String()
	ct, nonce, err := s.EncryptEventPayload(eventUID, payload)
	if err != nil {
		return sqlcgen.Event{}, fmt.Errorf("encrypt event %s payload: %w", eventType, err)
	}
	var ev sqlcgen.Event
	err = s.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var insertErr error
		ev, insertErr = q.InsertEvent(ctx, sqlcgen.InsertEventParams{
			EventUid:          eventUID,
			EventType:         eventType,
			PayloadCiphertext: ct,
			PayloadNonce:      nonce,
			CreatedAt:         createdAtMs,
		})
		return insertErr
	})
	if err != nil {
		return sqlcgen.Event{}, err
	}
	s.broker.Notify(ev.ID)
	return ev, nil
}
