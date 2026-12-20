package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite" // Pure-Go SQLite driver (zero CGO).

	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Option configures Store creation in Open.
type Option func(*openConfig)

type openConfig struct {
	broker EventBroker
}

// WithEventBroker sets the EventBroker used by the Store.
func WithEventBroker(broker EventBroker) Option {
	return func(cfg *openConfig) {
		if broker != nil {
			cfg.broker = broker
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
}

// Open initializes the SQLite database at dbPath in WAL mode, applies embedded
// Goose migrations, and configures separate single-writer and multi-reader
// connection pools.
func Open(ctx context.Context, dbPath string, opts ...Option) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("database path is required")
	}

	cfg := openConfig{
		broker: NoopEventBroker{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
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
	for _, sidecar := range []string{absPath + "-wal", absPath + "-shm"} {
		if err = os.Chmod(sidecar, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("chmod database file: %w", err)
		}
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
	}, nil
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

func runMigrations(ctx context.Context, db *sql.DB) error {
	subFS, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("load embedded migrations: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectSQLite3, db, subFS)
	if err != nil {
		return fmt.Errorf("create goose provider: %w", err)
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

// AppendEvent inserts an event in a write transaction and notifies the
// EventBroker after the transaction commits.
func (s *Store) AppendEvent(ctx context.Context, eventType string, payload []byte, createdAtMs int64) (sqlcgen.Event, error) {
	var ev sqlcgen.Event
	err := s.WithTx(ctx, func(q *sqlcgen.Queries) error {
		var insertErr error
		ev, insertErr = q.InsertEvent(ctx, sqlcgen.InsertEventParams{
			EventType: eventType,
			Payload:   payload,
			CreatedAt: createdAtMs,
		})
		return insertErr
	})
	if err != nil {
		return sqlcgen.Event{}, err
	}
	s.broker.Notify(ev.ID)
	return ev, nil
}
