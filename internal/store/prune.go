package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	DefaultPruneInterval          = 15 * time.Minute
	DefaultEventMaxAge            = 24 * time.Hour
	DefaultEventMinKeep           = int64(100)
	DefaultEventMaxKeep           = int64(10_000)
	DefaultPendingSKDistRetention = 30 * 24 * time.Hour
	DefaultAckedSKDistRetention   = 14 * 24 * time.Hour
	DefaultSessionIdleMax         = 7 * 24 * time.Hour
)

// PruneConfig controls how old or excess rows are pruned from the events table.
// Each prune also deletes expired sessions and stale sender key distributions.
type PruneConfig struct {
	Interval               time.Duration
	MaxAge                 time.Duration
	MinKeep                int64
	MaxKeep                int64
	PendingSKDistRetention time.Duration
	AckedSKDistRetention   time.Duration
	SessionIdleMax         time.Duration
	Now                    func() time.Time
	OnError                func(error)
}

// DefaultPruneConfig returns conservative defaults for periodic events pruning.
func DefaultPruneConfig() PruneConfig {
	return PruneConfig{
		Interval:               DefaultPruneInterval,
		MaxAge:                 DefaultEventMaxAge,
		MinKeep:                DefaultEventMinKeep,
		MaxKeep:                DefaultEventMaxKeep,
		PendingSKDistRetention: DefaultPendingSKDistRetention,
		AckedSKDistRetention:   DefaultAckedSKDistRetention,
		SessionIdleMax:         DefaultSessionIdleMax,
	}
}

// PruneEvents deletes expired and excess rows from the events table, expired
// sessions, and acknowledged or expired sender key distributions in a single
// write transaction. It returns the number of deleted event rows.
func (s *Store) PruneEvents(ctx context.Context, cfg PruneConfig) (int64, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	skDistRetention := cfg.PendingSKDistRetention
	if skDistRetention <= 0 {
		skDistRetention = DefaultPendingSKDistRetention
	}
	ackedSKDistRetention := cfg.AckedSKDistRetention
	if ackedSKDistRetention <= 0 {
		ackedSKDistRetention = DefaultAckedSKDistRetention
	}
	sessionIdleMax := cfg.SessionIdleMax
	if sessionIdleMax <= 0 {
		sessionIdleMax = DefaultSessionIdleMax
	}

	var deleted int64
	err := s.WithTx(ctx, func(q *sqlcgen.Queries) error {
		now := nowFn()
		if _, err := q.DeleteExpiredSessions(ctx, sqlcgen.DeleteExpiredSessionsParams{
			NowMs:        now.UnixMilli(),
			IdleCutoffMs: now.Add(-sessionIdleMax).UnixMilli(),
		}); err != nil {
			return err
		}
		if _, err := q.PruneAckedPendingSenderKeyDistributions(ctx, sql.NullInt64{
			Int64: now.Add(-ackedSKDistRetention).UnixMilli(),
			Valid: true,
		}); err != nil {
			return err
		}
		if _, err := q.PruneExpiredPendingSenderKeyDistributions(ctx, now.Add(-skDistRetention).UnixMilli()); err != nil {
			return err
		}
		if cfg.MaxAge > 0 {
			cutoff := now.Add(-cfg.MaxAge).UnixMilli()
			n, err := q.PruneEventsBefore(ctx, sqlcgen.PruneEventsBeforeParams{
				CreatedAt: cutoff,
				Limit:     max(0, cfg.MinKeep),
			})
			if err != nil {
				return err
			}
			deleted += n
		}
		if cfg.MaxKeep > 0 {
			n, err := q.PruneEventsExcess(ctx, cfg.MaxKeep)
			if err != nil {
				return err
			}
			deleted += n
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// RunEventPruner periodically runs PruneEvents, which also deletes expired
// sessions, until ctx is cancelled.
func (s *Store) RunEventPruner(ctx context.Context, cfg PruneConfig) {
	interval := DefaultPruneInterval
	if cfg.Interval > 0 {
		interval = cfg.Interval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.PruneEvents(ctx, cfg); err != nil && cfg.OnError != nil && ctx.Err() == nil {
				cfg.OnError(err)
			}
		}
	}
}
