package store

import (
	"context"
	"time"

	"github.com/wicketchat/wicket/internal/store/sqlcgen"
)

const (
	DefaultPruneInterval = 15 * time.Minute
	DefaultEventMaxAge   = 24 * time.Hour
	DefaultEventMinKeep  = int64(100)
	DefaultEventMaxKeep  = int64(10_000)
)

// PruneConfig controls how old or excess rows are pruned from the events table.
// Each prune also deletes expired sessions.
type PruneConfig struct {
	Interval time.Duration
	MaxAge   time.Duration
	MinKeep  int64
	MaxKeep  int64
	Now      func() time.Time
	OnError  func(error)
}

// DefaultPruneConfig returns conservative defaults for periodic events pruning.
func DefaultPruneConfig() PruneConfig {
	return PruneConfig{
		Interval: DefaultPruneInterval,
		MaxAge:   DefaultEventMaxAge,
		MinKeep:  DefaultEventMinKeep,
		MaxKeep:  DefaultEventMaxKeep,
	}
}

// PruneEvents deletes expired and excess rows from the events table and expired
// sessions in a single write transaction. It returns the number of deleted
// event rows.
func (s *Store) PruneEvents(ctx context.Context, cfg PruneConfig) (int64, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var deleted int64
	err := s.WithTx(ctx, func(q *sqlcgen.Queries) error {
		if _, err := q.DeleteExpiredSessions(ctx, nowFn().UnixMilli()); err != nil {
			return err
		}
		if cfg.MaxAge > 0 {
			cutoff := nowFn().Add(-cfg.MaxAge).UnixMilli()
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
