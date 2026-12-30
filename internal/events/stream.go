package events

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	eventBatchSize    = int64(100)
	streamRecheckTick = 30 * time.Second
)

type sessionCheckKey struct{}

// WithSessionCheck returns a context that carries check. SubscribeEvents calls
// check immediately when Broker.NotifySessionChange wakes it and every 30 s as
// a safety net for idle or absolute session expiry, ending the stream with the
// error that check returns.
func WithSessionCheck(ctx context.Context, check func(context.Context) error) context.Context {
	return context.WithValue(ctx, sessionCheckKey{}, check)
}

// Service implements ClientService.SubscribeEvents backed by the SQLite events
// table and an in-process Broker.
type Service struct {
	store       *store.Store
	broker      *Broker
	recheckTick time.Duration
}

// NewService constructs an events Service.
func NewService(st *store.Store, broker *Broker) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if broker == nil {
		return nil, errors.New("broker is required")
	}
	return &Service{
		store:       st,
		broker:      broker,
		recheckTick: streamRecheckTick,
	}, nil
}

// StreamCursorKind distinguishes starting at the live tail from resuming after a specific event ID.
type StreamCursorKind uint8

const (
	// CursorTail starts streaming at the current live tail without replaying history.
	CursorTail StreamCursorKind = iota
	// CursorAfter resumes streaming strictly after AfterID.
	CursorAfter
)

// StreamCursor represents an explicit, validated event stream cursor position.
type StreamCursor struct {
	Kind    StreamCursorKind
	AfterID int64
}

// ParseStreamCursor validates a wire after_event_id into an explicit StreamCursor.
func ParseStreamCursor(afterEventID int64) (StreamCursor, error) {
	if afterEventID < 0 {
		return StreamCursor{}, connect.NewError(connect.CodeInvalidArgument, "after_event_id must be non-negative")
	}
	if afterEventID == 0 {
		return StreamCursor{Kind: CursorTail}, nil
	}
	return StreamCursor{Kind: CursorAfter, AfterID: afterEventID}, nil
}

// WireID returns the numeric cursor value for StreamReady and ListEventsAfter.
func (c StreamCursor) WireID() int64 {
	if c.Kind == CursorTail {
		return 0
	}
	return c.AfterID
}

// Advance returns a CursorAfter positioned at eventID.
func (c StreamCursor) Advance(eventID int64) StreamCursor {
	return StreamCursor{Kind: CursorAfter, AfterID: eventID}
}

// SubscribeEvents streams live contact and message events starting after
// after_event_id. When after_event_id is 0, streaming begins at the current
// tail without replaying prior history. When after_event_id > 0 refers to a
// pruned (or invalid) cursor, SubscribeEvents returns CodeFailedPrecondition so
// the client refetches state.
func (s *Service) SubscribeEvents(
	ctx context.Context,
	req *wicketv1.SubscribeEventsRequest,
	stream wicketv1connect.ClientServiceSubscribeEventsServerStream,
) error {
	requestedCursor, err := ParseStreamCursor(req.GetAfterEventId())
	if err != nil {
		return err
	}

	// Subscribe before reading bounds so no events committed concurrently are missed.
	notifyCh, unsubscribe, err := s.broker.Subscribe()
	if err != nil {
		if errors.Is(err, ErrBrokerClosed) {
			return nil
		}
		return err
	}
	defer unsubscribe()
	ephemeralCh, unsubEphemeral, err := s.broker.SubscribeEphemeral()
	if err != nil {
		if errors.Is(err, ErrBrokerClosed) {
			return nil
		}
		return err
	}
	defer unsubEphemeral()

	// Subscribe to session changes before SendHeaders so a revocation right
	// after open is never missed.
	var recheck <-chan time.Time
	var sessionChangeCh <-chan struct{}
	check, hasCheck := ctx.Value(sessionCheckKey{}).(func(context.Context) error)
	if hasCheck {
		var unsubSession func()
		sessionChangeCh, unsubSession, err = s.broker.SubscribeSessionChange()
		if err != nil {
			if errors.Is(err, ErrBrokerClosed) {
				return nil
			}
			return err
		}
		defer unsubSession()
	}

	bounds, err := s.store.Reader().GetEventBounds(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return connect.Errorf(connect.CodeInternal, "read event bounds: %v", err).WithCause(err)
	}

	var cursor StreamCursor
	switch requestedCursor.Kind {
	case CursorTail:
		if bounds.MaxID > 0 {
			cursor = StreamCursor{Kind: CursorAfter, AfterID: bounds.MaxID}
		} else {
			cursor = StreamCursor{Kind: CursorTail}
		}
	case CursorAfter:
		if isCursorPrunedOrStale(requestedCursor, bounds) {
			return connect.NewError(
				connect.CodeFailedPrecondition,
				"event cursor has been pruned; refetch state",
			)
		}
		cursor = requestedCursor
	}

	if hasCheck {
		if err := check(ctx); err != nil {
			return nilIfCanceled(ctx, err)
		}
	}

	// Flush HTTP response headers and announce StreamReady so clients and
	// reverse proxies do not block waiting for the first live event.
	if err := stream.SendHeaders(); err != nil {
		return err
	}
	if err := stream.Send(&wicketv1.SubscribeEventsResponse{
		EventId: 0,
		Event: &wicketv1.SubscribeEventsResponse_StreamReady{
			StreamReady: &wicketv1.StreamReady{Cursor: cursor.WireID()},
		},
	}); err != nil {
		return err
	}

	if hasCheck {
		ticker := time.NewTicker(s.recheckTick)
		defer ticker.Stop()
		recheck = ticker.C
	}

	for {
		if sessionChangeCh != nil {
			select {
			case <-sessionChangeCh:
				if err := check(ctx); err != nil {
					return nilIfCanceled(ctx, err)
				}
			default:
			}
		}

		var drainErr error
		cursor, drainErr = s.drainEvents(ctx, cursor, stream)
		if drainErr != nil {
			if ctx.Err() != nil {
				return nil
			}
			return drainErr
		}

	wait:
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-s.broker.Done():
				return nil
			case <-notifyCh:
				break wait
			case ev := <-ephemeralCh:
				if sessionChangeCh != nil {
					select {
					case <-sessionChangeCh:
						if err := check(ctx); err != nil {
							return nilIfCanceled(ctx, err)
						}
					default:
					}
				}
				if sendErr := stream.Send(ev); sendErr != nil {
					if ctx.Err() != nil {
						return nil
					}
					return sendErr
				}
			case <-sessionChangeCh:
				if err := check(ctx); err != nil {
					return nilIfCanceled(ctx, err)
				}
			case <-recheck:
				if err := check(ctx); err != nil {
					return nilIfCanceled(ctx, err)
				}
			}
		}
	}
}

func (s *Service) drainEvents(
	ctx context.Context,
	cursor StreamCursor,
	stream wicketv1connect.ClientServiceSubscribeEventsServerStream,
) (StreamCursor, error) {
	for {
		if err := ctx.Err(); err != nil {
			return cursor, err
		}

		var rows []sqlcgen.Event
		err := s.store.WithReadTx(ctx, func(q *sqlcgen.Queries) error {
			bounds, boundsErr := q.GetEventBounds(ctx)
			if boundsErr != nil {
				return connect.Errorf(connect.CodeInternal, "read event bounds: %v", boundsErr).WithCause(boundsErr)
			}
			if isCursorPrunedOrStale(cursor, bounds) {
				return connect.NewError(
					connect.CodeFailedPrecondition,
					"event cursor has been pruned; refetch state",
				)
			}

			var listErr error
			rows, listErr = q.ListEventsAfter(ctx, sqlcgen.ListEventsAfterParams{
				ID:    cursor.WireID(),
				Limit: eventBatchSize,
			})
			if listErr != nil {
				return connect.Errorf(connect.CodeInternal, "list events after %d: %v", cursor.WireID(), listErr).WithCause(listErr)
			}
			return nil
		})
		if err != nil {
			return cursor, err
		}
		if len(rows) == 0 {
			return cursor, nil
		}

		for _, row := range rows {
			ev, decodeErr := DecodeRow(s.store, row)
			if decodeErr != nil {
				return cursor, connect.NewError(connect.CodeInternal, decodeErr.Error()).WithCause(decodeErr)
			}
			if sendErr := stream.Send(ev); sendErr != nil {
				return cursor, sendErr
			}
			cursor = cursor.Advance(row.ID)
		}

		if int64(len(rows)) < eventBatchSize {
			return cursor, nil
		}
	}
}

func nilIfCanceled(ctx context.Context, err error) error {
	if ctx.Err() == nil {
		return err
	}
	return nil
}

func isCursorPrunedOrStale(cursor StreamCursor, bounds sqlcgen.GetEventBoundsRow) bool {
	switch cursor.Kind {
	case CursorTail:
		return bounds.MinID > 1
	case CursorAfter:
		if bounds.MinID == 0 {
			return true
		}
		if cursor.AfterID+1 < bounds.MinID {
			return true
		}
		if cursor.AfterID > bounds.MaxID {
			return true
		}
		return false
	default:
		return true
	}
}
