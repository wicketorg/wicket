package events

import (
	"errors"
	"log/slog"
	"sync"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store"
)

var _ store.EventBroker = (*Broker)(nil)

// ErrBrokerClosed is returned by Subscribe* calls after Broker.Close has been called.
var ErrBrokerClosed = errors.New("event broker is closed")

// BrokerState represents the lifecycle state of a Broker.
type BrokerState uint8

const (
	BrokerOpen BrokerState = iota
	BrokerClosed
)

// Broker is an in-process pub/sub wake-up hub implementing store.EventBroker.
// Each subscriber receives a buffered-1 signal channel so slow subscribers
// never block SQLite writers.
type Broker struct {
	mu            sync.Mutex
	state         BrokerState
	logger        *slog.Logger
	subs          map[chan struct{}]struct{}
	sessionSubs   map[chan struct{}]struct{}
	ephemeralSubs map[chan *wicketv1.SubscribeEventsResponse]struct{}
	done          chan struct{}
}

// NewBroker constructs a ready-to-use Broker.
func NewBroker() *Broker {
	return NewBrokerWithLogger(nil)
}

// NewBrokerWithLogger constructs a Broker that logs operational warnings to logger.
func NewBrokerWithLogger(logger *slog.Logger) *Broker {
	if logger == nil {
		logger = slog.Default()
	}
	return &Broker{
		state:         BrokerOpen,
		logger:        logger,
		subs:          make(map[chan struct{}]struct{}),
		sessionSubs:   make(map[chan struct{}]struct{}),
		ephemeralSubs: make(map[chan *wicketv1.SubscribeEventsResponse]struct{}),
		done:          make(chan struct{}),
	}
}

// State returns the current lifecycle state of the broker.
func (b *Broker) State() BrokerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Notify wakes all registered subscribers without blocking.
func (b *Broker) Notify(int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != BrokerOpen {
		return
	}

	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Subscribe registers a subscriber and returns its buffered-1 wake-up channel
// along with an idempotent unsubscribe function. Returns ErrBrokerClosed if
// the broker has already been closed.
func (b *Broker) Subscribe() (<-chan struct{}, func(), error) {
	ch := make(chan struct{}, 1)

	b.mu.Lock()
	if b.state != BrokerOpen {
		b.mu.Unlock()
		return nil, func() {}, ErrBrokerClosed
	}
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := sync.OnceFunc(func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	})
	return ch, unsubscribe, nil
}

// NotifySessionChange wakes all registered session-change subscribers without blocking.
func (b *Broker) NotifySessionChange() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != BrokerOpen {
		return
	}

	for ch := range b.sessionSubs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// SubscribeSessionChange registers a session-change subscriber and returns its
// buffered-1 wake-up channel along with an idempotent unsubscribe function.
// Returns ErrBrokerClosed if the broker has already been closed.
func (b *Broker) SubscribeSessionChange() (<-chan struct{}, func(), error) {
	ch := make(chan struct{}, 1)

	b.mu.Lock()
	if b.state != BrokerOpen {
		b.mu.Unlock()
		return nil, func() {}, ErrBrokerClosed
	}
	b.sessionSubs[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := sync.OnceFunc(func() {
		b.mu.Lock()
		delete(b.sessionSubs, ch)
		b.mu.Unlock()
	})
	return ch, unsubscribe, nil
}

// PublishEphemeral delivers a non-persisted event to live subscribers without
// blocking. Slow subscribers drop the event and log a warning so callers can
// diagnose backpressure while clients fall back to RPC polling.
func (b *Broker) PublishEphemeral(ev *wicketv1.SubscribeEventsResponse) {
	if ev == nil {
		return
	}
	dropped := 0
	b.mu.Lock()
	if b.state == BrokerOpen {
		for ch := range b.ephemeralSubs {
			select {
			case ch <- ev:
			default:
				dropped++
			}
		}
	}
	logger := b.logger
	b.mu.Unlock()

	if dropped > 0 {
		logger.Warn("events: dropped ephemeral event due to full subscriber buffer",
			"dropped_subscribers", dropped,
		)
	}
}

// SubscribeEphemeral registers a subscriber for non-persisted live events and
// returns its buffered channel along with an idempotent unsubscribe function.
// Returns ErrBrokerClosed if the broker has already been closed.
func (b *Broker) SubscribeEphemeral() (<-chan *wicketv1.SubscribeEventsResponse, func(), error) {
	ch := make(chan *wicketv1.SubscribeEventsResponse, 8)

	b.mu.Lock()
	if b.state != BrokerOpen {
		b.mu.Unlock()
		return nil, func() {}, ErrBrokerClosed
	}
	b.ephemeralSubs[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := sync.OnceFunc(func() {
		b.mu.Lock()
		delete(b.ephemeralSubs, ch)
		b.mu.Unlock()
	})
	return ch, unsubscribe, nil
}

// SubscriberCount returns the number of currently registered subscribers.
func (b *Broker) SubscriberCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

// Done returns a channel that is closed when Close is called.
func (b *Broker) Done() <-chan struct{} {
	return b.done
}

// Close transitions the broker to BrokerClosed, rejects subsequent Subscribe*
// calls, and signals active event streams to terminate cleanly.
func (b *Broker) Close() {
	b.mu.Lock()
	if b.state == BrokerClosed {
		b.mu.Unlock()
		return
	}
	b.state = BrokerClosed
	clear(b.subs)
	clear(b.sessionSubs)
	clear(b.ephemeralSubs)
	close(b.done)
	b.mu.Unlock()
}
