package events

import (
	"sync"

	"github.com/wicketorg/wicket/internal/store"
)

var _ store.EventBroker = (*Broker)(nil)

// Broker is an in-process pub/sub wake-up hub implementing store.EventBroker.
// Each subscriber receives a buffered-1 signal channel so slow subscribers
// never block SQLite writers.
type Broker struct {
	mu          sync.Mutex
	subs        map[chan struct{}]struct{}
	sessionSubs map[chan struct{}]struct{}
	done        chan struct{}
	closeOnce   func()
}

// NewBroker constructs a ready-to-use Broker.
func NewBroker() *Broker {
	done := make(chan struct{})
	return &Broker{
		subs:        make(map[chan struct{}]struct{}),
		sessionSubs: make(map[chan struct{}]struct{}),
		done:        done,
		closeOnce: sync.OnceFunc(func() {
			close(done)
		}),
	}
}

// Notify wakes all registered subscribers without blocking.
func (b *Broker) Notify(int64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for ch := range b.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Subscribe registers a subscriber and returns its buffered-1 wake-up channel
// along with an idempotent unsubscribe function.
func (b *Broker) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)

	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := sync.OnceFunc(func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	})
	return ch, unsubscribe
}

// NotifySessionChange wakes all registered session-change subscribers without blocking.
func (b *Broker) NotifySessionChange() {
	b.mu.Lock()
	defer b.mu.Unlock()

	for ch := range b.sessionSubs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// SubscribeSessionChange registers a session-change subscriber and returns its
// buffered-1 wake-up channel along with an idempotent unsubscribe function.
func (b *Broker) SubscribeSessionChange() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)

	b.mu.Lock()
	b.sessionSubs[ch] = struct{}{}
	b.mu.Unlock()

	unsubscribe := sync.OnceFunc(func() {
		b.mu.Lock()
		delete(b.sessionSubs, ch)
		b.mu.Unlock()
	})
	return ch, unsubscribe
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

// Close signals active event streams to terminate cleanly (for graceful shutdown).
func (b *Broker) Close() {
	b.closeOnce()
}
