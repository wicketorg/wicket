package store

// EventBroker notifies live subscribers when new events are committed to the
// events table. Step 7 replaces NoopEventBroker with an in-process pub/sub
// implementation.
type EventBroker interface {
	Notify(eventID int64)
}

// NoopEventBroker is an EventBroker that discards all notifications.
type NoopEventBroker struct{}

// Notify implements EventBroker.
func (NoopEventBroker) Notify(int64) {}
