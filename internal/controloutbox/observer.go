package controloutbox

// Observer receives synchronous notifications about control_outbox delivery
// outcomes. All methods are infallible; callers and observers decide whether
// to handle notifications inline or asynchronously.
type Observer interface {
	ControlOutboxTaskDelivered(taskID, peerID int64, rpcType string)
	ControlOutboxAttemptFailed(taskID, peerID int64, rpcType string, permanent bool, err error)
}

// NopObserver is an Observer that discards all notifications.
type NopObserver struct{}

func (NopObserver) ControlOutboxTaskDelivered(int64, int64, string)              {}
func (NopObserver) ControlOutboxAttemptFailed(int64, int64, string, bool, error) {}

// FanoutObserver forwards notifications to a fixed list of observers in order.
type FanoutObserver struct {
	observers []Observer
}

// NewFanoutObserver constructs a FanoutObserver, skipping nil entries.
func NewFanoutObserver(observers ...Observer) *FanoutObserver {
	out := make([]Observer, 0, len(observers))
	for _, obs := range observers {
		if obs != nil {
			out = append(out, obs)
		}
	}
	return &FanoutObserver{observers: out}
}

func (f *FanoutObserver) ControlOutboxTaskDelivered(taskID, peerID int64, rpcType string) {
	for _, obs := range f.observers {
		obs.ControlOutboxTaskDelivered(taskID, peerID, rpcType)
	}
}

func (f *FanoutObserver) ControlOutboxAttemptFailed(taskID, peerID int64, rpcType string, permanent bool, err error) {
	for _, obs := range f.observers {
		obs.ControlOutboxAttemptFailed(taskID, peerID, rpcType, permanent, err)
	}
}
