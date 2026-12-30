package messaging

import (
	"cmp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

// AggregateDeliveryStatus is the derived status of an outgoing group message
// computed from its per-recipient message_deliveries counts.
type AggregateDeliveryStatus struct {
	DBStatus     string
	ProtoStatus  wicketv1.MessageStatus
	ErrorMessage string
}

// ComputeAggregateGroupStatus derives the aggregate message status from
// per-recipient delivery counts. fallbackErrs are checked in order when the
// aggregate status is failed.
func ComputeAggregateGroupStatus(
	counts sqlcgen.CountMessageDeliveriesByStatusRow,
	fallbackErrs ...string,
) AggregateDeliveryStatus {
	switch {
	case counts.PendingCount > 0:
		return AggregateDeliveryStatus{
			DBStatus:    statusPending,
			ProtoStatus: wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
		}
	case counts.FailedCount > 0 || counts.DeliveredCount == 0:
		errMsg := cmp.Or(cmp.Or(fallbackErrs...), "Delivery failed.")
		return AggregateDeliveryStatus{
			DBStatus:     statusFailed,
			ProtoStatus:  wicketv1.MessageStatus_MESSAGE_STATUS_FAILED,
			ErrorMessage: errMsg,
		}
	default:
		return AggregateDeliveryStatus{
			DBStatus:    statusSent,
			ProtoStatus: wicketv1.MessageStatus_MESSAGE_STATUS_SENT,
		}
	}
}
