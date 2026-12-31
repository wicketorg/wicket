package events

import (
	"context"
	"errors"
	"fmt"
	"uuid"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

const (
	TypeMessageCreated                = "message_created"
	TypeMessageStatusChanged          = "message_status_changed"
	TypeMessageDeliveryChanged        = "message_delivery_changed"
	TypeContactAdded                  = "contact_added"
	TypeContactRemoved                = "contact_removed"
	TypeGroupUpdated                  = "group_updated"
	TypeGroupInviteReceived           = "group_invite_received"
	TypeGroupInviteUpdated            = "group_invite_updated"
	TypeDMRequestReceived             = "dm_request_received"
	TypeDMRequestUpdated              = "dm_request_updated"
	TypeSenderKeyDistributionReceived = "sender_key_distribution_received"
)

// MessageCreated builds a SubscribeEventsResponse for a newly created message.
func MessageCreated(msg *wicketv1.Message) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_MessageCreated{
			MessageCreated: &wicketv1.MessageCreated{
				Message: msg,
			},
		},
	}
}

// MessageStatusChanged builds a SubscribeEventsResponse for a message status transition.
func MessageStatusChanged(messageID, conversationID string, status wicketv1.MessageStatus, errorMessage string, statusVersion uint64) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_MessageStatusChanged{
			MessageStatusChanged: &wicketv1.MessageStatusChanged{
				MessageId:      messageID,
				ConversationId: conversationID,
				Status:         status,
				ErrorMessage:   errorMessage,
				StatusVersion:  statusVersion,
			},
		},
	}
}

// MessageDeliveryChanged builds a SubscribeEventsResponse for per-recipient
// delivery count updates on an outgoing group message.
func MessageDeliveryChanged(
	messageID, conversationID string,
	status wicketv1.MessageStatus,
	deliveredCount, pendingCount, failedCount int32,
	statusVersion uint64,
) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_MessageDeliveryChanged{
			MessageDeliveryChanged: &wicketv1.MessageDeliveryChanged{
				MessageId:      messageID,
				ConversationId: conversationID,
				Status:         status,
				DeliveredCount: deliveredCount,
				PendingCount:   pendingCount,
				FailedCount:    failedCount,
				StatusVersion:  statusVersion,
			},
		},
	}
}

// ContactAdded builds a SubscribeEventsResponse for a newly linked contact.
func ContactAdded(contact *wicketv1.Contact) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_ContactAdded{
			ContactAdded: &wicketv1.ContactAdded{
				Contact: contact,
			},
		},
	}
}

// ContactRemoved builds a SubscribeEventsResponse for a removed contact.
func ContactRemoved(contactID, conversationID string) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_ContactRemoved{
			ContactRemoved: &wicketv1.ContactRemoved{
				ContactId:      contactID,
				ConversationId: conversationID,
			},
		},
	}
}

// GroupUpdated builds a SubscribeEventsResponse for a group conversation update.
func GroupUpdated(conv *wicketv1.Conversation) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_GroupUpdated{
			GroupUpdated: &wicketv1.GroupUpdated{
				Conversation: conv,
			},
		},
	}
}

// GroupInviteReceived builds a SubscribeEventsResponse for a new incoming group invite.
func GroupInviteReceived(invite *wicketv1.GroupInvite) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_GroupInviteReceived{
			GroupInviteReceived: &wicketv1.GroupInviteReceived{
				Invite: invite,
			},
		},
	}
}

// GroupInviteUpdated builds a SubscribeEventsResponse for a group invite state change.
func GroupInviteUpdated(invite *wicketv1.GroupInvite) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_GroupInviteUpdated{
			GroupInviteUpdated: &wicketv1.GroupInviteUpdated{
				Invite: invite,
			},
		},
	}
}

// DMRequestReceived builds a SubscribeEventsResponse for a new incoming DM request.
func DMRequestReceived(req *wicketv1.DMRequest) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_DmRequestReceived{
			DmRequestReceived: &wicketv1.DMRequestReceived{
				Request: req,
			},
		},
	}
}

// DMRequestUpdated builds a SubscribeEventsResponse for a DM request state change.
func DMRequestUpdated(req *wicketv1.DMRequest) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_DmRequestUpdated{
			DmRequestUpdated: &wicketv1.DMRequestUpdated{
				Request: req,
			},
		},
	}
}

// SenderKeyDistributionReceived builds a SubscribeEventsResponse for a newly received
// pairwise Sender Key distribution payload.
func SenderKeyDistributionReceived(dist *wicketv1.PendingSenderKeyDistribution) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_SenderKeyDistributionReceived{
			SenderKeyDistributionReceived: &wicketv1.SenderKeyDistributionReceived{
				Distribution: dist,
			},
		},
	}
}

// PairingPayloadSubmitted builds a SubscribeEventsResponse for a sealed device
// pairing payload submitted for an active ephemeral pairing session.
func PairingPayloadSubmitted(sessionID string, sealedPayload []byte) *wicketv1.SubscribeEventsResponse {
	return &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_PairingPayloadSubmitted{
			PairingPayloadSubmitted: &wicketv1.PairingPayloadSubmitted{
				SessionId:       sessionID,
				SealedMkPayload: sealedPayload,
			},
		},
	}
}

// Encode validates ev and returns its event_type label and canonical protobuf
// payload (with event_id cleared so Decode stamps the SQLite row ID).
func Encode(ev *wicketv1.SubscribeEventsResponse) (string, []byte, error) {
	if ev == nil || ev.GetEvent() == nil {
		return "", nil, errors.New("event payload is required")
	}

	var eventType string
	switch ev.GetEvent().(type) {
	case *wicketv1.SubscribeEventsResponse_MessageCreated:
		eventType = TypeMessageCreated
	case *wicketv1.SubscribeEventsResponse_MessageStatusChanged:
		eventType = TypeMessageStatusChanged
	case *wicketv1.SubscribeEventsResponse_MessageDeliveryChanged:
		eventType = TypeMessageDeliveryChanged
	case *wicketv1.SubscribeEventsResponse_ContactAdded:
		eventType = TypeContactAdded
	case *wicketv1.SubscribeEventsResponse_ContactRemoved:
		eventType = TypeContactRemoved
	case *wicketv1.SubscribeEventsResponse_GroupUpdated:
		eventType = TypeGroupUpdated
	case *wicketv1.SubscribeEventsResponse_GroupInviteReceived:
		eventType = TypeGroupInviteReceived
	case *wicketv1.SubscribeEventsResponse_GroupInviteUpdated:
		eventType = TypeGroupInviteUpdated
	case *wicketv1.SubscribeEventsResponse_DmRequestReceived:
		eventType = TypeDMRequestReceived
	case *wicketv1.SubscribeEventsResponse_DmRequestUpdated:
		eventType = TypeDMRequestUpdated
	case *wicketv1.SubscribeEventsResponse_SenderKeyDistributionReceived:
		eventType = TypeSenderKeyDistributionReceived
	case *wicketv1.SubscribeEventsResponse_PairingPayloadSubmitted:
		return "", nil, errors.New("pairing_payload_submitted is ephemeral and must not be persisted")
	default:
		return "", nil, fmt.Errorf("unsupported event variant %T", ev.GetEvent())
	}

	canonical := &wicketv1.SubscribeEventsResponse{
		Event: ev.GetEvent(),
	}
	payload, err := proto.Marshal(canonical)
	if err != nil {
		return "", nil, fmt.Errorf("marshal event %s: %w", eventType, err)
	}
	return eventType, payload, nil
}

// Decode unmarshals a stored event payload and stamps eventID onto it.
func Decode(eventID int64, payload []byte) (*wicketv1.SubscribeEventsResponse, error) {
	var resp wicketv1.SubscribeEventsResponse
	if err := proto.Unmarshal(payload, &resp); err != nil {
		return nil, fmt.Errorf("unmarshal event %d: %w", eventID, err)
	}
	if resp.GetEvent() == nil {
		return nil, fmt.Errorf("event %d has empty payload", eventID)
	}
	resp.EventId = eventID
	return &resp, nil
}

// DecodeRow decrypts row.PayloadCiphertext using st's Server DEK, unmarshals
// the stored event payload, and stamps row.ID onto it.
func DecodeRow(st *store.Store, row sqlcgen.Event) (*wicketv1.SubscribeEventsResponse, error) {
	payload, err := st.DecryptEventPayload(row.EventUid, row.PayloadCiphertext, row.PayloadNonce)
	if err != nil {
		return nil, fmt.Errorf("decrypt event %d: %w", row.ID, err)
	}
	return Decode(row.ID, payload)
}

// InsertTx encodes ev, encrypts its payload under st's Server DEK bound to a
// pre-insert event_uid, and inserts it inside an active write transaction.
// Single-row AES-256-GCM seal/open with the cached in-memory DEK is permitted
// inside BEGIN IMMEDIATE write transactions; asymmetric cryptography, KEK
// wrapping, and multi-row decrypt loops must stay outside write transactions.
// Callers must notify st.Broker().Notify(row.ID) after the transaction commits.
func InsertTx(ctx context.Context, st *store.Store, q *sqlcgen.Queries, ev *wicketv1.SubscribeEventsResponse, createdAtMs int64) (sqlcgen.Event, error) {
	eventType, payload, err := Encode(ev)
	if err != nil {
		return sqlcgen.Event{}, err
	}
	eventUID := uuid.NewV7().String()
	ct, nonce, err := st.EncryptEventPayload(eventUID, payload)
	if err != nil {
		return sqlcgen.Event{}, fmt.Errorf("encrypt event %s payload: %w", eventType, err)
	}
	row, err := q.InsertEvent(ctx, sqlcgen.InsertEventParams{
		EventUid:          eventUID,
		EventType:         eventType,
		PayloadCiphertext: ct,
		PayloadNonce:      nonce,
		CreatedAt:         createdAtMs,
	})
	if err != nil {
		return sqlcgen.Event{}, fmt.Errorf("insert event %s: %w", eventType, err)
	}
	return row, nil
}

// Append encodes ev, inserts it in its own write transaction, and notifies the
// store's EventBroker after commit.
func Append(ctx context.Context, st *store.Store, ev *wicketv1.SubscribeEventsResponse, createdAtMs int64) (sqlcgen.Event, error) {
	eventType, payload, err := Encode(ev)
	if err != nil {
		return sqlcgen.Event{}, err
	}
	return st.AppendEvent(ctx, eventType, payload, createdAtMs)
}
