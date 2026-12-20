package events_test

import (
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/store"
)

type recordingBroker struct {
	ids []int64
}

func (b *recordingBroker) Notify(id int64) {
	b.ids = append(b.ids, id)
}

func TestEncodeDecodeAllVariants(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		wantType string
		ev       *wicketv1.SubscribeEventsResponse
	}{
		{
			name:     "message_created",
			wantType: events.TypeMessageCreated,
			ev: events.MessageCreated(&wicketv1.Message{
				Id:              "msg-1",
				ConversationId:  "conv-1",
				Direction:       wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING,
				ContentType:     "text/plain",
				Body:            "hello",
				Status:          wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
				CreatedAtUnixMs: 1700000000000,
			}),
		},
		{
			name:     "message_status_changed",
			wantType: events.TypeMessageStatusChanged,
			ev: events.MessageStatusChanged(
				"msg-1",
				"conv-1",
				wicketv1.MessageStatus_MESSAGE_STATUS_FAILED,
				"unreachable",
			),
		},
		{
			name:     "message_delivery_changed",
			wantType: events.TypeMessageDeliveryChanged,
			ev: events.MessageDeliveryChanged(
				"msg-1",
				"grp-1",
				wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
				2,
				1,
				1,
			),
		},
		{
			name:     "contact_added",
			wantType: events.TypeContactAdded,
			ev: events.ContactAdded(&wicketv1.Contact{
				Id:              "peer-1",
				DisplayName:     "Alice",
				BaseUrl:         "https://alice.example.com",
				KeyId:           "key-1",
				ConversationId:  "conv-1",
				CreatedAtUnixMs: 1700000000000,
			}),
		},
		{
			name:     "contact_removed",
			wantType: events.TypeContactRemoved,
			ev:       events.ContactRemoved("peer-1", "conv-1"),
		},
		{
			name:     "group_updated",
			wantType: events.TypeGroupUpdated,
			ev: events.GroupUpdated(&wicketv1.Conversation{
				Id:              "grp-1",
				Kind:            "group",
				Name:            "Team",
				OwnRole:         "admin",
				MemberCount:     3,
				UpdatedAtUnixMs: 1700000000000,
			}),
		},
		{
			name:     "group_invite_received",
			wantType: events.TypeGroupInviteReceived,
			ev: events.GroupInviteReceived(&wicketv1.GroupInvite{
				InviteId:  "inv-1",
				GroupId:   "grp-1",
				GroupName: "Team",
				Direction: "incoming",
				Status:    "pending",
			}),
		},
		{
			name:     "group_invite_updated",
			wantType: events.TypeGroupInviteUpdated,
			ev: events.GroupInviteUpdated(&wicketv1.GroupInvite{
				InviteId:  "inv-1",
				GroupId:   "grp-1",
				GroupName: "Team",
				Direction: "incoming",
				Status:    "accepted",
			}),
		},
		{
			name:     "dm_request_received",
			wantType: events.TypeDMRequestReceived,
			ev: events.DMRequestReceived(&wicketv1.DMRequest{
				RequestId:        "dmr-1",
				PeerId:           "peer-1",
				PeerDisplayName:  "Bob",
				PeerBaseUrl:      "https://bob.example.com",
				SharedGroupId:    "grp-1",
				SharedGroupNames: []string{"Team"},
				Direction:        "incoming",
				Status:           "pending",
			}),
		},
		{
			name:     "dm_request_updated",
			wantType: events.TypeDMRequestUpdated,
			ev: events.DMRequestUpdated(&wicketv1.DMRequest{
				RequestId:        "dmr-1",
				PeerId:           "peer-1",
				PeerDisplayName:  "Bob",
				PeerBaseUrl:      "https://bob.example.com",
				SharedGroupId:    "grp-1",
				SharedGroupNames: []string{"Team"},
				Direction:        "incoming",
				Status:           "accepted",
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			gotType, payload, err := events.Encode(tc.ev)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if gotType != tc.wantType {
				t.Fatalf("eventType = %q, want %q", gotType, tc.wantType)
			}

			decoded, err := events.Decode(42, payload)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if decoded.GetEventId() != 42 {
				t.Fatalf("EventId = %d, want 42", decoded.GetEventId())
			}

			want := proto.CloneOf(tc.ev)
			want.EventId = 42
			if !proto.Equal(decoded, want) {
				t.Fatalf("decoded = %v, want %v", decoded, want)
			}
		})
	}
}

func TestAppendAndDecodeFromStore(t *testing.T) {
	t.Parallel()

	broker := &recordingBroker{}
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithEventBroker(broker))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ev, err := events.Append(t.Context(), st, events.ContactRemoved("peer-1", "conv-1"), 1700000000000)
	if err != nil {
		t.Fatalf("events.Append: %v", err)
	}
	if len(broker.ids) != 1 || broker.ids[0] != ev.ID {
		t.Fatalf("broker notified %v, want [%d]", broker.ids, ev.ID)
	}

	decoded, err := events.Decode(ev.ID, ev.Payload)
	if err != nil {
		t.Fatalf("events.Decode: %v", err)
	}
	if decoded.GetContactRemoved().GetContactId() != "peer-1" || decoded.GetContactRemoved().GetConversationId() != "conv-1" {
		t.Fatalf("unexpected decoded event: %v", decoded)
	}
}
