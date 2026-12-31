package events_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"google.golang.org/protobuf/proto"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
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
				Id:             "msg-1",
				ConversationId: "conv-1",
				Direction:      wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING,
				TransitPayload: &wicketv1.EncryptedPayload{
					CipherSuite: "pqxdh-dr-v1",
					Header:      []byte{1, 2, 3},
					Nonce:       make([]byte, 12),
					Ciphertext:  make([]byte, 32),
				},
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
				2,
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
				3,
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
				EncryptedName:   make([]byte, 40),
				OwnRole:         "admin",
				MemberCount:     3,
				UpdatedAtUnixMs: 1700000000000,
			}),
		},
		{
			name:     "group_invite_received",
			wantType: events.TypeGroupInviteReceived,
			ev: events.GroupInviteReceived(&wicketv1.GroupInvite{
				InviteId:      "inv-1",
				GroupId:       "grp-1",
				EncryptedName: make([]byte, 40),
				Direction:     "incoming",
				Status:        "pending",
			}),
		},
		{
			name:     "group_invite_updated",
			wantType: events.TypeGroupInviteUpdated,
			ev: events.GroupInviteUpdated(&wicketv1.GroupInvite{
				InviteId:      "inv-1",
				GroupId:       "grp-1",
				EncryptedName: make([]byte, 40),
				Direction:     "incoming",
				Status:        "accepted",
			}),
		},
		{
			name:     "dm_request_received",
			wantType: events.TypeDMRequestReceived,
			ev: events.DMRequestReceived(&wicketv1.DMRequest{
				RequestId:       "dmr-1",
				PeerId:          "peer-1",
				PeerDisplayName: "Bob",
				PeerBaseUrl:     "https://bob.example.com",
				SharedGroupId:   "grp-1",
				SharedGroupIds:  []string{"grp-1"},
				Direction:       "incoming",
				Status:          "pending",
			}),
		},
		{
			name:     "dm_request_updated",
			wantType: events.TypeDMRequestUpdated,
			ev: events.DMRequestUpdated(&wicketv1.DMRequest{
				RequestId:       "dmr-1",
				PeerId:          "peer-1",
				PeerDisplayName: "Bob",
				PeerBaseUrl:     "https://bob.example.com",
				SharedGroupId:   "grp-1",
				SharedGroupIds:  []string{"grp-1"},
				Direction:       "incoming",
				Status:          "accepted",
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

func TestEncodeRejectsEphemeralPairingPayload(t *testing.T) {
	t.Parallel()

	ev := events.PairingPayloadSubmitted("sess-1", []byte{1, 2, 3})
	if _, _, err := events.Encode(ev); err == nil {
		t.Fatal("expected Encode to reject PairingPayloadSubmitted")
	} else if !strings.Contains(err.Error(), "ephemeral") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAppendAndDecodeFromStore(t *testing.T) {
	t.Parallel()

	broker := &recordingBroker{}
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithEventBroker(broker), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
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

	decoded, err := events.DecodeRow(st, ev)
	if err != nil {
		t.Fatalf("events.DecodeRow: %v", err)
	}
	if decoded.GetContactRemoved().GetContactId() != "peer-1" || decoded.GetContactRemoved().GetConversationId() != "conv-1" {
		t.Fatalf("unexpected decoded event: %v", decoded)
	}
}

func TestCorruptedEventFailsDecodeRowAndSubscribeEvents(t *testing.T) {
	t.Parallel()

	const secretPlaintext = "SECRET_EVENT_ERROR_SENTINEL_9c4e"
	kek := bytes.Repeat([]byte{0x42}, 32)
	kekHex := hex.EncodeToString(kek)

	cases := []struct {
		name  string
		query string
	}{
		{
			name:  "corrupted_ciphertext",
			query: `UPDATE events SET payload_ciphertext = zeroblob(length(payload_ciphertext)) WHERE id = ?`,
		},
		{
			name:  "corrupted_nonce",
			query: `UPDATE events SET payload_nonce = zeroblob(length(payload_nonce)) WHERE id = ?`,
		},
	}

	assertNoLeak := func(t *testing.T, label string, err error) {
		t.Helper()
		msg := err.Error()
		if strings.Contains(msg, secretPlaintext) {
			t.Fatalf("%s leaked plaintext in error: %q", label, msg)
		}
		if strings.Contains(msg, kekHex) || strings.Contains(msg, string(kek)) {
			t.Fatalf("%s leaked KEK in error: %q", label, msg)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dbPath := filepath.Join(t.TempDir(), "wicket.db")
			broker := events.NewBroker()
			st, err := store.Open(t.Context(), dbPath, store.WithEventBroker(broker), store.WithKEK(kek))
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			t.Cleanup(func() {
				broker.Close()
				_ = st.Close()
			})

			ev0, err := events.Append(t.Context(), st, events.ContactRemoved("p0", "c0"), 1700000000000)
			if err != nil {
				t.Fatalf("events.Append(ev0): %v", err)
			}
			ev1, err := events.Append(
				t.Context(),
				st,
				events.MessageStatusChanged("msg-1", "conv-1", wicketv1.MessageStatus_MESSAGE_STATUS_FAILED, secretPlaintext, 2),
				1700000000001,
			)
			if err != nil {
				t.Fatalf("events.Append(ev1): %v", err)
			}

			rawDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_busy_timeout=5000&_txlock=immediate")
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			if _, err = rawDB.ExecContext(t.Context(), tc.query, ev1.ID); err != nil {
				_ = rawDB.Close()
				t.Fatalf("corrupt event row: %v", err)
			}
			if err = rawDB.Close(); err != nil {
				t.Fatalf("rawDB.Close: %v", err)
			}

			rows, err := st.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
				ID:    ev0.ID,
				Limit: 10,
			})
			if err != nil {
				t.Fatalf("ListEventsAfter: %v", err)
			}
			if len(rows) != 1 {
				t.Fatalf("expected 1 corrupted event row, got %d", len(rows))
			}

			if _, decErr := events.DecodeRow(st, rows[0]); decErr == nil {
				t.Fatal("expected DecodeRow to fail on corrupted event row")
			} else {
				assertNoLeak(t, "DecodeRow", decErr)
			}

			svc, err := events.NewService(st, broker)
			if err != nil {
				t.Fatalf("events.NewService: %v", err)
			}
			connectSrv := connect.NewServer()
			wicketv1connect.RegisterClientServiceHandler(connectSrv, &streamOnlyClientHandler{svc: svc})
			mux := http.NewServeMux()
			connecthttp.Mount(mux, connectSrv)

			pl := newPipeListener()
			srv := &httptest.Server{
				Listener: pl,
				Config:   &http.Server{Handler: mux},
			}
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			protocols.SetUnencryptedHTTP2(true)
			srv.Config.Protocols = protocols
			srv.Start()
			t.Cleanup(srv.Close)

			clientProtocols := new(http.Protocols)
			clientProtocols.SetUnencryptedHTTP2(true)
			httpClient := &http.Client{Transport: &http.Transport{
				DialContext: pl.DialContext,
				Protocols:   clientProtocols,
			}}
			client := wicketv1connect.NewClientServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, "http://wicket.local")))

			streamCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stream, err := client.SubscribeEvents(streamCtx, &wicketv1.SubscribeEventsRequest{
				AfterEventId: ev0.ID,
			})
			if err != nil {
				t.Fatalf("SubscribeEvents: %v", err)
			}
			defer func() { _ = stream.Close() }()

			ready, err := stream.Receive()
			if err != nil {
				t.Fatalf("expected StreamReady, got err: %v", err)
			}
			assertStreamReady(t, ready, ev0.ID)

			if msg, recvErr := stream.Receive(); recvErr == nil {
				t.Fatalf("expected Internal error on corrupted event, got %v", msg)
			} else {
				if got := connect.CodeOf(recvErr); got != connect.CodeInternal {
					t.Fatalf("SubscribeEvents error code = %v, want %v (err: %v)", got, connect.CodeInternal, recvErr)
				}
				assertNoLeak(t, "SubscribeEvents", recvErr)
			}
		})
	}
}
