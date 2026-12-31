package events_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type streamOnlyClientHandler struct {
	wicketv1connect.UnimplementedClientServiceHandler
	svc *events.Service
}

func (h *streamOnlyClientHandler) SubscribeEvents(
	ctx context.Context,
	req *wicketv1.SubscribeEventsRequest,
	stream wicketv1connect.ClientServiceSubscribeEventsServerStream,
) error {
	return h.svc.SubscribeEvents(ctx, req, stream)
}

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080},
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return l.addr
}

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.conns <- c2:
		return c1, nil
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return nil, ctx.Err()
	}
}

func newTestEventServer(
	t *testing.T,
	interceptors ...func(*store.Store) connect.ServerInterceptor,
) (*store.Store, *events.Broker, wicketv1connect.ClientServiceClient) {
	t.Helper()
	return newTestEventServerWithTick(t, 10*time.Millisecond, interceptors...)
}

func newTestEventServerWithTick(
	t *testing.T,
	recheckTick time.Duration,
	interceptors ...func(*store.Store) connect.ServerInterceptor,
) (*store.Store, *events.Broker, wicketv1connect.ClientServiceClient) {
	t.Helper()

	broker := events.NewBroker()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "wicket.db"), store.WithEventBroker(broker), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		broker.Close()
		_ = st.Close()
	})

	svc, err := events.NewService(st, broker)
	if err != nil {
		t.Fatalf("events.NewService: %v", err)
	}
	if recheckTick > 0 {
		events.SetRecheckTick(svc, recheckTick)
	}

	serverInterceptors := make([]connect.ServerInterceptor, 0, len(interceptors))
	for _, newInterceptor := range interceptors {
		serverInterceptors = append(serverInterceptors, newInterceptor(st))
	}

	connectSrv := connect.NewServer(serverInterceptors...)
	wicketv1connect.RegisterClientServiceHandler(connectSrv, &streamOnlyClientHandler{svc: svc})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, connectSrv)

	pl := newPipeListener()
	srv := &httptest.Server{
		Listener: pl,
		Config: &http.Server{
			Handler: mux,
		},
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv.Config.Protocols = protocols
	srv.Start()
	t.Cleanup(srv.Close)

	clientProtocols := new(http.Protocols)
	clientProtocols.SetUnencryptedHTTP2(true)
	clientTransport := &http.Transport{
		DialContext: pl.DialContext,
		Protocols:   clientProtocols,
	}
	httpClient := &http.Client{Transport: clientTransport}

	client := wicketv1connect.NewClientServiceClient(connect.NewClient(connecthttp.NewTransport(httpClient, "http://wicket.local")))
	return st, broker, client
}

func waitForSubscriberCount(t *testing.T, broker *events.Broker, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if broker.SubscriberCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond) //nolint:forbidigo // polling helper
	}
	t.Fatalf("subscriber count = %d, want %d", broker.SubscriberCount(), want)
}

func TestBrokerFanOutSlowSubscriberAndUnsubscribe(t *testing.T) {
	t.Parallel()

	broker := events.NewBroker()
	t.Cleanup(broker.Close)

	ch1, unsub1, err := broker.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe ch1: %v", err)
	}
	ch2, unsub2, err := broker.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe ch2: %v", err)
	}
	slowCh, unsubSlow, err := broker.Subscribe()
	if err != nil {
		t.Fatalf("Subscribe slowCh: %v", err)
	}

	if got := broker.SubscriberCount(); got != 3 {
		t.Fatalf("SubscriberCount = %d, want 3", got)
	}

	// Notify multiple times without draining slowCh; must never block.
	for i := range int64(25) {
		broker.Notify(i + 1)
	}

	// Both active subscribers receive a coalesced wake-up signal.
	for name, ch := range map[string]<-chan struct{}{"ch1": ch1, "ch2": ch2} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("%s did not receive wake-up", name)
		}
	}

	// Slow subscriber has exactly 1 buffered signal.
	select {
	case <-slowCh:
	default:
		t.Fatal("slowCh expected 1 buffered signal")
	}
	select {
	case <-slowCh:
		t.Fatal("slowCh should have coalesced signals to 1")
	default:
	}

	// Unsubscribe is idempotent and cleans up registry.
	unsub1()
	unsub1()
	if got := broker.SubscriberCount(); got != 2 {
		t.Fatalf("SubscriberCount after unsub1 = %d, want 2", got)
	}

	unsub2()
	unsubSlow()
	if got := broker.SubscriberCount(); got != 0 {
		t.Fatalf("SubscriberCount after all unsub = %d, want 0", got)
	}

	// Close signals Done channel idempotently.
	broker.Close()
	broker.Close()
	select {
	case <-broker.Done():
	default:
		t.Fatal("broker.Done() should be closed after Close()")
	}
}

func assertStreamReady(t *testing.T, msg *wicketv1.SubscribeEventsResponse, wantCursor int64) {
	t.Helper()
	if msg.GetEventId() != 0 {
		t.Fatalf("StreamReady EventId = %d, want 0", msg.GetEventId())
	}
	ready := msg.GetStreamReady()
	if ready == nil {
		t.Fatalf("expected StreamReady as first frame, got %v", msg)
	}
	if ready.GetCursor() != wantCursor {
		t.Fatalf("StreamReady cursor = %d, want %d", ready.GetCursor(), wantCursor)
	}
}

func TestBrokerSessionChangeFanOutAndUnsubscribe(t *testing.T) {
	t.Parallel()

	broker := events.NewBroker()
	t.Cleanup(broker.Close)

	ch1, unsub1, err := broker.SubscribeSessionChange()
	if err != nil {
		t.Fatalf("SubscribeSessionChange ch1: %v", err)
	}
	ch2, unsub2, err := broker.SubscribeSessionChange()
	if err != nil {
		t.Fatalf("SubscribeSessionChange ch2: %v", err)
	}
	slowCh, unsubSlow, err := broker.SubscribeSessionChange()
	if err != nil {
		t.Fatalf("SubscribeSessionChange slowCh: %v", err)
	}

	// Multiple notifications coalesce to 1 without blocking.
	for range 10 {
		broker.NotifySessionChange()
	}

	for name, ch := range map[string]<-chan struct{}{"ch1": ch1, "ch2": ch2} {
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatalf("%s did not receive session change signal", name)
		}
	}

	select {
	case <-slowCh:
	default:
		t.Fatal("slowCh expected 1 buffered signal")
	}
	select {
	case <-slowCh:
		t.Fatal("slowCh should have coalesced signals to 1")
	default:
	}

	// Unsubscribe is idempotent and stops further notifications.
	unsub1()
	unsub1()
	broker.NotifySessionChange()
	select {
	case <-ch1:
		t.Fatal("unsubscribed ch1 should not receive signals")
	default:
	}
	select {
	case <-ch2:
	case <-time.After(time.Second):
		t.Fatal("ch2 did not receive second session change signal")
	}

	unsub2()
	unsubSlow()
}

func TestSubscribeEventsTailSkipsHistoryAndStreamsLive(t *testing.T) {
	t.Parallel()

	st, broker, client := newTestEventServer(t)

	// Insert historical events before subscribing.
	baseMs := time.Now().UnixMilli()
	if _, err := events.Append(t.Context(), st, events.ContactRemoved("old-peer", "old-conv"), baseMs); err != nil {
		t.Fatalf("append old event: %v", err)
	}
	old2, err := events.Append(t.Context(), st, events.MessageStatusChanged("old-msg", "old-conv", wicketv1.MessageStatus_MESSAGE_STATUS_SENT, "", 2), baseMs+1)
	if err != nil {
		t.Fatalf("append old event 2: %v", err)
	}

	streamCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	stream, err := client.SubscribeEvents(streamCtx, &wicketv1.SubscribeEventsRequest{
		AfterEventId: 0,
	})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	receivedCh := make(chan *wicketv1.SubscribeEventsResponse, 4)
	errCh := make(chan error, 1)
	go func() {
		for {
			msg, recvErr := stream.Receive()
			if recvErr != nil {
				errCh <- recvErr
				return
			}
			receivedCh <- msg
		}
	}()

	waitForSubscriberCount(t, broker, 1)

	select {
	case ready := <-receivedCh:
		assertStreamReady(t, ready, old2.ID)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StreamReady")
	}

	// Append all 4 live event types in order.
	liveEvents := []*wicketv1.SubscribeEventsResponse{
		events.ContactAdded(&wicketv1.Contact{
			Id:             "peer-1",
			DisplayName:    "Alice",
			BaseUrl:        "https://alice.example.com",
			KeyId:          "key-1",
			ConversationId: "conv-1",
		}),
		events.MessageCreated(&wicketv1.Message{
			Id:             "msg-1",
			ConversationId: "conv-1",
			Direction:      wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING,
			Status:         wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
			TransitPayload: &wicketv1.EncryptedPayload{
				CipherSuite: "pqxdh-dr-v1",
				Header:      []byte{1, 2, 3},
				Nonce:       make([]byte, 12),
				Ciphertext:  make([]byte, 32),
			},
		}),
		events.MessageStatusChanged("msg-1", "conv-1", wicketv1.MessageStatus_MESSAGE_STATUS_SENT, "", 2),
		events.ContactRemoved("peer-1", "conv-1"),
	}

	for i, ev := range liveEvents {
		if _, err := events.Append(t.Context(), st, ev, baseMs+100+int64(i)); err != nil {
			t.Fatalf("append live event %d: %v", i, err)
		}
	}

	for i := range liveEvents {
		select {
		case got := <-receivedCh:
			wantID := old2.ID + int64(i) + 1
			if got.GetEventId() != wantID {
				t.Fatalf("event %d: EventId = %d, want %d", i, got.GetEventId(), wantID)
			}
			switch i {
			case 0:
				if got.GetContactAdded().GetContact().GetId() != "peer-1" {
					t.Fatalf("event 0: unexpected ContactAdded: %v", got)
				}
			case 1:
				if got.GetMessageCreated().GetMessage().GetId() != "msg-1" || got.GetMessageCreated().GetMessage().GetTransitPayload().GetCipherSuite() != "pqxdh-dr-v1" {
					t.Fatalf("event 1: unexpected MessageCreated: %v", got)
				}
			case 2:
				if got.GetMessageStatusChanged().GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
					t.Fatalf("event 2: unexpected MessageStatusChanged: %v", got)
				}
			case 3:
				if got.GetContactRemoved().GetContactId() != "peer-1" {
					t.Fatalf("event 3: unexpected ContactRemoved: %v", got)
				}
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for live event %d", i)
		}
	}

	cancel()
	waitForSubscriberCount(t, broker, 0)
	<-errCh
}

func TestSubscribeEventsReplaysAfterCursorAndStreamsLive(t *testing.T) {
	t.Parallel()

	st, broker, client := newTestEventServer(t)

	baseMs := time.Now().UnixMilli()
	ev1, err := events.Append(t.Context(), st, events.ContactRemoved("p1", "c1"), baseMs)
	if err != nil {
		t.Fatalf("append ev1: %v", err)
	}
	ev2, err := events.Append(t.Context(), st, events.ContactRemoved("p2", "c2"), baseMs+1)
	if err != nil {
		t.Fatalf("append ev2: %v", err)
	}

	streamCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	stream, err := client.SubscribeEvents(streamCtx, &wicketv1.SubscribeEventsRequest{
		AfterEventId: ev1.ID,
	})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	// Should receive StreamReady with the requested cursor, then replay ev2 immediately.
	ready, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected StreamReady, stream err: %v", err)
	}
	assertStreamReady(t, ready, ev1.ID)

	msg2, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected ev2, stream err: %v", err)
	}
	if msg2.GetEventId() != ev2.ID || msg2.GetContactRemoved().GetContactId() != "p2" {
		t.Fatalf("unexpected replayed event: %v", msg2)
	}

	// Now append live ev3 and expect it on the same stream.
	ev3, err := events.Append(t.Context(), st, events.ContactRemoved("p3", "c3"), baseMs+2)
	if err != nil {
		t.Fatalf("append ev3: %v", err)
	}

	msg3, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected ev3, stream err: %v", err)
	}
	if msg3.GetEventId() != ev3.ID || msg3.GetContactRemoved().GetContactId() != "p3" {
		t.Fatalf("unexpected live event: %v", msg3)
	}

	cancel()
	waitForSubscriberCount(t, broker, 0)
}

func TestSubscribeEventsPrunedCursorReturnsFailedPrecondition(t *testing.T) {
	t.Parallel()

	st, _, client := newTestEventServer(t)

	now := time.Now()
	oldMs := now.Add(-48 * time.Hour).UnixMilli()
	recentMs := now.UnixMilli()

	ids := make([]int64, 0, 5)
	for i := range 5 {
		ts := oldMs + int64(i)
		if i >= 3 {
			ts = recentMs + int64(i)
		}
		ev, err := events.Append(t.Context(), st, events.ContactRemoved("p", "c"), ts)
		if err != nil {
			t.Fatalf("append event %d: %v", i, err)
		}
		ids = append(ids, ev.ID)
	}

	// Prune events older than 24h while keeping at least 2 recent events (removes ids[0..2], keeps ids[3..4]).
	pruned, err := st.PruneEvents(t.Context(), store.PruneConfig{
		MaxAge:  24 * time.Hour,
		MinKeep: 2,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("PruneEvents: %v", err)
	}
	if pruned != 3 {
		t.Fatalf("pruned = %d, want 3", pruned)
	}

	// Cursor at ids[0] (next needed is ids[1], which was pruned) -> FailedPrecondition.
	stream, err := client.SubscribeEvents(t.Context(), &wicketv1.SubscribeEventsRequest{
		AfterEventId: ids[0],
	})
	if err != nil {
		t.Fatalf("SubscribeEvents call: %v", err)
	}
	if msg, recvErr := stream.Receive(); recvErr == nil {
		t.Fatalf("expected FailedPrecondition, got event %v", msg)
	} else if got := connect.CodeOf(recvErr); got != connect.CodeFailedPrecondition {
		t.Fatalf("error code = %v, want %v (err: %v)", got, connect.CodeFailedPrecondition, recvErr)
	}
	_ = stream.Close()

	// Cursor at ids[2] (next needed is ids[3] == minID, which is retained) -> succeeds and replays ids[3].
	streamCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	okStream, err := client.SubscribeEvents(streamCtx, &wicketv1.SubscribeEventsRequest{
		AfterEventId: ids[2],
	})
	if err != nil {
		t.Fatalf("SubscribeEvents boundary call: %v", err)
	}
	defer func() { _ = okStream.Close() }()
	okReady, err := okStream.Receive()
	if err != nil {
		t.Fatalf("expected StreamReady, got err: %v", err)
	}
	assertStreamReady(t, okReady, ids[2])
	okMsg, err := okStream.Receive()
	if err != nil {
		t.Fatalf("expected retained event ids[3], got err: %v", err)
	}
	if okMsg.GetEventId() != ids[3] {
		t.Fatalf("EventId = %d, want %d", okMsg.GetEventId(), ids[3])
	}
	cancel()

	// Prune ALL remaining rows (MinKeep: 0, future clock) -> empty table with after_event_id > 0 returns FailedPrecondition.
	if _, pruneErr := st.PruneEvents(t.Context(), store.PruneConfig{
		MaxAge:  time.Hour,
		MinKeep: 0,
		Now:     func() time.Time { return now.Add(2 * time.Hour) },
	}); pruneErr != nil {
		t.Fatalf("PruneEvents all: %v", pruneErr)
	}

	emptyStream, err := client.SubscribeEvents(t.Context(), &wicketv1.SubscribeEventsRequest{
		AfterEventId: ids[3],
	})
	if err != nil {
		t.Fatalf("SubscribeEvents empty pruned call: %v", err)
	}
	if msg, recvErr := emptyStream.Receive(); recvErr == nil {
		t.Fatalf("expected FailedPrecondition on empty pruned table, got %v", msg)
	} else if got := connect.CodeOf(recvErr); got != connect.CodeFailedPrecondition {
		t.Fatalf("error code = %v, want %v (err: %v)", got, connect.CodeFailedPrecondition, recvErr)
	}
	_ = emptyStream.Close()
}

func TestSubscribeEventsPrunedAfterEmptyTableStart(t *testing.T) {
	t.Parallel()

	st, broker, client := newTestEventServer(t)

	// Subscribe on an empty table so cursor starts at 0.
	streamCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	stream, err := client.SubscribeEvents(streamCtx, &wicketv1.SubscribeEventsRequest{
		AfterEventId: 0,
	})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	waitForSubscriberCount(t, broker, 1)

	ready, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected StreamReady, got err: %v", err)
	}
	assertStreamReady(t, ready, 0)

	// Insert and prune in one transaction so the subscriber never sees the
	// events before the prune.
	now := time.Now()
	oldMs := now.Add(-48 * time.Hour).UnixMilli()
	recentMs := now.UnixMilli()

	eventType, payload, err := events.Encode(events.ContactRemoved("p", "c"))
	if err != nil {
		t.Fatalf("events.Encode: %v", err)
	}
	var pruned int64
	err = st.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		for i := range 4 {
			ts := oldMs + int64(i)
			if i >= 2 {
				ts = recentMs + int64(i)
			}
			eventUID := uuid.NewV7().String()
			payloadCT, payloadNonce, encErr := st.EncryptEventPayload(eventUID, payload)
			if encErr != nil {
				return encErr
			}
			if _, insertErr := q.InsertEvent(t.Context(), sqlcgen.InsertEventParams{
				EventUid:          eventUID,
				EventType:         eventType,
				PayloadCiphertext: payloadCT,
				PayloadNonce:      payloadNonce,
				CreatedAt:         ts,
			}); insertErr != nil {
				return insertErr
			}
		}
		var pruneErr error
		pruned, pruneErr = q.PruneEventsBefore(t.Context(), sqlcgen.PruneEventsBeforeParams{
			CreatedAt: now.Add(-24 * time.Hour).UnixMilli(),
			Limit:     2,
		})
		return pruneErr
	})
	if err != nil {
		t.Fatalf("insert and prune: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned = %d, want 2", pruned)
	}

	// Wake the subscriber; cursor == 0 with MinID > 1 must return FailedPrecondition.
	broker.Notify(0)

	if msg, recvErr := stream.Receive(); recvErr == nil {
		t.Fatalf("expected FailedPrecondition, got event %v", msg)
	} else if got := connect.CodeOf(recvErr); got != connect.CodeFailedPrecondition {
		t.Fatalf("error code = %v, want %v (err: %v)", got, connect.CodeFailedPrecondition, recvErr)
	}
}

func TestSubscribeEventsNegativeCursorInvalidArgument(t *testing.T) {
	t.Parallel()

	_, _, client := newTestEventServer(t)

	stream, err := client.SubscribeEvents(t.Context(), &wicketv1.SubscribeEventsRequest{
		AfterEventId: -1,
	})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	if msg, recvErr := stream.Receive(); recvErr == nil {
		t.Fatalf("expected InvalidArgument, got %v", msg)
	} else if got := connect.CodeOf(recvErr); got != connect.CodeInvalidArgument {
		t.Fatalf("error code = %v, want %v (err: %v)", got, connect.CodeInvalidArgument, recvErr)
	}
	_ = stream.Close()
}

func TestSubscribeEventsEndsWhenSessionDeleted(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	st, broker, client := newTestEventServer(t, func(st *store.Store) connect.ServerInterceptor {
		authSvc, err := auth.NewService(st, auth.Config{PublicURL: "http://wicket.local"})
		if err != nil {
			t.Fatalf("auth.NewService: %v", err)
		}
		return authSvc.SessionInterceptor()
	})

	const token = "test-session-token"
	tokenHash := sha256.Sum256([]byte(token))
	nowMs := time.Now().UnixMilli()
	if _, err := st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash:  tokenHash[:],
		CreatedAt:  nowMs,
		ExpiresAt:  nowMs + time.Hour.Milliseconds(),
		LastSeenAt: nowMs,
	}); err != nil {
		t.Fatalf("InsertSession: %v", err)
	}

	callCtx, callInfo := connect.NewClientContext(ctx)
	callInfo.RequestHeader().Set("Cookie", "wicket_session="+token)
	stream, err := client.SubscribeEvents(callCtx, &wicketv1.SubscribeEventsRequest{})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	errCh := make(chan error, 1)
	go func() {
		for {
			if _, recvErr := stream.Receive(); recvErr != nil {
				errCh <- recvErr
				return
			}
		}
	}()

	waitForSubscriberCount(t, broker, 1)

	// The stream stays open over several re-check ticks while the session is valid.
	select {
	case err := <-errCh:
		t.Fatalf("stream ended with a valid session: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	if err := st.Writer().DeleteSessionByTokenHash(ctx, tokenHash[:]); err != nil {
		t.Fatalf("DeleteSessionByTokenHash: %v", err)
	}

	select {
	case err := <-errCh:
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("expected Unauthenticated, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end after the session was deleted")
	}
}

func TestSubscribeEventsEndsImmediatelyOnSessionChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// Use default 30s re-check tick so the test only passes if NotifySessionChange wakes the stream.
	st, broker, client := newTestEventServerWithTick(t, 0, func(st *store.Store) connect.ServerInterceptor {
		authSvc, err := auth.NewService(st, auth.Config{PublicURL: "http://wicket.local"})
		if err != nil {
			t.Fatalf("auth.NewService: %v", err)
		}
		return authSvc.SessionInterceptor()
	})

	const token = "test-session-immediate"
	tokenHash := sha256.Sum256([]byte(token))
	nowMs := time.Now().UnixMilli()
	if _, err := st.Writer().InsertSession(ctx, sqlcgen.InsertSessionParams{
		TokenHash:  tokenHash[:],
		CreatedAt:  nowMs,
		ExpiresAt:  nowMs + time.Hour.Milliseconds(),
		LastSeenAt: nowMs,
	}); err != nil {
		t.Fatalf("InsertSession: %v", err)
	}

	callCtx, callInfo := connect.NewClientContext(ctx)
	callInfo.RequestHeader().Set("Cookie", "wicket_session="+token)
	stream, err := client.SubscribeEvents(callCtx, &wicketv1.SubscribeEventsRequest{})
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer func() { _ = stream.Close() }()

	ready, err := stream.Receive()
	if err != nil {
		t.Fatalf("expected StreamReady, got err: %v", err)
	}
	assertStreamReady(t, ready, 0)

	receivedCh := make(chan *wicketv1.SubscribeEventsResponse, 1)
	errCh := make(chan error, 1)
	go func() {
		for {
			msg, recvErr := stream.Receive()
			if recvErr != nil {
				errCh <- recvErr
				return
			}
			receivedCh <- msg
		}
	}()

	waitForSubscriberCount(t, broker, 1)

	// A session change while this session is still valid must leave the stream open.
	broker.NotifySessionChange()
	liveEv, err := events.Append(ctx, st, events.ContactRemoved("p-still-valid", "c-1"), nowMs)
	if err != nil {
		t.Fatalf("append live event: %v", err)
	}
	select {
	case msg := <-receivedCh:
		if msg.GetEventId() != liveEv.ID || msg.GetContactRemoved().GetContactId() != "p-still-valid" {
			t.Fatalf("unexpected live event: %v", msg)
		}
	case recvErr := <-errCh:
		t.Fatalf("stream ended while session was still valid: %v", recvErr)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live event after benign NotifySessionChange")
	}

	if err := st.Writer().DeleteSessionByTokenHash(ctx, tokenHash[:]); err != nil {
		t.Fatalf("DeleteSessionByTokenHash: %v", err)
	}
	broker.NotifySessionChange()

	select {
	case err := <-errCh:
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("expected Unauthenticated, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not end immediately after NotifySessionChange")
	}
}

func TestBrokerClosedRejectsSubscribeAndLogsDroppedEphemeral(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	broker := events.NewBrokerWithLogger(logger)

	if got := broker.State(); got != events.BrokerOpen {
		t.Fatalf("initial State = %v, want BrokerOpen", got)
	}

	// Fill ephemeral buffer (capacity 8) and publish one more to verify drop warning log.
	ephCh, unsubEph, err := broker.SubscribeEphemeral()
	if err != nil {
		t.Fatalf("SubscribeEphemeral: %v", err)
	}
	defer unsubEph()

	ev := &wicketv1.SubscribeEventsResponse{
		Event: &wicketv1.SubscribeEventsResponse_StreamReady{
			StreamReady: &wicketv1.StreamReady{Cursor: 1},
		},
	}
	for range 9 {
		broker.PublishEphemeral(ev)
	}
	if len(ephCh) != 8 {
		t.Fatalf("ephemeral buffer len = %d, want 8", len(ephCh))
	}
	if !strings.Contains(logBuf.String(), "dropped ephemeral event") {
		t.Fatalf("expected warning log for dropped ephemeral event, got %q", logBuf.String())
	}

	// Close transitions broker to BrokerClosed and rejects all new Subscribe* calls.
	broker.Close()
	if got := broker.State(); got != events.BrokerClosed {
		t.Fatalf("State after Close = %v, want BrokerClosed", got)
	}
	if _, _, subErr := broker.Subscribe(); !errors.Is(subErr, events.ErrBrokerClosed) {
		t.Fatalf("Subscribe after Close = %v, want ErrBrokerClosed", subErr)
	}
	if _, _, subErr := broker.SubscribeSessionChange(); !errors.Is(subErr, events.ErrBrokerClosed) {
		t.Fatalf("SubscribeSessionChange after Close = %v, want ErrBrokerClosed", subErr)
	}
	if _, _, subErr := broker.SubscribeEphemeral(); !errors.Is(subErr, events.ErrBrokerClosed) {
		t.Fatalf("SubscribeEphemeral after Close = %v, want ErrBrokerClosed", subErr)
	}
}

func TestParseStreamCursor(t *testing.T) {
	t.Parallel()

	tail, err := events.ParseStreamCursor(0)
	if err != nil {
		t.Fatalf("ParseStreamCursor(0): %v", err)
	}
	if tail.Kind != events.CursorTail || tail.WireID() != 0 {
		t.Fatalf("ParseStreamCursor(0) = %+v, want CursorTail/0", tail)
	}

	after, err := events.ParseStreamCursor(42)
	if err != nil {
		t.Fatalf("ParseStreamCursor(42): %v", err)
	}
	if after.Kind != events.CursorAfter || after.WireID() != 42 {
		t.Fatalf("ParseStreamCursor(42) = %+v, want CursorAfter/42", after)
	}

	if _, negErr := events.ParseStreamCursor(-1); connect.CodeOf(negErr) != connect.CodeInvalidArgument {
		t.Fatalf("ParseStreamCursor(-1) code = %v, want InvalidArgument", connect.CodeOf(negErr))
	}
}
