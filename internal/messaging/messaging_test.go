package messaging_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/events"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/store/sqlcgen"
)

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(port int) *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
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

type pipeNetwork struct {
	mu        sync.RWMutex
	listeners map[string]*pipeListener
	pool      *x509.CertPool
}

func newPipeNetwork() *pipeNetwork {
	return &pipeNetwork{
		listeners: make(map[string]*pipeListener),
		pool:      x509.NewCertPool(),
	}
}

func (n *pipeNetwork) register(ln *pipeListener, cert *x509.Certificate) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listeners[ln.Addr().String()] = ln
	n.pool.AddCert(cert)
}

func (n *pipeNetwork) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.RLock()
	ln, ok := n.listeners[addr]
	n.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("no test server listening on %s", addr)
	}
	return ln.DialContext(ctx, network, addr)
}

func (n *pipeNetwork) tlsConfig() *tls.Config {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return &tls.Config{
		RootCAs:    n.pool,
		MinVersion: tls.VersionTLS12,
	}
}

type recordingBroker struct {
	mu  sync.Mutex
	ids []int64
}

func (b *recordingBroker) Notify(id int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ids = append(b.ids, id)
}

func (b *recordingBroker) IDs() []int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]int64, len(b.ids))
	copy(out, b.ids)
	return out
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type deliverHook func(ctx context.Context, req *wicketv1.SignedEnvelope, next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error)) (*wicketv1.SignedEnvelope, error)

type peerServiceMux struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	peerSvc *peer.Service
	msgSvc  *messaging.Service

	mu        sync.RWMutex
	hook      deliverHook
	groupHook deliverHook
}

func (m *peerServiceMux) SetDeliverHook(h deliverHook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hook = h
}

func (m *peerServiceMux) SetDeliverGroupHook(h deliverHook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groupHook = h
}

func (m *peerServiceMux) AcceptInvite(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	return m.peerSvc.AcceptInvite(ctx, req)
}

func (m *peerServiceMux) GetServerKey(
	ctx context.Context,
	req *wicketv1.GetServerKeyRequest,
) (*wicketv1.GetServerKeyResponse, error) {
	return m.peerSvc.GetServerKey(ctx, req)
}

func (m *peerServiceMux) DeliverMessage(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	m.mu.RLock()
	h := m.hook
	m.mu.RUnlock()
	if h != nil {
		return h(ctx, req, m.msgSvc.DeliverMessage)
	}
	return m.msgSvc.DeliverMessage(ctx, req)
}

func (m *peerServiceMux) DeliverGroupMessage(
	ctx context.Context,
	req *wicketv1.SignedEnvelope,
) (*wicketv1.SignedEnvelope, error) {
	m.mu.RLock()
	h := m.groupHook
	m.mu.RUnlock()
	if h != nil {
		return h(ctx, req, m.msgSvc.DeliverGroupMessage)
	}
	return m.msgSvc.DeliverGroupMessage(ctx, req)
}

type testNode struct {
	name          string
	store         *store.Store
	broker        *recordingBroker
	peerSvc       *peer.Service
	msgSvc        *messaging.Service
	worker        *messaging.OutboxWorker
	controlOutbox *controloutbox.Worker
	peerMux       *peerServiceMux
	peerClient    *peerclient.Client
	key           store.ServerKey
	server        *httptest.Server
}

type nodeOptions struct {
	maxWorkers     int
	backoff        func(attempt int64) time.Duration
	maxRetryWindow time.Duration
	pollInterval   time.Duration
}

func newTestNode(t *testing.T, name string, port int, clock *testClock, netw *pipeNetwork, opts ...nodeOptions) *testNode {
	t.Helper()

	var opt nodeOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	broker := &recordingBroker{}
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), name+".db"), store.WithEventBroker(broker), store.WithKEK(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatalf("open store for %s: %v", name, err)
	}
	t.Cleanup(func() { _ = st.Close() })

	nowMs := clock.Now().UnixMilli()
	if _, upsertErr := st.Writer().UpsertServerIdentity(t.Context(), sqlcgen.UpsertServerIdentityParams{
		DisplayName:   name,
		InitializedAt: sql.NullInt64{Int64: nowMs, Valid: true},
		CreatedAt:     nowMs,
		UpdatedAt:     nowMs,
	}); upsertErr != nil {
		t.Fatalf("upsert identity for %s: %v", name, upsertErr)
	}

	ln := newPipeListener(port)
	var handler http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	ts.Listener = ln
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(ts.Close)

	netw.register(ln, ts.Certificate())

	pc := peerclient.New(peerclient.Config{
		AllowPrivatePeers: true,
		TLSClientConfig:   netw.tlsConfig(),
		DialContext:       netw.dialContext,
	})

	peerSvc, err := peer.NewService(st, peer.Config{
		PublicURL:  ts.URL,
		PeerClient: pc,
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatalf("peer.NewService for %s: %v", name, err)
	}

	key, err := peerSvc.EnsureServerKeys(t.Context())
	if err != nil {
		t.Fatalf("EnsureServerKeys for %s: %v", name, err)
	}

	pollInterval := opt.pollInterval
	if pollInterval <= 0 {
		pollInterval = 25 * time.Millisecond
	}
	controlWorker, err := controloutbox.NewWorker(st, controloutbox.Config{
		PeerClient:    pc,
		IsOwnAudience: peerSvc.IsOwnAudience,
		PollInterval:  pollInterval,
		Now:           clock.Now,
	})
	if err != nil {
		t.Fatalf("controloutbox.NewWorker for %s: %v", name, err)
	}

	worker, err := messaging.NewOutboxWorker(st, messaging.OutboxConfig{
		PeerClient:     pc,
		IsOwnAudience:  peerSvc.IsOwnAudience,
		MaxWorkers:     opt.maxWorkers,
		MaxRetryWindow: opt.maxRetryWindow,
		PollInterval:   pollInterval,
		Now:            clock.Now,
		Backoff:        opt.backoff,
	})
	if err != nil {
		t.Fatalf("NewOutboxWorker for %s: %v", name, err)
	}

	msgSvc, err := messaging.NewService(st, messaging.Config{
		Waker:           worker,
		PeerKeyVerifier: controlWorker,
		IsOwnAudience:   peerSvc.IsOwnAudience,
		Now:             clock.Now,
	})
	if err != nil {
		t.Fatalf("messaging.NewService for %s: %v", name, err)
	}

	pMux := &peerServiceMux{
		peerSvc: peerSvc,
		msgSvc:  msgSvc,
	}

	httpMux := http.NewServeMux()
	path, peerHandler := peerclient.NewPeerServiceHandler(pMux)
	httpMux.Handle(path, peerHandler)
	handler = httpMux

	return &testNode{
		name:          name,
		store:         st,
		broker:        broker,
		peerSvc:       peerSvc,
		msgSvc:        msgSvc,
		worker:        worker,
		controlOutbox: controlWorker,
		peerMux:       pMux,
		peerClient:    pc,
		key:           key,
		server:        ts,
	}
}

func (n *testNode) startWorker(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.worker.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func linkNodes(t *testing.T, host, joiner *testNode) (hostConvID, joinerConvID string) {
	t.Helper()

	invResp, err := host.peerSvc.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
		Label: joiner.name,
	})
	if err != nil {
		t.Fatalf("%s CreateInvite: %v", host.name, err)
	}

	redeemResp, err := joiner.peerSvc.RedeemInvite(t.Context(), &wicketv1.RedeemInviteRequest{
		Invite: invResp.GetInviteUrl(),
	})
	if err != nil {
		t.Fatalf("%s RedeemInvite: %v", joiner.name, err)
	}

	contactsResp, err := host.peerSvc.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("%s ListContacts: %v", host.name, err)
	}
	for _, c := range contactsResp.GetContacts() {
		if c.GetKeyId() == joiner.key.KeyID {
			hostConvID = c.GetConversationId()
			break
		}
	}
	if hostConvID == "" {
		t.Fatalf("failed to resolve %s conversation with %s", host.name, joiner.name)
	}
	return hostConvID, redeemResp.GetConversationId()
}

func waitFor(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	for {
		if cond() {
			return
		}
		if t.Context().Err() != nil {
			t.Fatalf("timed out waiting for %s: %v", desc, t.Context().Err())
		}
		time.Sleep(5 * time.Millisecond) //nolint:forbidigo // polling helper
	}
}

func readDecodedEvents(t *testing.T, st *store.Store) []*wicketv1.SubscribeEventsResponse {
	t.Helper()
	rows, err := st.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{
		ID:    0,
		Limit: 200,
	})
	if err != nil {
		t.Fatalf("ListEventsAfterID: %v", err)
	}
	out := make([]*wicketv1.SubscribeEventsResponse, 0, len(rows))
	for _, row := range rows {
		ev, decErr := events.DecodeRow(st, row)
		if decErr != nil {
			t.Fatalf("decode event %d: %v", row.ID, decErr)
		}
		out = append(out, ev)
	}
	return out
}

func paddedTestCiphertext(label string) []byte {
	minLen := max(len(label), 1)
	paddedLen := ((minLen + peercrypto.PaddingBucketSize - 1) / peercrypto.PaddingBucketSize) * peercrypto.PaddingBucketSize
	ct := make([]byte, paddedLen+peercrypto.AEADTagSize)
	copy(ct, label)
	return ct
}

func testDMPayload(label string) *wicketv1.EncryptedPayload {
	return &wicketv1.EncryptedPayload{
		CipherSuite: peercrypto.CipherSuitePQXDHDR,
		Header:      []byte{1, 2, 3, 4},
		Nonce:       make([]byte, peercrypto.AEADNonceSize),
		Ciphertext:  paddedTestCiphertext(label),
	}
}

func testGroupPayload(label string) *wicketv1.EncryptedPayload {
	return &wicketv1.EncryptedPayload{
		CipherSuite: peercrypto.CipherSuiteSenderKey,
		Header:      make([]byte, peercrypto.SenderKeyHeaderBytes),
		Nonce:       make([]byte, peercrypto.AEADNonceSize),
		Ciphertext:  paddedTestCiphertext(label),
	}
}

func TestEndToEndMessagingAndQueries(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20001, clock, netw)
	bob := newTestNode(t, "Bob", 20002, clock, netw)
	charlie := newTestNode(t, "Charlie", 20003, clock, netw)

	aliceBobConv, bobAliceConv := linkNodes(t, alice, bob)
	clock.Advance(time.Second)
	aliceCharlieConv, _ := linkNodes(t, alice, charlie)

	alice.startWorker(t)
	bob.startWorker(t)

	// Send 4 messages from Alice to Bob (advancing clock between each).
	sentIDs := make([]string, 0, 4)
	for i := range 4 {
		clock.Advance(time.Second)
		body := fmt.Sprintf("hello bob %d", i+1)
		resp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
			ConversationId: aliceBobConv,
			TransitPayload: testDMPayload(body),
		})
		if err != nil {
			t.Fatalf("SendMessage %d: %v", i+1, err)
		}
		msg := resp.GetMessage()
		if msg.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
			t.Fatalf("expected initial status pending, got %v", msg.GetStatus())
		}
		if msg.GetDirection() != wicketv1.MessageDirection_MESSAGE_DIRECTION_OUTGOING {
			t.Fatalf("expected outgoing direction, got %v", msg.GetDirection())
		}
		if msg.GetTransitPayload().GetCipherSuite() != peercrypto.CipherSuitePQXDHDR {
			t.Fatalf("expected cipher_suite pqxdh-dr-v1, got %q", msg.GetTransitPayload().GetCipherSuite())
		}
		sentIDs = append(sentIDs, msg.GetId())
	}

	// Wait for all 4 messages to be marked sent on Alice and received on Bob.
	waitFor(t, "all 4 messages sent on Alice", func() bool {
		resp, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: aliceBobConv,
			Limit:          10,
		})
		if err != nil || len(resp.GetMessages()) != 4 {
			return false
		}
		for _, m := range resp.GetMessages() {
			if m.GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
				return false
			}
		}
		return true
	})

	waitFor(t, "all 4 messages received on Bob", func() bool {
		resp, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: bobAliceConv,
			Limit:          10,
		})
		return err == nil && len(resp.GetMessages()) == 4
	})

	// Bob replies to Alice.
	clock.Advance(time.Second)
	replyResp, err := bob.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: bobAliceConv,
		TransitPayload: testDMPayload("hi alice!"),
	})
	if err != nil {
		t.Fatalf("Bob SendMessage: %v", err)
	}
	replyID := replyResp.GetMessage().GetId()

	waitFor(t, "Bob reply received by Alice", func() bool {
		resp, listErr := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
			ConversationId: aliceBobConv,
			Limit:          1,
		})
		if listErr != nil || len(resp.GetMessages()) != 1 {
			return false
		}
		return resp.GetMessages()[0].GetId() == replyID
	})

	// Verify ListMessages cursor pagination (newest-first, page size 2 across 5 messages).
	page1, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: aliceBobConv,
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("ListMessages page 1: %v", err)
	}
	if !page1.GetHasMore() || len(page1.GetMessages()) != 2 {
		t.Fatalf("page 1: got %d messages, has_more=%v", len(page1.GetMessages()), page1.GetHasMore())
	}
	if page1.GetMessages()[0].GetId() != replyID ||
		page1.GetMessages()[0].GetDirection() != wicketv1.MessageDirection_MESSAGE_DIRECTION_INCOMING ||
		page1.GetMessages()[0].GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED {
		t.Fatalf("unexpected newest message: %+v", page1.GetMessages()[0])
	}
	if page1.GetMessages()[1].GetId() != sentIDs[3] {
		t.Fatalf("expected second newest message %s, got %s", sentIDs[3], page1.GetMessages()[1].GetId())
	}

	page2, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: aliceBobConv,
		BeforeId:       page1.GetMessages()[1].GetId(),
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("ListMessages page 2: %v", err)
	}
	if !page2.GetHasMore() || len(page2.GetMessages()) != 2 {
		t.Fatalf("page 2: got %d messages, has_more=%v", len(page2.GetMessages()), page2.GetHasMore())
	}
	if page2.GetMessages()[0].GetId() != sentIDs[2] || page2.GetMessages()[1].GetId() != sentIDs[1] {
		t.Fatalf("unexpected page 2 IDs: %s, %s", page2.GetMessages()[0].GetId(), page2.GetMessages()[1].GetId())
	}

	page3, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: aliceBobConv,
		BeforeId:       page2.GetMessages()[1].GetId(),
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("ListMessages page 3: %v", err)
	}
	if page3.GetHasMore() || len(page3.GetMessages()) != 1 || page3.GetMessages()[0].GetId() != sentIDs[0] {
		t.Fatalf("unexpected page 3: len=%d has_more=%v", len(page3.GetMessages()), page3.GetHasMore())
	}

	// Verify ListConversations ordering: Alice<->Bob has newer messages than Alice<->Charlie.
	convResp, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	convs := convResp.GetConversations()
	if len(convs) != 2 {
		t.Fatalf("expected 2 conversations, got %d", len(convs))
	}
	if convs[0].GetId() != aliceBobConv {
		t.Fatalf("expected Bob conversation first, got %s", convs[0].GetId())
	}
	if convs[0].GetPeer().GetDisplayName() != "Bob" || convs[0].GetPeer().GetKeyId() != bob.key.KeyID {
		t.Fatalf("unexpected Bob peer info: %+v", convs[0].GetPeer())
	}
	if convs[0].GetLastMessage().GetId() != replyID ||
		convs[0].GetLastMessage().GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_RECEIVED {
		t.Fatalf("unexpected Bob last_message: %+v", convs[0].GetLastMessage())
	}
	if convs[1].GetId() != aliceCharlieConv || convs[1].GetLastMessage() != nil {
		t.Fatalf("expected Charlie conversation second with nil last_message, got %+v", convs[1])
	}

	// Send a message to Charlie and verify Charlie moves to the top.
	clock.Advance(time.Second)
	if _, sendErr := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceCharlieConv,
		TransitPayload: testDMPayload("hey charlie"),
	}); sendErr != nil {
		t.Fatalf("SendMessage to Charlie: %v", sendErr)
	}
	convResp2, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations 2: %v", err)
	}
	if convResp2.GetConversations()[0].GetId() != aliceCharlieConv {
		t.Fatalf("expected Charlie conversation first after new message, got %s", convResp2.GetConversations()[0].GetId())
	}

	// Verify Alice's events include MessageCreated and MessageStatusChanged(sent).
	aliceEvents := readDecodedEvents(t, alice.store)
	var sawCreated, sawSent bool
	for _, ev := range aliceEvents {
		if mc := ev.GetMessageCreated(); mc != nil && mc.GetMessage().GetId() == sentIDs[0] {
			sawCreated = true
		}
		if msc := ev.GetMessageStatusChanged(); msc != nil &&
			msc.GetMessageId() == sentIDs[0] &&
			msc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT {
			sawSent = true
		}
	}
	if !sawCreated || !sawSent {
		t.Fatalf("expected MessageCreated (%v) and MessageStatusChanged(sent) (%v) for %s", sawCreated, sawSent, sentIDs[0])
	}
}

func TestBodyCapAndValidation(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20011, clock, netw)
	bob := newTestNode(t, "Bob", 20012, clock, netw)
	aliceBobConv, _ := linkNodes(t, alice, bob)

	// Missing transit_payload rejected.
	if _, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for missing transit_payload, got %v", err)
	}

	// Wrong cipher_suite rejected.
	if _, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testGroupPayload("wrong suite for dm"),
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for wrong cipher_suite, got %v", err)
	}

	// Oversized ciphertext rejected by SendMessage.
	oversized := &wicketv1.EncryptedPayload{
		CipherSuite: peercrypto.CipherSuitePQXDHDR,
		Header:      []byte{1, 2, 3},
		Nonce:       make([]byte, peercrypto.AEADNonceSize),
		Ciphertext:  make([]byte, peercrypto.MaxEncryptedPayloadBytes+1),
	}
	if _, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: oversized,
	}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for oversized ciphertext SendMessage, got %v", err)
	}

	// Exact max padded ciphertext succeeds on SendMessage.
	maxPaddedCT := ((peercrypto.MaxEncryptedPayloadBytes - peercrypto.AEADTagSize) / peercrypto.PaddingBucketSize) * peercrypto.PaddingBucketSize
	exactMax := &wicketv1.EncryptedPayload{
		CipherSuite: peercrypto.CipherSuitePQXDHDR,
		Header:      []byte{1, 2, 3},
		Nonce:       make([]byte, peercrypto.AEADNonceSize),
		Ciphertext:  make([]byte, maxPaddedCT+peercrypto.AEADTagSize),
	}
	alice.startWorker(t)
	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: exactMax,
	})
	if err != nil {
		t.Fatalf("expected max ciphertext SendMessage to succeed, got %v", err)
	}
	waitFor(t, "max ciphertext message sent", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), sendResp.GetMessage().GetId())
		return getErr == nil && m.Status == "sent"
	})

	// Oversized ciphertext rejected by DeliverMessage even with a valid signature.
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signedOversized, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.server.URL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    "oversized-msg-id",
			Payload:      oversized,
			SentAtUnixMs: clock.Now().UnixMilli(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage oversized: %v", err)
	}
	if _, err := bob.msgSvc.DeliverMessage(t.Context(), signedOversized); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for oversized DeliverMessage, got %v", err)
	}
}

func TestDeliverMessageRejectsUnknownKeyBeforePayloadParse(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20021, clock, netw)
	bob := newTestNode(t, "Bob", 20022, clock, netw)
	linkNodes(t, alice, bob)

	// Unknown key_id with intentionally corrupt non-protobuf payload must return
	// Unauthenticated (not InvalidArgument), proving key lookup happens before payload parsing.
	garbagePayload := []byte{0xff, 0xff, 0xfe, 0x00, 0x01}
	_, err := bob.msgSvc.DeliverMessage(t.Context(), &wicketv1.SignedEnvelope{
		SuiteId:       peercrypto.SuiteIDMLDSA65Ed25519V1,
		KeyId:         "unknown-key-id-never-registered",
		TimestampUnix: clock.Now().Unix(),
		Audience:      bob.server.URL,
		Payload:       garbagePayload,
		Signature:     []byte("not-a-real-signature"),
	})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for unknown key_id with garbage payload, got %v", err)
	}

	// Known key_id with valid signature over garbage protobuf payload returns InvalidArgument.
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signedGarbage, signErr := coder.SignEnvelope(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.server.URL,
		nil,
		garbagePayload,
	)
	if signErr != nil {
		t.Fatalf("SignEnvelope: %v", signErr)
	}
	if _, delErr := bob.msgSvc.DeliverMessage(t.Context(), signedGarbage); connect.CodeOf(delErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected InvalidArgument for authenticated garbage payload, got %v", delErr)
	}

	// Remove Alice from Bob's contacts; Alice's key is now deleted, so the exact
	// same signedGarbage envelope must now return Unauthenticated before payload parsing.
	contacts, err := bob.peerSvc.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil || len(contacts.GetContacts()) != 1 {
		t.Fatalf("Bob ListContacts: err=%v len=%d", err, len(contacts.GetContacts()))
	}
	if _, err := bob.peerSvc.RemoveContact(t.Context(), &wicketv1.RemoveContactRequest{
		Id: contacts.GetContacts()[0].GetId(),
	}); err != nil {
		t.Fatalf("Bob RemoveContact: %v", err)
	}

	if _, err := bob.msgSvc.DeliverMessage(t.Context(), signedGarbage); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated after contact removal, got %v", err)
	}
}

func TestDeliverMessageRefusesOtherAudience(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20501, clock, netw)
	bob := newTestNode(t, "Bob", 20502, clock, netw)
	_, bobAliceConv := linkNodes(t, alice, bob)

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signedReq, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		"https://carol.example.com",
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    "other-audience-msg",
			Payload:      testDMPayload("for Carol"),
			SentAtUnixMs: clock.Now().UnixMilli(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if _, err = bob.msgSvc.DeliverMessage(t.Context(), signedReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverMessage(other audience) code = %v (%v), want PermissionDenied", connect.CodeOf(err), err)
	}
	listResp, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobAliceConv,
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if n := len(listResp.GetMessages()); n != 0 {
		t.Fatalf("Bob stored %d messages, want 0", n)
	}
}

func TestDeliverMessageDeduplication(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20031, clock, netw)
	bob := newTestNode(t, "Bob", 20032, clock, netw)
	_, bobAliceConv := linkNodes(t, alice, bob)

	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signedReq, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		alice.key.SuiteID,
		alice.key.KeyID,
		alice.key.PrivateKey,
		bob.server.URL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    "dup-msg-001",
			Payload:      testDMPayload("deliver me twice"),
			SentAtUnixMs: clock.Now().UnixMilli(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}

	// First delivery.
	resp1, err := bob.msgSvc.DeliverMessage(t.Context(), signedReq)
	if err != nil {
		t.Fatalf("first DeliverMessage: %v", err)
	}
	var ack1 wicketv1.DeliverMessageResponse
	if verifyErr := coder.VerifyAndUnmarshal(
		resp1,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionResponse,
		bob.key.PublicKey,
		&ack1,
	); verifyErr != nil {
		t.Fatalf("verify first response: %v", verifyErr)
	}
	if ack1.GetMessageId() != "dup-msg-001" {
		t.Fatalf("unexpected ack1 message_id: %q", ack1.GetMessageId())
	}

	brokerCountAfterFirst := len(bob.broker.IDs())

	// Second delivery of the same message_id must succeed idempotently.
	resp2, err := bob.msgSvc.DeliverMessage(t.Context(), signedReq)
	if err != nil {
		t.Fatalf("second DeliverMessage: %v", err)
	}
	var ack2 wicketv1.DeliverMessageResponse
	if verifyErr := coder.VerifyAndUnmarshal(
		resp2,
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionResponse,
		bob.key.PublicKey,
		&ack2,
	); verifyErr != nil {
		t.Fatalf("verify second response: %v", verifyErr)
	}
	if ack2.GetMessageId() != "dup-msg-001" {
		t.Fatalf("unexpected ack2 message_id: %q", ack2.GetMessageId())
	}

	// Exactly 1 message row and 1 MessageCreated event on Bob.
	listResp, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobAliceConv,
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if len(listResp.GetMessages()) != 1 {
		t.Fatalf("expected 1 deduplicated message, got %d", len(listResp.GetMessages()))
	}

	if len(bob.broker.IDs()) != brokerCountAfterFirst {
		t.Fatalf("expected no additional broker notification on duplicate delivery (before=%d, after=%d)",
			brokerCountAfterFirst, len(bob.broker.IDs()))
	}

	var createdCount int
	for _, ev := range readDecodedEvents(t, bob.store) {
		if mc := ev.GetMessageCreated(); mc != nil && mc.GetMessage().GetId() == "dup-msg-001" {
			createdCount++
		}
	}
	if createdCount != 1 {
		t.Fatalf("expected 1 MessageCreated event, got %d", createdCount)
	}
}

func TestOutboxPermanentFailureFailsImmediately(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		setupFail func(t *testing.T, alice, bob *testNode, attempts *atomic.Int32)
		wantError string
	}{
		{
			name: "removed_contact_unauthenticated",
			setupFail: func(t *testing.T, _ *testNode, bob *testNode, attempts *atomic.Int32) {
				t.Helper()
				contacts, err := bob.peerSvc.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
				if err != nil || len(contacts.GetContacts()) != 1 {
					t.Fatalf("Bob ListContacts: err=%v len=%d", err, len(contacts.GetContacts()))
				}
				if _, err := bob.peerSvc.RemoveContact(t.Context(), &wicketv1.RemoveContactRequest{
					Id: contacts.GetContacts()[0].GetId(),
				}); err != nil {
					t.Fatalf("Bob RemoveContact: %v", err)
				}
				bob.peerMux.SetDeliverHook(func(
					ctx context.Context,
					req *wicketv1.SignedEnvelope,
					next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
				) (*wicketv1.SignedEnvelope, error) {
					attempts.Add(1)
					return next(ctx, req)
				})
			},
		},
		{
			name: "permission_denied",
			setupFail: func(_ *testing.T, _ *testNode, bob *testNode, attempts *atomic.Int32) {
				bob.peerMux.SetDeliverHook(func(
					_ context.Context,
					_ *wicketv1.SignedEnvelope,
					_ func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
				) (*wicketv1.SignedEnvelope, error) {
					attempts.Add(1)
					return nil, connect.NewError(connect.CodePermissionDenied, "blocked")
				})
			},
		},
		{
			name: "invalid_argument",
			setupFail: func(_ *testing.T, _ *testNode, bob *testNode, attempts *atomic.Int32) {
				bob.peerMux.SetDeliverHook(func(
					_ context.Context,
					_ *wicketv1.SignedEnvelope,
					_ func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
				) (*wicketv1.SignedEnvelope, error) {
					attempts.Add(1)
					return nil, connect.NewError(connect.CodeInvalidArgument, "bad payload")
				})
			},
		},
		{
			name: "wrong_request_hash",
			setupFail: func(_ *testing.T, _ *testNode, bob *testNode, attempts *atomic.Int32) {
				bob.peerMux.SetDeliverHook(func(
					ctx context.Context,
					req *wicketv1.SignedEnvelope,
					next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
				) (*wicketv1.SignedEnvelope, error) {
					attempts.Add(1)
					resp, err := next(ctx, req)
					if err == nil {
						resp.RequestHash[0] ^= 0xff
					}
					return resp, err
				})
			},
			wantError: "Peer response failed verification.",
		},
		{
			name: "wrong_response_audience",
			setupFail: func(_ *testing.T, _ *testNode, bob *testNode, attempts *atomic.Int32) {
				bob.peerMux.SetDeliverHook(func(
					ctx context.Context,
					req *wicketv1.SignedEnvelope,
					next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
				) (*wicketv1.SignedEnvelope, error) {
					attempts.Add(1)
					resp, err := next(ctx, req)
					if err == nil {
						resp.Audience = "https://carol.example.com"
					}
					return resp, err
				})
			},
			wantError: "Peer response failed verification.",
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clock := newTestClock()
			netw := newPipeNetwork()
			basePort := 20100 + idx*10

			alice := newTestNode(t, "Alice", basePort+1, clock, netw)
			bob := newTestNode(t, "Bob", basePort+2, clock, netw)
			aliceBobConv, _ := linkNodes(t, alice, bob)

			var attempts atomic.Int32
			tc.setupFail(t, alice, bob, &attempts)
			alice.startWorker(t)

			sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
				ConversationId: aliceBobConv,
				TransitPayload: testDMPayload("permanent fail test"),
			})
			if err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			msgID := sendResp.GetMessage().GetId()

			waitFor(t, "message marked failed", func() bool {
				m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
				return getErr == nil && m.Status == "failed" && strings.Contains(m.ErrorMessage, tc.wantError)
			})

			if got := attempts.Load(); got != 1 {
				t.Fatalf("expected exactly 1 attempt for permanent failure, got %d", got)
			}

			// Outbox must be empty.
			if _, err := alice.store.Reader().GetNextOutboxAttemptAt(t.Context()); !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("expected empty outbox after permanent failure, got err=%v", err)
			}

			// MessageStatusChanged(failed) event emitted.
			var sawFailed bool
			for _, ev := range readDecodedEvents(t, alice.store) {
				if msc := ev.GetMessageStatusChanged(); msc != nil &&
					msc.GetMessageId() == msgID &&
					msc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED &&
					msc.GetErrorMessage() != "" {
					sawFailed = true
				}
			}
			if !sawFailed {
				t.Fatalf("expected MessageStatusChanged(failed) event for %s", msgID)
			}
		})
	}
}

func TestOutboxTransientRetryAndManualRetryAfter24h(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20201, clock, netw, nodeOptions{
		backoff: func(attempt int64) time.Duration {
			return time.Duration(attempt) * time.Second
		},
		maxRetryWindow: 24 * time.Hour,
		pollInterval:   50 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20202, clock, netw)
	aliceBobConv, bobAliceConv := linkNodes(t, alice, bob)

	// Part 1: Transient failures recover on attempt 3.
	var failRemaining atomic.Int32
	failRemaining.Store(2)
	var attemptCount atomic.Int32

	bob.peerMux.SetDeliverHook(func(
		ctx context.Context,
		req *wicketv1.SignedEnvelope,
		next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		attemptCount.Add(1)
		if failRemaining.Add(-1) >= 0 {
			return nil, connect.NewError(connect.CodeUnavailable, "temporarily offline")
		}
		return next(ctx, req)
	})

	alice.startWorker(t)

	sendResp1, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testDMPayload("retry until recovered"),
	})
	if err != nil {
		t.Fatalf("SendMessage 1: %v", err)
	}
	msg1ID := sendResp1.GetMessage().GetId()

	// Wait for attempt 1 to fail and schedule retry at t+1s.
	waitFor(t, "attempt 1 recorded", func() bool {
		rows, listErr := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
			NextAttemptAt: clock.Now().Add(time.Hour).UnixMilli(),
			Limit:         10,
		})
		return listErr == nil && len(rows) == 1 && rows[0].Attempts == 1
	})

	// Advance clock by 1s and wake -> attempt 2 fails and schedules retry at +2s.
	clock.Advance(1 * time.Second)
	alice.worker.Wake()
	waitFor(t, "attempt 2 recorded", func() bool {
		rows, listErr := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
			NextAttemptAt: clock.Now().Add(time.Hour).UnixMilli(),
			Limit:         10,
		})
		return listErr == nil && len(rows) == 1 && rows[0].Attempts == 2
	})

	// Advance clock by 2s and wake -> attempt 3 succeeds!
	clock.Advance(2 * time.Second)
	alice.worker.Wake()
	waitFor(t, "message 1 sent after transient recovery", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msg1ID)
		return getErr == nil && m.Status == "sent"
	})
	if got := attemptCount.Load(); got != 3 {
		t.Fatalf("expected 3 delivery attempts for msg 1, got %d", got)
	}

	// RetryMessage on already-sent message must return FailedPrecondition.
	if _, retryErr := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msg1ID,
	}); connect.CodeOf(retryErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition retrying sent message, got %v", retryErr)
	}

	// RetryMessage on unknown message must return NotFound.
	if _, retryErr := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: "non-existent-message-id",
	}); connect.CodeOf(retryErr) != connect.CodeNotFound {
		t.Fatalf("expected NotFound retrying unknown message, got %v", retryErr)
	}

	// RetryMessage on incoming message on Bob must return FailedPrecondition.
	if _, retryErr := bob.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msg1ID,
	}); connect.CodeOf(retryErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition retrying incoming message, got %v", retryErr)
	}

	// Part 2: Exhaust 24h retry window -> failed -> manual RetryMessage -> pending -> sent.
	var alwaysFail atomic.Bool
	alwaysFail.Store(true)
	bob.peerMux.SetDeliverHook(func(
		ctx context.Context,
		req *wicketv1.SignedEnvelope,
		next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		if alwaysFail.Load() {
			return nil, connect.NewError(connect.CodeUnavailable, "still offline")
		}
		return next(ctx, req)
	})

	sendResp2, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testDMPayload("exhaust 24h then manual retry"),
	})
	if err != nil {
		t.Fatalf("SendMessage 2: %v", err)
	}
	msg2ID := sendResp2.GetMessage().GetId()

	// Wait for first transient failure.
	waitFor(t, "msg 2 first transient failure", func() bool {
		rows, listErr := alice.store.Reader().ListDueOutbox(t.Context(), sqlcgen.ListDueOutboxParams{
			NextAttemptAt: clock.Now().Add(time.Hour).UnixMilli(),
			Limit:         10,
		})
		return listErr == nil && len(rows) == 1 && rows[0].Attempts == 1
	})

	// Advance clock by 24h and wake -> window exhausted -> marked failed.
	clock.Advance(24 * time.Hour)
	alice.worker.Wake()
	waitFor(t, "msg 2 marked failed after 24h window", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msg2ID)
		return getErr == nil && m.Status == "failed"
	})

	// Peer comes back online; user triggers manual RetryMessage.
	alwaysFail.Store(false)
	retryResp, err := alice.msgSvc.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: msg2ID,
	})
	if err != nil {
		t.Fatalf("RetryMessage: %v", err)
	}
	if retryResp.GetMessage().GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
		t.Fatalf("expected RetryMessage to return pending status, got %v", retryResp.GetMessage().GetStatus())
	}

	waitFor(t, "msg 2 sent after manual retry", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msg2ID)
		return getErr == nil && m.Status == "sent"
	})

	// Confirm Bob received both messages.
	bobMsgs, err := bob.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobAliceConv,
		Limit:          10,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages: %v", err)
	}
	if len(bobMsgs.GetMessages()) != 2 {
		t.Fatalf("expected Bob to have 2 messages, got %d", len(bobMsgs.GetMessages()))
	}

	// Confirm Alice's event log recorded failed -> pending -> sent transitions for msg2ID.
	var transitions []wicketv1.MessageStatus
	for _, ev := range readDecodedEvents(t, alice.store) {
		if msc := ev.GetMessageStatusChanged(); msc != nil && msc.GetMessageId() == msg2ID {
			transitions = append(transitions, msc.GetStatus())
		}
	}
	expected := []wicketv1.MessageStatus{
		wicketv1.MessageStatus_MESSAGE_STATUS_FAILED,
		wicketv1.MessageStatus_MESSAGE_STATUS_PENDING,
		wicketv1.MessageStatus_MESSAGE_STATUS_SENT,
	}
	if len(transitions) != len(expected) {
		t.Fatalf("expected status transitions %v, got %v", expected, transitions)
	}
	for i := range expected {
		if transitions[i] != expected[i] {
			t.Fatalf("transition[%d]: expected %v, got %v", i, expected[i], transitions[i])
		}
	}
}

func TestOutboxWorkerBoundsConcurrencyAndTracksInFlight(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	const maxWorkers = 2
	alice := newTestNode(t, "Alice", 20301, clock, netw, nodeOptions{
		maxWorkers:   maxWorkers,
		pollInterval: 10 * time.Millisecond,
	})
	bob := newTestNode(t, "Bob", 20302, clock, netw)
	aliceBobConv, _ := linkNodes(t, alice, bob)

	entered := make(chan struct{}, 10)
	release := make(chan struct{})
	var active atomic.Int32
	var maxObserved atomic.Int32

	bob.peerMux.SetDeliverHook(func(
		ctx context.Context,
		req *wicketv1.SignedEnvelope,
		next func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		cur := active.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		entered <- struct{}{}
		<-release
		active.Add(-1)
		return next(ctx, req)
	})

	// Enqueue 4 messages before starting the worker.
	msgIDs := make([]string, 0, 4)
	for i := range 4 {
		resp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
			ConversationId: aliceBobConv,
			TransitPayload: testDMPayload(fmt.Sprintf("concurrent msg %d", i+1)),
		})
		if err != nil {
			t.Fatalf("SendMessage %d: %v", i+1, err)
		}
		msgIDs = append(msgIDs, resp.GetMessage().GetId())
	}

	alice.startWorker(t)

	// Wait for 2 workers to enter the hook.
	for range maxWorkers {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for concurrent workers to enter")
		}
	}

	// Trigger extra wakes while 2 workers are busy; concurrency must not exceed maxWorkers.
	alice.worker.Wake()
	alice.worker.Wake()

	// Release all deliveries and verify all 4 reach sent without exceeding maxWorkers.
	close(release)
	waitFor(t, "all 4 concurrent messages sent", func() bool {
		for _, id := range msgIDs {
			m, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), id)
			if err != nil || m.Status != "sent" {
				return false
			}
		}
		return true
	})

	if got := maxObserved.Load(); got > maxWorkers {
		t.Fatalf("expected at most %d concurrent deliveries, observed %d", maxWorkers, got)
	}

	if got := maxObserved.Load(); got > maxWorkers {
		t.Fatalf("expected max concurrency <= %d, observed %d", maxWorkers, got)
	}
}

func TestOutboxPermanentFailureTruncatesMultibyteAndInvalidUTF8Error(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()

	alice := newTestNode(t, "Alice", 20401, clock, netw)
	bob := newTestNode(t, "Bob", 20402, clock, netw)
	aliceBobConv, _ := linkNodes(t, alice, bob)

	// 200 copies of a 3-byte UTF-8 rune (600 bytes > 512) prefixed with invalid UTF-8 bytes.
	// Byte 512 lands inside a 3-byte rune if sliced naively, which would cause proto.Marshal
	// in events.InsertTx to fail and roll back markFailed.
	longMultibyteErr := string([]byte{0xff, 0xfe}) + strings.Repeat("日", 200)
	bob.peerMux.SetDeliverHook(func(
		_ context.Context,
		_ *wicketv1.SignedEnvelope,
		_ func(context.Context, *wicketv1.SignedEnvelope) (*wicketv1.SignedEnvelope, error),
	) (*wicketv1.SignedEnvelope, error) {
		return nil, connect.NewError(connect.CodePermissionDenied, longMultibyteErr)
	})

	alice.startWorker(t)

	sendResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testDMPayload("test utf8 error truncation"),
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	msgID := sendResp.GetMessage().GetId()

	waitFor(t, "message marked failed with truncated UTF-8 error", func() bool {
		m, getErr := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
		return getErr == nil && m.Status == "failed"
	})

	msgRow, err := alice.store.Reader().GetOwnerMessageByPublicID(t.Context(), msgID)
	if err != nil {
		t.Fatalf("GetOwnerMessageByPublicID: %v", err)
	}
	const wantLocalErr = "Peer denied permission for this request."
	if msgRow.ErrorMessage != wantLocalErr {
		t.Fatalf("error_message = %q, want fixed local string %q", msgRow.ErrorMessage, wantLocalErr)
	}
	if strings.Contains(msgRow.ErrorMessage, "é") {
		t.Fatalf("raw remote error text leaked into error_message: %q", msgRow.ErrorMessage)
	}

	var sawFailed bool
	for _, ev := range readDecodedEvents(t, alice.store) {
		if msc := ev.GetMessageStatusChanged(); msc != nil &&
			msc.GetMessageId() == msgID &&
			msc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED &&
			msc.GetErrorMessage() == wantLocalErr {
			sawFailed = true
		}
	}
	if !sawFailed {
		t.Fatalf("expected MessageStatusChanged(failed) event with fixed local error for %s", msgID)
	}
}

func TestDeliverMessageRejectsNonContactAndUnverifiedPeers(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))

	alice := newTestNode(t, "Alice", 20411, clock, netw)
	bob := newTestNode(t, "Bob", 20412, clock, netw)
	carol := newTestNode(t, "Carol", 20413, clock, netw)

	signDeliver := func(sender *testNode, targetBaseURL, msgID, body string) *wicketv1.SignedEnvelope {
		t.Helper()
		env, err := coder.SignMessage(
			wicketv1connect.PeerServiceDeliverMessageProcedure,
			peercrypto.DirectionRequest,
			sender.key.SuiteID,
			sender.key.KeyID,
			sender.key.PrivateKey,
			targetBaseURL,
			nil,
			&wicketv1.DeliverMessageRequest{
				MessageId:    msgID,
				Payload:      testDMPayload(body),
				SentAtUnixMs: clock.Now().UnixMilli(),
			},
		)
		if err != nil {
			t.Fatalf("SignMessage: %v", err)
		}
		return env
	}

	nowMs := clock.Now().UnixMilli()

	// 1. Verified group-only peer (is_contact = 0, valid peer_keys entry).
	bobURLCT, bobURLNonce, bobURLIdx, err := alice.store.EncryptPeerBaseURL(bob.server.URL)
	if err != nil {
		t.Fatalf("EncryptPeerBaseURL: %v", err)
	}
	bobNameCT, bobNameNonce, err := alice.store.EncryptPeerDisplayName(bobURLIdx, "Bob")
	if err != nil {
		t.Fatalf("EncryptPeerDisplayName: %v", err)
	}
	if err = alice.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		p, txErr := q.UpsertPeer(t.Context(), sqlcgen.UpsertPeerParams{
			PublicID:              "group-only-bob",
			BaseUrlCiphertext:     bobURLCT,
			BaseUrlNonce:          bobURLNonce,
			BaseUrlBlindIndex:     bobURLIdx,
			DisplayNameCiphertext: bobNameCT,
			DisplayNameNonce:      bobNameNonce,
			SupportedSuites:       peercrypto.SuiteIDMLDSA65Ed25519V1,
			CreatedAt:             nowMs,
			UpdatedAt:             nowMs,
		})
		if txErr != nil {
			return txErr
		}
		if _, txErr = q.UpsertPeerKey(t.Context(), sqlcgen.UpsertPeerKeyParams{
			PeerID:    p.ID,
			SuiteID:   bob.key.SuiteID,
			KeyID:     bob.key.KeyID,
			PublicKey: bob.key.PublicKey,
			CreatedAt: nowMs,
		}); txErr != nil {
			return txErr
		}
		return q.DowngradePeerToGroupOnly(t.Context(), sqlcgen.DowngradePeerToGroupOnlyParams{
			UpdatedAt: nowMs,
			ID:        p.ID,
		})
	}); err != nil {
		t.Fatalf("seed group-only bob: %v", err)
	}

	_, err = alice.msgSvc.DeliverMessage(t.Context(),
		signDeliver(bob, alice.server.URL, "msg-from-group-only", "hi"),
	)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverMessage from group-only peer code = %v, want PermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// 1b. Forged/corrupted signature claiming group-only peer's key_id must fail
	// authentication (Unauthenticated), not leak contact status (PermissionDenied).
	badSigEnv := signDeliver(bob, alice.server.URL, "msg-bad-sig-group-only", "forged")
	badSigEnv.Signature[0] ^= 0xff
	_, err = alice.msgSvc.DeliverMessage(t.Context(), badSigEnv)
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("DeliverMessage with bad signature from group-only peer code = %v, want Unauthenticated (err=%v)", connect.CodeOf(err), err)
	}

	// 2. Unverified pending peer (in group_pending_peers, NOT in peers).
	conv, err := alice.store.Writer().InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
		PublicID:  "grp-pending-carol",
		OwnRole:   "member",
		CreatedAt: nowMs,
		UpdatedAt: nowMs,
	})
	if err != nil {
		t.Fatalf("insert group conv: %v", err)
	}
	carolURLCT, carolURLNonce, carolURLIdx, carolErr := alice.store.EncryptPendingPeerBaseURL(conv.ID, carol.key.KeyID, carol.server.URL)
	if carolErr != nil {
		t.Fatalf("EncryptPendingPeerBaseURL: %v", carolErr)
	}
	carolNameCT, carolNameNonce, carolNameErr := alice.store.EncryptPendingPeerDisplayName(conv.ID, carol.key.KeyID, "Carol")
	if carolNameErr != nil {
		t.Fatalf("EncryptPendingPeerDisplayName: %v", carolNameErr)
	}
	if _, err = alice.store.Writer().UpsertGroupPendingPeer(t.Context(), sqlcgen.UpsertGroupPendingPeerParams{
		ConversationID:        conv.ID,
		ExpectedKeyID:         carol.key.KeyID,
		BaseUrlCiphertext:     carolURLCT,
		BaseUrlNonce:          carolURLNonce,
		BaseUrlBlindIndex:     carolURLIdx,
		DisplayNameCiphertext: carolNameCT,
		DisplayNameNonce:      carolNameNonce,
		NextAttemptAt:         nowMs + int64(time.Hour/time.Millisecond),
		CreatedAt:             nowMs,
	}); err != nil {
		t.Fatalf("seed pending carol: %v", err)
	}

	_, err = alice.msgSvc.DeliverMessage(t.Context(),
		signDeliver(carol, alice.server.URL, "msg-from-unverified", "hi"),
	)
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("DeliverMessage from unverified pending peer code = %v, want Unauthenticated (err=%v)", connect.CodeOf(err), err)
	}

	// 3. Linked contact downgraded via RemoveContact while in a group conversation.
	dave := newTestNode(t, "Dave", 20414, clock, netw)
	linkNodes(t, alice, dave)

	davePeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(dave.server.URL))
	if err != nil {
		t.Fatalf("GetPeerByBaseURL(dave): %v", err)
	}
	if err = alice.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		grp, txErr := q.InsertConversation(t.Context(), sqlcgen.InsertConversationParams{
			PublicID:  "grp-shared",
			Kind:      "group",
			CreatedAt: nowMs,
			UpdatedAt: nowMs,
		})
		if txErr != nil {
			return txErr
		}
		return q.InsertConversationMember(t.Context(), sqlcgen.InsertConversationMemberParams{
			ConversationID: grp.ID,
			PeerID:         davePeer.ID,
			CreatedAt:      nowMs,
		})
	}); err != nil {
		t.Fatalf("seed shared group for dave: %v", err)
	}

	if _, err = alice.peerSvc.RemoveContact(t.Context(), &wicketv1.RemoveContactRequest{
		Id: davePeer.PublicID,
	}); err != nil {
		t.Fatalf("RemoveContact(dave): %v", err)
	}

	// Dave's key is still in peer_keys, but DeliverMessage must reject because is_contact = 0.
	_, err = alice.msgSvc.DeliverMessage(t.Context(),
		signDeliver(dave, alice.server.URL, "msg-after-downgrade", "still here?"),
	)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("DeliverMessage after group downgrade code = %v, want PermissionDenied (err=%v)", connect.CodeOf(err), err)
	}

	// Verify no incoming message was persisted for any of the rejected deliveries.
	for _, msgID := range []string{"msg-from-group-only", "msg-from-unverified", "msg-after-downgrade"} {
		count, countErr := alice.store.Reader().CountMessagesByPublicID(t.Context(), msgID)
		if countErr != nil {
			t.Fatalf("CountMessagesByPublicID(%s): %v", msgID, countErr)
		}
		if count != 0 {
			t.Fatalf("message %s was unexpectedly persisted (count=%d)", msgID, count)
		}
	}
}

func TestSendMessageGroupAndListConversationsPeerDMOnly(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newTestNode(t, "Alice", 20420, clock, netw)
	bob := newTestNode(t, "Bob", 20421, clock, netw)
	linkNodes(t, alice, bob)

	bobPeer, err := alice.store.Reader().GetPeerByBaseURLBlindIndex(t.Context(), alice.store.PeerBaseURLBlindIndex(bob.server.URL))
	if err != nil {
		t.Fatalf("GetPeerByBaseURL(bob): %v", err)
	}

	nowMs := clock.Now().UnixMilli()
	if err = alice.store.WithTx(t.Context(), func(q *sqlcgen.Queries) error {
		grp, txErr := q.InsertGroupConversation(t.Context(), sqlcgen.InsertGroupConversationParams{
			PublicID:               "grp-conv-1",
			OwnRole:                "admin",
			BaseSnapshotCiphertext: nil,
			BaseSnapshotNonce:      nil,
			LeftAt:                 sql.NullInt64{},
			CreatedAt:              nowMs + 1000,
			UpdatedAt:              nowMs + 1000,
		})
		if txErr != nil {
			return txErr
		}
		return q.UpsertConversationMemberRole(t.Context(), sqlcgen.UpsertConversationMemberRoleParams{
			ConversationID: grp.ID,
			PeerID:         bobPeer.ID,
			Role:           "member",
			CreatedAt:      nowMs + 1000,
		})
	}); err != nil {
		t.Fatalf("seed group conversation: %v", err)
	}

	// SendMessage on an active group conversation creates a pending message with pending_count = 1.
	sendResp, sendErr := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: "grp-conv-1",
		TransitPayload: testGroupPayload("hello group"),
	})
	if sendErr != nil {
		t.Fatalf("SendMessage(group): %v", sendErr)
	}
	if sendResp.GetMessage().GetPendingCount() != 1 ||
		sendResp.GetMessage().GetDeliveredCount() != 0 ||
		sendResp.GetMessage().GetFailedCount() != 0 {
		t.Fatalf("unexpected SendMessage(group) delivery counts: %+v", sendResp.GetMessage())
	}

	// ListConversations must populate Peer only for DM conversations, and group metadata + last_message counts for groups.
	resp, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	var sawDM, sawGroup bool
	for _, conv := range resp.GetConversations() {
		switch conv.GetKind() {
		case "dm":
			sawDM = true
			if conv.GetPeer() == nil {
				t.Fatalf("DM conversation %s missing peer", conv.GetId())
			}
		case "group":
			sawGroup = true
			if conv.GetPeer() != nil {
				t.Fatalf("group conversation %s unexpectedly populated peer: %+v", conv.GetId(), conv.GetPeer())
			}
			if conv.GetOwnRole() != "admin" || conv.GetMemberCount() != 2 || conv.GetLeftAtUnixMs() != 0 {
				t.Fatalf("unexpected group conversation metadata: %+v", conv)
			}
			if conv.GetLastMessage() == nil || conv.GetLastMessage().GetPendingCount() != 1 {
				t.Fatalf("unexpected group last_message: %+v", conv.GetLastMessage())
			}
		}
	}
	if !sawDM || !sawGroup {
		t.Fatalf("sawDM=%v sawGroup=%v, want both true", sawDM, sawGroup)
	}
}

func TestDeliverMessagePersistsAndReturnsSignedEnvelopeAndPeerKeys(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))

	alice := newTestNode(t, "Alice", 20430, clock, netw)
	bob := newTestNode(t, "Bob", 20431, clock, netw)
	aliceBobConv, _ := linkNodes(t, alice, bob)

	// Outgoing message has no SignedEnvelope.
	outResp, err := alice.msgSvc.SendMessage(t.Context(), &wicketv1.SendMessageRequest{
		ConversationId: aliceBobConv,
		TransitPayload: testDMPayload("outgoing"),
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if outResp.GetMessage().GetSignedEnvelope() != nil {
		t.Fatalf("outgoing message unexpectedly has SignedEnvelope: %+v", outResp.GetMessage().GetSignedEnvelope())
	}

	// Incoming DM persists and returns exact SignedEnvelope.
	env, err := coder.SignMessage(
		wicketv1connect.PeerServiceDeliverMessageProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		alice.server.URL,
		nil,
		&wicketv1.DeliverMessageRequest{
			MessageId:    "dm-signed-env-1",
			Payload:      testDMPayload("incoming"),
			SentAtUnixMs: clock.Now().UnixMilli(),
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if _, err = alice.msgSvc.DeliverMessage(t.Context(), env); err != nil {
		t.Fatalf("DeliverMessage: %v", err)
	}

	convs, err := alice.msgSvc.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(convs.GetConversations()) != 1 {
		t.Fatalf("conversations = %d, want 1", len(convs.GetConversations()))
	}
	peer := convs.GetConversations()[0].GetPeer()
	if !bytes.Equal(peer.GetPublicKey(), bob.key.PublicKey) || peer.GetSuiteId() != bob.key.SuiteID || len(peer.GetServerKeys()) != 1 {
		t.Fatalf("unexpected Contact server keys: pub=%d suite=%q keys=%d", len(peer.GetPublicKey()), peer.GetSuiteId(), len(peer.GetServerKeys()))
	}
	lastEnv := convs.GetConversations()[0].GetLastMessage().GetSignedEnvelope()
	if lastEnv == nil || !bytes.Equal(lastEnv.GetSignature(), env.GetSignature()) || !bytes.Equal(lastEnv.GetPayload(), env.GetPayload()) {
		t.Fatalf("last_message SignedEnvelope mismatch: got %+v", lastEnv)
	}

	msgs, err := alice.msgSvc.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{ConversationId: aliceBobConv})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	var gotEnv *wicketv1.SignedEnvelope
	for _, m := range msgs.GetMessages() {
		if m.GetId() == "dm-signed-env-1" {
			gotEnv = m.GetSignedEnvelope()
		}
	}
	if gotEnv == nil {
		t.Fatal("ListMessages missing SignedEnvelope on incoming DM")
	}
	if gotEnv.GetSuiteId() != env.GetSuiteId() ||
		gotEnv.GetKeyId() != env.GetKeyId() ||
		gotEnv.GetTimestampUnix() != env.GetTimestampUnix() ||
		gotEnv.GetAudience() != env.GetAudience() ||
		!bytes.Equal(gotEnv.GetPayload(), env.GetPayload()) ||
		!bytes.Equal(gotEnv.GetSignature(), env.GetSignature()) {
		t.Fatalf("ListMessages SignedEnvelope mismatch: got=%+v want=%+v", gotEnv, env)
	}
	if verifyErr := coder.VerifyEnvelope(gotEnv, wicketv1connect.PeerServiceDeliverMessageProcedure, peercrypto.DirectionRequest, peer.GetPublicKey()); verifyErr != nil {
		t.Fatalf("VerifyEnvelope using Contact.PublicKey failed: %v", verifyErr)
	}

	var sawEventEnv bool
	for _, ev := range readDecodedEvents(t, alice.store) {
		msg := ev.GetMessageCreated().GetMessage()
		if msg != nil && msg.GetId() == "dm-signed-env-1" {
			if !bytes.Equal(msg.GetSignedEnvelope().GetSignature(), env.GetSignature()) {
				t.Fatalf("MessageCreated SignedEnvelope mismatch")
			}
			if msg.GetSenderPeerId() != peer.GetId() {
				t.Fatalf("MessageCreated SenderPeerId = %q, want %q", msg.GetSenderPeerId(), peer.GetId())
			}
			if msg.GetSenderKeyId() != bob.key.KeyID {
				t.Fatalf("MessageCreated SenderKeyId = %q, want %q", msg.GetSenderKeyId(), bob.key.KeyID)
			}
			if msg.GetSenderDisplayName() != "Bob" {
				t.Fatalf("MessageCreated SenderDisplayName = %q, want %q", msg.GetSenderDisplayName(), "Bob")
			}
			if msg.GetSenderBaseUrl() != bob.server.URL {
				t.Fatalf("MessageCreated SenderBaseUrl = %q, want %q", msg.GetSenderBaseUrl(), bob.server.URL)
			}
			sawEventEnv = true
		}
	}
	if !sawEventEnv {
		t.Fatal("MessageCreated event missing for incoming DM")
	}
}
