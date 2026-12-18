package peer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	"testing"
	"time"

	"connectrpc.com/connect"

	wicketv1 "github.com/wicketchat/wicket/gen/wicket/v1"
	"github.com/wicketchat/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketchat/wicket/internal/events"
	"github.com/wicketchat/wicket/internal/peer"
	"github.com/wicketchat/wicket/internal/peerclient"
	"github.com/wicketchat/wicket/internal/peercrypto"
	"github.com/wicketchat/wicket/internal/store"
	"github.com/wicketchat/wicket/internal/store/sqlcgen"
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

type peerInstance struct {
	name   string
	store  *store.Store
	broker *recordingBroker
	svc    *peer.Service
	key    sqlcgen.ServerKey
	server *httptest.Server
}

type peerHandlerAdapter struct {
	wicketv1connect.UnimplementedPeerServiceHandler
	svc *peer.Service
}

func (a *peerHandlerAdapter) AcceptInvite(
	ctx context.Context,
	req *connect.Request[wicketv1.SignedEnvelope],
) (*connect.Response[wicketv1.SignedEnvelope], error) {
	return a.svc.AcceptInvite(ctx, req)
}

func newPeerInstance(t *testing.T, name string, port int, clock *testClock, netw *pipeNetwork) *peerInstance {
	t.Helper()

	broker := &recordingBroker{}
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), name+".db"), store.WithEventBroker(broker))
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

	svc, err := peer.NewService(st, peer.Config{
		PublicURL:  ts.URL,
		PeerClient: pc,
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatalf("NewService for %s: %v", name, err)
	}

	key, err := svc.EnsureServerKeys(t.Context())
	if err != nil {
		t.Fatalf("EnsureServerKeys for %s: %v", name, err)
	}

	mux := http.NewServeMux()
	path, peerHandler := peerclient.NewPeerServiceHandler(&peerHandlerAdapter{svc: svc})
	mux.Handle(path, peerHandler)
	handler = mux

	return &peerInstance{
		name:   name,
		store:  st,
		broker: broker,
		svc:    svc,
		key:    key,
		server: ts,
	}
}

func TestEnsureServerKeysIdempotent(t *testing.T) {
	t.Parallel()

	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	first, err := peer.EnsureServerKeys(t.Context(), st, nil, nil)
	if err != nil {
		t.Fatalf("first EnsureServerKeys: %v", err)
	}
	if first.SuiteID != peercrypto.SuiteIDMLDSA65Ed25519V1 {
		t.Fatalf("suite_id = %q, want %q", first.SuiteID, peercrypto.SuiteIDMLDSA65Ed25519V1)
	}
	if first.KeyID != peercrypto.KeyID(first.PublicKey) {
		t.Fatalf("key_id = %q, want %q", first.KeyID, peercrypto.KeyID(first.PublicKey))
	}

	// Sequential and concurrent calls must return the identical key.
	const callers = 8
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Go(func() {
			got, callErr := peer.EnsureServerKeys(t.Context(), st, nil, nil)
			if callErr != nil {
				errs <- callErr
				return
			}
			if got.ID != first.ID || got.KeyID != first.KeyID || !bytes.Equal(got.PublicKey, first.PublicKey) {
				errs <- errors.New("EnsureServerKeys returned a different key")
			}
		})
	}
	wg.Wait()
	close(errs)
	for callErr := range errs {
		t.Fatalf("concurrent EnsureServerKeys: %v", callErr)
	}

	allKeys, err := st.Reader().ListServerKeys(t.Context())
	if err != nil {
		t.Fatalf("ListServerKeys: %v", err)
	}
	if len(allKeys) != 1 {
		t.Fatalf("len(server_keys) = %d, want 1", len(allKeys))
	}
}

func TestTwoInstanceInviteLifecycleAndContactManagement(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20001, clock, netw)
	bob := newPeerInstance(t, "Bob", 20002, clock, netw)

	// 1. Alice creates an invite.
	createResp, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "Bob's phone",
	}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite: %v", err)
	}
	inv := createResp.Msg.GetInvite()
	if inv.GetLabel() != "Bob's phone" {
		t.Fatalf("invite label = %q, want %q", inv.GetLabel(), "Bob's phone")
	}
	wantExpiry := clock.Now().Add(24 * time.Hour).UnixMilli()
	if inv.GetExpiresAtUnixMs() != wantExpiry {
		t.Fatalf("expires_at = %d, want %d", inv.GetExpiresAtUnixMs(), wantExpiry)
	}

	// Verify only SHA-256 hash is persisted in invites.
	parsedInv, err := peercrypto.ParseInvite(createResp.Msg.GetInviteUrl())
	if err != nil {
		t.Fatalf("ParseInvite: %v", err)
	}
	storedInv, err := alice.store.Reader().GetInviteByPublicID(t.Context(), inv.GetId())
	if err != nil {
		t.Fatalf("GetInviteByPublicID: %v", err)
	}
	wantHash := sha256.Sum256([]byte(parsedInv.Token))
	if !bytes.Equal(storedInv.TokenHash, wantHash[:]) {
		t.Fatal("stored token_hash does not match SHA-256 of invite token")
	}

	// 2. Alice sees the pending invite in ListInvites.
	listInvResp, err := alice.svc.ListInvites(t.Context(), connect.NewRequest(&wicketv1.ListInvitesRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListInvites: %v", err)
	}
	if len(listInvResp.Msg.GetInvites()) != 1 || listInvResp.Msg.GetInvites()[0].GetId() != inv.GetId() {
		t.Fatalf("unexpected pending invites: %v", listInvResp.Msg.GetInvites())
	}

	// 3. Bob redeems Alice's invite URL.
	redeemResp, err := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: createResp.Msg.GetInviteUrl(),
	}))
	if err != nil {
		t.Fatalf("Bob.RedeemInvite: %v", err)
	}
	if redeemResp.Msg.GetConversationId() == "" {
		t.Fatal("expected non-empty conversation_id from RedeemInvite")
	}
	aliceContactOnBob := redeemResp.Msg.GetContact()
	if aliceContactOnBob.GetDisplayName() != "Alice" ||
		aliceContactOnBob.GetBaseUrl() != alice.server.URL ||
		aliceContactOnBob.GetKeyId() != alice.key.KeyID ||
		aliceContactOnBob.GetConversationId() != redeemResp.Msg.GetConversationId() {
		t.Fatalf("unexpected Alice contact on Bob: %+v", aliceContactOnBob)
	}

	// 4. Invite is consumed and no longer listed.
	listInvAfter, err := alice.svc.ListInvites(t.Context(), connect.NewRequest(&wicketv1.ListInvitesRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListInvites after redeem: %v", err)
	}
	if len(listInvAfter.Msg.GetInvites()) != 0 {
		t.Fatalf("expected 0 pending invites after redemption, got %d", len(listInvAfter.Msg.GetInvites()))
	}

	// 5. Re-using the consumed invite fails cleanly.
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: createResp.Msg.GetInviteUrl(),
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("re-redeem err code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}

	// 6. Both Alice and Bob see each other in ListContacts with eager DM conversations.
	aliceContacts, err := alice.svc.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListContacts: %v", err)
	}
	if len(aliceContacts.Msg.GetContacts()) != 1 {
		t.Fatalf("Alice contacts = %d, want 1", len(aliceContacts.Msg.GetContacts()))
	}
	bobContactOnAlice := aliceContacts.Msg.GetContacts()[0]
	if bobContactOnAlice.GetDisplayName() != "Bob" ||
		bobContactOnAlice.GetBaseUrl() != bob.server.URL ||
		bobContactOnAlice.GetKeyId() != bob.key.KeyID ||
		bobContactOnAlice.GetConversationId() == "" {
		t.Fatalf("unexpected Bob contact on Alice: %+v", bobContactOnAlice)
	}

	// 7. ContactAdded events were emitted and brokers notified on both instances.
	assertLastEventIsContactAdded(t, alice, bobContactOnAlice.GetId())
	assertLastEventIsContactAdded(t, bob, aliceContactOnBob.GetId())

	// 8. Bob removes Alice as a contact.
	if _, removeErr := bob.svc.RemoveContact(t.Context(), connect.NewRequest(&wicketv1.RemoveContactRequest{
		Id: aliceContactOnBob.GetId(),
	})); removeErr != nil {
		t.Fatalf("Bob.RemoveContact: %v", removeErr)
	}

	// Bob's contacts, peer_keys, and DM conversation are all deleted.
	bobContactsAfter, err := bob.svc.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Bob.ListContacts after remove: %v", err)
	}
	if len(bobContactsAfter.Msg.GetContacts()) != 0 {
		t.Fatalf("Bob contacts after remove = %d, want 0", len(bobContactsAfter.Msg.GetContacts()))
	}
	if _, keyErr := bob.store.Reader().GetPeerKeyByKeyID(t.Context(), alice.key.KeyID); !errors.Is(keyErr, sql.ErrNoRows) {
		t.Fatalf("expected Alice's peer_key deleted on Bob, got err = %v", keyErr)
	}
	if _, convErr := bob.store.Reader().GetConversationByPublicID(t.Context(), aliceContactOnBob.GetConversationId()); !errors.Is(convErr, sql.ErrNoRows) {
		t.Fatalf("expected DM conversation deleted on Bob, got err = %v", convErr)
	}

	// Bob emitted ContactRemoved; Alice was NOT notified.
	bobEvents, err := bob.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{ID: 0, Limit: 10})
	if err != nil {
		t.Fatalf("Bob ListEventsAfter: %v", err)
	}
	if len(bobEvents) != 2 {
		t.Fatalf("Bob event count = %d, want 2", len(bobEvents))
	}
	removedEv, err := events.Decode(bobEvents[1].ID, bobEvents[1].Payload)
	if err != nil {
		t.Fatalf("Decode ContactRemoved: %v", err)
	}
	if removedEv.GetContactRemoved().GetContactId() != aliceContactOnBob.GetId() ||
		removedEv.GetContactRemoved().GetConversationId() != aliceContactOnBob.GetConversationId() {
		t.Fatalf("unexpected ContactRemoved event: %+v", removedEv)
	}
	if len(bob.broker.IDs()) != 2 || bob.broker.IDs()[1] != bobEvents[1].ID {
		t.Fatalf("Bob broker IDs = %v, want second ID %d", bob.broker.IDs(), bobEvents[1].ID)
	}

	// Alice still has Bob (no remote notification on RemoveContact).
	aliceContactsStill, err := alice.svc.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListContacts: %v", err)
	}
	if len(aliceContactsStill.Msg.GetContacts()) != 1 {
		t.Fatalf("Alice should still have 1 contact, got %d", len(aliceContactsStill.Msg.GetContacts()))
	}

	// 9. Re-linking after RemoveContact using the raw invite code.
	createResp2, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "Re-link",
	}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite #2: %v", err)
	}

	relinkResp, err := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: createResp2.Msg.GetInviteCode(),
	}))
	if err != nil {
		t.Fatalf("Bob.RedeemInvite (re-link raw code): %v", err)
	}
	if relinkResp.Msg.GetConversationId() == "" {
		t.Fatal("expected non-empty conversation_id on re-link")
	}

	// Alice reuses her existing DM conversation with Bob rather than duplicating it.
	aliceContactsRelinked, err := alice.svc.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListContacts after relink: %v", err)
	}
	if len(aliceContactsRelinked.Msg.GetContacts()) != 1 {
		t.Fatalf("Alice contacts after relink = %d, want 1", len(aliceContactsRelinked.Msg.GetContacts()))
	}
	if aliceContactsRelinked.Msg.GetContacts()[0].GetConversationId() != bobContactOnAlice.GetConversationId() {
		t.Fatalf("Alice DM conversation changed on relink: got %q, want %q",
			aliceContactsRelinked.Msg.GetContacts()[0].GetConversationId(),
			bobContactOnAlice.GetConversationId(),
		)
	}
}

func TestInviteFailureCases(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20011, clock, netw)
	bob := newPeerInstance(t, "Bob", 20012, clock, netw)

	// 1. Invalid invite format.
	_, err := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: "not-a-valid-invite",
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid invite code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// 2. Self-invite rejection (URL and raw code).
	bobInv, err := bob.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{}))
	if err != nil {
		t.Fatalf("Bob.CreateInvite: %v", err)
	}
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: bobInv.Msg.GetInviteUrl(),
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("self-invite code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// 3. Revoked invite.
	revokedInv, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{Label: "Revoke me"}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite: %v", err)
	}
	if _, revokeErr := alice.svc.RevokeInvite(t.Context(), connect.NewRequest(&wicketv1.RevokeInviteRequest{
		Id: revokedInv.Msg.GetInvite().GetId(),
	})); revokeErr != nil {
		t.Fatalf("Alice.RevokeInvite: %v", revokeErr)
	}
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: revokedInv.Msg.GetInviteUrl(),
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("revoked invite code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}

	// 4. Fingerprint mismatch.
	validInv, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite: %v", err)
	}
	parsed, err := peercrypto.ParseInvite(validInv.Msg.GetInviteUrl())
	if err != nil {
		t.Fatalf("ParseInvite: %v", err)
	}
	wrongFingerprint := peercrypto.KeyID([]byte("different-host-public-key"))
	tamperedURL, err := peercrypto.FormatInviteURL(parsed.BaseURL, parsed.Token, wrongFingerprint)
	if err != nil {
		t.Fatalf("FormatInviteURL: %v", err)
	}
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: tamperedURL,
	}))
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("fingerprint mismatch code = %v (%v), want PermissionDenied", connect.CodeOf(err), err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "fingerprint") {
		t.Fatalf("expected plain-English fingerprint error, got %q", err.Error())
	}
	// Verify Bob did not persist Alice after fingerprint mismatch.
	bobContacts, err := bob.svc.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Bob.ListContacts: %v", err)
	}
	if len(bobContacts.Msg.GetContacts()) != 0 {
		t.Fatalf("expected 0 contacts on Bob after fingerprint mismatch, got %d", len(bobContacts.Msg.GetContacts()))
	}

	// 5. Expired invite.
	expInv, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{Label: "Expiring"}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite: %v", err)
	}
	clock.Advance(24*time.Hour + time.Second)
	pending, err := alice.svc.ListInvites(t.Context(), connect.NewRequest(&wicketv1.ListInvitesRequest{}))
	if err != nil {
		t.Fatalf("Alice.ListInvites: %v", err)
	}
	if len(pending.Msg.GetInvites()) != 0 {
		t.Fatalf("expected 0 pending invites after expiry, got %d", len(pending.Msg.GetInvites()))
	}
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: expInv.Msg.GetInviteUrl(),
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expired invite code = %v (%v), want FailedPrecondition", connect.CodeOf(err), err)
	}

	// 6. Unreachable peer returns Unavailable with plain-English message.
	unreachableURL, err := peercrypto.FormatInviteURL("https://127.0.0.1:29999", "dGVzdHRva2Vu", alice.key.KeyID)
	if err != nil {
		t.Fatalf("FormatInviteURL: %v", err)
	}
	_, err = bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: unreachableURL,
	}))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("unreachable peer code = %v (%v), want Unavailable", connect.CodeOf(err), err)
	}

	// 7. Direct AcceptInvite with tampered signature is rejected with Unauthenticated.
	coder := peercrypto.NewEnvelopeCoder(peercrypto.WithClock(clock.Now))
	signedReq, err := coder.SignMessage(
		wicketv1connect.PeerServiceAcceptInviteProcedure,
		peercrypto.DirectionRequest,
		bob.key.SuiteID,
		bob.key.KeyID,
		bob.key.PrivateKey,
		&wicketv1.AcceptInviteRequest{
			Token:       "some-token",
			BaseUrl:     bob.server.URL,
			DisplayName: "Bob",
			SuiteId:     bob.key.SuiteID,
			PublicKey:   bob.key.PublicKey,
		},
	)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	signedReq.Signature[len(signedReq.Signature)-1] ^= 0xff
	_, err = alice.svc.AcceptInvite(t.Context(), connect.NewRequest(signedReq))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("tampered AcceptInvite code = %v (%v), want Unauthenticated", connect.CodeOf(err), err)
	}
}

func assertLastEventIsContactAdded(t *testing.T, inst *peerInstance, wantContactID string) {
	t.Helper()

	rows, err := inst.store.Reader().ListEventsAfter(t.Context(), sqlcgen.ListEventsAfterParams{ID: 0, Limit: 10})
	if err != nil {
		t.Fatalf("%s ListEventsAfter: %v", inst.name, err)
	}
	if len(rows) == 0 {
		t.Fatalf("%s expected at least 1 event", inst.name)
	}
	last := rows[len(rows)-1]
	decoded, err := events.Decode(last.ID, last.Payload)
	if err != nil {
		t.Fatalf("%s Decode event: %v", inst.name, err)
	}
	added := decoded.GetContactAdded()
	if added == nil || added.GetContact().GetId() != wantContactID {
		t.Fatalf("%s last event = %+v, want ContactAdded(%q)", inst.name, decoded, wantContactID)
	}
	brokerIDs := inst.broker.IDs()
	if len(brokerIDs) == 0 || brokerIDs[len(brokerIDs)-1] != last.ID {
		t.Fatalf("%s broker IDs = %v, want last %d", inst.name, brokerIDs, last.ID)
	}
}

func TestRelinkWithRotatedKeyPrunesStalePeerKeys(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20021, clock, netw)
	bob := newPeerInstance(t, "Bob", 20022, clock, netw)

	oldBobKeyID := bob.key.KeyID

	// Initial link.
	inv1, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite #1: %v", err)
	}
	if _, redeemErr := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: inv1.Msg.GetInviteUrl(),
	})); redeemErr != nil {
		t.Fatalf("Bob.RedeemInvite #1: %v", redeemErr)
	}

	// Rotate Bob's active server key.
	suite, err := peercrypto.DefaultRegistry().Get(peercrypto.SuiteIDMLDSA65Ed25519V1)
	if err != nil {
		t.Fatalf("Get suite: %v", err)
	}
	newPub, newPriv, err := suite.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	newBobKeyID := peercrypto.KeyID(newPub)
	if _, insertErr := bob.store.Writer().InsertServerKey(t.Context(), sqlcgen.InsertServerKeyParams{
		SuiteID:    suite.ID(),
		KeyID:      newBobKeyID,
		PublicKey:  newPub,
		PrivateKey: newPriv,
		IsActive:   1,
		CreatedAt:  clock.Now().UnixMilli(),
	}); insertErr != nil {
		t.Fatalf("InsertServerKey: %v", insertErr)
	}

	// Re-link with rotated key.
	inv2, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite #2: %v", err)
	}
	if _, redeemErr := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: inv2.Msg.GetInviteUrl(),
	})); redeemErr != nil {
		t.Fatalf("Bob.RedeemInvite #2: %v", redeemErr)
	}

	// Alice must have pruned Bob's old key and pinned only the new key.
	if _, lookupErr := alice.store.Reader().GetPeerKeyByKeyID(t.Context(), oldBobKeyID); !errors.Is(lookupErr, sql.ErrNoRows) {
		t.Fatalf("expected old Bob key pruned on Alice, got err = %v", lookupErr)
	}
	bobPeer, err := alice.store.Reader().GetPeerByBaseURL(t.Context(), bob.server.URL)
	if err != nil {
		t.Fatalf("GetPeerByBaseURL: %v", err)
	}
	keys, err := alice.store.Reader().ListPeerKeysByPeerID(t.Context(), bobPeer.ID)
	if err != nil {
		t.Fatalf("ListPeerKeysByPeerID: %v", err)
	}
	if len(keys) != 1 || keys[0].KeyID != newBobKeyID {
		t.Fatalf("Alice's peer_keys for Bob = %+v, want single key %q", keys, newBobKeyID)
	}
}

func TestConcurrentInviteRedemption(t *testing.T) {
	t.Parallel()

	clock := newTestClock()
	netw := newPipeNetwork()
	alice := newPeerInstance(t, "Alice", 20031, clock, netw)
	bob := newPeerInstance(t, "Bob", 20032, clock, netw)

	inv, err := alice.svc.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{Label: "Race"}))
	if err != nil {
		t.Fatalf("Alice.CreateInvite: %v", err)
	}

	const racers = 8
	start := make(chan struct{})
	results := make(chan error, racers)

	var wg sync.WaitGroup
	for range racers {
		wg.Go(func() {
			<-start
			_, callErr := bob.svc.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
				Invite: inv.Msg.GetInviteUrl(),
			}))
			results <- callErr
		})
	}
	close(start)
	wg.Wait()
	close(results)

	var succeeded int
	var failedPrecondition int
	for callErr := range results {
		if callErr == nil {
			succeeded++
			continue
		}
		if connect.CodeOf(callErr) == connect.CodeFailedPrecondition {
			failedPrecondition++
			continue
		}
		t.Errorf("unexpected error from concurrent RedeemInvite: %v (code=%v)", callErr, connect.CodeOf(callErr))
	}

	if succeeded != 1 {
		t.Fatalf("succeeded = %d, want 1", succeeded)
	}
	if failedPrecondition != racers-1 {
		t.Fatalf("failedPrecondition = %d, want %d", failedPrecondition, racers-1)
	}
}
