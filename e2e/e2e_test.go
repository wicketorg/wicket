//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	json "encoding/json/v2"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	wicketv1 "github.com/wicketorg/wicket/gen/wicket/v1"
	"github.com/wicketorg/wicket/gen/wicket/v1/wicketv1connect"
	"github.com/wicketorg/wicket/internal/controloutbox"
	"github.com/wicketorg/wicket/internal/messaging"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/server"
	"github.com/wicketorg/wicket/internal/webauthntest"
)

type pipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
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

type testMesh struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPool *x509.CertPool

	mu          sync.RWMutex
	listeners   map[string]*pipeListener
	offline     map[string]bool
	attempts    map[string]int
	owners      int
	wireCapture *wireCapture
}

type captureEntry struct {
	mu                     sync.Mutex
	buf                    bytes.Buffer
	body                   bytes.Buffer
	url                    string
	contentEncoding        string
	connectContentEncoding string
	contentType            string
}

func (e *captureEntry) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.buf.Write(p)
}

func (e *captureEntry) writeBody(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = e.buf.Write(p)
	return e.body.Write(p)
}

func (e *captureEntry) snapshot() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return bytes.Clone(e.buf.Bytes())
}

type capturedWireBody struct {
	URL                    string
	ContentEncoding        string
	ConnectContentEncoding string
	ContentType            string
	Body                   []byte
}

func (e *captureEntry) snapshotBody() capturedWireBody {
	e.mu.Lock()
	defer e.mu.Unlock()
	return capturedWireBody{
		URL:                    e.url,
		ContentEncoding:        e.contentEncoding,
		ConnectContentEncoding: e.connectContentEncoding,
		ContentType:            e.contentType,
		Body:                   bytes.Clone(e.body.Bytes()),
	}
}

type captureReadCloser struct {
	rc    io.ReadCloser
	entry *captureEntry
}

func (c *captureReadCloser) Read(p []byte) (int, error) {
	n, err := c.rc.Read(p)
	if n > 0 {
		_, _ = c.entry.writeBody(p[:n])
	}
	return n, err
}

func (c *captureReadCloser) Close() error {
	return c.rc.Close()
}

type wireCapture struct {
	mu      sync.Mutex
	entries []*captureEntry
}

func (wc *wireCapture) newEntry(rawURL string, hdr http.Header) *captureEntry {
	e := &captureEntry{
		url:                    rawURL,
		contentEncoding:        hdr.Get("Content-Encoding"),
		connectContentEncoding: hdr.Get("Connect-Content-Encoding"),
		contentType:            hdr.Get("Content-Type"),
	}
	wc.mu.Lock()
	wc.entries = append(wc.entries, e)
	wc.mu.Unlock()
	return e
}

func (wc *wireCapture) snapshot() [][]byte {
	wc.mu.Lock()
	entries := slices.Clone(wc.entries)
	wc.mu.Unlock()
	out := make([][]byte, 0, len(entries))
	for _, e := range entries {
		if b := e.snapshot(); len(b) > 0 {
			out = append(out, b)
		}
	}
	return out
}

func (wc *wireCapture) snapshotBodies() []capturedWireBody {
	wc.mu.Lock()
	entries := slices.Clone(wc.entries)
	wc.mu.Unlock()
	out := make([]capturedWireBody, 0, len(entries))
	for _, e := range entries {
		if b := e.snapshotBody(); len(b.Body) > 0 {
			out = append(out, b)
		}
	}
	return out
}

func (wc *wireCapture) roundTrip(base http.RoundTripper, req *http.Request) (*http.Response, error) {
	reqEntry := wc.newEntry(req.URL.String(), req.Header)
	_, _ = fmt.Fprintf(reqEntry, "%s %s\n", req.Method, req.URL.String())
	for k, vals := range req.Header {
		for _, v := range vals {
			_, _ = fmt.Fprintf(reqEntry, "%s: %s\n", k, v)
		}
	}
	_, _ = fmt.Fprint(reqEntry, "\n")
	if req.Body != nil && req.Body != http.NoBody {
		req = req.Clone(req.Context())
		origBody := req.Body
		req.Body = &captureReadCloser{rc: origBody, entry: reqEntry}
		if req.GetBody != nil {
			origGetBody := req.GetBody
			req.GetBody = func() (io.ReadCloser, error) {
				rc, err := origGetBody()
				if err != nil {
					return nil, err
				}
				return &captureReadCloser{rc: rc, entry: wc.newEntry(req.URL.String(), req.Header)}, nil
			}
		}
	}

	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	respEntry := wc.newEntry(req.URL.String(), resp.Header)
	_, _ = fmt.Fprintf(respEntry, "%d %s\n", resp.StatusCode, resp.Status)
	for k, vals := range resp.Header {
		for _, v := range vals {
			_, _ = fmt.Fprintf(respEntry, "%s: %s\n", k, v)
		}
	}
	_, _ = fmt.Fprint(respEntry, "\n")
	if resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = &captureReadCloser{rc: resp.Body, entry: respEntry}
	}
	return resp, nil
}

func (m *testMesh) enableWireCapture() *wireCapture {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.wireCapture == nil {
		m.wireCapture = &wireCapture{}
	}
	return m.wireCapture
}

func newTestMesh(t *testing.T) *testMesh {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Wicket E2E Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	return &testMesh{
		caCert:    caCert,
		caKey:     caKey,
		caPool:    pool,
		listeners: make(map[string]*pipeListener),
		offline:   make(map[string]bool),
		attempts:  make(map[string]int),
	}
}

func (m *testMesh) signLeafCert(t *testing.T, host string) tls.Certificate {
	t.Helper()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key for %s: %v", host, err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, m.caCert, &leafKey.PublicKey, m.caKey)
	if err != nil {
		t.Fatalf("create leaf cert for %s: %v", host, err)
	}

	return tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}
}

func (m *testMesh) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	m.mu.RLock()
	ln := m.listeners[host]
	m.mu.RUnlock()
	if ln == nil {
		return nil, fmt.Errorf("unknown test mesh host %q", host)
	}
	return ln.DialContext(ctx, network, addr)
}

func (m *testMesh) SetOffline(host string, offline bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.offline[host] = offline
	if offline {
		m.attempts[host] = 0
	}
}

func (m *testMesh) OfflineAttempts(host string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.attempts[host]
}

func (m *testMesh) newBaseTransport() *http.Transport {
	return &http.Transport{
		DialContext:       m.DialContext,
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			RootCAs:    m.caPool,
			MinVersion: tls.VersionTLS12,
		},
	}
}

type meshPeerTransport struct {
	mesh *testMesh
	base *http.Transport
}

func (tr *meshPeerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()

	tr.mesh.mu.Lock()
	offline := tr.mesh.offline[host]
	if offline {
		tr.mesh.attempts[host]++
	}
	capture := tr.mesh.wireCapture
	tr.mesh.mu.Unlock()

	if offline {
		body := `{"code":"unavailable","message":"peer temporarily offline"}`
		return &http.Response{
			StatusCode:    http.StatusServiceUnavailable,
			Status:        "503 Service Unavailable",
			Proto:         "HTTP/2.0",
			ProtoMajor:    2,
			ProtoMinor:    0,
			Header:        http.Header{"Content-Type": []string{"application/json"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	}

	if capture != nil {
		return capture.roundTrip(tr.base, req)
	}
	return tr.base.RoundTrip(req)
}

type e2eNode struct {
	host       string
	baseURL    string
	dataDir    string
	outboxCfg  *messaging.OutboxConfig
	app        *server.App
	srv        *httptest.Server
	httpCli    *http.Client
	peerBaseTr *http.Transport
	authCli    wicketv1connect.AuthServiceClient
	clientCli  wicketv1connect.ClientServiceClient
	webauthn   *webauthntest.Authenticator
	e2ee       *e2eeOracle
}

func (m *testMesh) addNode(t *testing.T, host string) *e2eNode {
	return m.addNodeWithOutbox(t, host, nil)
}

func (m *testMesh) addNodeWithOutbox(t *testing.T, host string, outboxCfg *messaging.OutboxConfig) *e2eNode {
	t.Helper()
	return m.startNode(t, host, t.TempDir(), bytes.Repeat([]byte{0x42}, 32), outboxCfg)
}

func (m *testMesh) bootNode(
	t *testing.T,
	host, baseURL, dataDir string,
	kek []byte,
	outboxCfg *messaging.OutboxConfig,
) (*server.App, *httptest.Server, *http.Transport) {
	t.Helper()

	peerBaseTransport := m.newBaseTransport()
	peerTransport := &meshPeerTransport{
		mesh: m,
		base: peerBaseTransport,
	}

	if outboxCfg == nil {
		outboxCfg = &messaging.OutboxConfig{
			BaseBackoff:  30 * time.Millisecond,
			MaxBackoff:   60 * time.Millisecond,
			PollInterval: 50 * time.Millisecond,
			Backoff: func(int64) time.Duration {
				return 30 * time.Millisecond
			},
		}
	}

	app, err := server.NewApp(t.Context(), server.AppConfig{
		DataDir:        dataDir,
		KEK:            kek,
		PublicURL:      baseURL,
		ClientIPHeader: e2eClientIPHeader,
		PeerClientConfig: &peerclient.Config{
			AllowPrivatePeers: true,
			Transport:         peerTransport,
			Timeout:           5 * time.Second,
		},
		OutboxConfig: outboxCfg,
		ControlOutboxConfig: &controloutbox.Config{
			BaseBackoff:  30 * time.Millisecond,
			MaxBackoff:   60 * time.Millisecond,
			PollInterval: 50 * time.Millisecond,
			Backoff: func(int64) time.Duration {
				return 30 * time.Millisecond
			},
		},
	})
	if err != nil {
		t.Fatalf("NewApp(%s): %v", host, err)
	}
	app.StartBackground(t.Context())

	pl := newPipeListener()
	m.mu.Lock()
	m.listeners[host] = pl
	m.mu.Unlock()

	leafCert := m.signLeafCert(t, host)
	srv := &httptest.Server{
		Listener:    pl,
		EnableHTTP2: true,
		TLS: &tls.Config{
			Certificates: []tls.Certificate{leafCert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		},
		Config: &http.Server{
			Handler: app.Handler(),
		},
	}
	srv.StartTLS()

	return app, srv, peerBaseTransport
}

func (m *testMesh) startNode(t *testing.T, host, dataDir string, kek []byte, outboxCfg *messaging.OutboxConfig) *e2eNode {
	t.Helper()

	baseURL := "https://" + host
	app, srv, peerBaseTransport := m.bootNode(t, host, baseURL, dataDir, kek, outboxCfg)

	ownerHTTP := m.newOwnerHTTPClient(t)
	ownerConnect := connect.NewClient(connecthttp.NewTransport(ownerHTTP, baseURL))
	node := &e2eNode{
		host:       host,
		baseURL:    baseURL,
		dataDir:    dataDir,
		outboxCfg:  outboxCfg,
		app:        app,
		srv:        srv,
		httpCli:    ownerHTTP,
		peerBaseTr: peerBaseTransport,
		authCli:    wicketv1connect.NewAuthServiceClient(ownerConnect),
		clientCli:  wicketv1connect.NewClientServiceClient(ownerConnect),
		webauthn:   webauthntest.NewAuthenticator(baseURL),
	}

	t.Cleanup(func() {
		node.app.StopBackground()
		node.httpCli.CloseIdleConnections()
		node.peerBaseTr.CloseIdleConnections()
		node.srv.Close()
		if closeErr := node.app.Close(); closeErr != nil {
			t.Errorf("close app %s: %v", host, closeErr)
		}
	})

	return node
}

func (m *testMesh) stopNode(t *testing.T, node *e2eNode) {
	t.Helper()
	node.app.StopBackground()
	node.httpCli.CloseIdleConnections()
	node.peerBaseTr.CloseIdleConnections()
	node.srv.Close()
	if err := node.app.Close(); err != nil {
		t.Fatalf("close app %s: %v", node.host, err)
	}
}

func (m *testMesh) restartNodeWithKEK(t *testing.T, node *e2eNode, kek []byte) {
	t.Helper()

	app, srv, peerBaseTransport := m.bootNode(t, node.host, node.baseURL, node.dataDir, kek, node.outboxCfg)
	node.app = app
	node.srv = srv
	node.peerBaseTr = peerBaseTransport
}

func (m *testMesh) newOwnerHTTPClient(t *testing.T) *http.Client {
	t.Helper()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("new cookie jar: %v", err)
	}
	m.mu.Lock()
	m.owners++
	ip := fmt.Sprintf("198.51.100.%d", m.owners)
	capture := m.wireCapture
	m.mu.Unlock()
	return &http.Client{
		Jar:       jar,
		Transport: &ownerTransport{Transport: m.newBaseTransport(), ip: ip, capture: capture},
	}
}

const e2eClientIPHeader = "X-E2E-Client-IP"

// ownerTransport gives each owner device its own client IP for the rate limits.
type ownerTransport struct {
	*http.Transport
	ip      string
	capture *wireCapture
}

func (tr *ownerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set(e2eClientIPHeader, tr.ip)
	if tr.capture != nil {
		return tr.capture.roundTrip(tr.Transport, req)
	}
	return tr.Transport.RoundTrip(req)
}

func (n *e2eNode) completeInitialSetup(t *testing.T, displayName, passkeyName string) *webauthntest.Credential {
	t.Helper()

	beginResp, err := n.authCli.BeginSetup(t.Context(), &wicketv1.BeginSetupRequest{
		Token:       n.app.BootstrapToken,
		DisplayName: displayName,
	})
	if err != nil {
		t.Fatalf("BeginSetup(%s): %v", n.host, err)
	}
	if beginResp.GetIsRecovery() {
		t.Fatalf("expected initial setup, got is_recovery=true")
	}

	credJSON, cred, err := n.webauthn.CreateCredential(beginResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential(%s): %v", n.host, err)
	}

	finishResp, err := n.authCli.FinishSetup(t.Context(), &wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.GetChallengeId(),
		PasskeyName:    passkeyName,
		CredentialJson: credJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup(%s): %v", n.host, err)
	}
	if finishResp.GetDisplayName() != displayName {
		t.Fatalf("FinishSetup display_name = %q, want %q", finishResp.GetDisplayName(), displayName)
	}
	n.initE2EE(t)
	return cred
}

type eventCollector struct {
	ch     chan *wicketv1.SubscribeEventsResponse
	buf    []*wicketv1.SubscribeEventsResponse
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startEventCollector(t *testing.T, node *e2eNode) *eventCollector {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	stream, err := node.clientCli.SubscribeEvents(ctx, &wicketv1.SubscribeEventsRequest{
		AfterEventId: 0,
	})
	if err != nil {
		cancel()
		t.Fatalf("SubscribeEvents(%s): %v", node.host, err)
	}

	ec := &eventCollector{
		ch:     make(chan *wicketv1.SubscribeEventsResponse, 64),
		cancel: cancel,
		done:   make(chan struct{}),
	}

	go func() {
		defer close(ec.done)
		defer func() { _ = stream.Close() }()
		for {
			msg, recvErr := stream.Receive()
			if recvErr != nil {
				ec.err = recvErr
				return
			}
			select {
			case ec.ch <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()

	t.Cleanup(func() {
		ec.cancel()
		<-ec.done
	})

	ec.waitFor(t, fmt.Sprintf("%s SubscribeEvents StreamReady", node.host), func(ev *wicketv1.SubscribeEventsResponse) bool {
		return ev.GetStreamReady() != nil
	})

	return ec
}

type rotateKeyFailPauseObserver struct {
	controloutbox.NopObserver
	targetPeerID int64
	once         sync.Once
	failedCh     chan int64
	releaseCh    chan struct{}
}

func (o *rotateKeyFailPauseObserver) ControlOutboxAttemptFailed(taskID, peerID int64, rpcType string, _ bool, _ error) {
	if peerID != o.targetPeerID || rpcType != controloutbox.RPCTypeRotateKey {
		return
	}
	paused := false
	o.once.Do(func() {
		paused = true
		o.failedCh <- taskID
	})
	if paused {
		<-o.releaseCh
	}
}

// deleteQueuedRotateKeyTask deterministically pauses sender's control_outbox
// worker on a failed offline RotateKey attempt for target, deletes the queued
// rotate_key task while the worker is paused, and returns a release func that
// resumes the worker after the caller brings target back online.
func deleteQueuedRotateKeyTask(t *testing.T, sender, target *e2eNode) (release func()) {
	t.Helper()

	targetPeer, err := sender.app.Store.Reader().GetPeerByBaseURLBlindIndex(
		t.Context(),
		sender.app.Store.PeerBaseURLBlindIndex(target.baseURL),
	)
	if err != nil {
		t.Fatalf("%s lookup %s peer: %v", sender.host, target.host, err)
	}

	obs := &rotateKeyFailPauseObserver{
		targetPeerID: targetPeer.ID,
		failedCh:     make(chan int64, 1),
		releaseCh:    make(chan struct{}),
	}
	var releaseOnce sync.Once
	release = func() {
		releaseOnce.Do(func() {
			sender.app.ControlOutbox.SetObserver(nil)
			close(obs.releaseCh)
		})
	}
	t.Cleanup(release)

	sender.app.ControlOutbox.SetObserver(obs)
	sender.app.ControlOutbox.Wake()

	var failedTaskID int64
	select {
	case failedTaskID = <-obs.failedCh:
	case <-t.Context().Done():
		t.Fatalf("timed out waiting for %s offline rotate_key attempt to %s", sender.host, target.host)
	}

	if err := sender.app.Store.Writer().DeleteControlOutboxByID(t.Context(), failedTaskID); err != nil {
		t.Fatalf("delete queued rotate_key task %d: %v", failedTaskID, err)
	}
	return release
}

func (ec *eventCollector) waitFor(t *testing.T, desc string, match func(*wicketv1.SubscribeEventsResponse) bool) *wicketv1.SubscribeEventsResponse {
	t.Helper()

	for i, ev := range ec.buf {
		if match(ev) {
			ec.buf = slices.Delete(ec.buf, i, i+1)
			return ev
		}
	}

	for {
		select {
		case ev := <-ec.ch:
			if match(ev) {
				return ev
			}
			ec.buf = append(ec.buf, ev)
		case <-ec.done:
			for {
				select {
				case ev := <-ec.ch:
					if match(ev) {
						return ev
					}
					ec.buf = append(ec.buf, ev)
				default:
					t.Fatalf("event stream ended while waiting for %s: %v", desc, ec.err)
				}
			}
		case <-t.Context().Done():
			t.Fatalf("timed out waiting for event: %s (%v)", desc, t.Context().Err())
		}
	}
}

func waitUntil(t *testing.T, desc string, cond func() bool) {
	t.Helper()

	for {
		if cond() {
			return
		}
		if t.Context().Err() != nil {
			t.Fatalf("timed out waiting for condition: %s (%v)", desc, t.Context().Err())
		}
		time.Sleep(10 * time.Millisecond) //nolint:forbidigo // polling helper
	}
}

func TestE2E_SetupProfilePasskeysAndRecovery(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.wicket.test")

	// 1. Pre-setup auth status and unauthenticated guard.
	statusResp, err := alice.authCli.GetAuthStatus(t.Context(), &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus before setup: %v", err)
	}
	if !statusResp.GetNeedsSetup() || statusResp.GetRecoveryAvailable() || statusResp.GetAuthenticated() {
		t.Fatalf("unexpected pre-setup status: %+v", statusResp)
	}

	_, err = alice.clientCli.GetProfile(t.Context(), &wicketv1.GetProfileRequest{})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetProfile code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// 2. First-run bootstrap setup with virtual WebAuthn authenticator.
	initialCred := alice.completeInitialSetup(t, "Alice", "Laptop Passkey")

	statusResp, err = alice.authCli.GetAuthStatus(t.Context(), &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after setup: %v", err)
	}
	if statusResp.GetNeedsSetup() || statusResp.GetRecoveryAvailable() || !statusResp.GetAuthenticated() {
		t.Fatalf("unexpected post-setup status: %+v", statusResp)
	}

	// 3. Logout and passkey login round-trip.
	if _, err = alice.authCli.Logout(t.Context(), &wicketv1.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	statusResp, err = alice.authCli.GetAuthStatus(t.Context(), &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus after logout: %v", err)
	}
	if statusResp.GetAuthenticated() {
		t.Fatalf("expected authenticated=false after logout")
	}

	beginLoginResp, err := alice.authCli.BeginLogin(t.Context(), &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := alice.webauthn.Assert(beginLoginResp.GetRequestOptionsJson(), initialCred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	finishLoginResp, err := alice.authCli.FinishLogin(t.Context(), &wicketv1.FinishLoginRequest{
		ChallengeId:    beginLoginResp.GetChallengeId(),
		CredentialJson: assertionJSON,
	})
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if finishLoginResp.GetDisplayName() != "Alice" {
		t.Fatalf("FinishLogin display_name = %q, want Alice", finishLoginResp.GetDisplayName())
	}

	// 4. Profile update and passkey management (including last-passkey refusal).
	profileResp, err := alice.clientCli.GetProfile(t.Context(), &wicketv1.GetProfileRequest{})
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if profileResp.GetDisplayName() != "Alice" || profileResp.GetPublicUrl() != alice.baseURL || profileResp.GetKeyId() == "" {
		t.Fatalf("unexpected profile: %+v", profileResp)
	}

	updateResp, err := alice.clientCli.UpdateDisplayName(t.Context(), &wicketv1.UpdateDisplayNameRequest{
		DisplayName: "Alice Rivera",
	})
	if err != nil {
		t.Fatalf("UpdateDisplayName: %v", err)
	}
	if updateResp.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("UpdateDisplayName = %q, want Alice Rivera", updateResp.GetDisplayName())
	}

	passkeysResp, err := alice.clientCli.ListPasskeys(t.Context(), &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	if len(passkeysResp.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey, got %d", len(passkeysResp.GetPasskeys()))
	}
	firstPasskeyID := passkeysResp.GetPasskeys()[0].GetId()

	_, err = alice.clientCli.DeletePasskey(t.Context(), &wicketv1.DeletePasskeyRequest{
		Id: firstPasskeyID,
	})
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("DeletePasskey last passkey code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	beginAddResp, err := alice.clientCli.BeginAddPasskey(t.Context(), &wicketv1.BeginAddPasskeyRequest{})
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	secondCredJSON, secondCred, err := alice.webauthn.CreateCredential(beginAddResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential second passkey: %v", err)
	}
	finishAddResp, err := alice.clientCli.FinishAddPasskey(t.Context(), &wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAddResp.GetChallengeId(),
		Name:           "Phone Passkey",
		CredentialJson: secondCredJSON,
	})
	if err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	if finishAddResp.GetPasskey().GetName() != "Phone Passkey" {
		t.Fatalf("added passkey name = %q, want Phone Passkey", finishAddResp.GetPasskey().GetName())
	}

	passkeysResp, err = alice.clientCli.ListPasskeys(t.Context(), &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys after add: %v", err)
	}
	if len(passkeysResp.GetPasskeys()) != 2 {
		t.Fatalf("expected 2 passkeys, got %d", len(passkeysResp.GetPasskeys()))
	}

	if _, err = alice.clientCli.DeletePasskey(t.Context(), &wicketv1.DeletePasskeyRequest{
		Id: firstPasskeyID,
	}); err != nil {
		t.Fatalf("DeletePasskey first passkey: %v", err)
	}

	passkeysResp, err = alice.clientCli.ListPasskeys(t.Context(), &wicketv1.ListPasskeysRequest{})
	if err != nil {
		t.Fatalf("ListPasskeys after delete: %v", err)
	}
	if len(passkeysResp.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey after delete, got %d", len(passkeysResp.GetPasskeys()))
	}

	// 5. Recovery flow via CLI (`wicket recover --data-dir`).
	var recoverOut bytes.Buffer
	if err = server.RunCLI(t.Context(), []string{"recover", "--data-dir", alice.dataDir}, server.CLIOptions{
		Getenv: func(k string) string {
			if k == "WICKET_KEY_ENCRYPTION_KEY" {
				return strings.Repeat("42", 32)
			}
			return ""
		},
		Stdout: &recoverOut,
	}); err != nil {
		t.Fatalf("RunCLI recover: %v", err)
	}
	recoveryToken := parseRecoveryToken(t, recoverOut.String())

	// Use a fresh client and authenticator to simulate recovering on a new device.
	recoveredHTTP := mesh.newOwnerHTTPClient(t)
	t.Cleanup(recoveredHTTP.CloseIdleConnections)
	recoveredConnect := connect.NewClient(connecthttp.NewTransport(recoveredHTTP, alice.baseURL))
	recoveredAuth := wicketv1connect.NewAuthServiceClient(recoveredConnect)
	recoveredClient := wicketv1connect.NewClientServiceClient(recoveredConnect)
	recoveredAuthenticator := webauthntest.NewAuthenticator(alice.baseURL)

	statusResp, err = recoveredAuth.GetAuthStatus(t.Context(), &wicketv1.GetAuthStatusRequest{})
	if err != nil {
		t.Fatalf("GetAuthStatus with recovery token: %v", err)
	}
	if statusResp.GetNeedsSetup() || !statusResp.GetRecoveryAvailable() || statusResp.GetAuthenticated() {
		t.Fatalf("unexpected recovery status: %+v", statusResp)
	}

	beginRecResp, err := recoveredAuth.BeginSetup(t.Context(), &wicketv1.BeginSetupRequest{
		Token: recoveryToken,
	})
	if err != nil {
		t.Fatalf("BeginSetup recovery: %v", err)
	}
	if !beginRecResp.GetIsRecovery() {
		t.Fatalf("expected is_recovery=true")
	}

	recCredJSON, _, err := recoveredAuthenticator.CreateCredential(beginRecResp.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential recovery: %v", err)
	}
	finishRecResp, err := recoveredAuth.FinishSetup(t.Context(), &wicketv1.FinishSetupRequest{
		ChallengeId:    beginRecResp.GetChallengeId(),
		PasskeyName:    "Recovered Passkey",
		CredentialJson: recCredJSON,
	})
	if err != nil {
		t.Fatalf("FinishSetup recovery: %v", err)
	}
	if finishRecResp.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("recovery FinishSetup display_name = %q, want Alice Rivera", finishRecResp.GetDisplayName())
	}

	// Old session must be invalidated.
	_, err = alice.clientCli.GetProfile(t.Context(), &wicketv1.GetProfileRequest{})
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("old session GetProfile code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// Old passkey must no longer be able to log in.
	oldLoginBegin, err := alice.authCli.BeginLogin(t.Context(), &wicketv1.BeginLoginRequest{})
	if err != nil {
		t.Fatalf("BeginLogin after recovery: %v", err)
	}
	oldAssertion, err := alice.webauthn.Assert(oldLoginBegin.GetRequestOptionsJson(), secondCred)
	if err != nil {
		t.Fatalf("Assert old credential: %v", err)
	}
	if _, err = alice.authCli.FinishLogin(t.Context(), &wicketv1.FinishLoginRequest{
		ChallengeId:    oldLoginBegin.GetChallengeId(),
		CredentialJson: oldAssertion,
	}); err == nil {
		t.Fatalf("expected FinishLogin with old passkey to fail after recovery")
	}

	// New session works and preserves display_name.
	newProfile, err := recoveredClient.GetProfile(t.Context(), &wicketv1.GetProfileRequest{})
	if err != nil {
		t.Fatalf("recovered GetProfile: %v", err)
	}
	if newProfile.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("recovered display_name = %q, want Alice Rivera", newProfile.GetDisplayName())
	}
}

func parseRecoveryToken(t *testing.T, output string) string {
	t.Helper()

	for line := range strings.SplitSeq(output, "\n") {
		if token, ok := strings.CutPrefix(line, "Recovery token:"); ok {
			token = strings.TrimSpace(token)
			if token != "" {
				return token
			}
		}
	}
	t.Fatalf("recovery token not found in CLI output: %q", output)
	return ""
}

func TestE2E_InviteLinkingMessagingLiveAndOfflineRetry(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.wicket.test")
	bob := mesh.addNode(t, "bob.wicket.test")

	alice.completeInitialSetup(t, "Alice", "Alice Key")
	bob.completeInitialSetup(t, "Bob", "Bob Key")

	aliceEvents := startEventCollector(t, alice)
	bobEvents := startEventCollector(t, bob)

	// 1. Invite creation, listing, and revocation.
	unusedInv, err := alice.clientCli.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
		Label: "Unused Invite",
	})
	if err != nil {
		t.Fatalf("CreateInvite unused: %v", err)
	}
	listInvResp, err := alice.clientCli.ListInvites(t.Context(), &wicketv1.ListInvitesRequest{})
	if err != nil {
		t.Fatalf("ListInvites: %v", err)
	}
	if len(listInvResp.GetInvites()) != 1 || listInvResp.GetInvites()[0].GetId() != unusedInv.GetInvite().GetId() {
		t.Fatalf("unexpected ListInvites: %+v", listInvResp.GetInvites())
	}
	if _, err = alice.clientCli.RevokeInvite(t.Context(), &wicketv1.RevokeInviteRequest{
		Id: unusedInv.GetInvite().GetId(),
	}); err != nil {
		t.Fatalf("RevokeInvite: %v", err)
	}

	// 2. Out-of-band invite linking and GET /invite static copy page check.
	invResp, err := alice.clientCli.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
		Label: "For Bob",
	})
	if err != nil {
		t.Fatalf("CreateInvite for Bob: %v", err)
	}

	inviteReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, alice.baseURL+"/invite", http.NoBody)
	if err != nil {
		t.Fatalf("new /invite request: %v", err)
	}
	inviteHTTPResp, err := alice.httpCli.Do(inviteReq)
	if err != nil {
		t.Fatalf("GET /invite: %v", err)
	}
	inviteBody, err := io.ReadAll(inviteHTTPResp.Body)
	_ = inviteHTTPResp.Body.Close()
	if err != nil {
		t.Fatalf("read /invite body: %v", err)
	}
	if inviteHTTPResp.StatusCode != http.StatusOK || !strings.Contains(string(inviteBody), "Wicket Contact Invite") {
		t.Fatalf("GET /invite status=%d, missing invite page markup", inviteHTTPResp.StatusCode)
	}

	redeemResp, err := bob.clientCli.RedeemInvite(t.Context(), &wicketv1.RedeemInviteRequest{
		Invite: invResp.GetInviteUrl(),
	})
	if err != nil {
		t.Fatalf("Bob RedeemInvite: %v", err)
	}
	bobConvID := redeemResp.GetConversationId()
	if bobConvID == "" || redeemResp.GetContact().GetDisplayName() != "Alice" {
		t.Fatalf("unexpected RedeemInvite response: %+v", redeemResp)
	}

	aliceContactEv := aliceEvents.waitFor(t, "Alice ContactAdded", func(ev *wicketv1.SubscribeEventsResponse) bool {
		return ev.GetContactAdded() != nil
	})
	aliceConvID := aliceContactEv.GetContactAdded().GetContact().GetConversationId()
	if aliceConvID == "" || aliceContactEv.GetContactAdded().GetContact().GetDisplayName() != "Bob" {
		t.Fatalf("unexpected Alice ContactAdded event: %+v", aliceContactEv.GetContactAdded())
	}

	bobContactEv := bobEvents.waitFor(t, "Bob ContactAdded", func(ev *wicketv1.SubscribeEventsResponse) bool {
		return ev.GetContactAdded() != nil
	})
	if bobContactEv.GetContactAdded().GetContact().GetConversationId() != bobConvID {
		t.Fatalf("Bob ContactAdded conversation_id = %q, want %q", bobContactEv.GetContactAdded().GetContact().GetConversationId(), bobConvID)
	}

	// 3. 1-on-1 messaging and live delivery.
	send1 := e2eeSendDMTo(t, alice, bob, aliceConvID, "Hello Bob!")
	msg1ID := send1.GetId()

	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobConvID, "Hello Bob!")
	aliceEvents.waitFor(t, "Alice msg1 SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == msg1ID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})

	send2 := e2eeSendDMTo(t, bob, alice, bobConvID, "Hi Alice!")
	msg2ID := send2.GetId()

	e2eeWaitForDMMessage(t, alice, bob, aliceEvents, aliceConvID, "Hi Alice!")
	bobEvents.waitFor(t, "Bob msg2 SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == msg2ID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})

	// Send two more messages to exercise ListConversations and ListMessages pagination.
	for _, body := range []string{"Message 3", "Message 4"} {
		sent := e2eeSendDMTo(t, alice, bob, aliceConvID, body)
		sentID := sent.GetId()
		aliceEvents.waitFor(t, "Alice "+body+" SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
			sc := ev.GetMessageStatusChanged()
			return sc != nil && sc.GetMessageId() == sentID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
		})
		e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobConvID, body)
	}

	convsResp, err := bob.clientCli.ListConversations(t.Context(), &wicketv1.ListConversationsRequest{})
	if err != nil {
		t.Fatalf("Bob ListConversations: %v", err)
	}
	if len(convsResp.GetConversations()) != 1 || e2eeDecryptDM(t, bob, alice, convsResp.GetConversations()[0].GetLastMessage()) != "Message 4" {
		t.Fatalf("unexpected Bob conversations: %+v", convsResp.GetConversations())
	}

	page1, err := bob.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages page 1: %v", err)
	}
	if len(page1.GetMessages()) != 2 || !page1.GetHasMore() {
		t.Fatalf("page 1 len=%d has_more=%v, want len=2 has_more=true", len(page1.GetMessages()), page1.GetHasMore())
	}
	p1m0 := e2eeDecryptDM(t, bob, alice, page1.GetMessages()[0])
	p1m1 := e2eeDecryptDM(t, bob, alice, page1.GetMessages()[1])
	if p1m0 != "Message 4" || p1m1 != "Message 3" {
		t.Fatalf("unexpected page 1 bodies: %q, %q", p1m0, p1m1)
	}

	page2, err := bob.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		BeforeId:       page1.GetMessages()[1].GetId(),
		Limit:          2,
	})
	if err != nil {
		t.Fatalf("Bob ListMessages page 2: %v", err)
	}
	if len(page2.GetMessages()) != 2 || page2.GetHasMore() {
		t.Fatalf("page 2 len=%d has_more=%v, want len=2 has_more=false", len(page2.GetMessages()), page2.GetHasMore())
	}
	p2m0 := e2eeDecryptDM(t, bob, alice, page2.GetMessages()[0])
	p2m1 := e2eeDecryptDM(t, bob, alice, page2.GetMessages()[1])
	if p2m0 != "Hi Alice!" || p2m1 != "Hello Bob!" {
		t.Fatalf("unexpected page 2 bodies: %q, %q", p2m0, p2m1)
	}

	// 4. Offline retry: Bob goes offline, Alice sends a message, stays pending, then delivers on reconnect.
	mesh.SetOffline(bob.host, true)

	offlineSend := e2eeSendDMTo(t, alice, bob, aliceConvID, "Offline delivery test")
	offlineMsgID := offlineSend.GetId()

	waitUntil(t, "at least one offline delivery attempt", func() bool {
		return mesh.OfflineAttempts(bob.host) >= 1
	})

	aliceMsgs, err := alice.clientCli.ListMessages(t.Context(), &wicketv1.ListMessagesRequest{
		ConversationId: aliceConvID,
		Limit:          1,
	})
	if err != nil {
		t.Fatalf("Alice ListMessages while offline: %v", err)
	}
	if aliceMsgs.GetMessages()[0].GetId() != offlineMsgID ||
		aliceMsgs.GetMessages()[0].GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
		t.Fatalf("expected offline message to remain PENDING, got %+v", aliceMsgs.GetMessages()[0])
	}

	mesh.SetOffline(bob.host, false)

	aliceEvents.waitFor(t, "Alice offline message SENT after reconnect", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == offlineMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	e2eeWaitForDMMessage(t, bob, alice, bobEvents, bobConvID, "Offline delivery test")

	// 5. Permanent failure after contact removal -> FAILED -> manual RetryMessage after re-linking.
	bobContacts, err := bob.clientCli.ListContacts(t.Context(), &wicketv1.ListContactsRequest{})
	if err != nil {
		t.Fatalf("Bob ListContacts: %v", err)
	}
	if len(bobContacts.GetContacts()) != 1 {
		t.Fatalf("expected 1 contact for Bob, got %d", len(bobContacts.GetContacts()))
	}
	if _, err = bob.clientCli.RemoveContact(t.Context(), &wicketv1.RemoveContactRequest{
		Id: bobContacts.GetContacts()[0].GetId(),
	}); err != nil {
		t.Fatalf("Bob RemoveContact: %v", err)
	}

	failSend := e2eeSendDMTo(t, alice, bob, aliceConvID, "Retry after relink")
	failMsgID := failSend.GetId()

	aliceEvents.waitFor(t, "Alice message FAILED permanently", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == failMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
	})

	relinkInv, err := alice.clientCli.CreateInvite(t.Context(), &wicketv1.CreateInviteRequest{
		Label: "Relink Bob",
	})
	if err != nil {
		t.Fatalf("CreateInvite relink: %v", err)
	}
	relinkResp, err := bob.clientCli.RedeemInvite(t.Context(), &wicketv1.RedeemInviteRequest{
		Invite: relinkInv.GetInviteUrl(),
	})
	if err != nil {
		t.Fatalf("Bob RedeemInvite relink: %v", err)
	}
	relinkConvID := relinkResp.GetConversationId()

	if _, err = alice.clientCli.RetryMessage(t.Context(), &wicketv1.RetryMessageRequest{
		MessageId: failMsgID,
	}); err != nil {
		t.Fatalf("Alice RetryMessage: %v", err)
	}

	aliceEvents.waitFor(t, "Alice retried message SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == failMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	// failSend was encrypted with empty transit AAD conversation_id, so after
	// relink it decrypts cleanly in relinkConvID.
	retriedEv := bobEvents.waitFor(t, "bob.wicket.test receives retried DM", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetId() == failMsgID && mc.GetMessage().GetConversationId() == relinkConvID
	})
	retriedMsg := retriedEv.GetMessageCreated().GetMessage()
	retriedPT := e2eeDecryptPairwise(t, bob, alice, retriedMsg.GetSenderKeyId(), "", retriedMsg.GetId(), retriedMsg.GetTransitPayload())
	if string(retriedPT.Body) != "Retry after relink" {
		t.Fatalf("Bob retried DM body = %q, want %q", string(retriedPT.Body), "Retry after relink")
	}
}

func TestE2E_EmbeddedSPAAndPWA(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "pwa.wicket.test")

	getText := func(path string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, alice.baseURL+path, http.NoBody)
		if err != nil {
			t.Fatalf("new request %s: %v", path, err)
		}
		resp, err := alice.httpCli.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read %s body: %v", path, err)
		}
		return resp.StatusCode, resp.Header, string(body)
	}

	// GET / serves the built React SPA index.html.
	code, hdr, indexBody := getText("/")
	if code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", code)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("GET / Content-Type = %q, want text/html", hdr.Get("Content-Type"))
	}
	if !strings.Contains(strings.ToLower(indexBody), "<!doctype html>") || !strings.Contains(indexBody, `id="root"`) {
		t.Fatalf("GET / did not return expected built SPA HTML")
	}

	// GET /manifest.webmanifest returns valid PWA manifest JSON with display=standalone.
	code, _, manifestBody := getText("/manifest.webmanifest")
	if code != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest status = %d, want 200", code)
	}
	var manifest struct {
		Name    string `json:"name"`
		Display string `json:"display"`
	}
	if err := json.Unmarshal([]byte(manifestBody), &manifest); err != nil {
		t.Fatalf("unmarshal manifest.webmanifest: %v", err)
	}
	if manifest.Display != "standalone" || manifest.Name != "Wicket" {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// GET /sw.js returns the Workbox service worker with the /wicket.v1. denylist.
	code, _, swBody := getText("/sw.js")
	if code != http.StatusOK {
		t.Fatalf("GET /sw.js status = %d, want 200", code)
	}
	if !strings.Contains(swBody, `wicket\.v1\.`) {
		t.Fatalf("GET /sw.js missing /wicket.v1. denylist")
	}

	// GET /invite returns the static invite copy page.
	code, hdr, inviteBody := getText("/invite")
	if code != http.StatusOK {
		t.Fatalf("GET /invite status = %d, want 200", code)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "text/html") || !strings.Contains(inviteBody, "copy-code") {
		t.Fatalf("GET /invite missing expected copy page content")
	}

	// GET /healthz returns 200 OK.
	code, _, healthBody := getText("/healthz")
	if code != http.StatusOK || healthBody != "ok\n" {
		t.Fatalf("GET /healthz status=%d body=%q, want 200 ok\\n", code, healthBody)
	}
}
