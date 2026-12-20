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
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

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

	mu        sync.RWMutex
	listeners map[string]*pipeListener
	offline   map[string]bool
	attempts  map[string]int
	owners    int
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

	return tr.base.RoundTrip(req)
}

type e2eNode struct {
	host      string
	baseURL   string
	dataDir   string
	app       *server.App
	srv       *httptest.Server
	httpCli   *http.Client
	authCli   wicketv1connect.AuthServiceClient
	clientCli wicketv1connect.ClientServiceClient
	webauthn  *webauthntest.Authenticator
}

func (m *testMesh) addNode(t *testing.T, host string) *e2eNode {
	return m.addNodeWithOutbox(t, host, nil)
}

func (m *testMesh) addNodeWithOutbox(t *testing.T, host string, outboxCfg *messaging.OutboxConfig) *e2eNode {
	t.Helper()

	dataDir := t.TempDir()
	baseURL := "https://" + host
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

	ownerHTTP := m.newOwnerHTTPClient(t)
	node := &e2eNode{
		host:      host,
		baseURL:   baseURL,
		dataDir:   dataDir,
		app:       app,
		srv:       srv,
		httpCli:   ownerHTTP,
		authCli:   wicketv1connect.NewAuthServiceClient(ownerHTTP, baseURL),
		clientCli: wicketv1connect.NewClientServiceClient(ownerHTTP, baseURL),
		webauthn:  webauthntest.NewAuthenticator(baseURL),
	}

	t.Cleanup(func() {
		app.StopBackground()
		ownerHTTP.CloseIdleConnections()
		peerBaseTransport.CloseIdleConnections()
		srv.Close()
		if closeErr := app.Close(); closeErr != nil {
			t.Errorf("close app %s: %v", host, closeErr)
		}
	})

	return node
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
	m.mu.Unlock()
	return &http.Client{
		Jar:       jar,
		Transport: &ownerTransport{Transport: m.newBaseTransport(), ip: ip},
	}
}

const e2eClientIPHeader = "X-E2E-Client-IP"

// ownerTransport gives each owner device its own client IP for the rate limits.
type ownerTransport struct {
	*http.Transport
	ip string
}

func (tr *ownerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set(e2eClientIPHeader, tr.ip)
	return tr.Transport.RoundTrip(req)
}

func (n *e2eNode) completeInitialSetup(t *testing.T, displayName, passkeyName string) *webauthntest.Credential {
	t.Helper()

	beginResp, err := n.authCli.BeginSetup(t.Context(), connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token:       n.app.BootstrapToken,
		DisplayName: displayName,
	}))
	if err != nil {
		t.Fatalf("BeginSetup(%s): %v", n.host, err)
	}
	if beginResp.Msg.GetIsRecovery() {
		t.Fatalf("expected initial setup, got is_recovery=true")
	}

	credJSON, cred, err := n.webauthn.CreateCredential(beginResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential(%s): %v", n.host, err)
	}

	finishResp, err := n.authCli.FinishSetup(t.Context(), connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginResp.Msg.GetChallengeId(),
		PasskeyName:    passkeyName,
		CredentialJson: credJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup(%s): %v", n.host, err)
	}
	if finishResp.Msg.GetDisplayName() != displayName {
		t.Fatalf("FinishSetup display_name = %q, want %q", finishResp.Msg.GetDisplayName(), displayName)
	}
	return cred
}

type eventCollector struct {
	ch     chan *wicketv1.SubscribeEventsResponse
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func startEventCollector(t *testing.T, node *e2eNode) *eventCollector {
	t.Helper()

	beforeCount := node.app.Broker.SubscriberCount()
	ctx, cancel := context.WithCancel(t.Context())
	stream, err := node.clientCli.SubscribeEvents(ctx, connect.NewRequest(&wicketv1.SubscribeEventsRequest{
		AfterEventId: 0,
	}))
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
		for stream.Receive() {
			msg := stream.Msg()
			select {
			case ec.ch <- msg:
			case <-ctx.Done():
				return
			}
		}
		ec.err = stream.Err()
	}()

	t.Cleanup(func() {
		ec.cancel()
		<-ec.done
	})

	waitUntil(t, fmt.Sprintf("%s SubscribeEvents attached", node.host), func() bool {
		return node.app.Broker.SubscriberCount() > beforeCount
	})

	return ec
}

func (ec *eventCollector) waitFor(t *testing.T, desc string, match func(*wicketv1.SubscribeEventsResponse) bool) *wicketv1.SubscribeEventsResponse {
	t.Helper()

	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()

	for {
		select {
		case ev := <-ec.ch:
			if match(ev) {
				return ev
			}
		case <-ec.done:
			for {
				select {
				case ev := <-ec.ch:
					if match(ev) {
						return ev
					}
				default:
					t.Fatalf("event stream ended while waiting for %s: %v", desc, ec.err)
				}
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for event: %s", desc)
		}
	}
}

func waitUntil(t *testing.T, desc string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for condition: %s", desc)
}

func TestE2E_SetupProfilePasskeysAndRecovery(t *testing.T) {
	mesh := newTestMesh(t)
	alice := mesh.addNode(t, "alice.wicket.test")

	// 1. Pre-setup auth status and unauthenticated guard.
	statusResp, err := alice.authCli.GetAuthStatus(t.Context(), connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus before setup: %v", err)
	}
	if !statusResp.Msg.GetNeedsSetup() || statusResp.Msg.GetRecoveryAvailable() || statusResp.Msg.GetAuthenticated() {
		t.Fatalf("unexpected pre-setup status: %+v", statusResp.Msg)
	}

	_, err = alice.clientCli.GetProfile(t.Context(), connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unauthenticated GetProfile code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// 2. First-run bootstrap setup with virtual WebAuthn authenticator.
	initialCred := alice.completeInitialSetup(t, "Alice", "Laptop Passkey")

	statusResp, err = alice.authCli.GetAuthStatus(t.Context(), connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after setup: %v", err)
	}
	if statusResp.Msg.GetNeedsSetup() || statusResp.Msg.GetRecoveryAvailable() || !statusResp.Msg.GetAuthenticated() {
		t.Fatalf("unexpected post-setup status: %+v", statusResp.Msg)
	}

	// 3. Logout and passkey login round-trip.
	if _, err = alice.authCli.Logout(t.Context(), connect.NewRequest(&wicketv1.LogoutRequest{})); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	statusResp, err = alice.authCli.GetAuthStatus(t.Context(), connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus after logout: %v", err)
	}
	if statusResp.Msg.GetAuthenticated() {
		t.Fatalf("expected authenticated=false after logout")
	}

	beginLoginResp, err := alice.authCli.BeginLogin(t.Context(), connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	assertionJSON, err := alice.webauthn.Assert(beginLoginResp.Msg.GetRequestOptionsJson(), initialCred)
	if err != nil {
		t.Fatalf("Assert: %v", err)
	}
	finishLoginResp, err := alice.authCli.FinishLogin(t.Context(), connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    beginLoginResp.Msg.GetChallengeId(),
		CredentialJson: assertionJSON,
	}))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if finishLoginResp.Msg.GetDisplayName() != "Alice" {
		t.Fatalf("FinishLogin display_name = %q, want Alice", finishLoginResp.Msg.GetDisplayName())
	}

	// 4. Profile update and passkey management (including last-passkey refusal).
	profileResp, err := alice.clientCli.GetProfile(t.Context(), connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if profileResp.Msg.GetDisplayName() != "Alice" || profileResp.Msg.GetPublicUrl() != alice.baseURL || profileResp.Msg.GetKeyId() == "" {
		t.Fatalf("unexpected profile: %+v", profileResp.Msg)
	}

	updateResp, err := alice.clientCli.UpdateDisplayName(t.Context(), connect.NewRequest(&wicketv1.UpdateDisplayNameRequest{
		DisplayName: "Alice Rivera",
	}))
	if err != nil {
		t.Fatalf("UpdateDisplayName: %v", err)
	}
	if updateResp.Msg.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("UpdateDisplayName = %q, want Alice Rivera", updateResp.Msg.GetDisplayName())
	}

	passkeysResp, err := alice.clientCli.ListPasskeys(t.Context(), connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys: %v", err)
	}
	if len(passkeysResp.Msg.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey, got %d", len(passkeysResp.Msg.GetPasskeys()))
	}
	firstPasskeyID := passkeysResp.Msg.GetPasskeys()[0].GetId()

	_, err = alice.clientCli.DeletePasskey(t.Context(), connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: firstPasskeyID,
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("DeletePasskey last passkey code = %v, want FailedPrecondition", connect.CodeOf(err))
	}

	beginAddResp, err := alice.clientCli.BeginAddPasskey(t.Context(), connect.NewRequest(&wicketv1.BeginAddPasskeyRequest{}))
	if err != nil {
		t.Fatalf("BeginAddPasskey: %v", err)
	}
	secondCredJSON, secondCred, err := alice.webauthn.CreateCredential(beginAddResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential second passkey: %v", err)
	}
	finishAddResp, err := alice.clientCli.FinishAddPasskey(t.Context(), connect.NewRequest(&wicketv1.FinishAddPasskeyRequest{
		ChallengeId:    beginAddResp.Msg.GetChallengeId(),
		Name:           "Phone Passkey",
		CredentialJson: secondCredJSON,
	}))
	if err != nil {
		t.Fatalf("FinishAddPasskey: %v", err)
	}
	if finishAddResp.Msg.GetPasskey().GetName() != "Phone Passkey" {
		t.Fatalf("added passkey name = %q, want Phone Passkey", finishAddResp.Msg.GetPasskey().GetName())
	}

	passkeysResp, err = alice.clientCli.ListPasskeys(t.Context(), connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys after add: %v", err)
	}
	if len(passkeysResp.Msg.GetPasskeys()) != 2 {
		t.Fatalf("expected 2 passkeys, got %d", len(passkeysResp.Msg.GetPasskeys()))
	}

	if _, err = alice.clientCli.DeletePasskey(t.Context(), connect.NewRequest(&wicketv1.DeletePasskeyRequest{
		Id: firstPasskeyID,
	})); err != nil {
		t.Fatalf("DeletePasskey first passkey: %v", err)
	}

	passkeysResp, err = alice.clientCli.ListPasskeys(t.Context(), connect.NewRequest(&wicketv1.ListPasskeysRequest{}))
	if err != nil {
		t.Fatalf("ListPasskeys after delete: %v", err)
	}
	if len(passkeysResp.Msg.GetPasskeys()) != 1 {
		t.Fatalf("expected 1 passkey after delete, got %d", len(passkeysResp.Msg.GetPasskeys()))
	}

	// 5. Recovery flow via CLI (`wicket recover --data-dir`).
	var recoverOut bytes.Buffer
	if err = server.RunCLI(t.Context(), []string{"recover", "--data-dir", alice.dataDir}, server.CLIOptions{
		Stdout: &recoverOut,
	}); err != nil {
		t.Fatalf("RunCLI recover: %v", err)
	}
	recoveryToken := parseRecoveryToken(t, recoverOut.String())

	// Use a fresh client and authenticator to simulate recovering on a new device.
	recoveredHTTP := mesh.newOwnerHTTPClient(t)
	t.Cleanup(recoveredHTTP.CloseIdleConnections)
	recoveredAuth := wicketv1connect.NewAuthServiceClient(recoveredHTTP, alice.baseURL)
	recoveredClient := wicketv1connect.NewClientServiceClient(recoveredHTTP, alice.baseURL)
	recoveredAuthenticator := webauthntest.NewAuthenticator(alice.baseURL)

	statusResp, err = recoveredAuth.GetAuthStatus(t.Context(), connect.NewRequest(&wicketv1.GetAuthStatusRequest{}))
	if err != nil {
		t.Fatalf("GetAuthStatus with recovery token: %v", err)
	}
	if statusResp.Msg.GetNeedsSetup() || !statusResp.Msg.GetRecoveryAvailable() || statusResp.Msg.GetAuthenticated() {
		t.Fatalf("unexpected recovery status: %+v", statusResp.Msg)
	}

	beginRecResp, err := recoveredAuth.BeginSetup(t.Context(), connect.NewRequest(&wicketv1.BeginSetupRequest{
		Token: recoveryToken,
	}))
	if err != nil {
		t.Fatalf("BeginSetup recovery: %v", err)
	}
	if !beginRecResp.Msg.GetIsRecovery() {
		t.Fatalf("expected is_recovery=true")
	}

	recCredJSON, _, err := recoveredAuthenticator.CreateCredential(beginRecResp.Msg.GetCreationOptionsJson())
	if err != nil {
		t.Fatalf("CreateCredential recovery: %v", err)
	}
	finishRecResp, err := recoveredAuth.FinishSetup(t.Context(), connect.NewRequest(&wicketv1.FinishSetupRequest{
		ChallengeId:    beginRecResp.Msg.GetChallengeId(),
		PasskeyName:    "Recovered Passkey",
		CredentialJson: recCredJSON,
	}))
	if err != nil {
		t.Fatalf("FinishSetup recovery: %v", err)
	}
	if finishRecResp.Msg.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("recovery FinishSetup display_name = %q, want Alice Rivera", finishRecResp.Msg.GetDisplayName())
	}

	// Old session must be invalidated.
	_, err = alice.clientCli.GetProfile(t.Context(), connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("old session GetProfile code = %v, want Unauthenticated", connect.CodeOf(err))
	}

	// Old passkey must no longer be able to log in.
	oldLoginBegin, err := alice.authCli.BeginLogin(t.Context(), connect.NewRequest(&wicketv1.BeginLoginRequest{}))
	if err != nil {
		t.Fatalf("BeginLogin after recovery: %v", err)
	}
	oldAssertion, err := alice.webauthn.Assert(oldLoginBegin.Msg.GetRequestOptionsJson(), secondCred)
	if err != nil {
		t.Fatalf("Assert old credential: %v", err)
	}
	if _, err = alice.authCli.FinishLogin(t.Context(), connect.NewRequest(&wicketv1.FinishLoginRequest{
		ChallengeId:    oldLoginBegin.Msg.GetChallengeId(),
		CredentialJson: oldAssertion,
	})); err == nil {
		t.Fatalf("expected FinishLogin with old passkey to fail after recovery")
	}

	// New session works and preserves display_name.
	newProfile, err := recoveredClient.GetProfile(t.Context(), connect.NewRequest(&wicketv1.GetProfileRequest{}))
	if err != nil {
		t.Fatalf("recovered GetProfile: %v", err)
	}
	if newProfile.Msg.GetDisplayName() != "Alice Rivera" {
		t.Fatalf("recovered display_name = %q, want Alice Rivera", newProfile.Msg.GetDisplayName())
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
	unusedInv, err := alice.clientCli.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "Unused Invite",
	}))
	if err != nil {
		t.Fatalf("CreateInvite unused: %v", err)
	}
	listInvResp, err := alice.clientCli.ListInvites(t.Context(), connect.NewRequest(&wicketv1.ListInvitesRequest{}))
	if err != nil {
		t.Fatalf("ListInvites: %v", err)
	}
	if len(listInvResp.Msg.GetInvites()) != 1 || listInvResp.Msg.GetInvites()[0].GetId() != unusedInv.Msg.GetInvite().GetId() {
		t.Fatalf("unexpected ListInvites: %+v", listInvResp.Msg.GetInvites())
	}
	if _, err = alice.clientCli.RevokeInvite(t.Context(), connect.NewRequest(&wicketv1.RevokeInviteRequest{
		Id: unusedInv.Msg.GetInvite().GetId(),
	})); err != nil {
		t.Fatalf("RevokeInvite: %v", err)
	}

	// 2. Out-of-band invite linking and GET /invite static copy page check.
	invResp, err := alice.clientCli.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "For Bob",
	}))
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

	redeemResp, err := bob.clientCli.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: invResp.Msg.GetInviteUrl(),
	}))
	if err != nil {
		t.Fatalf("Bob RedeemInvite: %v", err)
	}
	bobConvID := redeemResp.Msg.GetConversationId()
	if bobConvID == "" || redeemResp.Msg.GetContact().GetDisplayName() != "Alice" {
		t.Fatalf("unexpected RedeemInvite response: %+v", redeemResp.Msg)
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
	send1, err := alice.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: aliceConvID,
		Body:           "Hello Bob!",
	}))
	if err != nil {
		t.Fatalf("Alice SendMessage 1: %v", err)
	}
	msg1ID := send1.Msg.GetMessage().GetId()

	bobEvents.waitFor(t, "Bob receives Hello Bob!", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Hello Bob!"
	})
	aliceEvents.waitFor(t, "Alice msg1 SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == msg1ID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})

	send2, err := bob.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: bobConvID,
		Body:           "Hi Alice!",
	}))
	if err != nil {
		t.Fatalf("Bob SendMessage reply: %v", err)
	}
	msg2ID := send2.Msg.GetMessage().GetId()

	aliceEvents.waitFor(t, "Alice receives Hi Alice!", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Hi Alice!"
	})
	bobEvents.waitFor(t, "Bob msg2 SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == msg2ID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})

	// Send two more messages to exercise ListConversations and ListMessages pagination.
	for _, body := range []string{"Message 3", "Message 4"} {
		sent, sendErr := alice.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
			ConversationId: aliceConvID,
			Body:           body,
		}))
		if sendErr != nil {
			t.Fatalf("Alice SendMessage %q: %v", body, sendErr)
		}
		sentID := sent.Msg.GetMessage().GetId()
		aliceEvents.waitFor(t, "Alice "+body+" SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
			sc := ev.GetMessageStatusChanged()
			return sc != nil && sc.GetMessageId() == sentID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
		})
		bobEvents.waitFor(t, "Bob receives "+body, func(ev *wicketv1.SubscribeEventsResponse) bool {
			mc := ev.GetMessageCreated()
			return mc != nil && mc.GetMessage().GetBody() == body
		})
	}

	convsResp, err := bob.clientCli.ListConversations(t.Context(), connect.NewRequest(&wicketv1.ListConversationsRequest{}))
	if err != nil {
		t.Fatalf("Bob ListConversations: %v", err)
	}
	if len(convsResp.Msg.GetConversations()) != 1 || convsResp.Msg.GetConversations()[0].GetLastMessage().GetBody() != "Message 4" {
		t.Fatalf("unexpected Bob conversations: %+v", convsResp.Msg.GetConversations())
	}

	page1, err := bob.clientCli.ListMessages(t.Context(), connect.NewRequest(&wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		Limit:          2,
	}))
	if err != nil {
		t.Fatalf("Bob ListMessages page 1: %v", err)
	}
	if len(page1.Msg.GetMessages()) != 2 || !page1.Msg.GetHasMore() {
		t.Fatalf("page 1 len=%d has_more=%v, want len=2 has_more=true", len(page1.Msg.GetMessages()), page1.Msg.GetHasMore())
	}
	if page1.Msg.GetMessages()[0].GetBody() != "Message 4" || page1.Msg.GetMessages()[1].GetBody() != "Message 3" {
		t.Fatalf("unexpected page 1 bodies: %q, %q", page1.Msg.GetMessages()[0].GetBody(), page1.Msg.GetMessages()[1].GetBody())
	}

	page2, err := bob.clientCli.ListMessages(t.Context(), connect.NewRequest(&wicketv1.ListMessagesRequest{
		ConversationId: bobConvID,
		BeforeId:       page1.Msg.GetMessages()[1].GetId(),
		Limit:          2,
	}))
	if err != nil {
		t.Fatalf("Bob ListMessages page 2: %v", err)
	}
	if len(page2.Msg.GetMessages()) != 2 || page2.Msg.GetHasMore() {
		t.Fatalf("page 2 len=%d has_more=%v, want len=2 has_more=false", len(page2.Msg.GetMessages()), page2.Msg.GetHasMore())
	}
	if page2.Msg.GetMessages()[0].GetBody() != "Hi Alice!" || page2.Msg.GetMessages()[1].GetBody() != "Hello Bob!" {
		t.Fatalf("unexpected page 2 bodies: %q, %q", page2.Msg.GetMessages()[0].GetBody(), page2.Msg.GetMessages()[1].GetBody())
	}

	// 4. Offline retry: Bob goes offline, Alice sends a message, stays pending, then delivers on reconnect.
	mesh.SetOffline(bob.host, true)

	offlineSend, err := alice.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: aliceConvID,
		Body:           "Offline delivery test",
	}))
	if err != nil {
		t.Fatalf("Alice SendMessage while Bob offline: %v", err)
	}
	offlineMsgID := offlineSend.Msg.GetMessage().GetId()

	waitUntil(t, "at least one offline delivery attempt", func() bool {
		return mesh.OfflineAttempts(bob.host) >= 1
	})

	aliceMsgs, err := alice.clientCli.ListMessages(t.Context(), connect.NewRequest(&wicketv1.ListMessagesRequest{
		ConversationId: aliceConvID,
		Limit:          1,
	}))
	if err != nil {
		t.Fatalf("Alice ListMessages while offline: %v", err)
	}
	if aliceMsgs.Msg.GetMessages()[0].GetId() != offlineMsgID ||
		aliceMsgs.Msg.GetMessages()[0].GetStatus() != wicketv1.MessageStatus_MESSAGE_STATUS_PENDING {
		t.Fatalf("expected offline message to remain PENDING, got %+v", aliceMsgs.Msg.GetMessages()[0])
	}

	mesh.SetOffline(bob.host, false)

	aliceEvents.waitFor(t, "Alice offline message SENT after reconnect", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == offlineMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	bobEvents.waitFor(t, "Bob receives offline message after reconnect", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Offline delivery test"
	})

	// 5. Permanent failure after contact removal -> FAILED -> manual RetryMessage after re-linking.
	bobContacts, err := bob.clientCli.ListContacts(t.Context(), connect.NewRequest(&wicketv1.ListContactsRequest{}))
	if err != nil {
		t.Fatalf("Bob ListContacts: %v", err)
	}
	if len(bobContacts.Msg.GetContacts()) != 1 {
		t.Fatalf("expected 1 contact for Bob, got %d", len(bobContacts.Msg.GetContacts()))
	}
	if _, err = bob.clientCli.RemoveContact(t.Context(), connect.NewRequest(&wicketv1.RemoveContactRequest{
		Id: bobContacts.Msg.GetContacts()[0].GetId(),
	})); err != nil {
		t.Fatalf("Bob RemoveContact: %v", err)
	}

	failSend, err := alice.clientCli.SendMessage(t.Context(), connect.NewRequest(&wicketv1.SendMessageRequest{
		ConversationId: aliceConvID,
		Body:           "Retry after relink",
	}))
	if err != nil {
		t.Fatalf("Alice SendMessage after Bob removed contact: %v", err)
	}
	failMsgID := failSend.Msg.GetMessage().GetId()

	aliceEvents.waitFor(t, "Alice message FAILED permanently", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == failMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_FAILED
	})

	relinkInv, err := alice.clientCli.CreateInvite(t.Context(), connect.NewRequest(&wicketv1.CreateInviteRequest{
		Label: "Relink Bob",
	}))
	if err != nil {
		t.Fatalf("CreateInvite relink: %v", err)
	}
	if _, err = bob.clientCli.RedeemInvite(t.Context(), connect.NewRequest(&wicketv1.RedeemInviteRequest{
		Invite: relinkInv.Msg.GetInviteUrl(),
	})); err != nil {
		t.Fatalf("Bob RedeemInvite relink: %v", err)
	}

	if _, err = alice.clientCli.RetryMessage(t.Context(), connect.NewRequest(&wicketv1.RetryMessageRequest{
		MessageId: failMsgID,
	})); err != nil {
		t.Fatalf("Alice RetryMessage: %v", err)
	}

	aliceEvents.waitFor(t, "Alice retried message SENT", func(ev *wicketv1.SubscribeEventsResponse) bool {
		sc := ev.GetMessageStatusChanged()
		return sc != nil && sc.GetMessageId() == failMsgID && sc.GetStatus() == wicketv1.MessageStatus_MESSAGE_STATUS_SENT
	})
	bobEvents.waitFor(t, "Bob receives retried message", func(ev *wicketv1.SubscribeEventsResponse) bool {
		mc := ev.GetMessageCreated()
		return mc != nil && mc.GetMessage().GetBody() == "Retry after relink"
	})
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
