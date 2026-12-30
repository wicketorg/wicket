package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/wicketorg/wicket/internal/peerclient"
)

type closeIdleTrackingTransport struct {
	closed atomic.Int32
}

func (tr *closeIdleTrackingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func (tr *closeIdleTrackingTransport) CloseIdleConnections() {
	tr.closed.Add(1)
}

type shutdownPipeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newShutdownPipeListener() *shutdownPipeListener {
	return &shutdownPipeListener{
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080},
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *shutdownPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *shutdownPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *shutdownPipeListener) Addr() net.Addr {
	return l.addr
}

func (l *shutdownPipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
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

func newShutdownTestApp(t *testing.T, tr *closeIdleTrackingTransport) *App {
	t.Helper()
	app, err := NewApp(t.Context(), AppConfig{
		DataDir:   t.TempDir(),
		KEK:       bytes.Repeat([]byte{0x42}, 32),
		PublicURL: "https://shutdown.example.com",
		PeerClientConfig: &peerclient.Config{
			Transport: tr,
		},
		StaticFS: fstest.MapFS{
			"dist/index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>Wicket</title>")},
		},
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestAppSignalWaitBackgroundAndClose(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)

	bgCtx, bgCancel := context.WithCancel(t.Context())
	releaseWorker := make(chan struct{})
	t.Cleanup(func() { close(releaseWorker) })

	canceledCh := make(chan struct{})
	app.bgMu.Lock()
	app.bgState = BgRunning
	app.bgCancel = bgCancel
	app.bgWG.Go(func() {
		<-bgCtx.Done()
		close(canceledCh)
		<-releaseWorker
	})
	app.bgMu.Unlock()

	// SignalBackgroundStop must immediately close Broker and cancel workers, and be idempotent.
	app.SignalBackgroundStop()
	app.SignalBackgroundStop()

	select {
	case <-app.Broker.Done():
	case <-time.After(time.Second):
		t.Fatal("Broker.Done() was not closed immediately by SignalBackgroundStop")
	}

	select {
	case <-canceledCh:
	case <-time.After(time.Second):
		t.Fatal("background worker context was not canceled by SignalBackgroundStop")
	}

	// WaitBackground must return context.DeadlineExceeded promptly when worker is blocked.
	waitCtx, cancelWait := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancelWait()

	waitStart := time.Now()
	err := app.WaitBackground(waitCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitBackground err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(waitStart); elapsed > 2*time.Second {
		t.Fatalf("WaitBackground took %v, expected prompt timeout", elapsed)
	}

	// Subsequent App.Close() must not double-wait past the timeout, and must still close idle peer conns and Store.
	closeStart := time.Now()
	if closeErr := app.Close(); closeErr != nil {
		t.Fatalf("App.Close: %v", closeErr)
	}
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("App.Close took %v, expected no double-wait after WaitBackground timeout", elapsed)
	}
	if got := tr.closed.Load(); got != 1 {
		t.Fatalf("peerClient.CloseIdleConnections called %d times, want 1", got)
	}
	if _, statErr := app.Store.Reader().CountPasskeys(t.Context()); statErr == nil {
		t.Fatal("expected Store to be closed after App.Close()")
	}
}

func TestAppStopBackgroundCompatibility(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)
	app.StartBackground(t.Context())

	app.StopBackground()
	select {
	case <-app.Broker.Done():
	default:
		t.Fatal("Broker.Done() not closed after StopBackground")
	}

	if err := app.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}
	if got := tr.closed.Load(); got != 1 {
		t.Fatalf("peerClient.CloseIdleConnections called %d times, want 1", got)
	}
}

func TestServeSingleListenerDrainsHTTPWithBlockedWorker(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)

	// Wrap handler to hold an in-flight request open until shutdown has begun.
	reqStarted := make(chan struct{})
	releaseReq := make(chan struct{})
	closeReq := sync.OnceFunc(func() { close(releaseReq) })
	t.Cleanup(closeReq)
	origHandler := app.Handler()
	app.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(reqStarted)
			<-releaseReq
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("drained"))
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	// Simulate a blocked background worker that ignores cancellation.
	bgCtx, bgCancel := context.WithCancel(t.Context())
	releaseWorker := make(chan struct{})
	t.Cleanup(func() { close(releaseWorker) })
	workerCanceled := make(chan struct{})

	app.bgMu.Lock()
	app.bgState = BgRunning
	app.bgCancel = bgCancel
	app.bgWG.Go(func() {
		<-bgCtx.Done()
		close(workerCanceled)
		<-releaseWorker
	})
	app.bgMu.Unlock()

	pl := newShutdownPipeListener()
	readyCh := make(chan struct{}, 1)
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError}))

	serveCtx, cancelServe := context.WithCancel(t.Context())
	defer cancelServe()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveSingleListener(serveCtx, app, ServeConfig{
			Listener:  PlainHTTPListener{Addr: "127.0.0.1:0"},
			PublicURL: "https://shutdown.example.com",
		}, CLIOptions{
			Logger:          logger,
			ShutdownTimeout: 1 * time.Second,
			Listen: func(context.Context, string, string) (net.Listener, error) {
				return pl, nil
			},
			OnReady: func(string) {
				readyCh <- struct{}{}
			},
		})
	}()

	select {
	case <-readyCh:
	case err := <-errCh:
		t.Fatalf("serveSingleListener exited early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server ready")
	}

	httpClient := &http.Client{
		Transport: &http.Transport{DialContext: pl.DialContext},
	}
	respCh := make(chan *http.Response, 1)
	reqErrCh := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://wicket.local/slow", http.NoBody)
		if err != nil {
			reqErrCh <- err
			return
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			reqErrCh <- err
			return
		}
		respCh <- resp
	}()

	select {
	case <-reqStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for /slow request to enter handler")
	}

	shutdownStart := time.Now()
	cancelServe()

	// Broker and worker cancel must fire immediately even while /slow is still running.
	select {
	case <-app.Broker.Done():
	case <-time.After(time.Second):
		t.Fatal("Broker.Done() was not closed immediately on shutdown")
	}
	select {
	case <-workerCanceled:
	case <-time.After(time.Second):
		t.Fatal("worker was not canceled immediately on shutdown")
	}

	// Release the in-flight HTTP request and confirm it drained cleanly with 200 OK.
	closeReq()
	select {
	case err := <-reqErrCh:
		t.Fatalf("in-flight HTTP request failed during shutdown: %v", err)
	case resp := <-respCh:
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "drained" {
			t.Fatalf("in-flight response = (%d, %q), want (200, %q)", resp.StatusCode, string(body), "drained")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight HTTP request to drain")
	}

	// serveSingleListener must return within ShutdownTimeout with DeadlineExceeded.
	select {
	case err := <-errCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("serveSingleListener err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveSingleListener hung past ShutdownTimeout")
	}
	if elapsed := time.Since(shutdownStart); elapsed > 3*time.Second {
		t.Fatalf("shutdown took %v, expected bounded exit", elapsed)
	}
	if gotLog := logBuf.String(); !strings.Contains(gotLog, "ERROR") {
		t.Fatalf("expected error log for background worker timeout, got %q", gotLog)
	}

	// App.Close() must return immediately without double-waiting and close peer idle conns + store.
	closeStart := time.Now()
	if err := app.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > 2*time.Second {
		t.Fatalf("App.Close took %v, expected no double-wait", elapsed)
	}
	if got := tr.closed.Load(); got != 1 {
		t.Fatalf("peerClient.CloseIdleConnections called %d times, want 1", got)
	}
}

func TestAppBackgroundStateStoppedBeforeStart(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)

	if got := app.BackgroundState(); got != BgNotStarted {
		t.Fatalf("initial BackgroundState = %v, want %v", got, BgNotStarted)
	}

	// WaitBackground before start is a no-op.
	if err := app.WaitBackground(t.Context()); err != nil {
		t.Fatalf("WaitBackground(NotStarted) = %v, want nil", err)
	}

	// Stopping before start transitions to BgStoppedBeforeStart and blocks later StartBackground.
	app.SignalBackgroundStop()
	if got := app.BackgroundState(); got != BgStoppedBeforeStart {
		t.Fatalf("BackgroundState after SignalBackgroundStop = %v, want %v", got, BgStoppedBeforeStart)
	}

	app.StartBackground(t.Context())
	if got := app.BackgroundState(); got != BgStoppedBeforeStart {
		t.Fatalf("BackgroundState after StartBackground on stopped app = %v, want %v", got, BgStoppedBeforeStart)
	}
}

func TestAppWaitBackgroundBeforeSignalDoesNotPoisonClose(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)

	bgCtx, bgCancel := context.WithCancel(t.Context())
	workerExited := make(chan struct{})
	app.bgMu.Lock()
	app.bgState = BgRunning
	app.bgCancel = bgCancel
	app.bgWG.Go(func() {
		<-bgCtx.Done()
		close(workerExited)
	})
	app.ensureBgWaitDoneLocked()
	app.bgMu.Unlock()

	// Calling WaitBackground with an already-canceled context while BgRunning
	// must return context.Canceled without setting BgStopTimedOut.
	waitCtx, cancelWait := context.WithCancel(t.Context())
	cancelWait()
	if err := app.WaitBackground(waitCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitBackground(BgRunning, canceled) = %v, want context.Canceled", err)
	}
	if got := app.BackgroundState(); got != BgRunning {
		t.Fatalf("BackgroundState after WaitBackground(BgRunning) = %v, want %v", got, BgRunning)
	}

	// Subsequent Close must still signal and wait for the worker to exit cleanly.
	if err := app.Close(); err != nil {
		t.Fatalf("App.Close: %v", err)
	}
	select {
	case <-workerExited:
	case <-t.Context().Done():
		t.Fatal("worker did not exit before App.Close returned")
	}
	if got := app.BackgroundState(); got != BgStoppedClean {
		t.Fatalf("BackgroundState after Close = %v, want %v", got, BgStoppedClean)
	}
}

func TestAppBackgroundStateRecoversFromTimeoutToStoppedClean(t *testing.T) {
	t.Parallel()

	tr := &closeIdleTrackingTransport{}
	app := newShutdownTestApp(t, tr)

	bgCtx, bgCancel := context.WithCancel(t.Context())
	releaseWorker := make(chan struct{})
	canceledCh := make(chan struct{})
	app.bgMu.Lock()
	app.bgState = BgRunning
	app.bgCancel = bgCancel
	app.bgWG.Go(func() {
		<-bgCtx.Done()
		close(canceledCh)
		<-releaseWorker
	})
	done := app.ensureBgWaitDoneLocked()
	app.bgMu.Unlock()

	app.SignalBackgroundStop()
	if got := app.BackgroundState(); got != BgStopping {
		t.Fatalf("BackgroundState after SignalBackgroundStop = %v, want %v", got, BgStopping)
	}
	select {
	case <-canceledCh:
	case <-t.Context().Done():
		t.Fatal("worker was not canceled")
	}

	// Cancel wait context immediately while worker is still blocked.
	waitCtx, cancelWait := context.WithCancel(t.Context())
	cancelWait()
	if err := app.WaitBackground(waitCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("WaitBackground(BgStopping, canceled) = %v, want context.Canceled", err)
	}
	if got := app.BackgroundState(); got != BgStopTimedOut {
		t.Fatalf("BackgroundState after WaitBackground timeout = %v, want %v", got, BgStopTimedOut)
	}

	// Once the worker finally exits, state transitions from BgStopTimedOut to BgStoppedClean.
	close(releaseWorker)
	select {
	case <-done:
	case <-t.Context().Done():
		t.Fatal("bgWaitDone did not close after worker exited")
	}
	if got := app.BackgroundState(); got != BgStoppedClean {
		t.Fatalf("BackgroundState after worker exit = %v, want %v", got, BgStoppedClean)
	}
}
