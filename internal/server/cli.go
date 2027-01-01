package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/acme/autocert"

	"github.com/wicketorg/wicket/internal/atrest"
	"github.com/wicketorg/wicket/internal/auth"
	"github.com/wicketorg/wicket/internal/e2eeserver"
	"github.com/wicketorg/wicket/internal/peer"
	"github.com/wicketorg/wicket/internal/peerclient"
	"github.com/wicketorg/wicket/internal/peercrypto"
	"github.com/wicketorg/wicket/internal/store"
	"github.com/wicketorg/wicket/internal/version"
)

const (
	defaultDataDir           = "./data"
	defaultListenAddr        = ":8080"
	defaultReadHeaderTimeout = 10 * time.Second
	defaultIdleTimeout       = 120 * time.Second
	defaultShutdownTimeout   = 10 * time.Second
	healthcheckTimeout       = 5 * time.Second
	minEnvTokenLen           = 32
)

// ListenerConfig is the closed sum type describing how `wicket serve` and
// `wicket healthcheck` bind and speak HTTP/TLS.
type ListenerConfig interface{ listenerConfig() }

// PlainHTTPListener serves unencrypted HTTP (including h2c) on Addr.
type PlainHTTPListener struct {
	Addr string
}

// ManualTLSListener serves HTTPS on Addr using operator-supplied PEM files.
type ManualTLSListener struct {
	Addr     string
	CertFile string
	KeyFile  string
}

// ACMEListener serves HTTPS on :443 and ACME HTTP-01 on :80 for Domain.
type ACMEListener struct {
	Domain string
}

func (PlainHTTPListener) listenerConfig() {}
func (ManualTLSListener) listenerConfig() {}
func (ACMEListener) listenerConfig()      {}

// ResolveListenerConfig validates the listener flags/env combination and returns
// the single resolved ListenerConfig shared by `wicket serve` and `wicket healthcheck`.
func ResolveListenerConfig(listen, domain, tlsCert, tlsKey string) (ListenerConfig, error) {
	listen = strings.TrimSpace(listen)
	domain = strings.ToLower(strings.TrimSpace(domain))
	tlsCert = strings.TrimSpace(tlsCert)
	tlsKey = strings.TrimSpace(tlsKey)

	if (tlsCert == "") != (tlsKey == "") {
		return nil, errors.New("--tls-cert and --tls-key must both be provided")
	}
	if domain != "" {
		if tlsCert != "" || tlsKey != "" {
			return nil, errors.New("--domain cannot be combined with --tls-cert or --tls-key")
		}
		if strings.Contains(domain, "://") || strings.ContainsAny(domain, "/: \t") {
			return nil, fmt.Errorf("--domain must be a bare hostname without scheme, port, or path: %q", domain)
		}
		return ACMEListener{Domain: domain}, nil
	}
	if listen == "" {
		return nil, errors.New("--listen must not be empty")
	}
	if tlsCert != "" {
		return ManualTLSListener{
			Addr:     listen,
			CertFile: tlsCert,
			KeyFile:  tlsKey,
		}, nil
	}
	return PlainHTTPListener{Addr: listen}, nil
}

// ServeConfig holds resolved configuration for `wicket serve`.
type ServeConfig struct {
	DataDir           string
	Listener          ListenerConfig
	PublicURL         string
	AllowPrivatePeers bool
	SetupToken        string
	RecoveryToken     string
	ClientIPHeader    string
	TrustedProxies    []netip.Prefix
}

// CLIOptions configures I/O and test hooks for RunCLI.
type CLIOptions struct {
	Getenv          func(string) string
	Stdout          io.Writer
	Stderr          io.Writer
	Logger          *slog.Logger
	ShutdownTimeout time.Duration
	Listen          func(ctx context.Context, network, addr string) (net.Listener, error)
	OnReady         func(addr string)
}

// RunCLI executes the Wicket CLI (`serve` by default, `recover`, `keygen`,
// `rotate-kek`, `rotate-key`, `healthcheck`, or `version`).
// Wicket uses Go stdlib flag plus a WICKET_* env helper rather than cobra/viper
// because seven subcommands and ten flags need no config file or heavy
// dependency tree.
func RunCLI(ctx context.Context, args []string, opts CLIOptions) error {
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if opts.Stdout == nil {
		opts.Stdout = io.Discard
	}
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ShutdownTimeout <= 0 {
		opts.ShutdownTimeout = defaultShutdownTimeout
	}
	if opts.Listen == nil {
		var lc net.ListenConfig
		opts.Listen = lc.Listen
	}

	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return runServe(ctx, args, opts)
	}

	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], opts)
	case "recover":
		return runRecover(ctx, args[1:], opts)
	case "keygen":
		return runKeygen(args[1:], opts)
	case "rotate-kek":
		return runRotateKEK(ctx, args[1:], opts)
	case "rotate-key":
		return runRotateKey(ctx, args[1:], opts)
	case "healthcheck":
		return runHealthcheck(ctx, args[1:], opts)
	case "version":
		return runVersion(args[1:], opts)
	default:
		return fmt.Errorf("unknown subcommand %q (expected \"serve\", \"recover\", \"keygen\", \"rotate-kek\", \"rotate-key\", \"healthcheck\", or \"version\")", args[0])
	}
}

// ParseServeConfig parses `wicket serve` flags and WICKET_* environment variables.
// Explicit CLI flags override environment variables.
func ParseServeConfig(args []string, getenv func(string) string, stderr io.Writer) (ServeConfig, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if stderr == nil {
		stderr = io.Discard
	}

	allowPrivateDefault := false
	if raw := strings.TrimSpace(getenv("WICKET_ALLOW_PRIVATE_PEERS")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return ServeConfig{}, fmt.Errorf("invalid WICKET_ALLOW_PRIVATE_PEERS value %q: %w", raw, err)
		}
		allowPrivateDefault = parsed
	}

	domain := strings.TrimSpace(getenv("WICKET_DOMAIN"))
	listen := cmp.Or(strings.TrimSpace(getenv("WICKET_LISTEN")), defaultListenAddr)
	tlsCert := strings.TrimSpace(getenv("WICKET_TLS_CERT"))
	tlsKey := strings.TrimSpace(getenv("WICKET_TLS_KEY"))

	cfg := ServeConfig{
		DataDir:           cmp.Or(strings.TrimSpace(getenv("WICKET_DATA_DIR")), defaultDataDir),
		PublicURL:         strings.TrimSpace(getenv("WICKET_PUBLIC_URL")),
		AllowPrivatePeers: allowPrivateDefault,
		SetupToken:        strings.TrimSpace(getenv("WICKET_SETUP_TOKEN")),
		RecoveryToken:     strings.TrimSpace(getenv("WICKET_RECOVERY_TOKEN")),
		ClientIPHeader:    strings.TrimSpace(getenv("WICKET_CLIENT_IP_HEADER")),
	}

	rawTrustedProxies := strings.TrimSpace(getenv("WICKET_TRUSTED_PROXIES"))

	fs := flag.NewFlagSet("wicket serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "directory for wicket.db and certs/ (env: WICKET_DATA_DIR)")
	fs.StringVar(&domain, "domain", domain, "domain for direct ACME TLS on :443 and :80 (env: WICKET_DOMAIN)")
	fs.StringVar(&listen, "listen", listen, "listen address when --domain is unset (env: WICKET_LISTEN)")
	fs.StringVar(&cfg.PublicURL, "public-url", cfg.PublicURL, "external HTTPS origin (required when --domain is unset; env: WICKET_PUBLIC_URL)")
	fs.StringVar(&tlsCert, "tls-cert", tlsCert, "path to TLS certificate PEM (env: WICKET_TLS_CERT)")
	fs.StringVar(&tlsKey, "tls-key", tlsKey, "path to TLS private key PEM (env: WICKET_TLS_KEY)")
	fs.StringVar(&cfg.ClientIPHeader, "client-ip-header", cfg.ClientIPHeader, "proxy header that holds the client IP; set only if the proxy always overwrites it (env: WICKET_CLIENT_IP_HEADER)")
	fs.StringVar(&rawTrustedProxies, "trusted-proxies", rawTrustedProxies, "comma-separated proxy IPs or CIDRs trusted to send --client-ip-header (env: WICKET_TRUSTED_PROXIES)")
	fs.BoolVar(&cfg.AllowPrivatePeers, "allow-private-peers", cfg.AllowPrivatePeers, "allow loopback and private network HTTPS peers (env: WICKET_ALLOW_PRIVATE_PEERS)")

	if err := fs.Parse(args); err != nil {
		return ServeConfig{}, err
	}
	if fs.NArg() > 0 {
		return ServeConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	cfg.DataDir = strings.TrimSpace(cfg.DataDir)
	cfg.PublicURL = strings.TrimSpace(cfg.PublicURL)
	cfg.ClientIPHeader = strings.TrimSpace(cfg.ClientIPHeader)

	trustedProxies, err := parseTrustedProxies(rawTrustedProxies)
	if err != nil {
		return ServeConfig{}, err
	}
	cfg.TrustedProxies = trustedProxies

	if cfg.DataDir == "" {
		return ServeConfig{}, errors.New("--data-dir must not be empty")
	}

	for _, env := range []struct{ name, token string }{
		{"WICKET_SETUP_TOKEN", cfg.SetupToken},
		{"WICKET_RECOVERY_TOKEN", cfg.RecoveryToken},
	} {
		if env.token != "" && utf8.RuneCountInString(env.token) < minEnvTokenLen {
			return ServeConfig{}, fmt.Errorf("%s must be at least %d characters", env.name, minEnvTokenLen)
		}
	}

	listener, err := ResolveListenerConfig(listen, domain, tlsCert, tlsKey)
	if err != nil {
		return ServeConfig{}, err
	}
	cfg.Listener = listener

	switch l := listener.(type) {
	case ACMEListener:
		if cfg.PublicURL == "" {
			cfg.PublicURL = "https://" + l.Domain
		}
	case ManualTLSListener, PlainHTTPListener:
		if cfg.PublicURL == "" {
			return ServeConfig{}, errors.New("--public-url (or WICKET_PUBLIC_URL) is required when --domain is not set")
		}
	default:
		return ServeConfig{}, fmt.Errorf("unsupported listener config: %T", listener)
	}

	normalized, err := peerclient.NormalizeBaseURL(cfg.PublicURL)
	if err != nil {
		return ServeConfig{}, fmt.Errorf("invalid --public-url: %w", err)
	}
	cfg.PublicURL = normalized

	return cfg, nil
}

func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" {
			return nil, fmt.Errorf("invalid --trusted-proxies entry %q: must be an IP address or CIDR", entry)
		}
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid --trusted-proxies entry %q: %w", entry, err)
			}
			prefix = prefix.Masked()
			if prefix.Addr().Is4In6() {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			prefixes = append(prefixes, prefix)
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid --trusted-proxies entry %q: %w", entry, err)
		}
		addr = addr.Unmap().WithZone("")
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func loadKEKForCLI(opts CLIOptions) ([]byte, error) {
	kek, err := atrest.LoadKEKFromEnvOrFile(opts.Getenv)
	if err != nil {
		reason := "load_failed"
		switch {
		case errors.Is(err, atrest.ErrMissingKEK):
			reason = "missing"
		case errors.Is(err, atrest.ErrConflictingKEK):
			reason = "conflicting"
		case errors.Is(err, atrest.ErrInvalidKEK):
			reason = "malformed"
		}
		opts.Logger.Error("kek_startup_error", "reason", reason)
		return nil, err
	}
	return kek, nil
}

func runServe(ctx context.Context, args []string, opts CLIOptions) error {
	cfg, err := ParseServeConfig(args, opts.Getenv, opts.Stderr)
	if err != nil {
		return err
	}
	kek, err := loadKEKForCLI(opts)
	if err != nil {
		return err
	}
	prevKEK, err := atrest.LoadPreviousKEKFromEnvOrFile(opts.Getenv)
	if err != nil {
		opts.Logger.Error("kek_startup_error", "reason", "previous_load_failed")
		return err
	}

	app, err := NewApp(ctx, AppConfig{
		DataDir:           cfg.DataDir,
		KEK:               kek,
		PreviousKEK:       prevKEK,
		PublicURL:         cfg.PublicURL,
		AllowPrivatePeers: cfg.AllowPrivatePeers,
		SetupToken:        cfg.SetupToken,
		RecoveryToken:     cfg.RecoveryToken,
		ClientIPHeader:    cfg.ClientIPHeader,
		TrustedProxies:    cfg.TrustedProxies,
		Logger:            opts.Logger,
	})
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := app.Close(); closeErr != nil {
			opts.Logger.Error("close app failed", "err", closeErr)
		}
	}()

	if app.BootstrapTokenGenerated {
		_, _ = fmt.Fprintf(opts.Stdout, "First-run setup token: %s (expires in 24 h; restart for a new token)\n", app.BootstrapToken)
	}

	app.StartBackground(ctx)

	switch l := cfg.Listener.(type) {
	case ACMEListener:
		return serveACME(ctx, app, cfg, l, opts)
	case ManualTLSListener, PlainHTTPListener:
		return serveSingleListener(ctx, app, cfg, opts)
	default:
		return fmt.Errorf("unsupported listener config: %T", cfg.Listener)
	}
}

func serveSingleListener(ctx context.Context, app *App, cfg ServeConfig, opts CLIOptions) error {
	var addr, certFile, keyFile string
	var useTLS bool
	switch l := cfg.Listener.(type) {
	case PlainHTTPListener:
		addr = l.Addr
	case ManualTLSListener:
		addr = l.Addr
		certFile = l.CertFile
		keyFile = l.KeyFile
		useTLS = true
	default:
		return fmt.Errorf("serveSingleListener: unsupported listener config %T", cfg.Listener)
	}

	ln, err := opts.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}
	defer func() { _ = ln.Close() }()

	srv := newHTTPServer(addr, app.Handler(), !useTLS)
	if useTLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	ver, commit, _ := version.Info()
	opts.Logger.Info("wicket server listening",
		"addr", ln.Addr().String(),
		"public_url", cfg.PublicURL,
		"tls", useTLS,
		"h2c", !useTLS,
		"version", ver,
		"commit", commit,
	)
	if opts.OnReady != nil {
		opts.OnReady(ln.Addr().String())
	}

	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- srv.ServeTLS(ln, certFile, keyFile)
		} else {
			errCh <- srv.Serve(ln)
		}
	}()

	var serveErr error
	serverExited := false
	select {
	case <-ctx.Done():
	case err := <-errCh:
		serverExited = true
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("http server error: %w", err)
		}
	}

	var shutdownHTTP func(context.Context) error
	if !serverExited {
		shutdownHTTP = srv.Shutdown
	}
	shutdownErr := shutdownGracefully(ctx, app, opts, shutdownHTTP)

	if !serverExited {
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = fmt.Errorf("http server error: %w", err)
		}
	}
	return errors.Join(serveErr, shutdownErr)
}

func serveACME(ctx context.Context, app *App, cfg ServeConfig, listener ACMEListener, opts CLIOptions) error {
	domain := listener.Domain

	certsDir := filepath.Join(cfg.DataDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return fmt.Errorf("create ACME certs directory: %w", err)
	}

	mgr := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domain),
		Cache:      autocert.DirCache(certsDir),
	}

	tlsCfg := mgr.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12

	httpLn, err := opts.Listen(ctx, "tcp", ":80")
	if err != nil {
		return fmt.Errorf("listen on :80 for ACME HTTP-01: %w", err)
	}
	httpsLn, err := opts.Listen(ctx, "tcp", ":443")
	if err != nil {
		_ = httpLn.Close()
		return fmt.Errorf("listen on :443 for ACME HTTPS: %w", err)
	}

	httpSrv := newHTTPServer(":80", mgr.HTTPHandler(nil), false)
	httpsSrv := newHTTPServer(":443", app.Handler(), false)
	httpsSrv.TLSConfig = tlsCfg

	ver, commit, _ := version.Info()
	opts.Logger.Info("wicket server listening with ACME TLS",
		"domain", domain,
		"public_url", cfg.PublicURL,
		"certs_dir", certsDir,
		"version", ver,
		"commit", commit,
	)
	if opts.OnReady != nil {
		opts.OnReady(httpsLn.Addr().String())
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- httpSrv.Serve(httpLn)
	}()
	go func() {
		errCh <- httpsSrv.ServeTLS(httpsLn, "", "")
	}()

	var firstErr error
	remaining := 2
	select {
	case <-ctx.Done():
	case err := <-errCh:
		remaining = 1
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			firstErr = err
		}
	}

	shutdownErr := shutdownGracefully(ctx, app, opts, func(shutdownCtx context.Context) error {
		var httpShutdownErr, httpsShutdownErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			httpShutdownErr = httpSrv.Shutdown(shutdownCtx)
		})
		wg.Go(func() {
			httpsShutdownErr = httpsSrv.Shutdown(shutdownCtx)
		})
		wg.Wait()
		return errors.Join(httpShutdownErr, httpsShutdownErr)
	})

	var serveErr error
	if firstErr != nil {
		serveErr = firstErr
	}
	for range remaining {
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = errors.Join(serveErr, err)
		}
	}
	return errors.Join(serveErr, shutdownErr)
}

func shutdownGracefully(ctx context.Context, app *App, opts CLIOptions, shutdownHTTP func(context.Context) error) error {
	app.SignalBackgroundStop()

	timeout := opts.ShutdownTimeout
	if timeout <= 0 {
		timeout = defaultShutdownTimeout
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	var httpErr, bgErr error
	var wg sync.WaitGroup
	if shutdownHTTP != nil {
		wg.Go(func() {
			httpErr = shutdownHTTP(shutdownCtx)
		})
	}
	wg.Go(func() {
		bgErr = app.WaitBackground(shutdownCtx)
	})
	wg.Wait()

	if bgErr != nil {
		logger := cmp.Or(opts.Logger, slog.Default())
		logger.Error("background workers did not exit before shutdown timeout", "err", bgErr)
		bgErr = fmt.Errorf("wait background workers: %w", bgErr)
	}
	return errors.Join(httpErr, bgErr)
}

func newHTTPServer(addr string, handler http.Handler, enableH2C bool) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	if enableH2C {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		srv.Protocols = protocols
	}
	return srv
}

func runRecover(ctx context.Context, args []string, opts CLIOptions) error {
	dataDir := cmp.Or(strings.TrimSpace(opts.Getenv("WICKET_DATA_DIR")), defaultDataDir)

	fs := flag.NewFlagSet("wicket recover", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.StringVar(&dataDir, "data-dir", dataDir, "directory containing wicket.db (env: WICKET_DATA_DIR)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return errors.New("--data-dir must not be empty")
	}

	dbPath := filepath.Join(dataDir, "wicket.db")
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("server is not initialized: database not found at %s", dbPath)
		}
		return fmt.Errorf("stat database: %w", err)
	}

	kek, err := loadKEKForCLI(opts)
	if err != nil {
		return err
	}

	st, err := store.Open(ctx, dbPath, store.WithKEK(kek), store.WithLogger(opts.Logger))
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		_ = st.Close()
	}()

	token, expiresAt, err := auth.CreateRecoveryTokenForStore(ctx, st, time.Now(), 0)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(opts.Stdout, "Recovery token: %s\nExpires at:     %s\n", token, expiresAt.UTC().Format(time.RFC3339))
	return nil
}

func runKeygen(args []string, opts CLIOptions) error {
	fs := flag.NewFlagSet("wicket keygen", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), "Usage:\n  wicket keygen\nPrints a fresh 64-character hex key encryption key (32 bytes).\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	kekHex, err := atrest.GenerateKEKHex()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(opts.Stdout, kekHex)
	return err
}

func runRotateKEK(ctx context.Context, args []string, opts CLIOptions) error {
	var dbPath, oldKeyFile, newKeyFile string
	fs := flag.NewFlagSet("wicket rotate-kek", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.StringVar(&dbPath, "db", "", "path to wicket.db")
	fs.StringVar(&oldKeyFile, "old-key-file", "", "path to file containing the current 64-hex-char KEK")
	fs.StringVar(&newKeyFile, "new-key-file", "", "path to file containing the new 64-hex-char KEK")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	dbPath = strings.TrimSpace(dbPath)
	oldKeyFile = strings.TrimSpace(oldKeyFile)
	newKeyFile = strings.TrimSpace(newKeyFile)
	if dbPath == "" || oldKeyFile == "" || newKeyFile == "" {
		return errors.New("--db, --old-key-file, and --new-key-file are required")
	}

	oldKEK, err := atrest.LoadKEKFromFile(oldKeyFile)
	if err != nil {
		return fmt.Errorf("load --old-key-file: %w", err)
	}
	newKEK, err := atrest.LoadKEKFromFile(newKeyFile)
	if err != nil {
		return fmt.Errorf("load --new-key-file: %w", err)
	}
	if err = store.RotateKEK(ctx, dbPath, oldKEK, newKEK); err != nil {
		return fmt.Errorf("rotate KEK: %w", err)
	}
	_, err = fmt.Fprintln(opts.Stdout, "KEK rotated successfully.")
	return err
}

func runRotateKey(ctx context.Context, args []string, opts CLIOptions) error {
	var dbPath string
	fs := flag.NewFlagSet("wicket rotate-key", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.StringVar(&dbPath, "db", "", "path to wicket.db")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return errors.New("--db is required")
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("database not found at %s", dbPath)
		}
		return fmt.Errorf("stat database: %w", err)
	}

	kek, err := loadKEKForCLI(opts)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, dbPath, store.WithKEK(kek), store.WithLogger(opts.Logger))
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer func() {
		_ = st.Close()
	}()

	res, err := peer.RotateServerKey(ctx, st, peer.RotateServerKeyOptions{
		ResignBinding: e2eeserver.ResignOwnerE2EEBindingFunc(peercrypto.DefaultRegistry()),
		Logger:        opts.Logger,
	})
	if err != nil {
		return fmt.Errorf("rotate server key: %w", err)
	}
	_, err = fmt.Fprintf(opts.Stdout, "Server key rotated: %s -> %s (queued %d peer notification(s))\n", res.OldKeyID, res.NewKeyID, res.NotifiedPeerCount)
	return err
}

// runHealthcheck calls /healthz on the local listener. It takes the `serve`
// listen flags and env, but does not need the public URL or the database.
func runHealthcheck(ctx context.Context, args []string, opts CLIOptions) error {
	listen := cmp.Or(strings.TrimSpace(opts.Getenv("WICKET_LISTEN")), defaultListenAddr)
	domain := strings.TrimSpace(opts.Getenv("WICKET_DOMAIN"))
	tlsCert := strings.TrimSpace(opts.Getenv("WICKET_TLS_CERT"))
	tlsKey := strings.TrimSpace(opts.Getenv("WICKET_TLS_KEY"))

	fs := flag.NewFlagSet("wicket healthcheck", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), "Usage of wicket healthcheck:\n"+
			"Calls /healthz on the local listener and fails if the status is not 200.\n"+
			"The container HEALTHCHECK reads WICKET_* env only: configure container deployments with env, not CMD flags.\n")
		fs.PrintDefaults()
	}
	fs.StringVar(&domain, "domain", domain, "domain for direct ACME TLS on :443 (env: WICKET_DOMAIN)")
	fs.StringVar(&listen, "listen", listen, "listen address when --domain is unset (env: WICKET_LISTEN)")
	fs.StringVar(&tlsCert, "tls-cert", tlsCert, "path to TLS certificate PEM (env: WICKET_TLS_CERT)")
	fs.StringVar(&tlsKey, "tls-key", tlsKey, "path to TLS private key PEM (env: WICKET_TLS_KEY)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	listener, err := ResolveListenerConfig(listen, domain, tlsCert, tlsKey)
	if err != nil {
		return err
	}

	url, serverName, err := healthcheckTarget(listener)
	if err != nil {
		return err
	}

	client := &http.Client{
		Timeout: healthcheckTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: true, //nolint:gosec // liveness call to this server's own local listener; its cert does not name the dial address
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d", resp.StatusCode)
	}
	return nil
}

// healthcheckTarget returns the local /healthz URL and TLS server name for the
// resolved ListenerConfig: ACME on :443, ManualTLS on Addr with https, or
// PlainHTTP on Addr with http.
func healthcheckTarget(cfg ListenerConfig) (url, serverName string, err error) {
	var scheme, addr string
	switch l := cfg.(type) {
	case ACMEListener:
		domain := strings.TrimSpace(l.Domain)
		if domain == "" {
			return "", "", errors.New("ACME listener requires non-empty domain")
		}
		scheme, addr, serverName = "https", ":443", domain
	case ManualTLSListener:
		addr = strings.TrimSpace(l.Addr)
		if addr == "" {
			return "", "", errors.New("--listen must not be empty")
		}
		scheme = "https"
	case PlainHTTPListener:
		addr = strings.TrimSpace(l.Addr)
		if addr == "" {
			return "", "", errors.New("--listen must not be empty")
		}
		scheme = "http"
	default:
		return "", "", fmt.Errorf("unsupported listener config: %T", cfg)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port) + "/healthz", serverName, nil
}

func runVersion(args []string, opts CLIOptions) error {
	fs := flag.NewFlagSet("wicket version", flag.ContinueOnError)
	fs.SetOutput(opts.Stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), "Usage:\n  wicket version\n")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	_, err := fmt.Fprintln(opts.Stdout, version.String())
	return err
}
