package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/armon/go-socks5"
	"github.com/italypaleale/go-kit/signals"
	kitslog "github.com/italypaleale/go-kit/slog"
	"github.com/lmittmann/tint"
	isatty "github.com/mattn/go-isatty"
	"github.com/spf13/pflag"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"

	"github.com/italypaleale/tailsocks/buildinfo"
	"github.com/italypaleale/tailsocks/internal/service"
)

func main() {
	// Parse service sub-commands before parsing the flags
	handled, err := service.RunCommand(func() *service.Config {
		return newServiceConfig(parseOptions())
	})
	if handled {
		if err != nil {
			kitslog.FatalError(slog.Default(), "failed to run the service command", err)
		}

		return
	}

	opts := parseOptions()

	// A process started by the Windows service manager has to report to it, and stops when it says so
	// It sets up logging on its own, since the log file can be in a folder whose permissions it has to check first
	handled, err = service.Run(newServiceConfig(opts))
	if err != nil {
		kitslog.FatalError(slog.Default(), "failed to run as a service", err)
	}
	if handled {
		return
	}

	err = setLogger(opts.LogFile)
	if err != nil {
		kitslog.FatalError(slog.Default(), "failed to set up logging", err)
	}

	ctx := signals.SignalContext(context.Background())
	err = run(ctx, opts)
	if err != nil {
		kitslog.FatalError(slog.Default(), "tailsocks stopped with an error", err)
	}
}

// parseOptions parses the command-line flags
func parseOptions() *Options {
	opts, err := ParseFlags()
	if err != nil {
		kitslog.FatalError(slog.Default(), "failed to parse flags", err)
	}

	// --help and --version print what was asked for and exit the process
	switch {
	case opts.ShowHelp:
		pflag.Usage()
		os.Exit(0)
	case opts.ShowVersion:
		fmt.Printf("%s %s - build: %s\n", buildinfo.AppName, buildinfo.AppVersion, buildinfo.BuildDescription) //nolint:forbidigo
		os.Exit(0)
	}

	return opts
}

// newServiceConfig returns what the Windows service, and the commands that install it, need from opts
func newServiceConfig(opts *Options) *service.Config {
	return &service.Config{
		StateDir:           opts.StateDir,
		LogFile:            opts.LogFile,
		AuthKey:            opts.AuthKey,
		AuthPassword:       opts.AuthPassword,
		OAuth2:             opts.OAuth2,
		Tailcat:            opts.Tailcat,
		TailcatKey:         opts.TailcatKey,
		TailcatTokenEnvVar: tailcatTokenEnvVar,

		CheckFlags: func() error {
			_, err := ParsePortForwards(opts.TCPForwards)
			return err
		},
		CheckFiles: func() error {
			_, _, err := resolveProxyAuth(opts)
			if err != nil {
				return err
			}

			tokenFile, ok := strings.CutPrefix(opts.Tailcat, "@")
			if ok {
				_, err = readTailcatTokenFile(tokenFile)
			}

			return err
		},
		SetLogger: func() error {
			return setLogger(opts.LogFile)
		},
		Run: func(ctx context.Context, observer service.LifecycleObserver) error {
			return runWithObserver(ctx, opts, observer)
		},
	}
}

// run brings up the tunnel and the proxies, and serves until ctx is canceled
// It returns an error when the proxy fails to start, or stops serving on its own, so that whatever supervises the process restarts it
func run(ctx context.Context, opts *Options) error {
	return runWithObserver(ctx, opts, nil)
}

// runWithObserver is like run, and notifies observer of startup and authentication lifecycle events when non-nil
func runWithObserver(ctx context.Context, opts *Options, observer service.LifecycleObserver) error {
	// Parse TCP port-forwarding rules early so invalid input fails before we bring up the tunnel
	forwards, err := ParsePortForwards(opts.TCPForwards)
	if err != nil {
		return fmt.Errorf("invalid --tcp port forward: %w", err)
	}

	// Likewise, resolve the shared proxy credentials early so a bad --auth-password (e.g. an unreadable file) fails fast
	proxyUser, proxyPassword, err := resolveProxyAuth(opts)
	if err != nil {
		return fmt.Errorf("invalid --auth-password: %w", err)
	}

	// Bring up the backend that carries every outbound connection
	var b *backend
	if opts.TailcatMode() {
		b, err = setupTailcat(ctx, opts)
	} else {
		b, err = setupTailnet(ctx, opts, observer)
	}
	if err != nil {
		// Being told to stop while the tunnel is still coming up, for example while it waits for a login, is not a failure
		if ctx.Err() != nil {
			return nil //nolint:nilerr
		}

		return fmt.Errorf("failed to start the tunnel: %w", err)
	}

	tunnel := b.dial
	resolver := b.resolver

	// Whatever was started is stopped on the way out, which includes a failure to start what comes after it
	var (
		socksListener    net.Listener
		socksDone        <-chan struct{}
		httpServer       *http.Server
		forwardListeners []net.Listener
	)
	//nolint:contextcheck // stopHTTPProxy uses a context of its own, as explained below
	defer func() {
		slog.Info("Shutting down…")
		if socksListener != nil {
			_ = socksListener.Close()
		}
		if httpServer != nil {
			// The shutdown needs a context of its own, since ctx is canceled when the process is told to stop
			stopHTTPProxy(httpServer)
		}
		for _, fl := range forwardListeners {
			_ = fl.Close()
		}
		b.close()
	}()

	// Start the SOCKS5 proxy, unless it's disabled
	// ParseFlags guarantees at least one of the two proxies is enabled
	if opts.SocksAddr != "" {
		warnIfNonLoopbackAddr("SOCKS5 proxy", opts.SocksAddr, proxyPassword != "")

		socksListener, socksDone, err = startSocksProxy(ctx, tunnel, resolver, opts.SocksAddr, proxyUser, proxyPassword)
		if err != nil {
			return fmt.Errorf("failed to start SOCKS5 proxy: %w", err)
		}
		slog.Info("SOCKS5 proxy listening", "addr", "socks5://"+socksListener.Addr().String(), "authenticated", proxyPassword != "")
	}

	// Start the HTTP proxy, if enabled
	if opts.HTTPAddr != "" {
		warnIfNonLoopbackAddr("HTTP proxy", opts.HTTPAddr, proxyPassword != "")

		var httpAddr net.Addr
		httpServer, httpAddr, err = startHTTPProxy(ctx, tunnel, opts.HTTPAddr, proxyUser, proxyPassword)
		if err != nil {
			return fmt.Errorf("failed to start HTTP proxy: %w", err)
		}
		slog.Info("HTTP proxy listening", "addr", "http://"+httpAddr.String(), "authenticated", proxyPassword != "")
	}

	// Start TCP port forwarders, if any
	// Each dials its target through the active tunnel so traffic is routed via the exit node
	for _, pf := range forwards {
		fl, ferr := startPortForward(ctx, tunnel, pf)
		if ferr != nil {
			return fmt.Errorf("failed to start TCP port forward: %w", ferr)
		}

		forwardListeners = append(forwardListeners, fl)
		slog.Info("TCP port forward listening", "listen", pf.Listen, "target", pf.Target)
	}

	// Notify the lifecycle observer once the tunnel and all configured listeners are ready
	if observer != nil {
		observer.OnRunning()
	}

	// Wait until either the context is canceled, or the SOCKS5 server has stopped serving
	// When the SOCKS5 proxy is disabled socksDone is nil, and receiving from a nil channel blocks forever, so the context becomes the only way out
	select {
	case <-ctx.Done():
		return nil
	case <-socksDone:
		// The listener is only closed on the way out, so the server stopping now means it failed
		return errors.New("the SOCKS5 server stopped")
	}
}

// backend is what a mode provides to the rest of the process: a dialer that reaches the outside world, the resolver that feeds it names, and a way to shut it down
type backend struct {
	dial     dialer
	resolver socks5.NameResolver
	close    func()
}

// setupTailnet brings up the tsnet backend, which joins a tailnet and routes through one of its exit nodes
func setupTailnet(ctx context.Context, opts *Options, observer service.LifecycleObserver) (*backend, error) {
	// Setup authentication
	var (
		authKey   string
		ephemeral bool
		err       error
	)

	// If --oauth2 flag is set, use OAuth2 credentials
	if opts.OAuth2 {
		// Default is ephemeral
		ephemeral = determineEphemeralFlag(opts, true)

		authKey, err = getOAuth2AuthKey(ctx, ephemeral)
		if err != nil {
			return nil, err
		}
	} else {
		// Otherwise, use the standard auth key flow
		// The auth key from CLI and env can be empty, in which case tsnet will either use the existing credentials (if the node is already registered) or prompt for interactive authentication
		authKey = strings.TrimSpace(opts.AuthKey)
		if authKey == "" {
			authKey = getAuthKeyFromEnv()
		}

		// Default is persistent
		ephemeral = determineEphemeralFlag(opts, false)
	}

	s := &tsnet.Server{
		AuthKey:    authKey,
		Dir:        opts.StateDir,
		Hostname:   opts.Hostname,
		Ephemeral:  ephemeral,
		Logf:       newLogf(ctx, slog.Default().With(slog.String("scope", "tsnet")), slog.LevelInfo, opts.Verbose),
		ControlURL: opts.LoginServer,
	}

	// Start tsnet and attach the IPN bus watcher before calling Up so initial login URLs and later auth expirations are both observed
	lc, err := s.LocalClient()
	if err != nil {
		return nil, fmt.Errorf("failed to start tsnet: %w", err)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	watchDone := newIPNAuthMonitor(localIPNAuthClient{lc: lc}, observer).start(watchCtx)
	closeServer := func() {
		cancelWatch()
		_ = s.Close()
		<-watchDone
	}

	// Wait until tsnet reaches Running
	_, err = s.Up(ctx)
	if err != nil {
		closeServer()
		return nil, fmt.Errorf("failed to start tsnet: %w", err)
	}

	// Ensure we're logged in and have status
	st, err := lc.Status(ctx)
	if err != nil {
		closeServer()
		return nil, fmt.Errorf("tailscale not running/authorized: %w", err)
	}
	slog.Info("Tailscale is up", "dnsName", st.Self.DNSName, "tailscaleIps", st.Self.TailscaleIPs)

	// Configure exit node prefs
	err = setExitNodePrefs(ctx, lc, opts.ExitNode, opts.AllowLAN)
	if err != nil {
		closeServer()
		return nil, fmt.Errorf("set exit node prefs failed: %w", err)
	}
	slog.Info("Configured exit node", "exitNode", opts.ExitNode, "allowLanAccess", opts.AllowLAN)

	// Select the resolver used for every outbound connection
	// Resolving in a single place keeps DNS behavior identical for the SOCKS5 proxy, the HTTP proxy, and the TCP port forwards
	var resolver socks5.NameResolver
	if opts.LocalDNS {
		resolver = socks5.DNSResolver{}
		slog.Info("Using local DNS resolver")
	} else {
		// CurrentTailnet is unset when the node isn't fully configured yet, in which case there's no MagicDNS suffix to expand short names with
		var (
			magicDNSSuffix  string
			magicDNSEnabled bool
		)
		if st.CurrentTailnet != nil {
			magicDNSSuffix = st.CurrentTailnet.MagicDNSSuffix
			magicDNSEnabled = st.CurrentTailnet.MagicDNSEnabled
		}

		resolver = NewTailscaleResolver(lc, magicDNSSuffix)
		slog.Info("Using Tailscale DNS resolver", "magicDNSEnabled", magicDNSEnabled)
	}

	return &backend{
		dial:     newTunnelDialer(s, resolver),
		resolver: resolver,
		close:    closeServer,
	}, nil
}

// getOAuth2AuthKey retrieves the OAuth2 auth key
func getOAuth2AuthKey(ctx context.Context, ephemeral bool) (authKey string, err error) {
	// In CI/federated workflows, an access token can be provided directly.
	oauthAccessToken := strings.TrimSpace(os.Getenv("TS_OAUTH_ACCESS_TOKEN"))
	if oauthAccessToken != "" {
		oauthTag := strings.TrimSpace(os.Getenv("TS_OAUTH_TAG"))
		if oauthTag == "" {
			return "", errors.New("missing TS_OAUTH_TAG for OAuth2 access token authentication: TS_OAUTH_TAG is required when TS_OAUTH_ACCESS_TOKEN is set")
		}

		creds := &OAuth2Credentials{
			Tag: oauthTag,
		}

		authKey, err = creds.createAuthKey(ctx, oauthAccessToken, ephemeral)
		if err != nil {
			return "", fmt.Errorf("failed to create Tailscale auth key from OAuth2 access token: %w", err)
		}

		slog.Info("Using OAuth2 access token from environment", "ephemeral", ephemeral)
	} else {
		// Load credentials from file
		credPath, err := getCredentialsPath()
		if err != nil {
			return "", fmt.Errorf("failed to determine OAuth2 credentials path: %w", err)
		}

		creds, err := loadOAuth2Credentials(credPath)
		if err != nil {
			return "", fmt.Errorf("failed to load OAuth2 credentials: %w", err)
		}

		authKey, err = creds.GetAuthToken(ctx, ephemeral)
		if err != nil {
			return "", fmt.Errorf("failed to get Tailscale auth key using OAuth2: %w", err)
		}

		slog.Info("Using OAuth2 credentials", "path", credPath, "ephemeral", ephemeral)
	}

	return authKey, nil
}

// setLogger sets up the default logger
// With a log file, logs go there as JSON, since nobody reads a file at a terminal
// Without one they go to stderr, with the tint handler if that is a tty
func setLogger(logFile string) error {
	var handler slog.Handler
	switch {
	case logFile != "":
		w, err := newRotatingFile(logFile, logFileMaxSize)
		if err != nil {
			return err
		}

		handler = slog.NewJSONHandler(w, nil)
	case isatty.IsTerminal(os.Stderr.Fd()) || isatty.IsCygwinTerminal(os.Stderr.Fd()):
		handler = tint.NewTextHandler(os.Stderr, nil)
	default:
		handler = slog.NewJSONHandler(os.Stderr, nil)
	}

	logger := slog.New(handler)
	slog.SetDefault(logger)

	return nil
}

// warnIfNonLoopbackAddr logs a warning when a listener binds outside of loopback and authenticated is false, since anyone who can reach that address can then use the proxy
func warnIfNonLoopbackAddr(kind string, addr string, authenticated bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		slog.Warn(kind+" could not determine bind address security", "addr", addr, "error", err)
		return
	}

	if authenticated {
		return
	}

	if host == "" {
		slog.Warn(kind+" listening on all interfaces without authentication", "addr", addr)
		return
	}

	ip := net.ParseIP(host)
	if ip != nil {
		if !ip.IsLoopback() {
			// Show a warning
			slog.Warn(kind+" listening on a non-loopback address without authentication", "addr", addr)
		}
		return
	}

	if host != "localhost" {
		// Show a warning
		slog.Warn(kind+" listening on a non-loopback hostname without authentication", "addr", addr, "host", host)
	}
}

// exitNodeClient is the part of *local.Client that setExitNodePrefs uses
type exitNodeClient interface {
	GetPrefs(ctx context.Context) (*ipn.Prefs, error)
	Status(ctx context.Context) (*ipnstate.Status, error)
	EditPrefs(ctx context.Context, mp *ipn.MaskedPrefs) (*ipn.Prefs, error)
}

// Variables rather than constants so tests can shorten them
var (
	// How often to poll the Tailscale status while waiting for the exit node to resolve
	exitNodePollInterval = 500 * time.Millisecond
	// How long to wait for the tailnet peer list before giving up on resolving the exit node
	exitNodePollTimeout = 60 * time.Second
)

func setExitNodePrefs(ctx context.Context, lc exitNodeClient, exitNodeSel string, allowLAN bool) error {
	// Get current prefs and clone
	p, err := lc.GetPrefs(ctx)
	if err != nil {
		return fmt.Errorf("GetPrefs: %w", err)
	}

	np := p.Clone()
	np.WantRunning = true
	np.ExitNodeAllowLANAccess = allowLAN

	// Clear any existing exit node first to avoid conflicts
	np.ClearExitNode()

	err = resolveExitNode(ctx, lc, np, exitNodeSel)
	if err != nil {
		return err
	}

	mp := &ipn.MaskedPrefs{
		Prefs:                     *np,
		WantRunningSet:            true,
		ExitNodeIPSet:             true,
		ExitNodeIDSet:             true,
		ExitNodeAllowLANAccessSet: true,
	}

	_, err = lc.EditPrefs(ctx, mp)
	if err != nil {
		return fmt.Errorf("EditPrefs: %w", err)
	}

	return nil
}

// resolveExitNode sets the exit node selector on np, waiting for the tailnet peer list to arrive if it has not yet
// tsnet's Up returns as soon as the backend is running, which is often before the netmap, and with it the peer list, has been delivered
// Until then a MagicDNS name cannot be resolved and an IP cannot be found among the peers, so a failure is retried while the status has no peers
// Once peers are present the same failure means the selector is wrong, so it is returned right away instead of being waited for
func resolveExitNode(ctx context.Context, lc exitNodeClient, np *ipn.Prefs, exitNodeSel string) error {
	waitCtx, cancel := context.WithTimeout(ctx, exitNodePollTimeout)
	defer cancel()

	logged := false
	for {
		// SetExitNodeIP accepts either IP or MagicDNS base name
		status, err := lc.Status(ctx)
		if err != nil {
			return fmt.Errorf("Status (for MagicDNS exit node resolution): %w", err) //nolint:staticcheck
		}

		err = np.SetExitNodeIP(exitNodeSel, status)
		if err == nil {
			return nil
		}

		setErr := fmt.Errorf("SetExitNodeIP(%q): %w", exitNodeSel, err)
		if len(status.Peer) > 0 {
			return setErr
		}

		// Log once, so a long wait stays a single line instead of one per poll
		if !logged {
			slog.Info("Waiting for the tailnet peer list before setting the exit node", "exitNode", exitNodeSel, "error", err)
			logged = true
		}

		select {
		case <-waitCtx.Done():
			// Tell the caller's own cancellation apart from the wait running out
			err = ctx.Err()
			if err != nil {
				return fmt.Errorf("canceled while waiting for the tailnet peer list: %w", err)
			}

			return fmt.Errorf("timed out waiting for the tailnet peer list after %s: %w", exitNodePollTimeout, setErr)
		case <-time.After(exitNodePollInterval):
		}
	}
}
