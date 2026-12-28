package main

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

// Variables rather than constants so tests can shorten them
var (
	// Backoff before re-attaching the IPN bus watcher after a transient error
	ipnWatchRetryInterval = 5 * time.Second

	// Timeout for a single StartLoginInteractive request after auth expires
	ipnLoginRequestTimeout = 10 * time.Second
)

// lifecycleObserver receives startup and authentication lifecycle events from run
// Implementations must be safe for concurrent use and must not block callers indefinitely
type lifecycleObserver interface {
	OnAuthURL(authURL string, reauth bool)
	OnAuthExpired()
	OnReauthenticated()
	OnRunning()
}

// ipnBusWatcher is the minimal subset of *local.IPNBusWatcher used by ipnAuthMonitor
type ipnBusWatcher interface {
	Next() (ipn.Notify, error)
	Close() error
}

// ipnAuthClient is the minimal subset of *local.Client used by ipnAuthMonitor
type ipnAuthClient interface {
	WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (ipnBusWatcher, error)
	StartLoginInteractive(ctx context.Context) error
}

// localIPNAuthClient adapts *local.Client to ipnAuthClient
type localIPNAuthClient struct {
	lc *local.Client
}

func (c localIPNAuthClient) WatchIPNBus(ctx context.Context, mask ipn.NotifyWatchOpt) (ipnBusWatcher, error) {
	watcher, err := c.lc.WatchIPNBus(ctx, mask)
	if err != nil {
		return nil, fmt.Errorf("WatchIPNBus: %w", err)
	}

	return watcher, nil
}

func (c localIPNAuthClient) StartLoginInteractive(ctx context.Context) error {
	err := c.lc.StartLoginInteractive(ctx)
	if err != nil {
		return fmt.Errorf("StartLoginInteractive: %w", err)
	}

	return nil
}

// ipnAuthMonitor watches Tailscale IPN bus notifications to capture initial login URLs and detect later authentication expiration
type ipnAuthMonitor struct {
	client   ipnAuthClient
	observer lifecycleObserver

	wasRunning     bool
	inNeedsLogin   bool
	lastAuthURL    string
	loginRequested bool
}

// newIPNAuthMonitor creates a monitor for client that notifies observer of login URLs and auth state transitions
func newIPNAuthMonitor(client ipnAuthClient, observer lifecycleObserver) *ipnAuthMonitor {
	return &ipnAuthMonitor{
		client:   client,
		observer: observer,
	}
}

// start attaches an initial IPN bus watcher synchronously so early notifications are not missed, then loops in the background until ctx is canceled
// The returned channel closes once the background goroutine has exited
func (m *ipnAuthMonitor) start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})

	watcher, err := m.client.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil && ctx.Err() == nil {
		slog.Warn("Failed to watch Tailscale IPN bus for auth events - will retry", "error", err)
	}

	go func() {
		defer close(done)
		m.run(ctx, watcher)
	}()

	return done
}

// run reads IPN notifications until ctx is canceled, re-attaching after transient errors
func (m *ipnAuthMonitor) run(ctx context.Context, initialWatcher ipnBusWatcher) {
	watcher := initialWatcher
	for {
		if ctx.Err() != nil {
			if watcher != nil {
				_ = watcher.Close()
			}
			return
		}

		if watcher == nil {
			var err error
			watcher, err = m.client.WatchIPNBus(ctx, ipn.NotifyInitialState)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Debug("Failed to re-attach Tailscale IPN bus watcher", "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(ipnWatchRetryInterval):
					continue
				}
			}
		}

		for {
			n, err := watcher.Next()
			if err != nil {
				_ = watcher.Close()
				watcher = nil
				if ctx.Err() != nil {
					return
				}
				slog.Debug("Tailscale IPN bus watcher closed unexpectedly - re-attaching", "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(ipnWatchRetryInterval):
				}
				break
			}

			m.handleNotify(ctx, n)
		}
	}
}

// handleNotify updates auth state from a single IPN notification and dispatches deduplicated lifecycle events
func (m *ipnAuthMonitor) handleNotify(ctx context.Context, n ipn.Notify) {
	if n.State != nil {
		switch *n.State {
		case ipn.Running:
			if m.wasRunning && m.inNeedsLogin {
				m.inNeedsLogin = false
				m.lastAuthURL = ""
				m.loginRequested = false
				slog.Info("Tailscale authentication restored")
				if m.observer != nil {
					m.observer.OnReauthenticated()
				}
			}
			m.wasRunning = true
			m.inNeedsLogin = false
			m.lastAuthURL = ""
			m.loginRequested = false

		case ipn.NeedsLogin:
			if m.wasRunning && !m.inNeedsLogin {
				m.inNeedsLogin = true
				m.lastAuthURL = ""
				m.loginRequested = false

				hasURL := n.BrowseToURL != nil && strings.TrimSpace(*n.BrowseToURL) != ""
				if !hasURL {
					slog.Warn("Tailscale authentication expired - requesting a new login URL")
					if m.observer != nil {
						m.observer.OnAuthExpired()
					}
					m.requestInteractiveLogin(ctx)
				}
			}

		case ipn.NoState, ipn.InUseOtherUser, ipn.NeedsMachineAuth, ipn.Stopped, ipn.Starting:
			// Other states do not produce interactive login events on their own
		}
	}

	if n.BrowseToURL != nil {
		authURL := strings.TrimSpace(*n.BrowseToURL)
		if authURL != "" && authURL != m.lastAuthURL {
			m.lastAuthURL = authURL
			reauth := m.wasRunning
			if reauth {
				m.inNeedsLogin = true
				slog.Warn("Tailscale re-authentication required", "loginUrl", authURL)
			} else {
				slog.Info("Tailscale interactive login required", "loginUrl", authURL)
			}
			if m.observer != nil {
				m.observer.OnAuthURL(authURL, reauth)
			}
		}
	}
}

// requestInteractiveLogin asks the Tailscale backend for a fresh interactive login URL after an expiry
func (m *ipnAuthMonitor) requestInteractiveLogin(ctx context.Context) {
	if m.loginRequested {
		return
	}
	m.loginRequested = true

	reqCtx, cancel := context.WithTimeout(ctx, ipnLoginRequestTimeout)
	defer cancel()

	err := m.client.StartLoginInteractive(reqCtx)
	if err != nil && ctx.Err() == nil {
		slog.Warn("Failed to request a new Tailscale login URL after authentication expired", "error", err)
	}
}
