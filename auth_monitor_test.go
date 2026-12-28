package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"tailscale.com/ipn"
)

type fakeObserverEvent struct {
	kind   string
	url    string
	reauth bool
}

type fakeLifecycleObserver struct {
	mu     sync.Mutex
	events []fakeObserverEvent
}

func (o *fakeLifecycleObserver) OnAuthURL(authURL string, reauth bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, fakeObserverEvent{kind: "auth_url", url: authURL, reauth: reauth})
}

func (o *fakeLifecycleObserver) OnAuthExpired() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, fakeObserverEvent{kind: "auth_expired"})
}

func (o *fakeLifecycleObserver) OnReauthenticated() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, fakeObserverEvent{kind: "reauthenticated"})
}

func (o *fakeLifecycleObserver) OnRunning() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, fakeObserverEvent{kind: "running"})
}

func (o *fakeLifecycleObserver) snapshot() []fakeObserverEvent {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]fakeObserverEvent, len(o.events))
	copy(out, o.events)
	return out
}

type fakeIPNWatcherItem struct {
	notify ipn.Notify
	err    error
}

type fakeIPNBusWatcher struct {
	ctxDone <-chan struct{}
	items   chan fakeIPNWatcherItem
	closed  chan struct{}
	once    sync.Once
}

func newFakeIPNBusWatcher() *fakeIPNBusWatcher {
	return &fakeIPNBusWatcher{
		items:  make(chan fakeIPNWatcherItem, 16),
		closed: make(chan struct{}),
	}
}

func (w *fakeIPNBusWatcher) Next() (ipn.Notify, error) {
	select {
	case item := <-w.items:
		return item.notify, item.err
	case <-w.ctxDone:
		return ipn.Notify{}, context.Canceled
	case <-w.closed:
		return ipn.Notify{}, context.Canceled
	}
}

func (w *fakeIPNBusWatcher) Close() error {
	w.once.Do(func() {
		close(w.closed)
	})
	return nil
}

type fakeIPNAuthClient struct {
	mu                 sync.Mutex
	watchers           []*fakeIPNBusWatcher
	watchErrors        []error
	watchCalls         int
	startLoginCalls    int
	startLoginCallback func()
}

func (c *fakeIPNAuthClient) WatchIPNBus(ctx context.Context, _ ipn.NotifyWatchOpt) (ipnBusWatcher, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	idx := c.watchCalls
	c.watchCalls++
	if idx < len(c.watchErrors) && c.watchErrors[idx] != nil {
		return nil, c.watchErrors[idx]
	}
	if idx < len(c.watchers) {
		c.watchers[idx].ctxDone = ctx.Done()
		return c.watchers[idx], nil
	}

	return nil, errors.New("no more test watchers")
}

func (c *fakeIPNAuthClient) StartLoginInteractive(_ context.Context) error {
	c.mu.Lock()
	c.startLoginCalls++
	cb := c.startLoginCallback
	c.mu.Unlock()

	if cb != nil {
		cb()
	}
	return nil
}

func (c *fakeIPNAuthClient) loginCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startLoginCalls
}

func TestIPNAuthMonitorInitialLoginAndRunning(t *testing.T) {
	collectLogs(t)

	client := &fakeIPNAuthClient{}
	obs := &fakeLifecycleObserver{}
	mon := newIPNAuthMonitor(client, obs)

	ctx := t.Context()

	// NeedsLogin before Running should not trigger expiry
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.NeedsLogin)})
	assert.Empty(t, obs.snapshot())
	assert.Equal(t, 0, client.loginCalls())

	// Duplicate login URLs are ignored
	mon.handleNotify(ctx, ipn.Notify{BrowseToURL: new("https://login.tailscale.com/a/init1")})
	mon.handleNotify(ctx, ipn.Notify{BrowseToURL: new("https://login.tailscale.com/a/init1")})
	require.Equal(t, []fakeObserverEvent{
		{kind: "auth_url", url: "https://login.tailscale.com/a/init1", reauth: false},
	}, obs.snapshot())

	// First transition to Running should not emit OnReauthenticated
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.Running)})
	require.Len(t, obs.snapshot(), 1)
}

func TestIPNAuthMonitorAuthExpiryAndRecovery(t *testing.T) {
	collectLogs(t)

	client := &fakeIPNAuthClient{}
	obs := &fakeLifecycleObserver{}
	mon := newIPNAuthMonitor(client, obs)

	ctx := t.Context()

	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.Running)})

	// Auth expires without a URL; repeated notifications are deduplicated
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.NeedsLogin)})
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.NeedsLogin)})
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.NeedsLogin)})

	assert.Equal(t, 1, client.loginCalls())
	require.Equal(t, []fakeObserverEvent{
		{kind: "auth_expired"},
	}, obs.snapshot())

	// Duplicate re-auth URLs are ignored; a new URL is emitted
	mon.handleNotify(ctx, ipn.Notify{BrowseToURL: new("https://login.tailscale.com/a/reauth1")})
	mon.handleNotify(ctx, ipn.Notify{BrowseToURL: new("https://login.tailscale.com/a/reauth1")})
	mon.handleNotify(ctx, ipn.Notify{BrowseToURL: new("https://login.tailscale.com/a/reauth2")})

	require.Equal(t, []fakeObserverEvent{
		{kind: "auth_expired"},
		{kind: "auth_url", url: "https://login.tailscale.com/a/reauth1", reauth: true},
		{kind: "auth_url", url: "https://login.tailscale.com/a/reauth2", reauth: true},
	}, obs.snapshot())

	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.Running)})
	// Subsequent expiry triggers handling again
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.NeedsLogin)})

	assert.Equal(t, 2, client.loginCalls())
	require.Equal(t, []fakeObserverEvent{
		{kind: "auth_expired"},
		{kind: "auth_url", url: "https://login.tailscale.com/a/reauth1", reauth: true},
		{kind: "auth_url", url: "https://login.tailscale.com/a/reauth2", reauth: true},
		{kind: "reauthenticated"},
		{kind: "auth_expired"},
	}, obs.snapshot())
}

func TestIPNAuthMonitorExpiryWithInlineURL(t *testing.T) {
	collectLogs(t)

	client := &fakeIPNAuthClient{}
	obs := &fakeLifecycleObserver{}
	mon := newIPNAuthMonitor(client, obs)

	ctx := t.Context()
	mon.handleNotify(ctx, ipn.Notify{State: new(ipn.Running)})
	mon.handleNotify(ctx, ipn.Notify{
		State:       new(ipn.NeedsLogin),
		BrowseToURL: new("https://login.tailscale.com/a/inline"),
	})

	assert.Equal(t, 0, client.loginCalls())
	require.Equal(t, []fakeObserverEvent{
		{kind: "auth_url", url: "https://login.tailscale.com/a/inline", reauth: true},
	}, obs.snapshot())
}

func TestIPNAuthMonitorReconnectsOnWatcherError(t *testing.T) {
	collectLogs(t)

	prevRetry := ipnWatchRetryInterval
	ipnWatchRetryInterval = 5 * time.Millisecond
	t.Cleanup(func() {
		ipnWatchRetryInterval = prevRetry
	})

	firstWatcher := newFakeIPNBusWatcher()
	secondWatcher := newFakeIPNBusWatcher()
	client := &fakeIPNAuthClient{
		watchers: []*fakeIPNBusWatcher{firstWatcher, secondWatcher},
	}
	obs := &fakeLifecycleObserver{}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := newIPNAuthMonitor(client, obs).start(ctx)

	firstWatcher.items <- fakeIPNWatcherItem{notify: ipn.Notify{State: new(ipn.Running)}}
	firstWatcher.items <- fakeIPNWatcherItem{err: errors.New("transient disconnect")}
	secondWatcher.items <- fakeIPNWatcherItem{notify: ipn.Notify{
		State:       new(ipn.NeedsLogin),
		BrowseToURL: new("https://login.tailscale.com/a/after-reconnect"),
	}}

	require.Eventually(t, func() bool {
		return len(obs.snapshot()) == 1
	}, 2*time.Second, 5*time.Millisecond)

	assert.Equal(t, []fakeObserverEvent{
		{kind: "auth_url", url: "https://login.tailscale.com/a/after-reconnect", reauth: true},
	}, obs.snapshot())

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for IPN auth monitor to exit after cancellation")
	}
}
