//go:build windows

package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordedEventLogEntry struct {
	level string
	eid   uint32
	msg   string
}

type fakeEventLogSink struct {
	mu       sync.Mutex
	entries  []recordedEventLogEntry
	writeErr error
	closed   bool
}

func (f *fakeEventLogSink) Info(eid uint32, msg string) error {
	return f.record("info", eid, msg)
}

func (f *fakeEventLogSink) Warning(eid uint32, msg string) error {
	return f.record("warning", eid, msg)
}

func (f *fakeEventLogSink) Error(eid uint32, msg string) error {
	return f.record("error", eid, msg)
}

func (f *fakeEventLogSink) record(level string, eid uint32, msg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.writeErr != nil {
		return f.writeErr
	}
	f.entries = append(f.entries, recordedEventLogEntry{
		level: level,
		eid:   eid,
		msg:   msg,
	})
	return nil
}

func (f *fakeEventLogSink) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closed = true
	return nil
}

func (f *fakeEventLogSink) snapshot() []recordedEventLogEntry {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([]recordedEventLogEntry, len(f.entries))
	copy(out, f.entries)
	return out
}

// TestServiceEventLoggerDeduplicationAndRateLimiting verifies that lifecycle events are formatted cleanly and do not spam the Event Log on retries
func TestServiceEventLoggerDeduplicationAndRateLimiting(t *testing.T) {
	sink := &fakeEventLogSink{}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	logger := newServiceEventLogger(sink)
	require.NotNil(t, logger)
	logger.now = func() time.Time { return now }

	// Initial login URL is logged once; duplicates within 24h are dropped
	logger.LogLoginURL("https://login.tailscale.com/a/first")
	logger.LogLoginURL("https://login.tailscale.com/a/first")
	now = now.Add(30 * time.Second)
	// A distinct URL inside the 1m minimum interval is rate-limited
	logger.LogLoginURL("https://login.tailscale.com/a/second")
	require.Len(t, sink.snapshot(), 1)
	assert.Equal(t, "info", sink.snapshot()[0].level)
	assert.Equal(t, eventIDLoginURL, sink.snapshot()[0].eid)
	assert.Contains(t, sink.snapshot()[0].msg, "https://login.tailscale.com/a/first")

	// Once the 1m minimum interval elapses, a new distinct URL is logged
	now = now.Add(time.Minute)
	logger.LogLoginURL("https://login.tailscale.com/a/second")
	require.Len(t, sink.snapshot(), 2)
	assert.Contains(t, sink.snapshot()[1].msg, "https://login.tailscale.com/a/second")

	// Bare auth expiration is logged once, and an immediately following re-auth URL is NOT blocked by it
	logger.LogAuthExpired()
	logger.LogAuthExpired()
	logger.LogReauthURL("https://login.tailscale.com/a/reauth1")
	logger.LogReauthURL("https://login.tailscale.com/a/reauth1")

	entries := sink.snapshot()
	require.Len(t, entries, 4)
	assert.Equal(t, "warning", entries[2].level)
	assert.Equal(t, eventIDAuthExpired, entries[2].eid)
	assert.Contains(t, entries[2].msg, "expired")

	assert.Equal(t, "warning", entries[3].level)
	assert.Equal(t, eventIDAuthExpired, entries[3].eid)
	assert.Contains(t, entries[3].msg, "https://login.tailscale.com/a/reauth1")

	// Re-authenticating logs info and clears auth deduplication state so a future expiry logs right away
	logger.LogReauthenticated()
	entries = sink.snapshot()
	require.Len(t, entries, 5)
	assert.Equal(t, "info", entries[4].level)
	assert.Equal(t, eventIDReauthenticated, entries[4].eid)

	logger.LogAuthExpired()
	logger.LogReauthURL("https://login.tailscale.com/a/reauth1")
	require.Len(t, sink.snapshot(), 7)

	// Startup vs runtime errors use distinct messages and suppress immediate duplicates
	logger.LogStartupError(errors.New("port already in use"), false)
	logger.LogStartupError(errors.New("port already in use"), false)
	logger.LogStartupError(errors.New("socks5 server died"), true)
	entries = sink.snapshot()
	require.Len(t, entries, 9)
	assert.Equal(t, "error", entries[7].level)
	assert.Equal(t, eventIDStartupError, entries[7].eid)
	assert.Contains(t, entries[7].msg, "failed to start: port already in use")
	assert.Contains(t, entries[8].msg, "stopped with an error: socks5 server died")

	// A state directory that had to be locked again is a warning
	logger.LogStateDirRepaired("permissions were reset")
	entries = sink.snapshot()
	require.Len(t, entries, 10)
	assert.Equal(t, recordedEventLogEntry{level: "warning", eid: eventIDStateDirRepaired, msg: "permissions were reset"}, entries[9])

	err := logger.Close()
	require.NoError(t, err)
	assert.True(t, sink.closed)
}

// TestServiceEventLoggerNilAndErrorSafety verifies nil loggers and failing Event Log sinks never panic or fail callers
func TestServiceEventLoggerNilAndErrorSafety(t *testing.T) {
	var nilLogger *serviceEventLogger
	nilLogger.LogLoginURL("https://login.tailscale.com/a/test")
	nilLogger.LogAuthExpired()
	nilLogger.LogReauthURL("https://login.tailscale.com/a/test")
	nilLogger.LogReauthenticated()
	nilLogger.LogStartupError(errors.New("boom"), false)
	nilLogger.LogStateDirRepaired("permissions were reset")
	err := nilLogger.Close()
	require.NoError(t, err)

	assert.Nil(t, newServiceEventLogger(nil))

	failingSink := &fakeEventLogSink{writeErr: errors.New("event log full")}
	logger := newServiceEventLogger(failingSink)
	logger.LogLoginURL("https://login.tailscale.com/a/test")
	logger.LogAuthExpired()
	logger.LogReauthURL("https://login.tailscale.com/a/test")
	logger.LogReauthenticated()
	logger.LogStartupError(errors.New("boom"), false)
	logger.LogStateDirRepaired("permissions were reset")
	assert.Empty(t, failingSink.snapshot())
}

// TestServiceLifecycleObserver verifies how startup pipe reporting and Event Log logging interact across lifecycle transitions
func TestServiceLifecycleObserver(t *testing.T) {
	t.Run("initial login URL reported to pipe and event log", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		sink := &fakeEventLogSink{}

		conn := dialTestLoopback(t, ln)
		observer := &serviceLifecycleObserver{
			reporter: newStartupEventReporter(conn),
			evlog:    newServiceEventLogger(sink),
		}
		t.Cleanup(observer.Close)

		observer.OnAuthURL("https://login.tailscale.com/a/init", false)
		// Completing startup later should mark started without erroring on the closed pipe
		observer.OnRunning()
		// A later expiry writes only to Event Log
		observer.OnAuthExpired()
		observer.OnAuthURL("https://login.tailscale.com/a/later", true)
		observer.OnReauthenticated()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		ev, err := waitForStartupEvent(ctx, ln)
		require.NoError(t, err)
		assert.Equal(t, startupStatusEvent{
			Type:    startupEventAuthURL,
			AuthURL: "https://login.tailscale.com/a/init",
		}, ev)

		entries := sink.snapshot()
		require.Len(t, entries, 4)
		assert.Equal(t, eventIDLoginURL, entries[0].eid)
		assert.Equal(t, eventIDAuthExpired, entries[1].eid)
		assert.Equal(t, eventIDAuthExpired, entries[2].eid)
		assert.Contains(t, entries[2].msg, "https://login.tailscale.com/a/later")
		assert.Equal(t, eventIDReauthenticated, entries[3].eid)
	})

	t.Run("startup error reported to pipe and event log", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		sink := &fakeEventLogSink{}

		conn := dialTestLoopback(t, ln)
		observer := &serviceLifecycleObserver{
			reporter: newStartupEventReporter(conn),
			evlog:    newServiceEventLogger(sink),
		}
		t.Cleanup(observer.Close)

		observer.OnError(errors.New("invalid exit node"))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		ev, err := waitForStartupEvent(ctx, ln)
		require.NoError(t, err)
		assert.Equal(t, startupStatusEvent{
			Type:  startupEventError,
			Error: "invalid exit node",
		}, ev)

		entries := sink.snapshot()
		require.Len(t, entries, 1)
		assert.Equal(t, eventIDStartupError, entries[0].eid)
		assert.Contains(t, entries[0].msg, "failed to start: invalid exit node")
	})

	t.Run("already authenticated reports running without waiting", func(t *testing.T) {
		ln := newTestLoopbackListener(t)
		sink := &fakeEventLogSink{}

		conn := dialTestLoopback(t, ln)
		observer := &serviceLifecycleObserver{
			reporter: newStartupEventReporter(conn),
			evlog:    newServiceEventLogger(sink),
		}
		t.Cleanup(observer.Close)

		observer.OnRunning()
		observer.OnError(errors.New("runtime crash"))

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		ev, err := waitForStartupEvent(ctx, ln)
		require.NoError(t, err)
		assert.Equal(t, startupStatusEvent{Type: startupEventRunning}, ev)

		entries := sink.snapshot()
		require.Len(t, entries, 1)
		assert.Contains(t, entries[0].msg, "stopped with an error: runtime crash")
	})
}
