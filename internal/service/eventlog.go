//go:build windows

package service

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"
)

const (
	// Event IDs written to the Windows Application Event Log
	// EventCreate.exe only includes message templates for IDs 1 through 1000
	eventIDLoginURL         uint32 = 1
	eventIDAuthExpired      uint32 = 2
	eventIDReauthenticated  uint32 = 3
	eventIDStartupError     uint32 = 4
	eventIDStateDirRepaired uint32 = 5

	// Internal rate-limit and deduplication bucket keys
	eventBucketLoginURL        = "login_url"
	eventBucketAuthExpired     = "auth_expired"
	eventBucketReauthURL       = "reauth_url"
	eventBucketReauthenticated = "reauthenticated"
	eventBucketStartupError    = "startup_error"
)

// Variables rather than constants so tests can shorten them
var (
	// How long identical auth URL events are suppressed before being logged again
	eventLogDuplicateCooldown = 24 * time.Hour

	// Minimum interval between distinct auth URL events to avoid flooding during outages or control retries
	eventLogAuthURLMinInterval = 1 * time.Minute

	// Minimum interval between bare authentication-expired warnings (without a URL)
	eventLogAuthExpiredMinInterval = 15 * time.Minute

	// Minimum interval between re-authenticated info events
	eventLogReauthMinInterval = 1 * time.Minute

	// Minimum interval between identical error events
	eventLogErrorDuplicateCooldown = 1 * time.Minute
)

// installEventLogSource registers source under the Windows Application Event Log using EventCreate.exe
// An existing registration is treated as success so reinstalling works cleanly even if a previous uninstall left the key behind
func installEventLogSource(source string) error {
	err := eventlog.InstallAsEventCreate(source, eventlog.Info|eventlog.Warning|eventlog.Error)
	if err != nil {
		// x/sys/windows/svc/eventlog returns an unexported error string when the registry key already exists
		if strings.Contains(err.Error(), "already exists") {
			return nil
		}
		return fmt.Errorf("failed to register Windows Event Log source '%s': %w", source, err)
	}

	return nil
}

// removeEventLogSource unregisters source from the Windows Application Event Log
// Missing registry keys are ignored so uninstalling stays idempotent
func removeEventLogSource(source string) error {
	err := eventlog.Remove(source)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("failed to remove Windows Event Log source '%s': %w", source, err)
	}

	return nil
}

// eventLogSink is the minimal subset of *eventlog.Log used by serviceEventLogger
type eventLogSink interface {
	Info(eid uint32, msg string) error
	Warning(eid uint32, msg string) error
	Error(eid uint32, msg string) error
	Close() error
}

type eventLogBucket struct {
	lastPayload string
	lastWritten time.Time
}

// serviceEventLogger writes deduplicated, rate-limited lifecycle events to the Windows Application Event Log
// A nil receiver or nil sink acts as a safe no-op so Event Log unavailability never disrupts the service
type serviceEventLogger struct {
	sink    eventLogSink
	now     func() time.Time
	mu      sync.Mutex
	buckets map[string]eventLogBucket
}

// openServiceEventLogger opens the Windows Event Log for source
// The logger it returns with an error is nil, which is safe to use and does nothing
func openServiceEventLogger(source string) (*serviceEventLogger, error) {
	logHandle, err := eventlog.Open(source)
	if err != nil {
		return nil, fmt.Errorf("failed to open the Windows Event Log for source '%s': %w", source, err)
	}

	return newServiceEventLogger(logHandle), nil
}

// newServiceEventLogger wraps sink with deduplication and rate-limiting
func newServiceEventLogger(sink eventLogSink) *serviceEventLogger {
	if sink == nil {
		return nil
	}

	return &serviceEventLogger{
		sink:    sink,
		now:     time.Now,
		buckets: make(map[string]eventLogBucket),
	}
}

// serviceEventLogCommand returns the PowerShell command operators can run to view TailSocks service events
func serviceEventLogCommand(source string) string {
	return fmt.Sprintf("Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='%s'} -MaxEvents 20", source)
}

// shouldLog checks deduplication and rate-limiting rules for bucket and records the write when allowed
func (l *serviceEventLogger) shouldLog(bucket string, payload string, duplicateCooldown time.Duration, minInterval time.Duration) bool {
	now := l.now()
	prev, exists := l.buckets[bucket]
	if exists {
		elapsed := now.Sub(prev.lastWritten)
		if payload == prev.lastPayload && elapsed < duplicateCooldown {
			return false
		}
		if elapsed < minInterval {
			return false
		}
	}

	l.buckets[bucket] = eventLogBucket{
		lastPayload: payload,
		lastWritten: now,
	}

	return true
}

// LogLoginURL writes an informational event containing the initial interactive Tailscale login URL
func (l *serviceEventLogger) LogLoginURL(authURL string) {
	if l == nil || l.sink == nil {
		return
	}

	authURL = strings.TrimSpace(authURL)
	if authURL == "" {
		return
	}

	l.mu.Lock()
	allowed := l.shouldLog(eventBucketLoginURL, authURL, eventLogDuplicateCooldown, eventLogAuthURLMinInterval)
	l.mu.Unlock()
	if !allowed {
		return
	}

	msg := "TailSocks requires interactive Tailscale login to connect.\nOpen this URL in a browser to authenticate this node:\n" + authURL
	err := l.sink.Info(eventIDLoginURL, msg)
	if err != nil {
		slog.Debug("Failed to write login URL event to Windows Event Log", "error", err)
	}
}

// LogAuthExpired writes a warning event when a previously running node enters NeedsLogin without a login URL yet
func (l *serviceEventLogger) LogAuthExpired() {
	if l == nil || l.sink == nil {
		return
	}

	l.mu.Lock()
	allowed := l.shouldLog(eventBucketAuthExpired, "expired", eventLogAuthExpiredMinInterval, eventLogAuthExpiredMinInterval)
	l.mu.Unlock()
	if !allowed {
		return
	}

	msg := "TailSocks Tailscale authentication has expired or the node was logged out and requires re-authentication.\nCheck this Event Log for a re-authentication URL event, or restart the service (Restart-Service tailsocks) and check the Application Event Log for the login URL."
	err := l.sink.Warning(eventIDAuthExpired, msg)
	if err != nil {
		slog.Debug("Failed to write auth expiration event to Windows Event Log", "error", err)
	}
}

// LogReauthURL writes a warning event containing the re-authentication URL after a node's credentials expire
func (l *serviceEventLogger) LogReauthURL(authURL string) {
	if l == nil || l.sink == nil {
		return
	}

	authURL = strings.TrimSpace(authURL)
	if authURL == "" {
		return
	}

	l.mu.Lock()
	allowed := l.shouldLog(eventBucketReauthURL, authURL, eventLogDuplicateCooldown, eventLogAuthURLMinInterval)
	l.mu.Unlock()
	if !allowed {
		return
	}

	msg := "TailSocks Tailscale authentication has expired and requires re-authentication.\nOpen this URL in a browser to re-authenticate this node:\n" + authURL
	err := l.sink.Warning(eventIDAuthExpired, msg)
	if err != nil {
		slog.Debug("Failed to write re-authentication URL event to Windows Event Log", "error", err)
	}
}

// LogReauthenticated writes an informational event when authentication is restored and clears auth deduplication state
func (l *serviceEventLogger) LogReauthenticated() {
	if l == nil || l.sink == nil {
		return
	}

	l.mu.Lock()
	delete(l.buckets, eventBucketLoginURL)
	delete(l.buckets, eventBucketAuthExpired)
	delete(l.buckets, eventBucketReauthURL)
	allowed := l.shouldLog(eventBucketReauthenticated, "reauthenticated", eventLogReauthMinInterval, eventLogReauthMinInterval)
	l.mu.Unlock()
	if !allowed {
		return
	}

	err := l.sink.Info(eventIDReauthenticated, "TailSocks Tailscale authentication was restored and the node is running again.")
	if err != nil {
		slog.Debug("Failed to write re-authenticated event to Windows Event Log", "error", err)
	}
}

// LogStartupError writes an error event when the service fails to start or stops with a fatal error
func (l *serviceEventLogger) LogStartupError(runErr error, started bool) {
	if l == nil || l.sink == nil || runErr == nil {
		return
	}

	errText := runErr.Error()

	l.mu.Lock()
	allowed := l.shouldLog(eventBucketStartupError, errText, eventLogErrorDuplicateCooldown, 0)
	l.mu.Unlock()
	if !allowed {
		return
	}

	prefix := "TailSocks service failed to start: "
	if started {
		prefix = "TailSocks service stopped with an error: "
	}

	err := l.sink.Error(eventIDStartupError, prefix+errText)
	if err != nil {
		slog.Debug("Failed to write error event to Windows Event Log", "error", err)
	}
}

// LogStateDirRepaired writes a warning event when the service had to reset the permissions of the state directory
// This happens at most once per start, so it needs no rate limit
func (l *serviceEventLogger) LogStateDirRepaired(warning string) {
	if l == nil || l.sink == nil {
		return
	}

	err := l.sink.Warning(eventIDStateDirRepaired, warning)
	if err != nil {
		slog.Debug("Failed to write state directory event to Windows Event Log", "error", err)
	}
}

// Close releases the underlying Event Log handle
func (l *serviceEventLogger) Close() error {
	if l == nil || l.sink == nil {
		return nil
	}

	err := l.sink.Close()
	if err != nil {
		return fmt.Errorf("failed to close Windows Event Log: %w", err)
	}

	return nil
}

// serviceLifecycleObserver connects run lifecycle callbacks to both the install-service startup pipe and the Windows Event Log
type serviceLifecycleObserver struct {
	reporter *startupEventReporter
	evlog    *serviceEventLogger

	mu      sync.Mutex
	started bool
}

// OnAuthURL reports an interactive login URL to install-service (during initial startup) and to the Windows Event Log
func (o *serviceLifecycleObserver) OnAuthURL(authURL string, reauth bool) {
	if o == nil {
		return
	}

	if !reauth {
		o.reporter.report(startupStatusEvent{
			Type:    startupEventAuthURL,
			AuthURL: authURL,
		})
		o.evlog.LogLoginURL(authURL)
		return
	}

	o.evlog.LogReauthURL(authURL)
}

// OnAuthExpired records a post-running NeedsLogin transition in the Windows Event Log
func (o *serviceLifecycleObserver) OnAuthExpired() {
	if o == nil {
		return
	}

	o.evlog.LogAuthExpired()
}

// OnReauthenticated records recovery from NeedsLogin back to Running in the Windows Event Log
func (o *serviceLifecycleObserver) OnReauthenticated() {
	if o == nil {
		return
	}

	o.evlog.LogReauthenticated()
}

// OnRunning marks startup complete and notifies install-service if it is still waiting on the startup pipe
func (o *serviceLifecycleObserver) OnRunning() {
	if o == nil {
		return
	}

	o.mu.Lock()
	o.started = true
	o.mu.Unlock()

	o.reporter.report(startupStatusEvent{
		Type: startupEventRunning,
	})
}

// OnError notifies install-service of a startup failure and writes the error to the Windows Event Log
func (o *serviceLifecycleObserver) OnError(err error) {
	if o == nil || err == nil {
		return
	}

	o.mu.Lock()
	started := o.started
	o.mu.Unlock()

	o.reporter.report(startupStatusEvent{
		Type:  startupEventError,
		Error: err.Error(),
	})
	o.evlog.LogStartupError(err, started)
}

// Close releases the startup pipe and Event Log resources
func (o *serviceLifecycleObserver) Close() {
	if o == nil {
		return
	}

	o.reporter.close()
	_ = o.evlog.Close()
}
