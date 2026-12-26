//go:build windows

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"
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

// openServiceEventLogger opens the Windows Event Log for source, falling back to nil if Event Log is unavailable
func openServiceEventLogger(source string) *serviceEventLogger {
	logHandle, err := eventlog.Open(source)
	if err != nil {
		slog.Warn("Failed to open Windows Event Log; service events will not be written to Event Log", "source", source, "error", err)
		return nil
	}

	return newServiceEventLogger(logHandle)
}
