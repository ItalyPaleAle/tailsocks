package main

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestResolveLogFileWindows verifies the paths that only mean something on Windows: backslashes, drive letters and device names
func TestResolveLogFileWindows(t *testing.T) {
	stateDir := `C:\ProgramData\tailsocks`

	tests := map[string]string{
		"tailsocks.log":         filepath.Join(stateDir, "tailsocks.log"),
		`.\tailsocks.log`:       `.\tailsocks.log`,
		`logs\tailsocks.log`:    `logs\tailsocks.log`,
		`C:\logs\tailsocks.log`: `C:\logs\tailsocks.log`,
		// A path that is relative to the current directory of a drive
		"C:tailsocks.log": "C:tailsocks.log",
		// The device that discards what is written to it
		"NUL": "NUL",
	}

	for logFile, want := range tests {
		t.Run(logFile, func(t *testing.T) {
			got, err := resolveLogFile(stateDir, logFile)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	for _, logFile := range []string{`logs\`, `C:\`, "C:"} {
		t.Run(logFile, func(t *testing.T) {
			_, err := resolveLogFile(stateDir, logFile)
			require.ErrorContains(t, err, "expected a file, not a folder")
		})
	}
}
