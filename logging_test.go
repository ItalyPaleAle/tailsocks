package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestRotatingFile opens a rotating file in a temporary directory
// The file is closed before the directory is removed, because Windows refuses to remove a file that is open
func newTestRotatingFile(t *testing.T, maxSize int64) (*rotatingFile, string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "test.log")

	r, err := newRotatingFile(path, maxSize)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = r.Close()
	})

	return r, path
}

// writeLine writes s in a single call, the way the log handler writes each record
func writeLine(t *testing.T, r *rotatingFile, s string) {
	t.Helper()

	n, err := r.Write([]byte(s))
	require.NoError(t, err)
	require.Len(t, s, n)
}

// readFile returns the content of the file at path
func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path) //nolint:gosec // Reads files that the test itself wrote
	require.NoError(t, err)

	return string(data)
}

// TestRotatingFileRotates verifies that a write that would take the file past its limit moves the file aside first
func TestRotatingFileRotates(t *testing.T) {
	r, path := newTestRotatingFile(t, 10)

	writeLine(t, r, "aaaaaa\n")
	writeLine(t, r, "bbbbbb\n")

	assert.Equal(t, "aaaaaa\n", readFile(t, path+".old"))
	assert.Equal(t, "bbbbbb\n", readFile(t, path))
}

// TestRotatingFileReplacesOldFile verifies that only one earlier file is kept, and that each rotation replaces it
func TestRotatingFileReplacesOldFile(t *testing.T) {
	r, path := newTestRotatingFile(t, 10)

	writeLine(t, r, "aaaaaa\n")
	writeLine(t, r, "bbbbbb\n")
	writeLine(t, r, "cccccc\n")

	assert.Equal(t, "bbbbbb\n", readFile(t, path+".old"))
	assert.Equal(t, "cccccc\n", readFile(t, path))
}

// TestRotatingFileStaysUnderLimit verifies that nothing is moved aside while the file fits
func TestRotatingFileStaysUnderLimit(t *testing.T) {
	r, path := newTestRotatingFile(t, 20)

	writeLine(t, r, "aaaaaa\n")
	writeLine(t, r, "bbbbbb\n")

	assert.Equal(t, "aaaaaa\nbbbbbb\n", readFile(t, path))
	assert.NoFileExists(t, path+".old")
}

// TestRotatingFileCountsExistingContent verifies that what an earlier run left in the file counts towards the limit
func TestRotatingFileCountsExistingContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.log")
	err := os.WriteFile(path, []byte("earlier\n"), 0o600)
	require.NoError(t, err)

	r, err := newRotatingFile(path, 10)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })

	writeLine(t, r, "bbbbbb\n")

	assert.Equal(t, "earlier\n", readFile(t, path+".old"))
	assert.Equal(t, "bbbbbb\n", readFile(t, path))
}

// TestRotatingFileLineLargerThanLimit verifies that a line bigger than the whole limit is written anyway, without rotating an empty file
func TestRotatingFileLineLargerThanLimit(t *testing.T) {
	r, path := newTestRotatingFile(t, 4)

	writeLine(t, r, "a very long line\n")

	assert.Equal(t, "a very long line\n", readFile(t, path))
	assert.NoFileExists(t, path+".old")

	writeLine(t, r, "next\n")

	assert.Equal(t, "a very long line\n", readFile(t, path+".old"))
	assert.Equal(t, "next\n", readFile(t, path))
}

// TestNewRotatingFileCreatesDirectory verifies that the directory of the log file is created when it does not exist
func TestNewRotatingFileCreatesDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "test.log")

	r, err := newRotatingFile(path, logFileMaxSize)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })

	assert.FileExists(t, path)
}

// TestNewRotatingFileError verifies that a log file that cannot be opened is reported, naming the file
func TestNewRotatingFileError(t *testing.T) {
	// A directory cannot be created under a file
	blocker := filepath.Join(t.TempDir(), "blocker")
	err := os.WriteFile(blocker, nil, 0o600)
	require.NoError(t, err)

	path := filepath.Join(blocker, "test.log")

	_, err = newRotatingFile(path, logFileMaxSize)
	require.Error(t, err)
	require.ErrorContains(t, err, "log file")
	require.ErrorContains(t, err, path)
}

// TestSetLoggerWithoutLogFile verifies that nothing is written to disk when --log-file is not set
func TestSetLoggerWithoutLogFile(t *testing.T) {
	// The logs are not looked at, but this puts the default logger back when the test ends
	collectLogs(t)

	dir := t.TempDir()
	t.Chdir(dir)

	err := setLogger("")
	require.NoError(t, err)

	slog.Info("This line goes to stderr")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// TestNewLogfDropsVerboseLines verifies that lines tagged like "[v1] ", and Tailscale's structured records, are dropped unless verbose is set, wherever in the line the tag is
func TestNewLogfDropsVerboseLines(t *testing.T) {
	tests := []struct {
		name       string
		format     string
		args       []any
		verbose    bool
		wantLogged bool
	}{
		{
			name:       "untagged line",
			format:     "wgengine: reconfig done",
			wantLogged: true,
		},
		{
			name:   "tag at the start",
			format: "[v1] derp: connected",
		},
		{
			name:   "tag after a prefix",
			format: "magicsock: [v1] sent ping to %s",
			args:   []any{"100.64.0.1"},
		},
		{
			name:   "higher verbosity",
			format: "[v2] very chatty",
		},
		{
			name:   "structured record",
			format: "[v\x00JSON]1{\"Hostinfo\":{}}",
		},
		{
			name:       "tag without the trailing space is not a tag",
			format:     "[v1]nospace",
			wantLogged: true,
		},
		{
			name:       "brackets that are not a tag",
			format:     "[vpn] connected, version [v] one",
			wantLogged: true,
		},
		{
			name:       "tagged line with verbose set",
			format:     "magicsock: [v1] sent ping to %s",
			args:       []any{"100.64.0.1"},
			verbose:    true,
			wantLogged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))

			newLogf(t.Context(), logger, slog.LevelInfo, tc.verbose)(tc.format, tc.args...)

			if tc.wantLogged {
				assert.NotEmpty(t, buf.String())
			} else {
				assert.Empty(t, buf.String())
			}
		})
	}
}

// TestNewLogfWritesLine verifies that a line is logged at the requested level, formatted, and with the attributes of the logger
func TestNewLogfWritesLine(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	newLogf(t.Context(), logger.With(slog.String("scope", "tailcat")), slog.LevelDebug, false)("connected to %s in %d ms", "relay", 12)

	var record map[string]any
	err := json.Unmarshal(buf.Bytes(), &record)
	require.NoError(t, err)
	assert.Equal(t, "DEBUG", record["level"])
	assert.Equal(t, "connected to relay in 12 ms", record["msg"])
	assert.Equal(t, "tailcat", record["scope"])
}
