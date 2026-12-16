package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Size a log file can reach before it is moved aside to start a new one
const logFileMaxSize = 10 << 20

// Matches the tag Tailscale puts on its verbose log lines, such as "[v1] ", and the one on its structured records, "[v\x00JSON]"
// It is not always at the start of the line, for example magicsock adds its own prefix before it
var verboseTag = regexp.MustCompile(`\[v\d+\] |\[v\x00JSON\]`)

// newLogf returns a log function in the form Tailscale libraries expect, which writes every line to logger at the given level
// Lines tagged as verbose are dropped unless verbose is true
func newLogf(ctx context.Context, logger *slog.Logger, level slog.Level, verbose bool) func(format string, args ...any) {
	return func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if !verbose && verboseTag.MatchString(msg) {
			return
		}

		logger.Log(ctx, level, msg)
	}
}

// rotatingFile is an io.Writer that appends to a file, and moves it aside once it would grow past maxSize
// Only one earlier file is kept: it is named like the log file, plus ".old", and is replaced at every rotation
type rotatingFile struct {
	mu      sync.Mutex
	path    string
	maxSize int64
	file    *os.File
	size    int64
}

// newRotatingFile opens the log file at path for appending, creating it and its directory if needed
func newRotatingFile(path string, maxSize int64) (*rotatingFile, error) {
	r := &rotatingFile{
		path:    path,
		maxSize: maxSize,
	}

	err := r.open()
	if err != nil {
		return nil, err
	}

	return r, nil
}

// open opens the log file for appending, and picks up its current size
// The caller must hold the lock, or be the only one with access to r
func (r *rotatingFile) open() error {
	err := os.MkdirAll(filepath.Dir(r.path), 0o700)
	if err != nil {
		return fmt.Errorf("failed to create the directory of log file '%s': %w", r.path, err)
	}

	f, err := os.OpenFile(r.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- the path is meant to be user-provided
	if err != nil {
		return fmt.Errorf("failed to open log file '%s': %w", r.path, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to read the size of log file '%s': %w", r.path, err)
	}

	r.file = f
	r.size = info.Size()

	return nil
}

// rotate moves the log file aside, replacing an earlier one, and starts a new file
// The caller must hold the lock
func (r *rotatingFile) rotate() error {
	_ = r.file.Close()
	r.file = nil

	// Renaming over an existing file is how the earlier one gets replaced
	renameErr := os.Rename(r.path, r.path+".old")

	err := r.open()
	if err != nil {
		return err
	}

	// If the file could not be moved aside, for example because another program has it open, keep appending to it
	// Pretending it is empty means rotation is tried again after another maxSize bytes rather than at every line
	if renameErr != nil {
		r.size = 0
	}

	return nil
}

// Write implements io.Writer
func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// The file is not open when an earlier rotation failed to reopen it
	if r.file == nil {
		err := r.open()
		if err != nil {
			return 0, err
		}
	}

	// A line bigger than the whole limit still goes into an empty file, instead of rotating at every write
	if r.size > 0 && r.size+int64(len(p)) > r.maxSize {
		err := r.rotate()
		if err != nil {
			return 0, err
		}
	}

	n, err := r.file.Write(p)
	r.size += int64(n)
	if err != nil {
		return n, fmt.Errorf("failed to write to log file '%s': %w", r.path, err)
	}

	return n, nil
}

// Close closes the log file
func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.file == nil {
		return nil
	}

	err := r.file.Close()
	r.file = nil
	if err != nil {
		return fmt.Errorf("failed to close log file '%s': %w", r.path, err)
	}

	return nil
}
