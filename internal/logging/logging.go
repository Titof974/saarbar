// Package logging opens the server log and writes its start banner.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// Name identifies the server in the start banner.
const Name = "saarbar"

// Version is stamped at build time from `git describe`.  A build that does not stamp it
// says so rather than claiming a release it is not.
var Version = "dev"

// banner separates the runs appended to a log that persists across restarts.
const banner = "------------------------------------------"

// Log is where the server writes.  It always writes to standard error, which is what an
// init system and a container runtime collect, and to a file as well when one is
// configured, which outlives a container the runtime replaces.
type Log struct {
	console io.Writer

	mu   sync.Mutex
	path string
	file *os.File
}

// Open returns the log for path.  An empty path writes to standard error alone.
func Open(path string) (*Log, error) {
	l := &Log{console: os.Stderr, path: path}
	if path == "" {
		return l, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := l.reopen(); err != nil {
		return nil, err
	}
	return l, nil
}

// Write puts the line on standard error first, so the stream being watched carries it
// even when the file cannot be written.
func (l *Log) Write(p []byte) (int, error) {
	n, err := l.console.Write(p)
	if err != nil {
		return n, err
	}
	l.mu.Lock()
	file := l.file
	l.mu.Unlock()
	if file == nil {
		return n, nil
	}
	if _, err := file.Write(p); err != nil {
		return n, err
	}
	return n, nil
}

// Reopen closes the log file and opens the configured path again.  A rotation renames the
// file the server holds open, which leaves it writing to a name nothing resolves; this is
// what returns it to the path.  It does nothing when no file is configured.
func (l *Log) Reopen() error {
	if l.path == "" {
		return nil
	}
	return l.reopen()
}

func (l *Log) reopen() error {
	file, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	l.mu.Lock()
	old := l.file
	l.file = file
	l.mu.Unlock()
	if old != nil {
		old.Close()
	}
	return nil
}

// Close releases the log file.  Standard error is left alone.
func (l *Log) Close() error {
	l.mu.Lock()
	file := l.file
	l.file = nil
	l.mu.Unlock()
	if file == nil {
		return nil
	}
	return file.Close()
}

// New returns the server logger writing to w.
func New(w io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}

// Banner writes the separator line and the server identity that follows it.
func Banner(w io.Writer) error {
	_, err := fmt.Fprintf(w, "%s\n%s %s\n", banner, Name, Version)
	return err
}
