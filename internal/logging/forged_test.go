package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// A value someone sends cannot write an entry of its own into the log.
func TestAValueForgesNoEntry(t *testing.T) {
	var out bytes.Buffer
	New(&out, slog.LevelInfo).Info("signed in", "login", "eve\ntime=2026-01-01 level=INFO msg=forged", "na\nme", "\r\x1b[2K")
	if strings.Count(out.String(), "\n") != 1 || strings.ContainsAny(out.String(), "\r\x1b") {
		t.Errorf("the log = %q", out.String())
	}
}
