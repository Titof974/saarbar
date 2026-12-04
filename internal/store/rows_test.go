package store

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// logged runs f and answers what the default logger was given meanwhile.
func logged(t *testing.T, f func()) string {
	t.Helper()
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	f()
	return out.String()
}

func TestFromJSONReadsAColumn(t *testing.T) {
	var names []string
	if out := logged(t, func() { FromJSON(`["a", "b"]`, &names) }); out != "" {
		t.Errorf("logged %s", out)
	}
	if len(names) != 2 || names[1] != "b" {
		t.Errorf("names = %v", names)
	}
}

// An empty column is no fault: most of these columns are empty until something fills them.
func TestFromJSONLeavesAValueAloneOnAnEmptyColumn(t *testing.T) {
	names := []string{"kept"}
	if out := logged(t, func() { FromJSON("", &names) }); out != "" {
		t.Errorf("logged %s", out)
	}
	if len(names) != 1 || names[0] != "kept" {
		t.Errorf("names = %v", names)
	}
}

// A corrupt column reads as empty, as it did, and says so in the log without what it holds.
func TestACorruptColumnIsLogged(t *testing.T) {
	var names []string
	out := logged(t, func() { FromJSON(`["held-back`, &names) })
	if len(names) != 0 {
		t.Errorf("names = %v", names)
	}
	if !strings.Contains(out, "a JSON column does not parse") || !strings.Contains(out, "[]string") {
		t.Errorf("logged %q", out)
	}
	if strings.Contains(out, "held-back") {
		t.Errorf("the log quotes the column: %q", out)
	}
}

type failingRow struct{ err error }

func (f failingRow) Scan(...any) error { return f.err }

// A row that does not scan answers why, with nothing logged of a column it never read.
func TestAnAlertRowThatDoesNotScan(t *testing.T) {
	cause := errors.New("no row")
	var err error
	out := logged(t, func() { _, err = scanAlert(failingRow{cause}) })
	if !errors.Is(err, cause) || out != "" {
		t.Errorf("err = %v, logged %q", err, out)
	}
}
