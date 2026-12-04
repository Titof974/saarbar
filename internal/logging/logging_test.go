package logging

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// console redirects the stream the log always writes to, so a test can read it.
func console(l *Log) *strings.Builder {
	b := &strings.Builder{}
	l.console = b
	return b
}

func TestBannerPrecedesTheIdentity(t *testing.T) {
	var b strings.Builder
	if err := Banner(&b); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("banner = %q, want two lines", b.String())
	}
	if lines[0] != banner || strings.Trim(lines[0], "-") != "" {
		t.Errorf("first line = %q, want the separator", lines[0])
	}
	if lines[1] != Name+" "+Version {
		t.Errorf("second line = %q, want the name and version", lines[1])
	}
}

func TestWithoutAFileWritesToTheStreamAlone(t *testing.T) {
	l, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	out := console(l)
	New(l, slog.LevelInfo).Info("hello")
	if !strings.Contains(out.String(), "hello") {
		t.Errorf("stream = %q", out.String())
	}
	// Nothing to reopen or close, and neither may fail.
	if err := l.Reopen(); err != nil {
		t.Errorf("Reopen without a file = %v", err)
	}
	if err := l.Close(); err != nil {
		t.Errorf("Close without a file = %v", err)
	}
}

func TestWithAFileWritesToBoth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "saarbar.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	out := console(l)
	if err := Banner(l); err != nil {
		t.Fatal(err)
	}
	New(l, slog.LevelInfo).Info("both destinations")

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{banner, "both destinations"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("file is missing %q:\n%s", want, body)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("stream is missing %q:\n%s", want, out.String())
		}
	}
}

// TestReopenFollowsARotation is the arrangement logrotate creates: the file the server
// holds open is renamed, and the server is signalled to return to the original path.
func TestReopenFollowsARotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "saarbar.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	console(l)
	log := New(l, slog.LevelInfo)
	log.Info("before the rotation")

	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	// Written while the handle still points at the renamed file.
	log.Info("into the renamed file")
	if err := l.Reopen(); err != nil {
		t.Fatal(err)
	}
	log.Info("after the rotation")

	fresh, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the original path was not recreated: %v", err)
	}
	if !strings.Contains(string(fresh), "after the rotation") {
		t.Errorf("the new file is missing what followed the rotation:\n%s", fresh)
	}
	if strings.Contains(string(fresh), "before the rotation") {
		t.Errorf("the new file carries what preceded the rotation:\n%s", fresh)
	}
	old, err := os.ReadFile(rotated)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(old), "before the rotation") {
		t.Errorf("the rotated file lost what preceded it:\n%s", old)
	}
	if strings.Contains(string(old), "after the rotation") {
		t.Error("the server kept writing to the rotated file")
	}
}

func TestOpenAppendsAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "saarbar.log")
	for _, run := range []string{"first", "second"} {
		l, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		console(l)
		if err := Banner(l); err != nil {
			t.Fatal(err)
		}
		New(l, slog.LevelInfo).Info(run)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(body), banner); n != 2 {
		t.Errorf("banner appears %d times, want one per run", n)
	}
	for _, want := range []string{"first", "second"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("log is missing %q after a restart:\n%s", want, body)
		}
	}
}
