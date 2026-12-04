package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The scanner runs inside the checkout, so the configuration it is handed must be found from
// there, even when the work directory was given relative to where the server started.
func TestTheEmptyConfigIsFoundFromInsideACheckout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in scanner is a shell script")
	}
	t.Chdir(t.TempDir())
	config, err := WriteEmptyConfig("checkouts")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(config) {
		t.Errorf("WriteEmptyConfig answered %s, a relative path", config)
	}
	checkout := filepath.Join("checkouts", "widgets", "main")
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	// A stand-in for osv-scanner that fails, as the real one does, when its --config is not
	// there from where it runs.
	fake, err := filepath.Abs("osv-scanner")
	if err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
while [ $# -gt 0 ]; do
  if [ "$1" = --config ] && [ ! -f "$2" ]; then echo "Failed to read config file: $2" >&2; exit 127; fi
  shift
done
echo '{"results": []}'
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New(fake)
	s.EmptyConfig = config
	if _, err := s.Scan(context.Background(), checkout); err != nil {
		t.Errorf("a scan with the work directory given relative: %v", err)
	}
}
