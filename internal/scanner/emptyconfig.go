package scanner

import (
	"os"
	"path/filepath"
)

// emptyConfigName is the file written to hold no suppressions.  It sits outside every
// checkout, so it is neither scanned nor removed when a checkout is cleaned.
const emptyConfigName = "no-ignores.toml"

// WriteEmptyConfig creates the configuration that suppresses nothing, under dir, and
// returns its absolute path: osv-scanner reads it from inside a checkout, where a relative
// one would lead nowhere.
func WriteEmptyConfig(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path, err := filepath.Abs(filepath.Join(dir, emptyConfigName))
	if err != nil {
		return "", err
	}
	body := "# Written by saarbar.  Passed to osv-scanner so that it applies no\n" +
		"# suppressions of its own: the server reads the checkout's own configuration\n" +
		"# and records what it suppresses, with the reason and the date.\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return "", err
	}
	return path, nil
}
