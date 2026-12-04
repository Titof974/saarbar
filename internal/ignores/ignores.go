// Package ignores reads the osv-scanner configuration files a checkout carries and says
// which findings they suppress.
//
// The scanner is run without a configuration so that it reports everything, and the
// suppression is applied here instead: a suppressed finding is recorded with the reason
// and the date it was suppressed until, which the scanner's own output does not carry.
package ignores

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// FileName is the configuration file osv-scanner reads.
const FileName = "osv-scanner.toml"

// Suppression is why a finding is not counted, and until when.
type Suppression struct {
	Reason string
	// Until is the day the suppression lapses, empty when it does not.  A suppression
	// that has lapsed leaves the finding active, and the reason and the date stay on it
	// so a dashboard can say that it lapsed.
	Until string
}

// Config is the part of an osv-scanner configuration that suppresses findings.
type Config struct {
	// Dir is the directory holding the file.  A configuration applies to the findings
	// of the lockfiles under it.
	Dir              string
	IgnoredVulns     []ignoredVuln     `toml:"IgnoredVulns"`
	PackageOverrides []packageOverride `toml:"PackageOverrides"`
}

type ignoredVuln struct {
	ID          string          `toml:"id"`
	Reason      string          `toml:"reason"`
	IgnoreUntil *toml.LocalDate `toml:"ignoreUntil"`
}

type packageOverride struct {
	Name           string          `toml:"name"`
	Version        string          `toml:"version"`
	Ecosystem      string          `toml:"ecosystem"`
	Ignore         bool            `toml:"ignore"`
	Reason         string          `toml:"reason"`
	EffectiveUntil *toml.LocalDate `toml:"effectiveUntil"`
}

// Set is the configurations found in one checkout.
type Set struct {
	configs []Config
	root    string
}

// Load reads every configuration file in the checkout under root.
func Load(root string) (*Set, error) {
	set := &Set{root: root}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		// Only a regular file is read: a link could point anywhere on the server's machine,
		// /dev/zero among it.  The entry is the walk's, which does not follow links.
		if d.Name() != FileName || !d.Type().IsRegular() {
			return nil
		}
		body, readErr := readBounded(path)
		if readErr != nil {
			return readErr
		}
		var c Config
		if err := toml.Unmarshal(body, &c); err != nil {
			return &ParseError{Path: path, Err: err}
		}
		c.Dir = filepath.Dir(path)
		set.configs = append(set.configs, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return set, nil
}

// maxConfig bounds a configuration file, which a branch's author wrote.
const maxConfig = 1 << 20

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxConfig {
		return nil, &ParseError{Path: path, Err: fmt.Errorf("larger than %d KiB", maxConfig>>10)}
	}
	return body, nil
}

// ParseError names the configuration file that could not be read.
type ParseError struct {
	Path string
	Err  error
}

func (e *ParseError) Error() string { return e.Path + ": " + e.Err.Error() }
func (e *ParseError) Unwrap() error { return e.Err }

// Lookup returns the suppression covering a finding, and whether one does.  sourcePath is
// the lockfile the finding came from, relative to the checkout; a configuration applies to
// the lockfiles beneath it, which is how one at the root covers the whole checkout.
func (s *Set) Lookup(sourcePath, ecosystem, pkg, version, osvID string, aliases []string) (Suppression, bool) {
	if s == nil {
		return Suppression{}, false
	}
	names := append([]string{osvID}, aliases...)
	for _, c := range s.configs {
		if !c.covers(s.root, sourcePath) {
			continue
		}
		for _, v := range c.IgnoredVulns {
			if !matchesAny(v.ID, names) {
				continue
			}
			return Suppression{Reason: v.Reason, Until: date(v.IgnoreUntil)}, true
		}
		for _, o := range c.PackageOverrides {
			if !o.Ignore || !o.matches(ecosystem, pkg, version) {
				continue
			}
			return Suppression{Reason: o.Reason, Until: date(o.EffectiveUntil)}, true
		}
	}
	return Suppression{}, false
}

// covers reports whether the configuration's directory contains the lockfile.
func (c Config) covers(root, sourcePath string) bool {
	dir, err := filepath.Rel(root, c.Dir)
	if err != nil {
		return false
	}
	if dir == "." {
		return true
	}
	return strings.HasPrefix(filepath.Clean(sourcePath), dir+string(filepath.Separator))
}

func (o packageOverride) matches(ecosystem, pkg, version string) bool {
	if o.Name != "" && o.Name != pkg {
		return false
	}
	if o.Ecosystem != "" && o.Ecosystem != ecosystem {
		return false
	}
	if o.Version != "" && o.Version != version {
		return false
	}
	return o.Name != "" || o.Ecosystem != ""
}

func matchesAny(id string, names []string) bool {
	for _, n := range names {
		if n == id {
			return true
		}
	}
	return false
}

func date(d *toml.LocalDate) string {
	if d == nil {
		return ""
	}
	return d.String()
}

// Lapsed reports whether a suppression dated until no longer holds at the given time.  A
// suppression without a date never lapses.
func Lapsed(until string, at time.Time) bool {
	if until == "" {
		return false
	}
	day, err := time.Parse("2006-01-02", until)
	if err != nil {
		return false
	}
	// The scanner stops suppressing at the start of the named day, not at its end:
	// a date of today already lapses.
	return at.UTC().After(day)
}
