// Package versions compares the version of an installed package with a range of versions,
// in the ecosystem's own ordering.
package versions

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// semverEcosystems are those whose versions are semantic versions.  Their parser accepts
// anything, ordering what is no version (workspace:*, file:../lib, a git reference) below
// every release, which would put it in every range starting at the first version.
var semverEcosystems = []string{"npm", "crates.io", "Go", "Hex", "Pub", "SwiftURL"}

var semverRE = regexp.MustCompile(`^v?\d+(\.\d+){0,2}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// installed parses an installed version, refusing what is no version of the ecosystem: in
// a semantic-version ecosystem anything but a semantic version, elsewhere anything not
// starting with a digit.  A refused version is left undetermined, never compared.
func installed(version, ecosystem string) (semantic.Version, error) {
	base, _, _ := strings.Cut(ecosystem, ":")
	v := strings.TrimSpace(version)
	switch {
	case slices.Contains(semverEcosystems, base) && !semverRE.MatchString(v):
		return nil, fmt.Errorf("%s version %q is no semantic version", ecosystem, version)
	case v == "" || !strings.ContainsAny(strings.TrimPrefix(v, "v")[:1], "0123456789"):
		return nil, fmt.Errorf("%s version %q is no version", ecosystem, version)
	}
	return semantic.Parse(v, ecosystem)
}

// Range is a range of versions as an OSV advisory writes one: from Introduced, included,
// up to Fixed, excluded.  An empty or "0" Introduced is the first version, and an empty
// Fixed leaves the range open above.
type Range struct {
	Introduced string
	Fixed      string
}

// Open reports whether the range holds every version.
func (r Range) Open() bool {
	return (r.Introduced == "" || r.Introduced == "0") && r.Fixed == ""
}

// Contains reports whether the version lies in the range.  It fails when the ecosystem
// has no ordering the comparison knows of, or when a version does not parse in it, which
// leaves the answer to the caller rather than guessing one.
func (r Range) Contains(ecosystem, version string) (bool, error) {
	if r.Open() {
		return true, nil
	}
	v, err := installed(version, ecosystem)
	if err != nil {
		return false, fmt.Errorf("%s version %q: %w", ecosystem, version, err)
	}
	if r.Introduced != "" && r.Introduced != "0" {
		c, err := v.CompareStr(r.Introduced)
		if err != nil {
			return false, fmt.Errorf("%s version %q: %w", ecosystem, r.Introduced, err)
		}
		if c < 0 {
			return false, nil
		}
	}
	if r.Fixed != "" {
		c, err := v.CompareStr(r.Fixed)
		if err != nil {
			return false, fmt.Errorf("%s version %q: %w", ecosystem, r.Fixed, err)
		}
		if c >= 0 {
			return false, nil
		}
	}
	return true, nil
}

// Event is one event of an OSV range.  Exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// OSVRange is a range of an OSV advisory's affected package.
type OSVRange struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Affected reports whether an installed version is affected by an OSV advisory's package,
// given its ranges and its explicit list of versions, as the OSV schema defines it: a
// version listed is affected, and within each ECOSYSTEM or SEMVER range the events,
// ordered by version, turn the affected state on at an introduced version and off at a
// fixed one or past a last affected one.  A GIT range names commits, which an installed
// package does not carry, and is ignored.
//
// It fails when a version needed for the answer does not parse in the ecosystem, so that
// the caller can report the package rather than declare it unaffected.
func Affected(ecosystem, version string, ranges []OSVRange, listed []string) (bool, error) {
	if slices.Contains(listed, version) {
		return true, nil
	}
	var v semantic.Version
	parse := func() error {
		if v != nil {
			return nil
		}
		var err error
		v, err = installed(version, ecosystem)
		if err != nil {
			return fmt.Errorf("%s version %q: %w", ecosystem, version, err)
		}
		return nil
	}
	for _, r := range ranges {
		if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
			continue
		}
		if err := parse(); err != nil {
			return false, err
		}
		in, err := inRange(v, ecosystem, r.Events)
		if err != nil {
			return false, err
		}
		if in {
			return true, nil
		}
	}
	return false, nil
}

// inRange evaluates the events of one range for a parsed version.
func inRange(v semantic.Version, ecosystem string, events []Event) (bool, error) {
	type bound struct {
		e  Event
		at semantic.Version // nil for introduced "0", below every version
	}
	var sorted []bound
	for _, e := range events {
		at := e.Introduced + e.Fixed + e.LastAffected
		if e.Limit != "" || at == "" {
			continue
		}
		b := bound{e: e}
		if at != "0" || e.Introduced == "" {
			p, err := semantic.Parse(at, ecosystem)
			if err != nil {
				return false, fmt.Errorf("%s version %q: %w", ecosystem, at, err)
			}
			b.at = p
		}
		sorted = append(sorted, b)
	}
	var sortErr error
	slices.SortStableFunc(sorted, func(a, b bound) int {
		switch {
		case a.at == nil && b.at == nil:
			return 0
		case a.at == nil:
			return -1
		case b.at == nil:
			return 1
		}
		c, err := a.at.Compare(b.at)
		if err != nil && sortErr == nil {
			sortErr = err
		}
		return c
	})
	if sortErr != nil {
		return false, sortErr
	}
	affected := false
	for _, b := range sorted {
		var c int
		if b.at != nil {
			var err error
			if c, err = v.Compare(b.at); err != nil {
				return false, err
			}
		}
		switch {
		case b.e.Introduced != "":
			if b.at == nil || c >= 0 {
				affected = true
			}
		case b.e.Fixed != "":
			if c >= 0 {
				affected = false
			}
		case b.e.LastAffected != "":
			if c > 0 {
				affected = false
			}
		}
	}
	return affected, nil
}
