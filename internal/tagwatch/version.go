// Package tagwatch follows the tags of a git repository whose names carry versions, by
// rules: which tags carry a version and where, which versions are kept, and how many of the
// latest.  Each tag followed is a branch the server checks.
package tagwatch

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxNumbers is how many numbers a version has at most: 1.2.3.4 is one, as many projects
// outside semantic versioning number their releases.
const maxNumbers = 4

// version is a version taken from a tag: its numbers, 1.2.3, and what marks a pre-release,
// rc.1 in 1.2.3-rc.1.  What follows a + is the build's, which no ordering reads.
type version struct {
	numbers    []uint64
	prerelease string
}

// versionText is a version as a tag writes it.  A pre-release follows a dash, 1.2.3-rc.1, or
// starts with a letter right after the numbers, 1.2.3rc1 and 2.0b2, as Python's do.
var versionText = regexp.MustCompile(`^[vV]?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.-]+)|([A-Za-z][0-9A-Za-z.-]*))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseVersion(s string) (version, error) {
	m := versionText.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}, fmt.Errorf("%q is no version: one to %d numbers, as 1.2.3, then a pre-release "+
			"after a dash, as 1.2.3-rc.1", s, maxNumbers)
	}
	var v version
	for part := range strings.SplitSeq(m[1], ".") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return version{}, fmt.Errorf("%q is no version: %w", s, err)
		}
		v.numbers = append(v.numbers, n)
	}
	v.prerelease = m[2] + m[3]
	return v, nil
}

// number is the version's number at a place, 0 past those it has: 1.2 is 1.2.0.
func (v version) number(i int) uint64 {
	if i < len(v.numbers) {
		return v.numbers[i]
	}
	return 0
}

// compare orders versions by their numbers, then a release after its pre-releases, which are
// ordered as semantic versioning orders them.
func compare(a, b version) int {
	for i := range maxNumbers {
		if c := cmp.Compare(a.number(i), b.number(i)); c != 0 {
			return c
		}
	}
	switch {
	case a.prerelease == b.prerelease:
		return 0
	case a.prerelease == "":
		return 1
	case b.prerelease == "":
		return -1
	}
	return comparePrereleases(a.prerelease, b.prerelease)
}

// comparePrereleases compares the dotted parts in turn: numbers as numbers, below words,
// which compare as text; a pre-release that goes on where another ends comes after it.
func comparePrereleases(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(pa), len(pb)) {
		na, errA := strconv.ParseUint(pa[i], 10, 64)
		nb, errB := strconv.ParseUint(pb[i], 10, 64)
		var c int
		switch {
		case errA == nil && errB == nil:
			c = cmp.Compare(na, nb)
		case errA == nil:
			c = -1
		case errB == nil:
			c = 1
		default:
			c = strings.Compare(pa[i], pb[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(pa), len(pb))
}

// line is the version's numbers up to a place, which the versions of one line share: 1.2 is
// the minor line of 1.2.7.
func (v version) line(places int) string {
	parts := make([]string, places)
	for i := range places {
		parts[i] = strconv.FormatUint(v.number(i), 10)
	}
	return strings.Join(parts, ".")
}

// bumped is the first version past those whose first numbers, up to a place, are v's: 1.3
// for 1.2.7 at 2.  Its pre-release is the lowest there is, so that no pre-release of it is
// taken for one below it.
func (v version) bumped(places int) version {
	out := version{numbers: slices.Clone(v.numbers[:min(places, len(v.numbers))]), prerelease: "0"}
	for len(out.numbers) < places {
		out.numbers = append(out.numbers, 0)
	}
	out.numbers[places-1]++
	return out
}
