package tagwatch

import (
	"fmt"
	"regexp"
	"strings"
)

// comparison is one condition on a version: an operator and the version it compares with.
type comparison struct {
	op string
	v  version
}

func (c comparison) holds(v version) bool {
	n := compare(v, c.v)
	switch c.op {
	case "=":
		return n == 0
	case "!=":
		return n != 0
	case ">":
		return n > 0
	case ">=":
		return n >= 0
	case "<":
		return n < 0
	}
	return n <= 0
}

// versionRange is a range of versions: any of its alternatives, each every one of its
// comparisons.  None holds every version.
type versionRange [][]comparison

func (r versionRange) contains(v version) bool {
	if len(r) == 0 {
		return true
	}
	for _, all := range r {
		held := true
		for _, c := range all {
			if !c.holds(v) {
				held = false
				break
			}
		}
		if held {
			return true
		}
	}
	return false
}

// wildcard is a version whose last numbers are left open, 1.2.x, 1.2.* or 1.x, or every
// version, x or *.
var wildcard = regexp.MustCompile(`^[vV]?((?:\d+\.){0,3})[xX*](?:\.[xX*])*$`)

// operators are tried longest first, so that >= is not read as >.
var operators = []string{">=", "<=", "!=", "==", ">", "<", "=", "~", "^"}

// parseRange reads a range as npm writes one: alternatives apart with ||, comparisons within
// one apart with spaces.  A comparison is an operator, =, !=, >, >=, < or <=, and a version;
// a version alone, which is that one; a wildcard, 1.2.x or a short 1.2, the versions starting
// so; ~1.2.3, the versions of its minor line from it; or ^1.2.3, those up to the next change
// of its first number that is not 0.
func parseRange(s string) (versionRange, error) {
	var r versionRange
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	for alternative := range strings.SplitSeq(s, "||") {
		var all []comparison
		fields := strings.Fields(alternative)
		if len(fields) == 0 {
			return nil, fmt.Errorf("the range %q has an empty alternative", s)
		}
		for i := 0; i < len(fields); i++ {
			field := fields[i]
			// An operator apart from its version, as >= 1.2.0.
			if isOperator(field) && i+1 < len(fields) {
				i++
				field += fields[i]
			}
			cs, err := parseComparison(field)
			if err != nil {
				return nil, fmt.Errorf("the range %q: %w", s, err)
			}
			all = append(all, cs...)
		}
		r = append(r, all)
	}
	return r, nil
}

func isOperator(s string) bool {
	for _, op := range operators {
		if s == op {
			return true
		}
	}
	return false
}

// parseComparison reads one comparison as the comparisons it stands for.
func parseComparison(s string) ([]comparison, error) {
	op := ""
	for _, o := range operators {
		if rest, ok := strings.CutPrefix(s, o); ok {
			op, s = o, rest
			break
		}
	}
	if m := wildcard.FindStringSubmatch(s); m != nil {
		if op != "" && op != "=" && op != "==" {
			return nil, fmt.Errorf("%s%s: a wildcard takes no operator", op, s)
		}
		prefix := strings.TrimSuffix(m[1], ".")
		if prefix == "" {
			return nil, nil
		}
		return startingWith(prefix)
	}
	switch op {
	case "~", "^":
		v, err := parseVersion(s)
		if err != nil {
			return nil, err
		}
		places := min(2, len(v.numbers))
		if op == "^" {
			places = caretPlaces(v)
		}
		return []comparison{{">=", v}, {"<", v.bumped(places)}}, nil
	case "":
		// A version short of a patch number stands for its line, as npm reads 1.2.
		if v, err := parseVersion(s); err == nil && len(v.numbers) < 3 && v.prerelease == "" {
			return startingWith(s)
		}
		op = "="
	case "==":
		op = "="
	}
	v, err := parseVersion(s)
	if err != nil {
		return nil, err
	}
	// Below a release is below its pre-releases too: <1.4.0 is before the 1.4.0 being made.
	if op == "<" && v.prerelease == "" {
		v.prerelease = "0"
	}
	return []comparison{{op, v}}, nil
}

// startingWith is the versions whose first numbers are prefix's, as 1.2 for 1.2.x, their
// pre-releases with them, 1.2.0-rc.1, where the rule keeps pre-releases.
func startingWith(prefix string) ([]comparison, error) {
	v, err := parseVersion(prefix)
	if err != nil {
		return nil, err
	}
	low := v
	low.prerelease = "0"
	return []comparison{{">=", low}, {"<", v.bumped(len(v.numbers))}}, nil
}

// caretPlaces is how far the numbers of ^v are held: to the first that is not 0, or to the
// last given when all are, as ^0.2.3 holds 0.2 and ^0.0 holds 0.0.
func caretPlaces(v version) int {
	for i, n := range v.numbers {
		if n != 0 {
			return i + 1
		}
	}
	return len(v.numbers)
}
