package tagwatch

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// MaxFollowed bounds the tags a watch follows, whatever its rules select: the highest
// versions, a branch each, checked on every period.
const MaxFollowed = 50

// MaxRules bounds the rules of one watch.
const MaxRules = 20

// DefaultPattern is the pattern of a rule that gives none: a version, with or without a v
// before it, as v1.2.3, 1.2 or 2.0.0-rc.1.
const DefaultPattern = `^[vV]?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?)$`

// ErrInvalid is a rule that cannot be followed.
var ErrInvalid = errors.New("invalid tag rule")

// lines are the lines a rule may count its latest by, and how many numbers name each.
var lines = map[string]int{"": 0, "major": 1, "minor": 2, "patch": 3}

// rule is a rule ready to be applied.
type rule struct {
	pattern     *regexp.Regexp
	group       int
	rng         versionRange
	latest      int
	places      int
	prereleases bool
}

// placeholders are the numbers of a version in a template, in order: major, minor, patch and a
// fourth.
var placeholders = []string{"$X", "$Y", "$Z", "$W"}

// IsTemplate reports whether a pattern is a template, as v$X.$Y.$Z, rather than a regular
// expression: in one, $X can match nothing, since $ ends the text.
func IsTemplate(pattern string) bool { return strings.Contains(pattern, "$X") }

// templateRE turns a template into the regular expression it stands for.  $X, $X.$Y,
// $X.$Y.$Z or $X.$Y.$Z.$W is the version, which a pre-release after a dash may follow, as
// 1.2.3-rc.1; * is any text; the rest is matched as it is written.  v$X.$Y.$Z matches v1.2.3,
// release-$X.$Y matches release-2.4, and */v$X.$Y.$Z matches api/v1.2.3.
func templateRE(template string) (string, error) {
	start := strings.Index(template, "$X")
	end := start + 2
	n := 1
	for n < len(placeholders) && strings.HasPrefix(template[end:], "."+placeholders[n]) {
		end += 3
		n++
	}
	before, after := template[:start], template[end:]
	if strings.Contains(before+after, "$") {
		return "", fmt.Errorf("%w: the template %q: write the version as $X, $X.$Y, $X.$Y.$Z or $X.$Y.$Z.$W, "+
			"once, the numbers apart with dots", ErrInvalid, template)
	}
	literal := func(s string) string {
		parts := strings.Split(s, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		return strings.Join(parts, ".*")
	}
	version := `\d+` + strings.Repeat(`\.\d+`, n-1) + `(?:-[0-9A-Za-z.-]+)?`
	return "^" + literal(before) + "(?P<version>" + version + ")" + literal(after) + "$", nil
}

// compile checks a rule and readies it.  The pattern is a template, as v$X.$Y.$Z, or a regular
// expression, from which the version is taken from the group named version, or the first
// group, or the whole match.
func compile(r store.TagRule) (rule, error) {
	text := r.Pattern
	if strings.TrimSpace(text) == "" {
		text = DefaultPattern
	}
	if IsTemplate(text) {
		var err error
		if text, err = templateRE(text); err != nil {
			return rule{}, err
		}
	}
	re, err := regexp.Compile(text)
	if err != nil {
		return rule{}, fmt.Errorf("%w: the pattern: %w", ErrInvalid, err)
	}
	group := re.SubexpIndex("version")
	if group < 0 {
		group = min(1, re.NumSubexp())
	}
	rng, err := parseRange(r.Range)
	if err != nil {
		return rule{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if r.Latest < 0 || r.Latest > MaxFollowed {
		return rule{}, fmt.Errorf("%w: latest is how many versions are kept, from 1 to %d, or 0 for every one",
			ErrInvalid, MaxFollowed)
	}
	places, ok := lines[r.Per]
	if !ok {
		return rule{}, fmt.Errorf("%w: per is major, minor or patch, or nothing to count each version", ErrInvalid)
	}
	return rule{pattern: re, group: group, rng: rng, latest: r.Latest, places: places, prereleases: r.Prereleases}, nil
}

// Check checks the rules of a watch: at least one, at most MaxRules, each one that can be
// followed.
func Check(rules []store.TagRule) error {
	if len(rules) == 0 {
		return fmt.Errorf("%w: give at least one rule", ErrInvalid)
	}
	if len(rules) > MaxRules {
		return fmt.Errorf("%w: at most %d rules", ErrInvalid, MaxRules)
	}
	for i, r := range rules {
		if _, err := compile(r); err != nil {
			return fmt.Errorf("rule %d: %w", i+1, err)
		}
	}
	return nil
}

// tagged is a tag and the version a rule took from it.
type tagged struct {
	tag string
	v   version
}

// byVersionDown orders tags from the highest version, then by name for the same version, as
// v1.2 and 1.2.
func byVersionDown(a, b tagged) int {
	if c := compare(b.v, a.v); c != 0 {
		return c
	}
	return strings.Compare(a.tag, b.tag)
}

// apply selects the tags the rule follows among those given.
func (r rule) apply(tags []string) []tagged {
	var kept []tagged
	for _, tag := range tags {
		m := r.pattern.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		v, err := parseVersion(m[r.group])
		if err != nil || (v.prerelease != "" && !r.prereleases) || !r.rng.contains(v) {
			continue
		}
		kept = append(kept, tagged{tag, v})
	}
	slices.SortFunc(kept, byVersionDown)
	if r.places > 0 {
		// The highest version of each line stands for it, which comes first in its line.
		seen := map[string]bool{}
		kept = slices.DeleteFunc(kept, func(t tagged) bool {
			line := t.v.line(r.places)
			if seen[line] {
				return true
			}
			seen[line] = true
			return false
		})
	}
	if r.latest > 0 && len(kept) > r.latest {
		kept = kept[:r.latest]
	}
	return kept
}

// Select chooses the tags a watch follows among those the repository holds: those any of its
// rules selects, at most MaxFollowed, the highest versions first.  A tag git takes for no
// branch is left out.  It says what it left out.
func Select(rules []store.TagRule, tags []string) ([]string, string, error) {
	var all []tagged
	for i, r := range rules {
		compiled, err := compile(r)
		if err != nil {
			return nil, "", fmt.Errorf("rule %d: %w", i+1, err)
		}
		all = append(all, compiled.apply(tags)...)
	}
	slices.SortFunc(all, byVersionDown)
	var followed, unnamed []string
	seen := map[string]bool{}
	for _, t := range all {
		switch {
		case seen[t.tag]:
		case !store.ValidBranchName(t.tag):
			unnamed = append(unnamed, t.tag)
		default:
			followed = append(followed, t.tag)
		}
		seen[t.tag] = true
	}
	var notes []string
	if len(followed) > MaxFollowed {
		notes = append(notes, fmt.Sprintf("%d tags are selected: the %d highest are followed", len(followed), MaxFollowed))
		followed = followed[:MaxFollowed]
	}
	if len(unnamed) > 0 {
		notes = append(notes, fmt.Sprintf("%d tags are no name git takes for a branch, and are left out: %s",
			len(unnamed), strings.Join(unnamed, ", ")))
	}
	if len(followed) == 0 && len(notes) == 0 {
		notes = append(notes, fmt.Sprintf("none of the %d tags the repository holds is selected", len(tags)))
	}
	return followed, strings.Join(notes, "; "), nil
}
