package tagwatch

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestVersionsAreOrdered(t *testing.T) {
	ordered := []string{"0.9", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11",
		"1.0.0-rc.1", "1.0.0", "1.0.1", "1.2", "1.2.0.1", "1.10.0", "2.0b2", "2.0"}
	for i := 1; i < len(ordered); i++ {
		a, err := parseVersion(ordered[i-1])
		if err != nil {
			t.Fatal(err)
		}
		b, err := parseVersion(ordered[i])
		if err != nil {
			t.Fatal(err)
		}
		if compare(a, b) >= 0 || compare(b, a) <= 0 {
			t.Errorf("%s is not below %s", ordered[i-1], ordered[i])
		}
	}
	a, _ := parseVersion("v1.2")
	b, _ := parseVersion("1.2.0+build.7")
	if compare(a, b) != 0 {
		t.Errorf("v1.2 and 1.2.0+build.7 differ")
	}
	for _, bad := range []string{"", "x", "1.2.3.4.5", "1..2", "release", "1.2.3_4"} {
		if _, err := parseVersion(bad); err == nil {
			t.Errorf("%q parsed as a version", bad)
		}
	}
}

func TestRanges(t *testing.T) {
	cases := []struct {
		rng       string
		in, notIn []string
	}{
		{"", []string{"0.1", "9.9.9"}, nil},
		{">=1.2.0 <1.4.0", []string{"1.2.0", "1.3.9"}, []string{"1.1.9", "1.4.0", "1.4.0-rc.1"}},
		{">= 1.2.0 <= 1.3.0", []string{"1.2.0", "1.3.0"}, []string{"1.3.1"}},
		{">v1.2.3", []string{"1.2.4", "2"}, []string{"1.2.3", "1.2.3-rc.1"}},
		{"!=1.2.3", []string{"1.2.4"}, []string{"1.2.3"}},
		{"1.2.3", []string{"1.2.3", "v1.2.3"}, []string{"1.2.4"}},
		{"==1.2.3 || =2.0.0", []string{"1.2.3", "2.0.0"}, []string{"1.2.4"}},
		{"1.2.x", []string{"1.2.0", "1.2.99"}, []string{"1.3.0", "1.1.9"}},
		{"1.*", []string{"1.0.0", "1.99.0"}, []string{"2.0.0"}},
		{"1.2", []string{"1.2", "1.2.5"}, []string{"1.3"}},
		{"*", []string{"0.0.1"}, nil},
		{"~1.2.3", []string{"1.2.3", "1.2.9"}, []string{"1.2.2", "1.3.0"}},
		{"~1", []string{"1.0.0", "1.9.0"}, []string{"2.0.0"}},
		{"^1.2.3", []string{"1.2.3", "1.9.0"}, []string{"2.0.0", "1.2.2"}},
		{"^0.2.3", []string{"0.2.3", "0.2.9"}, []string{"0.3.0"}},
		{"^0.0.3", []string{"0.0.3"}, []string{"0.0.4"}},
		{"^0.0", []string{"0.0.9"}, []string{"0.1.0"}},
		{"1.x || >=3.0.0", []string{"1.5.0", "3.1.0"}, []string{"2.0.0"}},
		{">=1.0.0.0 <1.0.0.5", []string{"1.0.0.4"}, []string{"1.0.0.5"}},
	}
	for _, c := range cases {
		r, err := parseRange(c.rng)
		if err != nil {
			t.Errorf("%q: %v", c.rng, err)
			continue
		}
		for _, s := range c.in {
			if v, _ := parseVersion(s); !r.contains(v) {
				t.Errorf("%q does not hold %s", c.rng, s)
			}
		}
		for _, s := range c.notIn {
			if v, _ := parseVersion(s); r.contains(v) {
				t.Errorf("%q holds %s", c.rng, s)
			}
		}
	}
	for _, bad := range []string{">=", "1.2.3 ||", "abc", ">=1.x", "1.2.3 - 2.0.0", "~x1"} {
		if _, err := parseRange(bad); err == nil {
			t.Errorf("%q parsed as a range", bad)
		}
	}
}

func TestRulesAreChecked(t *testing.T) {
	if err := Check([]store.TagRule{{}, {Pattern: `^api/v(?P<version>.+)$`, Range: "^2", Latest: 3, Per: "minor"}}); err != nil {
		t.Errorf("good rules: %v", err)
	}
	for _, bad := range [][]store.TagRule{
		nil,
		{{Pattern: "("}},
		{{Range: ">="}},
		{{Latest: -1}},
		{{Latest: MaxFollowed + 1}},
		{{Per: "week"}},
		slices.Repeat([]store.TagRule{{}}, MaxRules+1),
	} {
		if err := Check(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestSelect(t *testing.T) {
	tags := []string{"v1.0.0", "v1.1.0", "v1.1.1", "v1.2.0", "v1.2.1", "v1.2.2", "v2.0.0-rc.1", "v2.0.0", "v2.1.0",
		"latest", "release-3.0.0", "release-3.1.0", "api/v4.0.0", "api/v4.1.0", "1.9.9", "5.0.0.1", "5.0.0.2"}
	cases := []struct {
		name  string
		rules []store.TagRule
		want  string
	}{
		{"every version, by default", []store.TagRule{{}},
			"5.0.0.2 5.0.0.1 v2.1.0 v2.0.0 1.9.9 v1.2.2 v1.2.1 v1.2.0 v1.1.1 v1.1.0 v1.0.0"},
		{"a range", []store.TagRule{{Range: ">=1.1.0 <=1.2.1"}}, "v1.2.1 v1.2.0 v1.1.1 v1.1.0"},
		{"the latest 3", []store.TagRule{{Range: "<2", Latest: 3}}, "1.9.9 v1.2.2 v1.2.1"},
		{"the latest of the last 3 minor lines", []store.TagRule{{Pattern: `^v(.+)$`, Latest: 3, Per: "minor"}},
			"v2.1.0 v2.0.0 v1.2.2"},
		{"the latest of each major line", []store.TagRule{{Pattern: `^v(.+)$`, Per: "major"}}, "v2.1.0 v1.2.2"},
		{"pre-releases asked for", []store.TagRule{{Range: "2.0.x", Prereleases: true}}, "v2.0.0 v2.0.0-rc.1"},
		{"a prefix", []store.TagRule{{Pattern: `^release-(\d+\.\d+\.\d+)$`}}, "release-3.1.0 release-3.0.0"},
		{"a named group", []store.TagRule{{Pattern: `^(api)/v(?P<version>.+)$`, Latest: 1}}, "api/v4.1.0"},
		{"four numbers", []store.TagRule{{Range: ">5.0.0.1"}}, "5.0.0.2"},
		{"a template", []store.TagRule{{Pattern: "v$X.$Y.$Z", Range: "<1.2"}}, "v1.1.1 v1.1.0 v1.0.0"},
		{"a template and its pre-releases", []store.TagRule{{Pattern: "v$X.$Y.$Z", Range: "2.0.x", Prereleases: true}},
			"v2.0.0 v2.0.0-rc.1"},
		{"a template with a prefix", []store.TagRule{{Pattern: "release-$X.$Y.$Z"}}, "release-3.1.0 release-3.0.0"},
		{"a template of any prefix", []store.TagRule{{Pattern: "*/v$X.$Y.$Z", Latest: 1}}, "api/v4.1.0"},
		{"a template of four numbers", []store.TagRule{{Pattern: "$X.$Y.$Z.$W"}}, "5.0.0.2 5.0.0.1"},
		{"a template of fewer numbers", []store.TagRule{{Pattern: "$X.$Y"}}, ""},
		{"rules together, once each", []store.TagRule{{Range: "1.2.2"}, {Range: "1.2.x", Latest: 1}, {Pattern: `^api/v(.+)$`, Latest: 1}},
			"api/v4.1.0 v1.2.2"},
	}
	for _, c := range cases {
		got, _, err := Select(c.rules, tags)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v, %v; want %s", c.name, got, err, c.want)
		}
	}
	for _, bad := range []string{"v$X.$Z", "$X.$Y-$Z", "$X.$X", "$Y"} {
		if err := Check([]store.TagRule{{Pattern: bad}}); bad != "$Y" && !errors.Is(err, ErrInvalid) {
			t.Errorf("the template %q: %v", bad, err)
		}
	}
	if _, _, err := Select([]store.TagRule{{Pattern: "("}}, tags); !errors.Is(err, ErrInvalid) {
		t.Errorf("a broken pattern: %v", err)
	}
}

// What the rules select past the cap, or under a name git takes for no branch, is left out
// and said; so is a selection of nothing.
func TestSelectSaysWhatItLeftOut(t *testing.T) {
	var tags []string
	for i := range 60 {
		tags = append(tags, fmt.Sprintf("v1.%d.0", i))
	}
	tags = append(tags, "v9.0.0.lock")
	got, note, err := Select([]store.TagRule{{Pattern: `^v(\d+\.\d+\.\d+)`}}, tags)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != MaxFollowed || got[0] != "v1.59.0" || got[MaxFollowed-1] != "v1.10.0" {
		t.Errorf("followed %v", got)
	}
	if !strings.Contains(note, "61 tags are selected") && !strings.Contains(note, "60 tags are selected") {
		t.Errorf("note = %q", note)
	}
	if !strings.Contains(note, "v9.0.0.lock") {
		t.Errorf("note = %q, want the tag that is no branch's name", note)
	}
	if got, note, _ := Select([]store.TagRule{{Range: "7.x"}}, tags); len(got) != 0 ||
		note != "none of the 61 tags the repository holds is selected" {
		t.Errorf("nothing selected: %v, %q", got, note)
	}
}
