package versions

import "testing"

func TestRangeContains(t *testing.T) {
	for _, c := range []struct {
		ecosystem, version string
		r                  Range
		want               bool
	}{
		{"npm", "4.17.20", Range{Fixed: "4.17.21"}, true},
		{"npm", "4.17.21", Range{Fixed: "4.17.21"}, false},
		{"npm", "3.10.1", Range{Introduced: "4.0.0", Fixed: "4.17.21"}, false},
		{"npm", "4.0.0", Range{Introduced: "4.0.0", Fixed: "4.17.21"}, true},
		{"npm", "9.9.9", Range{Introduced: "0"}, true},
		// The ecosystem's ordering, not the text's.
		{"Go", "0.9.0", Range{Fixed: "0.10.0"}, true},
		{"PyPI", "2.0.0rc1", Range{Fixed: "2.0.0"}, true},
		{"Maven", "1.2.3-SNAPSHOT", Range{Introduced: "1.2.3"}, false},
	} {
		got, err := c.r.Contains(c.ecosystem, c.version)
		if err != nil {
			t.Errorf("%s %s in %+v: %v", c.ecosystem, c.version, c.r, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s %s in %+v = %v, want %v", c.ecosystem, c.version, c.r, got, c.want)
		}
	}
}

func TestRangeContainsFailsOnAnUnknownEcosystem(t *testing.T) {
	if _, err := (Range{Fixed: "2"}).Contains("Nonexistent", "1"); err == nil {
		t.Error("an unknown ecosystem was compared")
	}
	// A range holding every version needs no comparison.
	if ok, err := (Range{}).Contains("Nonexistent", "1"); err != nil || !ok {
		t.Errorf("open range = %v, %v", ok, err)
	}
}

func TestAffected(t *testing.T) {
	introduced := func(v string) Event { return Event{Introduced: v} }
	fixed := func(v string) Event { return Event{Fixed: v} }
	last := func(v string) Event { return Event{LastAffected: v} }
	semver := func(events ...Event) []OSVRange { return []OSVRange{{Type: "SEMVER", Events: events}} }
	for _, c := range []struct {
		name, ecosystem, version string
		ranges                   []OSVRange
		listed                   []string
		want                     bool
	}{
		{"below the fix", "npm", "4.17.20", semver(introduced("0"), fixed("4.17.21")), nil, true},
		{"at the fix", "npm", "4.17.21", semver(introduced("0"), fixed("4.17.21")), nil, false},
		{"below introduced", "npm", "1.0.0", semver(introduced("2.0.0"), fixed("2.1.0")), nil, false},
		{"last affected itself", "npm", "2.0.5", semver(introduced("2.0.0"), last("2.0.5")), nil, true},
		{"past last affected", "npm", "2.0.6", semver(introduced("2.0.0"), last("2.0.5")), nil, false},
		{"no fix yet", "npm", "9.0.0", semver(introduced("1.0.0")), nil, true},
		// Events out of order are ordered by version first.
		{"reintroduced", "Go", "1.5.0", semver(fixed("1.2.0"), introduced("1.4.0"), introduced("0")), nil, true},
		{"between fix and reintroduction", "Go", "1.3.0", semver(fixed("1.2.0"), introduced("1.4.0"), introduced("0")), nil, false},
		{"two ranges", "PyPI", "3.1", []OSVRange{
			{Type: "ECOSYSTEM", Events: []Event{introduced("1.0"), fixed("2.0")}},
			{Type: "ECOSYSTEM", Events: []Event{introduced("3.0"), fixed("3.2")}}}, nil, true},
		{"listed only", "npm", "0.0.3", nil, []string{"0.0.3", "0.0.4"}, true},
		{"git ranges are not versions", "npm", "1.0.0", []OSVRange{{Type: "GIT", Events: []Event{introduced("0")}}}, nil, false},
	} {
		got, err := Affected(c.ecosystem, c.version, c.ranges, c.listed)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: affected = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAffectedFailsWhenItCannotCompare(t *testing.T) {
	_, err := Affected("Nonexistent", "1.0", []OSVRange{{Type: "ECOSYSTEM",
		Events: []Event{{Introduced: "0"}, {Fixed: "2.0"}}}}, nil)
	if err == nil {
		t.Error("an unknown ecosystem was compared")
	}
}

// What is no version is not compared: the parser of a semantic-version ecosystem would
// order it below every release, in every range starting at the first version.
func TestWhatIsNoVersionIsNotCompared(t *testing.T) {
	ranges := []OSVRange{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "2.0.0"}}}}
	for _, c := range []struct{ ecosystem, version string }{
		{"npm", "workspace:*"}, {"npm", "file:../lib"}, {"npm", "latest"}, {"npm", "github:acme/lib#main"},
		{"npm", "^1.2.3"}, {"crates.io", "*"}, {"Go", "master"}, {"PyPI", "dev"}, {"npm", ""},
	} {
		if in, err := Affected(c.ecosystem, c.version, ranges, nil); err == nil {
			t.Errorf("%s %q compared: affected %v", c.ecosystem, c.version, in)
		}
		if _, err := (Range{Fixed: "2.0.0"}).Contains(c.ecosystem, c.version); err == nil {
			t.Errorf("%s %q compared in a range", c.ecosystem, c.version)
		}
	}
	for _, c := range []struct{ ecosystem, version string }{
		{"npm", "1.4.0"}, {"npm", "v1.4.0"}, {"npm", "5.0.0-beta.30"}, {"npm", "1.0.0+build.7"},
		{"Go", "0.0.0-20230101000000-abcdef123456"}, {"crates.io", "1.38.0"},
		{"PyPI", "1!0.5"}, {"Maven", "2.0-beta9"}, {"Debian:11", "1:2.2.40-1.1"}, {"Alpine:v3.18", "3.1.4-r0"},
	} {
		if _, err := Affected(c.ecosystem, c.version, ranges, nil); err != nil {
			t.Errorf("%s %q refused: %v", c.ecosystem, c.version, err)
		}
	}
}
