// Package scanner runs osv-scanner and turns its JSON output into findings.
package scanner

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/google/osv-scalibr/semantic"
)

// The subset of the osv-scanner JSON output this parser reads.  The rest of the document
// is ignored, so a scanner release that adds fields does not break the parse.
type output struct {
	Results []struct {
		Source struct {
			Path string `json:"path"`
			Type string `json:"type"`
		} `json:"source"`
		Packages []scannedPackage `json:"packages"`
	} `json:"results"`
}

type scannedPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Groups          []struct {
		IDs         []string `json:"ids"`
		Aliases     []string `json:"aliases"`
		MaxSeverity string   `json:"max_severity"`
	} `json:"groups"`
}

type vulnerability struct {
	ID      string   `json:"id"`
	Summary string   `json:"summary"`
	Aliases []string `json:"aliases"`
	// Upstream names what a distribution's advisory is about: the CVEs it fixes, which
	// are its ids for VEX, for CISA's catalog and for EPSS, its aliases being empty.
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Parse turns scanner output into findings, one per group of vulnerabilities affecting a
// package.  A group holds the same vulnerability under several ids: osv-scanner lists the
// GO, GHSA and CVE records of one flaw separately, and only the group carries the score
// when the record chosen to name it has none.
//
// relTo is stripped from the reported lockfile paths so a finding names the file inside
// the repository rather than the checkout directory.
func Parse(raw []byte, relTo string) ([]store.Finding, error) {
	var out output
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parsing scanner output: %w", err)
	}
	var findings []store.Finding
	for _, res := range out.Results {
		source := relativize(res.Source.Path, relTo)
		for _, pkg := range res.Packages {
			for _, f := range packageFindings(pkg) {
				f.SourcePath = source
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}

func packageFindings(pkg scannedPackage) []store.Finding {
	byID := map[string]vulnerability{}
	for _, v := range pkg.Vulnerabilities {
		byID[v.ID] = v
	}
	var out []store.Finding
	grouped := map[string]bool{}
	for _, g := range pkg.Groups {
		var members []vulnerability
		for _, id := range g.IDs {
			if v, ok := byID[id]; ok {
				members = append(members, v)
				grouped[id] = true
			}
		}
		if len(members) == 0 {
			continue
		}
		out = append(out, merge(pkg, members, g.MaxSeverity))
	}
	// A vulnerability outside every group stands on its own.
	for _, v := range pkg.Vulnerabilities {
		if !grouped[v.ID] {
			out = append(out, merge(pkg, []vulnerability{v}, ""))
		}
	}
	return out
}

// merge turns the records of one vulnerability into a single finding.  The lowest id
// names it, which keeps the name stable when the scanner reorders a group, so a
// vulnerability already reported is not taken as new on the next check.
func merge(pkg scannedPackage, members []vulnerability, groupScore string) store.Finding {
	slices.SortFunc(members, func(a, b vulnerability) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	primary := members[0]

	aliases := map[string]bool{}
	var scorable, newest, newestType, priority, label, summary, fixed string
	for _, v := range members {
		if v.ID != primary.ID {
			aliases[v.ID] = true
		}
		for _, a := range slices.Concat(v.Aliases, v.Upstream) {
			if a != primary.ID {
				aliases[a] = true
			}
		}
		// The vector kept is the first one saarbar can score, a v3 one, whatever newer
		// version stands beside it, and failing that the newest version a record carries.
		// A distribution's own rating, such as Ubuntu's priority, is a word and no vector.
		for _, s := range v.Severity {
			switch {
			case s.Type == "Ubuntu":
				priority = cmp.Or(priority, s.Score)
			case strings.HasPrefix(s.Type, "CVSS_"):
				if _, ok := baseScoreV3(s.Score); ok && scorable == "" {
					scorable = s.Score
				}
				if s.Type >= newestType {
					newestType, newest = s.Type, s.Score
				}
			}
		}
		if label == "" {
			label = v.DatabaseSpecific.Severity
		}
		if summary == "" {
			summary = v.Summary
		}
		if fixed == "" {
			fixed = fixedVersion(v, pkg.Package.Ecosystem, pkg.Package.Name, pkg.Package.Version)
		}
	}

	vector := cmp.Or(scorable, newest)
	score, haveScore := baseScoreV3(vector)
	if !haveScore {
		// The record naming the vulnerability may carry no vector while the scanner
		// scored the group from another record of the same flaw.
		score, haveScore = parseScore(groupScore)
	}

	names := make([]string, 0, len(aliases))
	for a := range aliases {
		names = append(names, a)
	}
	slices.Sort(names)

	return store.Finding{
		OSVID:        primary.ID,
		Aliases:      names,
		Ecosystem:    pkg.Package.Ecosystem,
		Package:      pkg.Package.Name,
		Version:      pkg.Package.Version,
		FixedVersion: fixed,
		Severity:     severityOf(label, score, haveScore, priority),
		CVSSScore:    score,
		CVSSVector:   vector,
		Summary:      summary,
	}
}

// fixedVersion returns the lowest fixed version of the package's ranges that is above
// the installed version and above every introduced version of those ranges: a version
// introduced after a fix reopens the vulnerability.
//
// Versions follow the ecosystem's own ordering.
//
// It returns "" when no fixed version meets both conditions.
//
// Pre-releases of SEMVER ranges are ignored, as fixes and as reintroductions.
//
// When the ecosystem or the installed version cannot be parsed, it returns the first
// fixed version.
func fixedVersion(v vulnerability, ecosystem, name, installed string) string {
	var fixes, introduced []string
	for _, a := range v.Affected {
		if a.Package.Name != name || a.Package.Ecosystem != ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			semver := r.Type == "SEMVER"
			for _, e := range r.Events {
				if semver && (prerelease(e.Fixed) || prerelease(e.Introduced)) {
					continue
				}
				if e.Fixed != "" {
					fixes = append(fixes, e.Fixed)
				}
				if e.Introduced != "" && e.Introduced != "0" {
					introduced = append(introduced, e.Introduced)
				}
			}
		}
	}
	if len(fixes) == 0 {
		return ""
	}
	current, err := semantic.Parse(installed, ecosystem)
	if err != nil {
		return fixes[0]
	}

	var best string
	var bestVersion semantic.Version
	for _, f := range fixes {
		fv, err := semantic.Parse(f, ecosystem)
		if err != nil {
			continue
		}
		if c, err := current.CompareStr(f); err != nil || c >= 0 {
			continue
		}
		if reopened(fv, introduced) {
			continue
		}
		if bestVersion != nil {
			if c, err := fv.Compare(bestVersion); err != nil || c >= 0 {
				continue
			}
		}
		best, bestVersion = f, fv
	}
	return best
}

// prerelease reports whether a SemVer version is a pre-release.  X.Y.Z-0 is not one: OSV
// uses it as the lower bound of X.Y.Z and its pre-releases.
func prerelease(version string) bool {
	core, _, _ := strings.Cut(version, "+")
	_, pre, found := strings.Cut(core, "-")
	return found && pre != "0"
}

// reopened reports whether one of the introduced versions is above the fix.
func reopened(fix semantic.Version, introduced []string) bool {
	for _, i := range introduced {
		if c, err := fix.CompareStr(i); err == nil && c < 0 {
			return true
		}
	}
	return false
}

// Describe turns one OSV advisory into the finding it makes on an installed package, as a
// check reports it: the same severity, score and fixed version.  The lockfile is the
// caller's to set.
func Describe(advisory []byte, ecosystem, name, version string) (store.Finding, error) {
	var v vulnerability
	if err := json.Unmarshal(advisory, &v); err != nil {
		return store.Finding{}, fmt.Errorf("parsing advisory: %w", err)
	}
	var pkg scannedPackage
	pkg.Package.Ecosystem, pkg.Package.Name, pkg.Package.Version = ecosystem, name, version
	return merge(pkg, []vulnerability{v}, ""), nil
}
