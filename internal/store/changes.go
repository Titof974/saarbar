package store

import (
	"cmp"
	"database/sql"
	"errors"
	"slices"
	"strings"
)

// Changes is what changed between two succeeded checks of a branch: its packages, and the
// vulnerabilities it has.  Of an SBOM subject, two checks of two uploads tell what changed
// in the image between them; of a branch, between two commits.
type Changes struct {
	From Check `json:"from"`
	To   Check `json:"to"`
	// Added and Removed are packages installed in one check and not at all in the other;
	// Changed, installed in both at other versions.
	Added   []PackageChange `json:"added"`
	Removed []PackageChange `json:"removed"`
	Changed []PackageChange `json:"changed"`
	// Appeared are the active vulnerabilities of the later check the earlier did not
	// have, and Gone the reverse: fixed by an upgrade, removed with their package, or
	// suppressed since.
	Appeared []Finding `json:"appeared"`
	Gone     []Finding `json:"gone"`
}

// PackageChange is a package and the versions installed before and after.  A package may
// be installed at several versions at once.
type PackageChange struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"package"`
	From      []string `json:"from,omitempty"`
	To        []string `json:"to,omitempty"`
}

// PreviousRevision returns the most recent succeeded check of a branch before a check
// that scanned another revision: the upload or the commit before the one it scanned.
func (s *Store) PreviousRevision(c Check) (Check, error) {
	prev, err := scanCheck(s.db.QueryRow(`SELECT `+checkCols+checkFrom+`
		WHERE c.branch_id = ? AND c.id < ? AND c.status = ? AND coalesce(c.revision, '') <> ?
		ORDER BY c.id DESC LIMIT 1`, c.BranchID, c.ID, StatusSucceeded, Deref(c.Revision)))
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, ErrNotFound
	}
	return prev, err
}

// ChangesBetween compares two succeeded checks of a branch.
func (s *Store) ChangesBetween(from, to Check) (Changes, error) {
	out := Changes{From: from, To: to, Added: []PackageChange{}, Removed: []PackageChange{},
		Changed: []PackageChange{}, Appeared: []Finding{}, Gone: []Finding{}}
	before, err := s.Packages(from.ID)
	if err != nil {
		return out, err
	}
	after, err := s.Packages(to.ID)
	if err != nil {
		return out, err
	}
	versionsBefore, versionsAfter := versionsOf(before), versionsOf(after)
	keys := map[[2]string]bool{}
	for k := range versionsBefore {
		keys[k] = true
	}
	for k := range versionsAfter {
		keys[k] = true
	}
	for k := range keys {
		old, now := versionsBefore[k], versionsAfter[k]
		change := PackageChange{Ecosystem: k[0], Name: k[1], From: old, To: now}
		switch {
		case len(old) == 0:
			out.Added = append(out.Added, change)
		case len(now) == 0:
			out.Removed = append(out.Removed, change)
		case !slices.Equal(old, now):
			out.Changed = append(out.Changed, change)
		}
	}
	for _, list := range [][]PackageChange{out.Added, out.Removed, out.Changed} {
		slices.SortFunc(list, func(a, b PackageChange) int {
			return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name))
		})
	}

	earlier, err := s.Findings(from.ID, "")
	if err != nil {
		return out, err
	}
	later, err := s.Findings(to.ID, "")
	if err != nil {
		return out, err
	}
	out.Appeared = unmatched(later, earlier)
	out.Gone = unmatched(earlier, later)
	return out, nil
}

// versionsOf groups an inventory's versions by package, whatever lockfiles hold them.
func versionsOf(packages []Package) map[[2]string][]string {
	out := map[[2]string][]string{}
	for _, p := range packages {
		k := [2]string{p.Ecosystem, p.Name}
		if !slices.Contains(out[k], p.Version) {
			out[k] = append(out[k], p.Version)
		}
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

// unmatched returns the active findings of one check that the other has no active finding
// of: the same vulnerability, known by any of its ids, in the same package.  A finding
// found in several lockfiles is one.
func unmatched(these, others []Finding) []Finding {
	var out []Finding
	for _, f := range these {
		if f.Ignored {
			continue
		}
		same := func(o Finding) bool {
			return !o.Ignored && o.Ecosystem == f.Ecosystem && o.Package == f.Package &&
				slices.ContainsFunc(o.Names(), func(n string) bool { return slices.Contains(f.Names(), n) })
		}
		if slices.ContainsFunc(others, same) || slices.ContainsFunc(out, same) {
			continue
		}
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Package, b.Package))
	})
	if out == nil {
		out = []Finding{}
	}
	return out
}
