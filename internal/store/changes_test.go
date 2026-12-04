package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
)

func TestChangesBetweenTwoRevisions(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b, err := s.EnsureSBOMBranch(Unassigned, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	check := func(revision string, packages []Package, findings ...Finding) Check {
		t.Helper()
		id, err := s.QueueCheck(b.ID, TriggerSchedule)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.StartCheck(id); err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteCheck(id, Result{Revision: revision, Packages: packages, Findings: findings}); err != nil {
			t.Fatal(err)
		}
		c, err := s.Check(id)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pkg := func(eco, name, version, path string) Package {
		return Package{Ecosystem: eco, Name: name, Version: version, SourcePath: path}
	}
	vuln := func(id, eco, name, version string, aliases ...string) Finding {
		return Finding{OSVID: id, Aliases: aliases, Ecosystem: eco, Package: name, Version: version,
			Severity: SeverityHigh, SourcePath: "bom.cdx.json"}
	}

	firstPackages := []Package{
		pkg("npm", "lodash", "4.17.15", "bom.cdx.json"),
		pkg("PyPI", "requests", "2.19.0", "bom.cdx.json"),
		pkg("Debian:11", "openssl", "1.1.1k-1", "bom.cdx.json"),
	}
	firstFindings := []Finding{vuln("GHSA-lodash", "npm", "lodash", "4.17.15", "CVE-2020-28500"),
		vuln("PYSEC-requests", "PyPI", "requests", "2.19.0"),
		vuln("DSA-5417-1", "Debian:11", "openssl", "1.1.1k-1", "CVE-2023-0464")}
	first := check("aaa", firstPackages, firstFindings...)
	// The same SBOM checked again is no new revision, and the comparison is with the last
	// check of the one before, which knows the advisories published since.
	recheck := check("aaa", firstPackages, firstFindings...)
	second := check("bbb", []Package{
		pkg("npm", "lodash", "4.17.21", "bom.cdx.json"),
		pkg("npm", "express", "4.18.0", "bom.cdx.json"),
		pkg("Debian:11", "openssl", "1.1.1k-1", "bom.cdx.json"),
		pkg("Debian:11", "openssl", "1.1.1k-1", "other.json"),
	}, // The same advisory under another of its ids is the same vulnerability.
		vuln("CVE-2023-0464", "Debian:11", "openssl", "1.1.1k-1", "DSA-5417-1"),
		vuln("GHSA-express", "npm", "express", "4.18.0"))

	from, err := s.PreviousRevision(second)
	if err != nil || from.ID != recheck.ID {
		t.Fatalf("previous revision = %+v, %v; want check %d", from, err, recheck.ID)
	}
	if _, err := s.PreviousRevision(first); !errors.Is(err, ErrNotFound) {
		t.Errorf("before the first: err = %v", err)
	}
	ch, err := s.ChangesBetween(from, second)
	if err != nil {
		t.Fatal(err)
	}
	if asJSON(ch.Added) != `[{"ecosystem":"npm","package":"express","to":["4.18.0"]}]` ||
		asJSON(ch.Removed) != `[{"ecosystem":"PyPI","package":"requests","from":["2.19.0"]}]` ||
		asJSON(ch.Changed) != `[{"ecosystem":"npm","package":"lodash","from":["4.17.15"],"to":["4.17.21"]}]` {
		t.Errorf("packages: added %s, removed %s, changed %s", asJSON(ch.Added), asJSON(ch.Removed), asJSON(ch.Changed))
	}
	if len(ch.Appeared) != 1 || ch.Appeared[0].OSVID != "GHSA-express" {
		t.Errorf("appeared = %+v", ch.Appeared)
	}
	if len(ch.Gone) != 2 || ch.Gone[0].OSVID != "PYSEC-requests" || ch.Gone[1].OSVID != "GHSA-lodash" {
		t.Errorf("gone = %+v", ch.Gone)
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
