package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// allpackages.json was captured from osv-scanner --all-packages on a package-lock.json
// holding minimist 1.2.0, which is vulnerable, ms 2.1.3, which is not, and chalk 4.1.2 as
// a development dependency.
func TestInventoryListsEveryPackage(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/osv/allpackages.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Inventory(raw, checkout)
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Package{
		{Ecosystem: "npm", Name: "chalk", Version: "4.1.2", SourcePath: "package-lock.json", Groups: []string{"dev"}},
		{Ecosystem: "npm", Name: "minimist", Version: "1.2.0", SourcePath: "package-lock.json"},
		{Ecosystem: "npm", Name: "ms", Version: "2.1.3", SourcePath: "package-lock.json"},
	}
	if !slices.EqualFunc(got, want, equalPackage) {
		t.Errorf("inventory = %+v\nwant %+v", got, want)
	}

	// The findings read from the same output are those of the vulnerable package alone.
	findings, err := Parse(raw, checkout)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("no findings")
	}
	for _, f := range findings {
		if f.Package != "minimist" {
			t.Errorf("finding of %s, want minimist only", f.Package)
		}
	}
}

// The scanner lists the dependencies it resolved for a lockfile under a result of its own
// naming the same file, so a package may be listed twice for one lockfile.
func TestInventoryMergesAPackageListedTwice(t *testing.T) {
	raw := []byte(`{"results": [
		{"source": {"path": "/checkout/requirements.txt", "type": "lockfile"},
		 "packages": [{"package": {"name": "requests", "version": "2.32.3", "ecosystem": "PyPI"}}]},
		{"source": {"path": "/checkout/requirements.txt", "type": "unknown"},
		 "packages": [
			{"package": {"name": "requests", "version": "2.32.3", "ecosystem": "PyPI"}, "dependency_groups": ["test"]},
			{"package": {"name": "idna", "version": "3.9.0", "ecosystem": "PyPI"}}]}]}`)
	got, err := Inventory(raw, checkout)
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Package{
		{Ecosystem: "PyPI", Name: "idna", Version: "3.9.0", SourcePath: "requirements.txt"},
		{Ecosystem: "PyPI", Name: "requests", Version: "2.32.3", SourcePath: "requirements.txt", Groups: []string{"test"}},
	}
	if !slices.EqualFunc(got, want, equalPackage) {
		t.Errorf("inventory = %+v\nwant %+v", got, want)
	}
}

// The output stored with a check is what the scanner prints without --all-packages: the
// findings parsed from it are the same, and the clean packages are gone.
func TestStoredOutputDropsCleanPackages(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/osv/allpackages.json")
	if err != nil {
		t.Fatal(err)
	}
	trimmed, err := withoutCleanPackages(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(trimmed) >= len(raw) {
		t.Errorf("trimmed output is %d bytes, the original %d", len(trimmed), len(raw))
	}
	for _, clean := range []string{`"chalk"`, `"ms"`} {
		if bytes.Contains(trimmed, []byte(clean)) {
			t.Errorf("trimmed output still names %s", clean)
		}
	}
	before, _ := Parse(raw, checkout)
	after, err := Parse(trimmed, checkout)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Errorf("findings = %d after trimming, %d before", len(after), len(before))
	}
	// A field the parser does not read is kept.
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["experimental_config"]; !ok {
		t.Error("the trimmed output lost experimental_config")
	}

	empty, err := withoutCleanPackages([]byte(`{"results": [{"source": {"path": "/a"},
		"packages": [{"package": {"name": "ms"}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(empty) != `{"results":[]}` {
		t.Errorf("clean output trimmed to %s", empty)
	}
}

func equalPackage(a, b store.Package) bool {
	return a.Ecosystem == b.Ecosystem && a.Name == b.Name && a.Version == b.Version &&
		a.SourcePath == b.SourcePath && slices.Equal(a.Groups, b.Groups) && slices.Equal(a.Licenses, b.Licenses)
}
