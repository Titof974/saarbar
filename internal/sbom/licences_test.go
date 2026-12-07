package sbom

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestLicenceExpressions(t *testing.T) {
	for in, want := range map[string]string{
		"MIT":                                  "MIT",
		"Apache-2.0 OR MIT":                    "Apache-2.0 OR MIT",
		"BSD-3-Clause AND (Apache-2.0 OR MIT)": "BSD-3-Clause AND (Apache-2.0 OR MIT)",
		"Apache-2.0 WITH LLVM-exception":       "Apache-2.0 WITH LLVM-exception",
		"LicenseRef-scancode-public-domain":    "LicenseRef-scancode-public-domain",
		"Apache 2.0":                           "",
		"MIT OR":                               "",
		"(MIT":                                 "",
		"MIT)":                                 "",
		"see LICENSE file":                     "",
		"":                                     "",
	} {
		if got := Expression([]string{in}); got != want {
			t.Errorf("Expression(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Expression([]string{"MIT", "Apache-2.0 OR MIT"}); got != "(MIT) AND (Apache-2.0 OR MIT)" {
		t.Errorf("two licences = %q", got)
	}
	if Expression(nil) != "" || Expression([]string{"MIT", "Apache 2.0"}) != "" {
		t.Error("an expression of what is none")
	}
}

// A check's SBOMs carry each package's licences: one expression in CycloneDX, which takes
// it alone, else the licences by name; SPDX declares the expression, else asserts nothing.
func TestTheSBOMsCarryTheLicences(t *testing.T) {
	bom := Write(Subject{Repository: "journal", Branch: "main", Check: store.Check{ID: 3}}, []store.Package{
		{Ecosystem: "crates.io", Name: "anyhow", Version: "1.0.105", SourcePath: "Cargo.lock", Licenses: []string{"Apache-2.0 OR MIT"}},
		{Ecosystem: "npm", Name: "odd", Version: "1.0.0", SourcePath: "package-lock.json", Licenses: []string{"Apache 2.0", "MIT"}},
		{Ecosystem: "npm", Name: "bare", Version: "1.0.0", SourcePath: "package-lock.json"},
	}, nil)
	raw, _ := json.Marshal(bom.Components)
	for _, want := range []string{`"licenses":[{"expression":"Apache-2.0 OR MIT"}]`,
		`"licenses":[{"license":{"name":"Apache 2.0"}},{"license":{"name":"MIT"}}]`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("components lack %s: %s", want, raw)
		}
	}
	// Read back, the page shows them.
	whole, _ := json.Marshal(bom)
	c, err := ReadContents(whole)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jsonText(c.Licences), `{"name":"Apache-2.0 OR MIT","n":1}`) {
		t.Errorf("licences = %s", jsonText(c.Licences))
	}
	spdx := WriteSPDX(Subject{Repository: "journal", Branch: "main"}, bom)
	declared := map[string]string{}
	for _, p := range spdx.Packages {
		declared[p.Name] = p.LicenseDeclared
	}
	if declared["anyhow"] != "Apache-2.0 OR MIT" || declared["odd"] != "NOASSERTION" || declared["bare"] != "NOASSERTION" {
		t.Errorf("declared = %v", declared)
	}
}
