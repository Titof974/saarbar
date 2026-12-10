package articles

import (
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A vulnerability in a product is kept in the library with what it is in, and names no
// package to match.
func TestAProductsVulnerabilityIsDecoded(t *testing.T) {
	e, err := decode(`{"vulnerability": true, "summary": "Anyone reaches the admin interface.",
		"severity": "critical", "ids": ["CVE-2026-2", "FG-IR-26-1"], "affects": "product",
		"vendor": " Example Networks ", "products": ["Example Manager 8.0.2", " ", "Example Manager 8.0.2"],
		"exploited": true, "packages": []}`)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Vulnerability || e.Affects != store.AffectsProduct || e.Vendor != "Example Networks" || !e.Exploited ||
		len(e.Products) != 1 || len(e.Packages) != 0 || len(e.IDs) != 2 {
		t.Errorf("extraction = %+v", e)
	}
}

// What the schema does not allow is dropped, packages say what the flaw is in when the
// model leaves it out, and an article reporting no vulnerability keeps nothing of one.
func TestWhatTheFlawIsInIsCheckedAsDecoded(t *testing.T) {
	e, err := decode(`{"vulnerability": true, "affects": "firmware", "packages": [{"ecosystem": "npm", "name": "lodash"}]}`)
	if err != nil || e.Affects != store.AffectsPackage {
		t.Errorf("packages without affects = %+v, %v", e, err)
	}
	e, err = decode(`{"vulnerability": true, "affects": "service", "vendor": "Example"}`)
	if err != nil || e.Affects != store.AffectsService || e.Vendor != "Example" {
		t.Errorf("a service = %+v, %v", e, err)
	}
	e, err = decode(`{"vulnerability": false, "affects": "product", "vendor": "Example", "products": ["X"],
		"exploited": true, "packages": [{"ecosystem": "npm", "name": "lodash"}]}`)
	if err != nil || e.Affects != "" || e.Vendor != "" || e.Products != nil || e.Exploited || e.Packages != nil {
		t.Errorf("no vulnerability = %+v, %v", e, err)
	}
}

// The instructions ask for every vulnerability, not only those in a registry's packages,
// and the schema for what it is in.
func TestTheInstructionsAskForEveryVulnerability(t *testing.T) {
	if strings.Contains(prompt, "is not installed as a package is not one") {
		t.Error("the prompt still leaves out what is not a package")
	}
	required := schema["required"].([]string)
	for _, field := range []string{"affects", "vendor", "products", "exploited", "packages"} {
		if !strings.Contains(strings.Join(required, " "), field) {
			t.Errorf("the schema does not require %s", field)
		}
	}
}
