package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A project's mark is its colour and its initial on every page that shows one, the lanes of a
// branch's dashboard and of its SBOM among them, and what is in no project a dashed square.  Databridge's slug and name start with the same letter, so this
// says nothing of which of the two the letter comes from.
func TestAProjectsMarkIsDrawnOnEveryPage(t *testing.T) {
	w := isolation(t)
	seed(t, w.store, "loose", "https://git.example.org/loose", "main")
	b, err := w.store.FindBranch("loose", "main")
	if err != nil {
		t.Fatal(err)
	}
	complete(t, w.store, b, store.Finding{OSVID: "CVE-2026-400", Ecosystem: "npm", Package: "leftpad",
		Version: "1.0.0", Severity: store.SeverityLow, Summary: "A finding in no project"})

	small := fmt.Sprintf(`<span class="swatch p%d" title="databridge" aria-hidden="true">D</span>`, projectColour("databridge"))
	named := fmt.Sprintf(`<span class="swatch p%d" title="Databridge">D</span> <a href="/dashboard/shop/main"><span class="repository">shop</span>`, projectColour("databridge"))
	big := `<span class="swatch big" aria-hidden="true">D</span>`
	bigNone := `<span class="swatch big none" aria-hidden="true">?</span>`
	smallNone := `<span class="swatch none" title="in no project" aria-hidden="true">?</span>`
	for path, wants := range map[string][]string{
		"/dashboard":                   {big, bigNone},
		"/dashboard?group=none":        {named, `<span class="swatch none" title="Unassigned">?</span> <a href="/dashboard/loose/main"><span class="repository">loose</span>`},
		"/projects":                    {big, bigNone},
		"/dashboard/shop/main":         {small + `<h1 class="repo-name">shop</h1>`, `<a href="/dashboard?project=databridge">Databridge</a>`},
		"/dashboard/loose/main":        {smallNone + `<h1 class="repo-name">loose</h1>`, `<a href="/dashboard?project=unassigned">Unassigned</a>`},
		"/dashboard/shop/main/sbom":    {small + `<h1 class="repo-name"><a href="/dashboard/shop/main">shop</a></h1>`},
		"/dashboard/loose/main/sbom":   {smallNone + `<h1 class="repo-name"><a href="/dashboard/loose/main">loose</a></h1>`},
		"/threats/CVE-2026-200/detail": {small + `<a href="/dashboard/shop/main`},
		"/threats/CVE-2026-400/detail": {smallNone + `<a href="/dashboard/loose/main`},
		"/threats/CVE-2026-200":        {small + `<a href="/dashboard/shop/main`},
		"/threats/CVE-2026-400":        {smallNone + `<a href="/dashboard/loose/main`},
	} {
		code, page := w.as(t, owner, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d", path, code)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(page, want) {
				t.Errorf("GET %s holds no %s", path, want)
			}
		}
	}
}
