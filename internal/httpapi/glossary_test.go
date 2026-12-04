package httpapi

import (
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

func TestTheGlossary(t *testing.T) {
	ts, _, _ := setup(t)
	res, body := send(t, "GET", ts.URL+"/glossary", token, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("glossary = %d", res.StatusCode)
	}
	page := string(body)
	for id := range glossaryTerms {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the glossary has no entry %s", id)
		}
	}
	if !strings.Contains(page, `href="/glossary" aria-current="page">`) {
		t.Error("the sidebar does not mark the glossary as the page read")
	}
	// A page linking its terms renders them, the meaning on hover.
	res, body = send(t, "GET", ts.URL+"/threats", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `href="/glossary#kev" title="CISA`) {
		t.Errorf("threats = %d, without its terms linked", res.StatusCode)
	}
	if _, err := termLink("nowhere", "x"); err == nil {
		t.Error("an unknown term was linked")
	}
}

// Every term a page, a script or an entry links to is in the glossary.
func TestEveryTermLinkedIsDefined(t *testing.T) {
	for _, s := range glossary {
		for _, term := range s.Terms {
			for _, id := range term.See {
				if _, ok := glossaryTerms[id]; !ok {
					t.Errorf("%s sees %s, which the glossary lacks", term.ID, id)
				}
			}
		}
	}
	linked := regexp.MustCompile(`term "([a-z-]+)"|/glossary#([a-z-]+)|term\('([a-z-]+)'`)
	err := fs.WalkDir(web, "web", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(web, path)
		if err != nil {
			return err
		}
		for _, m := range linked.FindAllStringSubmatch(string(body), -1) {
			id := m[1] + m[2] + m[3]
			if _, ok := glossaryTerms[id]; !ok {
				t.Errorf("%s links the term %s, which the glossary lacks", path, id)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A term's anchor is an element's id on the glossary page: it may not be an id the
// stylesheet styles, nor one the layout every page shares gives an element or looks up,
// whose rules or scripts it would take.
func TestNoTermTakesAnIdOfThePages(t *testing.T) {
	selector := regexp.MustCompile(`#([a-z][a-z0-9-]*)`)
	ids := regexp.MustCompile(`id="([a-z][a-z0-9-]*)"|getElementById\(['"]([a-z][a-z0-9-]*)['"]\)`)
	for path, pattern := range map[string]*regexp.Regexp{
		"web/static/app.css": selector, "web/templates/layout.html": ids} {
		body, err := fs.ReadFile(web, path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pattern.FindAllStringSubmatch(string(body), -1) {
			if id := strings.Join(m[1:], ""); glossaryTerms[id].ID != "" {
				t.Errorf("the term %s is also an id of %s (%s)", id, path, m[0])
			}
		}
	}
}
