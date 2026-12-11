package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/articles"
)

// An admin sees the catalog, takes sources from it or from another server's export, and
// names the template that reads each; someone with a role on one project only, even its
// admin, is refused, the sources being every project's.
func TestAnAdminImportsAndExportsTheSources(t *testing.T) {
	w := articleServer(t)
	p, err := w.store.AddProject("shop", "", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.AddGrant("project admin", "someone@example.org", "", p.ID, owner); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/v1/settings/articles/catalog", ""},
		{"GET", "/v1/settings/articles/sources/export", ""},
		{"POST", "/v1/settings/articles/sources/import", `{"saarbar_sources": 1, "sources": []}`},
		{"PATCH", "/v1/settings/articles/sources/x", `{"template": "osv"}`},
	} {
		if res, raw := w.send(t, "someone@example.org", r.method, r.path, r.body); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s by a project's admin = %d: %s", r.method, r.path, res.StatusCode, raw)
		}
	}

	res, raw := w.send(t, owner, "GET", "/v1/settings/articles/catalog", "")
	var catalog sourceCatalog
	if res.StatusCode != 200 || json.Unmarshal(raw, &catalog) != nil || len(catalog.Templates) == 0 ||
		len(catalog.Sources) != len(articles.Catalog()) || catalog.Sources[0].Kept {
		t.Fatalf("catalog = %d %.300s", res.StatusCode, raw)
	}

	// The first two of the catalog are taken, one of them twice.
	first, second := catalog.Sources[0].SourceEntry, catalog.Sources[1].SourceEntry
	file, _ := json.Marshal(articles.SourceFile{Format: articles.SourcesFormat, Sources: []articles.SourceEntry{first, second, first}})
	res, raw = w.send(t, owner, "POST", "/v1/settings/articles/sources/import", string(file))
	var got articles.Imported
	if res.StatusCode != 200 || json.Unmarshal(raw, &got) != nil || len(got.Added) != 2 || len(got.Skipped) != 1 {
		t.Fatalf("import = %d %s", res.StatusCode, raw)
	}
	if _, raw := w.send(t, owner, "GET", "/v1/settings/articles/catalog", ""); !strings.Contains(string(raw), `"kept": true`) {
		t.Errorf("the catalog after taking two = %.300s", raw)
	}
	res, raw = w.send(t, owner, "POST", "/v1/settings/articles/sources/import", `{"saarbar_sources": 7, "sources": []}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a file of another format = %d %s", res.StatusCode, raw)
	}

	// The template a source names is changed, and refused when unknown.
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/"+first.Name, `{"template": "nope"}`)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown template = %d %s", res.StatusCode, raw)
	}
	res, raw = w.send(t, owner, "PATCH", "/v1/settings/articles/sources/"+first.Name, `{"template": "cve"}`)
	if res.StatusCode != 200 || !strings.Contains(string(raw), `"template": "cve"`) {
		t.Errorf("naming a template = %d %s", res.StatusCode, raw)
	}

	res, raw = w.send(t, owner, "GET", "/v1/settings/articles/sources/export", "")
	var exported articles.SourceFile
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), "attachment") ||
		json.Unmarshal(raw, &exported) != nil || len(exported.Sources) != 2 {
		t.Fatalf("export = %d %s", res.StatusCode, raw)
	}
	for _, s := range exported.Sources {
		if s.Name == first.Name && s.Template != "cve" {
			t.Errorf("exported %+v, want the template named", s)
		}
	}

	events, err := w.store.AuditEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, e := range events {
		said = append(said, e.Detail)
	}
	for _, detail := range []string{"sources imported: " + first.Name + ", " + second.Name, "source " + first.Name + " read by the template cve"} {
		if !strings.Contains(strings.Join(said, "\n"), detail) {
			t.Errorf("the audit log lacks %q: %q", detail, said)
		}
	}
}

// The settings page shows the sources a template reads apart from those the model reads,
// each with the menu that changes what reads it, and the dialog of the catalog.
func TestTheSettingsPageGroupsTheSourcesByWhatReadsThem(t *testing.T) {
	w := articleServer(t)
	cve := "cve"
	for _, in := range []articles.SourceInput{{Name: "cves", URL: w.feed, Template: &cve}, {Name: "blog", URL: w.feed}} {
		if err := w.watch.Kept.AddSource(t.Context(), in, owner); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.store.SetArticleSourceTemplate("blog", "from-a-newer-binary"); err != nil {
		t.Fatal(err)
	}
	res, raw := w.send(t, owner, "GET", "/settings", "")
	page := string(raw)
	if res.StatusCode != 200 {
		t.Fatalf("the settings page = %d", res.StatusCode)
	}
	templated := strings.Index(page, "Sources read by a template")
	modelled := strings.Index(page, "Sources read by the model")
	cves := strings.Index(page, `data-name="cves"`)
	blog := strings.Index(page, `data-name="blog"`)
	if templated < 0 || modelled < templated || cves < templated || cves > modelled || blog < modelled {
		t.Errorf("the groups and sources are at %d, %d, %d, %d", templated, modelled, cves, blog)
	}
	for _, part := range []string{`<option value="cve" title="`, `selected>template: cve</option>`,
		`<option value="from-a-newer-binary" selected>from-a-newer-binary, unknown: the model reads</option>`,
		`id="source-catalog"`, `id="open-catalog"`, `href="/v1/settings/articles/sources/export"`, `<select name="template">`} {
		if !strings.Contains(page, part) {
			t.Errorf("the page lacks %s", part)
		}
	}
}
