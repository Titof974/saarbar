package httpapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Two articles of one CVE are one record, named by it under the server's prefix, its
// packages with the ranges each article gives; an article giving no identifier is a
// record of its own; one reporting nothing is none.
func TestTheArticlesAreExportedAsOSVRecords(t *testing.T) {
	ts, s, _ := setup(t)
	readArticle(t, s, "1", store.Extraction{Vulnerability: true, Summary: "prototype pollution", Severity: "medium",
		IDs:      []string{"GHSA-2222-3333-4444", "CVE-2026-10007"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}})
	readArticle(t, s, "2", store.Extraction{Vulnerability: true, Severity: "high", IDs: []string{"CVE-2026-10007"},
		Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Introduced: "4.0.0", Fixed: "4.17.21"},
			{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}, {Name: "some appliance"}}})
	alone := readArticle(t, s, "3", store.Extraction{Vulnerability: true, Summary: "a backdoored release",
		Packages: []store.ArticlePackage{{Ecosystem: "PyPI", Name: "colourama", Versions: []string{"0.4.7"}},
			{Ecosystem: "PyPI", Name: "colourama", LastAffected: "0.4.7"}}})
	readArticle(t, s, "4", store.Extraction{})

	res, raw := send(t, "GET", ts.URL+"/v1/feed/osv/CVE-2026-10007", token, "")
	var o OSV
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &o) != nil {
		t.Fatalf("by its CVE = %d %s", res.StatusCode, raw)
	}
	want := []OSVAffected{{Package: OSVPackage{Ecosystem: "npm", Name: "lodash"}, Ranges: []OSVRange{
		{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "0"}, {Fixed: "4.17.21"}}},
		{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "4.0.0"}, {Fixed: "4.17.21"}}}}}}
	if o.ID != "SAARBAR-CVE-2026-10007" || !reflect.DeepEqual(o.Aliases, []string{"CVE-2026-10007", "GHSA-2222-3333-4444"}) ||
		o.Summary != "prototype pollution" || len(o.References) != 2 || o.References[0].Type != "ARTICLE" ||
		!reflect.DeepEqual(o.Affected, want) || o.Published == "" || o.Modified < o.Published {
		t.Errorf("the record = %+v", o)
	}
	if d := o.DatabaseSpecific; !d.Unconfirmed || d.Severity != "high" || d.Lineages != 2 || d.Source != "saarbar" {
		t.Errorf("its own part = %+v", d)
	}
	for _, id := range []string{"SAARBAR-CVE-2026-10007.json", "ghsa-2222-3333-4444"} {
		if res, _ := send(t, "GET", ts.URL+"/v1/feed/osv/"+id, token, ""); res.StatusCode != http.StatusOK {
			t.Errorf("by %s = %d", id, res.StatusCode)
		}
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/feed/osv/CVE-2026-1", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("one never reported = %d, want 404", res.StatusCode)
	}

	records := func(path string) map[string]OSV {
		t.Helper()
		res, raw := send(t, "GET", ts.URL+path, token, "")
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/zip" {
			t.Fatalf("GET %s = %d %s", path, res.StatusCode, raw)
		}
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]OSV{}
		for _, f := range z.File {
			r, _ := f.Open()
			var o OSV
			if err := json.NewDecoder(r).Decode(&o); err != nil || f.Name != o.ID+".json" {
				t.Errorf("%s = %+v, %v", f.Name, o, err)
			}
			r.Close()
			out[o.ID] = o
		}
		return out
	}
	all := records("/v1/feed/osv/all.zip")
	lone := "SAARBAR-ARTICLE-" + itoa(alone)
	if len(all) != 2 || all[lone].Summary != "a backdoored release" {
		t.Fatalf("the archive = %+v", all)
	}
	if a := all[lone].Affected; len(a) != 1 || !reflect.DeepEqual(a[0].Versions, []string{"0.4.7"}) ||
		!reflect.DeepEqual(a[0].Ranges, []OSVRange{{Type: "ECOSYSTEM", Events: []OSVEvent{{Introduced: "0"}, {LastAffected: "0.4.7"}}}}) {
		t.Errorf("the lone record's packages = %+v", a)
	}
	if pypi := records("/v1/feed/osv/PyPI/all.zip"); len(pypi) != 1 || pypi[lone].ID == "" {
		t.Errorf("PyPI's archive = %+v", pypi)
	}
	if none := records("/v1/feed/osv/Go/all.zip"); len(none) != 0 {
		t.Errorf("Go's archive = %+v, want none", none)
	}
}

func TestAnArticleGivingNoVersionsGivesNoRange(t *testing.T) {
	if r, ok := osvRange(store.ArticlePackage{Ecosystem: "npm", Name: "x"}); ok {
		t.Errorf("no versions = %+v", r)
	}
	if r, ok := osvRange(store.ArticlePackage{Introduced: "2.0"}); !ok || len(r.Events) != 1 {
		t.Errorf("introduced alone = %+v", r)
	}
}
