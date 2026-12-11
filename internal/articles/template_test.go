package articles

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// recordsServer serves the records the templates read, by path and query, as each
// publisher lays them out.  A path it does not hold answers 404.
func recordsServer(t *testing.T) (*httptest.Server, map[string]string) {
	t.Helper()
	served := map[string]string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.Query().Get("$filter")
		}
		body, ok := served[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, body)
	}))
	t.Cleanup(ts.Close)
	return ts, served
}

const osvDSA = `{"id":"DSA-6701-1","summary":"samba - security update","upstream":["CVE-2026-0001","DEBIAN-CVE-2026-0001"],
"affected":[{"package":{"name":"samba","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:4.22.11+dfsg-0+deb13u2"}]}]},
{"package":{"name":"ldb","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:2.6.2+samba4.17.12+dfsg-0+deb12u1"}]}]},
{"package":{"name":"ldb","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2:2.11.0+samba4.22.11+dfsg-0+deb13u2"}]}]}]}`

const osvGHSA = `{"id":"GHSA-8qqm-fp2q-v734","summary":"Prototype pollution in lodash","aliases":["CVE-2026-0002"],
"database_specific":{"severity":"HIGH"},
"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.0.0"},{"fixed":"4.17.21"},{"introduced":"5.0.0"},{"last_affected":"5.0.1"}]}]},
{"package":{"name":"lodash-es","ecosystem":"npm"},"versions":["4.17.20"]}]}`

const cveRecordJSON = `{"cveMetadata":{"cveId":"CVE-2026-149822"},"containers":{"cna":{"title":"Meridian flaw",
"descriptions":[{"lang":"en","value":"A flaw in Meridian lets a user read files. More words follow."}],
"affected":[{"vendor":"The OpenNMS Group","product":"Meridian","versions":[{"status":"affected","version":"2024.1.0","lessThan":"2024.3.16"}]},
{"vendor":"Acme","product":"frob","packageName":"github.com/acme/frob/v2","collectionURL":"https://pkg.go.dev","versions":[{"status":"affected","version":"2.0.0","lessThan":"2.4.0"},{"status":"affected","version":"1.9.9"}]}],
"metrics":[{"cvssV3_1":{"baseScore":6.5,"baseSeverity":"MEDIUM"}}]},
"adp":[{"metrics":[{"cvssV4_0":{"baseScore":9.3}},{"other":{"type":"kev"}}]}]}}`

const msrcVulnerabilityJSON = `{"value":[{"cveNumber":"CVE-2026-105519","cveTitle":"Microsoft IIS Remote Code Execution Vulnerability",
"description":"<p>Improper resolution of path equivalence in IIS allows an attacker to execute code.</p>",
"severity":"Critical","exploited":"Yes","baseScore":"8.1","tag":"Microsoft Internet Information Services","issuingCna":"Microsoft"}]}`

const msrcProductsJSON = `{"value":[{"product":"Windows Server 2025"},{"product":"Windows Server 2025"},{"product":"Windows 11 Version 24H2"}]}`

const redHatCSAF = `{"document":{"title":"Red Hat Security Advisory: httpd security update","aggregate_severity":{"text":"Important"},
"notes":[{"category":"summary","text":"An update for httpd is now available. It fixes flaws."}]},
"product_tree":{"branches":[{"category":"vendor","name":"Red Hat","branches":[
{"category":"product_family","name":"Red Hat Enterprise Linux","branches":[{"category":"product_name","name":"Red Hat Enterprise Linux AppStream (v. 10)"}]},
{"category":"architecture","name":"src","branches":[{"category":"product_version","name":"httpd-0:2.4.63-13.el10_3.9.src"}]}]}]},
"vulnerabilities":[{"cve":"CVE-2026-0003","scores":[{"cvss_v3":{"baseScore":3.7}}],"threats":[{"category":"impact","details":"Low"}],
"product_status":{"fixed":["AppStream-10.3.Z:httpd-0:2.4.63-13.el10_3.9.src","AppStream-10.3.Z:httpd-0:2.4.63-13.el10_3.9.x86_64","AppStream-10.3.Z:httpd-0:2.4.63-13.el10_3.9.src",
"AppStream-9.6.Z:mod_ssl-1:2.4.62-4.el9_6.2.src","AppStream-10.3.Z:mod_ssl-1:2.4.63-13.el10_3.9.src"]}}]}`

const cisaCSAF = `{"document":{"title":"Acme PLC","notes":[{"category":"summary","text":"Successful exploitation could let an attacker stop the controller."}]},
"product_tree":{"branches":[{"category":"vendor","name":"Acme","branches":[{"category":"product_name","name":"PLC-5","branches":[{"category":"product_version_range","name":"<=3.2"}]}]}]},
"vulnerabilities":[{"cve":"CVE-2026-0004","scores":[{"cvss_v3":{"baseScore":9.8}}],"threats":[{"category":"exploit_status","details":"Known exploited"}]}]}`

const usnJSON = `{"id":"USN-9763-1","title":"DjVuLibre vulnerabilities","summary":"DjVuLibre could be made to crash.",
"releases":[{"codename":"noble","version":"24.04"}],
"cves_ids":["CVE-2026-0005"],"release_packages":{"noble":[{"name":"djvulibre","version":"3.5.28-2ubuntu0.1","is_source":true},
{"name":"djview","version":"3.5.28-2ubuntu0.1","is_source":false}],"jammy":[{"name":"djvulibre","version":"3.5.28-1ubuntu0.2","is_source":true}]}}`

const glsaXML = `<?xml version="1.0" encoding="UTF-8"?><glsa id="202611-17"><title>ImageMagick: Multiple Vulnerabilities</title>
<synopsis>Multiple vulnerabilities have been found in ImageMagick.</synopsis><impact type="high"><p>Code execution.</p></impact>
<affected><package name="media-gfx/imagemagick" auto="yes" arch="*"><unaffected range="ge">7.1.2.36</unaffected><vulnerable range="lt">7.1.2.36</vulnerable></package></affected>
<references><uri link="https://example.org/a">CVE-2026-0006</uri><uri link="https://example.org/b">GHSA-4cmr-g39q-mh38</uri><uri link="https://example.org/c">Bug 1</uri></references></glsa>`

func TestEachTemplateReadsItsFormat(t *testing.T) {
	ts, served := recordsServer(t)
	served["/v1/vulns/DSA-6701-1"] = osvDSA
	served["/v1/vulns/GHSA-8qqm-fp2q-v734"] = osvGHSA
	served["/cves/2026/149xxx/CVE-2026-149822.json"] = cveRecordJSON
	served["/sug/v2.0/en-US/vulnerability?cveNumber eq 'CVE-2026-105519'"] = msrcVulnerabilityJSON
	served["/sug/v2.0/en-US/affectedProduct?cveNumber eq 'CVE-2026-105519'"] = msrcProductsJSON
	served["/2026/rhsa-2026_112930.json"] = redHatCSAF
	served["/2026/icsa-26-232-01.json"] = cisaCSAF
	served["/USN-9763-1.json"] = usnJSON
	served["/202611-17.xml"] = glsaXML
	r := records{Records: Records{OSV: ts.URL, CVE: ts.URL, MSRC: ts.URL, RedHat: ts.URL, CISA: ts.URL,
		Ubuntu: ts.URL, Gentoo: ts.URL}, get: func(ctx context.Context, address string) ([]byte, error) {
		return (&Watcher{HTTP: ts.Client()}).records().get(ctx, address)
	}}
	cases := []struct {
		template string
		item     Item
		check    func(t *testing.T, e store.Extraction)
	}{
		{"osv", Item{Title: "DSA-6701-1 samba - security update"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "DSA-6701-1", "CVE-2026-0001")
			if slices.Contains(e.IDs, "DEBIAN-CVE-2026-0001") {
				t.Errorf("ids %v keep Debian's own records", e.IDs)
			}
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "Debian", Name: "samba", Fixed: "2:4.22.11+dfsg-0+deb13u2"})
			// Fixed in two releases, each its own way: no versions, the match left undetermined.
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "Debian", Name: "ldb"})
			if len(e.Packages) != 2 {
				t.Errorf("packages %+v, want ldb once", e.Packages)
			}
		}},
		{"osv", Item{Title: "Publish GHSA-8qqm-fp2q-v734"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "GHSA-8qqm-fp2q-v734", "CVE-2026-0002")
			wantSeverity(t, e, store.SeverityHigh)
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "npm", Name: "lodash", Introduced: "4.0.0", Fixed: "4.17.21"})
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "npm", Name: "lodash", Introduced: "5.0.0", LastAffected: "5.0.1"})
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "npm", Name: "lodash-es", Versions: []string{"4.17.20"}})
		}},
		{"cve", Item{Title: "875 changes (1 new | 874 updated):", Text: "875 changes (1 new | 874 updated):\n- 1 new CVEs:  CVE-2026-149822\n- 874 updated CVEs: CVE-2026-1, CVE-2026-2"},
			func(t *testing.T, e store.Extraction) {
				wantIDs(t, e, "CVE-2026-149822")
				if len(e.IDs) != 1 {
					t.Errorf("ids %v, want the new record only", e.IDs)
				}
				wantSeverity(t, e, store.SeverityCritical)
				if !e.Exploited || e.Summary != "A flaw in Meridian lets a user read files." || e.Vendor != "The OpenNMS Group" {
					t.Errorf("extraction = %+v", e)
				}
				if !slices.Contains(e.Products, "The OpenNMS Group Meridian 2024.1.0 before 2024.3.16") {
					t.Errorf("products %v", e.Products)
				}
				wantPackage(t, e, store.ArticlePackage{Ecosystem: "Go", Name: "github.com/acme/frob/v2", Introduced: "2.0.0", Fixed: "2.4.0"})
				wantPackage(t, e, store.ArticlePackage{Ecosystem: "Go", Name: "github.com/acme/frob/v2", Versions: []string{"1.9.9"}})
			}},
		{"cve", Item{Title: "CVE-2026-149822 - Meridian flaw"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "CVE-2026-149822")
		}},
		{"msrc", Item{GUID: "CVE-2026-105519", Title: "CVE-2026-105519 Microsoft IIS Remote Code Execution Vulnerability"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "CVE-2026-105519")
			wantSeverity(t, e, store.SeverityCritical)
			if !e.Exploited || e.Vendor != "Microsoft" || e.Affects != store.AffectsProduct ||
				!strings.HasPrefix(e.Summary, "Improper resolution") || len(e.Products) != 2 {
				t.Errorf("extraction = %+v", e)
			}
		}},
		{"redhat-csaf", Item{Title: "RHSA-2026:112930: Important: httpd security update", URL: "https://access.redhat.com/errata/RHSA-2026:112930"},
			func(t *testing.T, e store.Extraction) {
				wantIDs(t, e, "RHSA-2026:112930", "CVE-2026-0003")
				wantSeverity(t, e, store.SeverityHigh)
				if len(e.Packages) != 2 {
					t.Errorf("packages %+v, want each source package once", e.Packages)
				}
				wantPackage(t, e, store.ArticlePackage{Ecosystem: "Red Hat", Name: "httpd", Fixed: "0:2.4.63-13.el10_3.9"})
				// Fixed in two streams, each its own way: no fix, the match left undetermined.
				wantPackage(t, e, store.ArticlePackage{Ecosystem: "Red Hat", Name: "mod_ssl"})
				if !slices.Contains(e.Products, "Red Hat Enterprise Linux AppStream (v. 10)") || e.Summary != "An update for httpd is now available." {
					t.Errorf("extraction = %+v", e)
				}
			}},
		{"cisa-csaf", Item{Title: "Acme PLC", URL: "https://www.cisa.gov/news-events/ics-advisories/icsa-26-232-01"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "ICSA-26-232-01", "CVE-2026-0004")
			wantSeverity(t, e, store.SeverityCritical)
			if !e.Exploited || e.Vendor != "Acme" || !slices.Contains(e.Products, "PLC-5 <=3.2") {
				t.Errorf("extraction = %+v", e)
			}
		}},
		{"ubuntu-usn", Item{Title: "USN-9763-1: DjVuLibre vulnerabilities"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "USN-9763-1", "CVE-2026-0005")
			// Each release has its fix, which the matcher cannot tell apart: the package is given
			// none, and the products say each.
			if len(e.Packages) != 1 {
				t.Errorf("packages %+v, want the source package once", e.Packages)
			}
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "Ubuntu", Name: "djvulibre"})
			if !slices.Contains(e.Products, "Ubuntu 24.04: djvulibre 3.5.28-2ubuntu0.1") || !slices.Contains(e.Products, "Ubuntu jammy: djvulibre 3.5.28-1ubuntu0.2") {
				t.Errorf("products %v", e.Products)
			}
		}},
		{"gentoo-glsa", Item{Title: "GLSA 202611-17: ImageMagick: Multiple Vulnerabilities"}, func(t *testing.T, e store.Extraction) {
			wantIDs(t, e, "GLSA-202611-17", "CVE-2026-0006", "GHSA-4cmr-g39q-mh38")
			wantSeverity(t, e, store.SeverityHigh)
			wantPackage(t, e, store.ArticlePackage{Ecosystem: "Gentoo", Name: "media-gfx/imagemagick", Fixed: "7.1.2.36"})
		}},
	}
	for _, c := range cases {
		t.Run(c.template+" "+c.item.Title, func(t *testing.T) {
			tmpl, ok := TemplateNamed(c.template)
			if !ok {
				t.Fatalf("no template %s", c.template)
			}
			e, err := tmpl.read(context.Background(), r, c.item)
			if err != nil {
				t.Fatal(err)
			}
			if !e.Vulnerability || e.Summary == "" {
				t.Errorf("extraction = %+v, want a vulnerability with a summary", e)
			}
			c.check(t, e)
		})
	}
	// An item naming no record its template reads, and a record not published.
	if _, err := readOSV(context.Background(), r, Item{Title: "Release notes"}); !errors.Is(err, errNoRecord) {
		t.Errorf("an item naming no record = %v", err)
	}
	if _, err := readOSV(context.Background(), r, Item{Title: "DSA-9999-1 gone"}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a record not published = %v", err)
	}
	if _, err := readMSRC(context.Background(), r, Item{GUID: "CVE-2026-1"}); err == nil {
		t.Error("a CVE the guide does not have was read")
	}
}

func wantIDs(t *testing.T, e store.Extraction, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if !slices.Contains(e.IDs, id) {
			t.Errorf("ids %v, want %s among them", e.IDs, id)
		}
	}
}

func wantSeverity(t *testing.T, e store.Extraction, severity string) {
	t.Helper()
	if e.Severity != severity {
		t.Errorf("severity %q, want %q", e.Severity, severity)
	}
}

func wantPackage(t *testing.T, e store.Extraction, want store.ArticlePackage) {
	t.Helper()
	for _, p := range e.Packages {
		if p.Ecosystem == want.Ecosystem && p.Name == want.Name && p.Introduced == want.Introduced &&
			p.Fixed == want.Fixed && p.LastAffected == want.LastAffected && slices.Equal(p.Versions, want.Versions) {
			return
		}
	}
	t.Errorf("packages %+v, want %+v among them", e.Packages, want)
}

// A source with a template is read by it: no model asked, no prefilter, no budget, the
// reading recorded as the template's, and what it reads matched to the branches.
func TestASourceWithATemplateIsReadWithNoModel(t *testing.T) {
	w, s, f, x, rec := setup(t)
	ctx := context.Background()
	ts, served := recordsServer(t)
	served["/v1/vulns/GHSA-8qqm-fp2q-v734"] = osvGHSA
	w.Records = Records{OSV: ts.URL}
	w.Sources[0].Template = "osv"
	w.Budget = Budget{Articles: 1}
	w.Poll(ctx) // the first reading of an empty feed
	f.add("1", "Publish GHSA-8qqm-fp2q-v734", "", time.Now())
	f.add("2", "Publish GHSA-2222-3333-4444", "", time.Now())
	f.add("3", "Advisory Database Sync", "", time.Now())
	err := w.Poll(ctx)
	if len(x.read) != 0 {
		t.Errorf("the model read %v of a source with a template", x.read)
	}
	if err == nil || !strings.Contains(err.Error(), "GHSA-2222-3333-4444") {
		t.Errorf("poll = %v, want the advisory OSV does not have reported", err)
	}
	id, state, _, _, _ := s.ArticleState("oss", "1")
	if state != store.ArticleExtracted {
		t.Fatalf("article = %s, want read", state)
	}
	a, _ := s.Article(id)
	if a.Extractor != "template:osv" || a.Prompt != TemplateVersion {
		t.Errorf("read by %q under %q, want the template", a.Extractor, a.Prompt)
	}
	if len(rec.calls) != 1 || rec.calls[0].matches[0].Package != "lodash" || rec.calls[0].matches[0].FixedVersion != "4.17.21" {
		t.Errorf("notified %+v, want lodash matched", rec.calls)
	}
	for _, guid := range []string{"2", "3"} {
		if _, state, attempts, _, _ := s.ArticleState("oss", guid); state != store.ArticlePending || attempts != 1 {
			t.Errorf("article %s = %s after %d attempts, want pending after one", guid, state, attempts)
		}
	}

	// The feed moves on: the backlog reads what is pending by the template too, and asked at
	// once, so does a reading of one article.
	f.items = nil
	served["/v1/vulns/GHSA-2222-3333-4444"] = strings.ReplaceAll(osvGHSA, "GHSA-8qqm-fp2q-v734", "GHSA-2222-3333-4444")
	if err := w.Poll(ctx); err == nil {
		t.Error("the sync naming no advisory was not reported")
	}
	if _, state, _, _, _ := s.ArticleState("oss", "2"); state != store.ArticleExtracted {
		t.Errorf("pending article = %s, want read from the backlog", state)
	}
	third, _, _, _, _ := s.ArticleState("oss", "3")
	if err := w.ReadArticle(ctx, third); !errors.Is(err, errNoRecord) {
		t.Errorf("reading the sync at once = %v", err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "3"); state != store.ArticleFailed || attempts != maxAttempts {
		t.Errorf("the sync = %s after %d attempts, want failed after %d", state, attempts, maxAttempts)
	}
	if len(x.read) != 0 {
		t.Errorf("the model read %v", x.read)
	}
}

// A template whose records do not answer in time skips the article, the attempt counted.
func TestASlowRecordSkipsTheArticle(t *testing.T) {
	w, s, f, _, _ := setup(t)
	ctx := context.Background()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	readTimeoutFor(t, 100*time.Millisecond)
	w.Records = Records{OSV: slow.URL}
	w.Sources[0].Template = "osv"
	w.Poll(ctx) // the first reading of an empty feed
	f.add("1", "DSA-6701-1 samba - security update", "", time.Now())
	if err := w.Poll(ctx); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("poll = %v, want the slow records reported", err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticlePending || attempts != 1 {
		t.Errorf("article = %s after %d attempts, want pending after one", state, attempts)
	}
}

func TestTheTemplatesAreNamedOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, tmpl := range Templates() {
		if seen[tmpl.Name] || tmpl.About == "" || tmpl.read == nil {
			t.Errorf("template %+v is named twice or says nothing", tmpl)
		}
		seen[tmpl.Name] = true
	}
	if _, ok := TemplateNamed(""); ok {
		t.Error("the model's reading is named as a template")
	}
}

// A template says why it read nothing: an item naming no record, a record not published,
// one that is no JSON; and it reads the records the way their publishers vary them.
func TestTheTemplatesReadTheEdgesOfTheirFormats(t *testing.T) {
	ts, served := recordsServer(t)
	r := records{Records: Records{OSV: ts.URL, CVE: ts.URL, MSRC: ts.URL, RedHat: ts.URL, CISA: ts.URL,
		Ubuntu: ts.URL, Gentoo: ts.URL}, get: (&Watcher{HTTP: ts.Client()}).records().get}
	ctx := context.Background()
	for _, c := range []struct {
		template string
		item     Item
	}{
		{"cve", Item{Title: "Weekly digest"}}, {"msrc", Item{Title: "ADV990001 Latest servicing stack updates"}},
		{"redhat-csaf", Item{Title: "Red Hat blog"}}, {"cisa-csaf", Item{Title: "CISA adds a catalog entry"}},
		{"ubuntu-usn", Item{Title: "Ubuntu news"}}, {"gentoo-glsa", Item{Title: "Gentoo news"}},
	} {
		tmpl, _ := TemplateNamed(c.template)
		if _, err := tmpl.read(ctx, r, c.item); !errors.Is(err, errNoRecord) {
			t.Errorf("%s reading %q = %v, want errNoRecord", c.template, c.item.Title, err)
		}
	}
	// Records not published, and records that are no record.
	served["/2026/rhsa-2026_2.json"] = "{"
	served["/2026/icsa-26-001-02.json"] = "{"
	served["/USN-2-1.json"] = "{"
	served["/202601-02.xml"] = "<glsa"
	served["/cves/2026/0xxx/CVE-2026-0002.json"] = "{"
	served["/v1/vulns/DSA-2-1"] = "{"
	served["/sug/v2.0/en-US/vulnerability?cveNumber eq 'CVE-2026-0002'"] = "{"
	served["/sug/v2.0/en-US/vulnerability?cveNumber eq 'CVE-2026-0003'"] = msrcVulnerabilityJSON
	served["/sug/v2.0/en-US/vulnerability?cveNumber eq 'CVE-2026-0004'"] = msrcVulnerabilityJSON
	served["/sug/v2.0/en-US/affectedProduct?cveNumber eq 'CVE-2026-0004'"] = "{"
	for _, c := range []struct {
		template string
		item     Item
	}{
		{"cve", Item{Title: "CVE-2026-0001 - gone"}}, {"cve", Item{Title: "CVE-2026-0002 - broken"}},
		{"osv", Item{Title: "DSA-1-1 gone"}}, {"osv", Item{Title: "DSA-2-1 broken"}},
		{"msrc", Item{GUID: "CVE-2026-0001"}}, {"msrc", Item{GUID: "CVE-2026-0002"}},
		{"msrc", Item{GUID: "CVE-2026-0003"}}, {"msrc", Item{GUID: "CVE-2026-0004"}},
		{"redhat-csaf", Item{Title: "RHSA-2026:1: gone"}}, {"redhat-csaf", Item{Title: "RHSA-2026:2: broken"}},
		{"cisa-csaf", Item{URL: "https://example.org/icsa-26-001-01"}}, {"cisa-csaf", Item{URL: "https://example.org/icsa-26-001-02"}},
		{"ubuntu-usn", Item{Title: "USN-1-1: gone"}}, {"ubuntu-usn", Item{Title: "USN-2-1: broken"}},
		{"gentoo-glsa", Item{Title: "GLSA 202601-01: gone"}}, {"gentoo-glsa", Item{Title: "GLSA 202601-02: broken"}},
	} {
		tmpl, _ := TemplateNamed(c.template)
		if _, err := tmpl.read(ctx, r, c.item); err == nil || errors.Is(err, errNoRecord) {
			t.Errorf("%s reading %+v = %v, want why it failed", c.template, c.item, err)
		}
	}

	// A commit adding more records than are read names the rest, unread.
	var many []string
	for i := range maxRecords + 2 {
		id := fmt.Sprintf("CVE-2026-%d", 10000+i)
		many = append(many, id)
		served["/cves/2026/"+fmt.Sprint((10000+i)/1000)+"xxx/"+id+".json"] = `{"cveMetadata":{"cveId":"` + id + `"},"containers":{"cna":{"title":"t"}}}`
	}
	e, err := readCVE(ctx, r, Item{Text: "- 22 new CVEs: " + strings.Join(many, ", ")})
	if err != nil || len(e.IDs) != maxRecords+2 || e.Summary != "t" {
		t.Errorf("many records = %d ids, %q, %v", len(e.IDs), e.Summary, err)
	}
	var advisories []string
	for i := range maxRecords + 1 {
		id := fmt.Sprintf("DSA-%d-1", 100+i)
		advisories = append(advisories, id)
		served["/v1/vulns/"+id] = `{"id":"` + id + `","summary":"s"}`
	}
	if e, err := readOSV(ctx, r, Item{Text: strings.Join(advisories, " ")}); err != nil || len(e.IDs) != maxRecords+1 {
		t.Errorf("many advisories = %v, %v", e.IDs, err)
	}

	// A record from another CNA, with no severity but its score, and no product.
	served["/sug/v2.0/en-US/vulnerability?cveNumber eq 'CVE-2026-0005'"] = `{"value":[{"cveNumber":"CVE-2026-0005",
"cveTitle":"Chromium: CVE-2026-0005 Use after free","baseScore":"5.4","tag":"Microsoft Edge (Chromium-based)","issuingCna":"Chrome"}]}`
	served["/sug/v2.0/en-US/affectedProduct?cveNumber eq 'CVE-2026-0005'"] = `{"value":[]}`
	if e, err := readMSRC(ctx, r, Item{GUID: "CVE-2026-0005"}); err != nil || e.Vendor != "Chrome" || e.Severity != store.SeverityMedium ||
		!slices.Equal(e.Products, []string{"Microsoft Edge (Chromium-based)"}) || e.Summary != "Chromium: CVE-2026-0005 Use after free" {
		t.Errorf("another CNA's = %+v, %v", e, err)
	}

	// The ways a CVE record words what is affected.
	a := cveAffected{Vendor: "Acme", Product: "Gateway", Versions: []cveVersion{
		{Version: "0", Status: "affected", LessThan: "2.0"},
		{Version: "3.0", Status: "affected", LessThanOrEqual: "3.4"},
		{Version: "n/a", Status: "affected", LessThanOrEqual: "4.1"},
		{Version: "5.0", Status: "affected"},
		{Version: "6.0", Status: "unaffected"}}}
	want := []string{"Acme Gateway before 2.0", "Acme Gateway 3.0 through 3.4", "Acme Gateway through 4.1", "Acme Gateway 5.0"}
	if got := a.products(); !slices.Equal(got, want) {
		t.Errorf("products = %q, want %q", got, want)
	}
	if got := (cveAffected{Vendor: "Acme", Product: "Hub"}).products(); !slices.Equal(got, []string{"Acme Hub"}) {
		t.Errorf("a product with no version = %q", got)
	}
	if got := (cveAffected{Vendor: "Acme", Product: "n/a"}).products(); got != nil {
		t.Errorf("no product = %q", got)
	}
}

func TestSeveritiesAndSummariesAreReadAsTheStoreWordsThem(t *testing.T) {
	for score, want := range map[float64]string{9.8: store.SeverityCritical, 7: store.SeverityHigh, 5.5: store.SeverityMedium,
		0.1: store.SeverityLow, 0: store.SeverityUnknown} {
		if got := severityOfScore(score); got != want {
			t.Errorf("score %v = %s, want %s", score, got, want)
		}
	}
	if scoreOf(" 8.1 ") != 8.1 || scoreOf("n/a") != 0 {
		t.Error("a score written as text is misread")
	}
	if worse("unrated", store.SeverityLow) != store.SeverityLow || worse(store.SeverityHigh, "unrated") != store.SeverityHigh {
		t.Error("a word no severity outranks one")
	}
	long := strings.Repeat("word ", 200)
	if got := summaryOf(long); len(got) > maxSummary+len("…") || !strings.HasSuffix(got, "…") {
		t.Errorf("a long description = %d bytes", len(got))
	}
	if at("", osvAddress) != osvAddress || at("https://example.org/", osvAddress) != "https://example.org" {
		t.Error("the address of the records is misread")
	}
}
