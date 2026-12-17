package httpapi

import (
	"encoding/json"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// A threat told only by articles keeps the id a model gave it, which may hold anything, so
// its link has to survive both the template's escaper and, from the finder, no escaper at all.
func TestAThreatsLinkRoutesToItsID(t *testing.T) {
	var routed string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /threats/{id}", func(w http.ResponseWriter, r *http.Request) { routed = r.PathValue("id") })
	route := func(link string) (int, string) {
		t.Helper()
		routed = ""
		req := httptest.NewRequest(http.MethodGet, link, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, routed
	}
	page := template.Must(template.New("link").Funcs(template.FuncMap{"threatPath": threatPath}).
		Parse(`<a href="{{threatPath .}}">`))

	for _, id := range []string{"CVE-2026-1", "RHSA-2024:1234", "article:42", "A/B", "A B", "50%", "BUG #12", "WHAT?",
		"ÅÄÖ-1"} {
		// As the finder hands it to the page, in JSON.
		if code, got := route(threatPath(id)); code != http.StatusOK || got != id {
			t.Errorf("%q: the link %q routes to %q (%d)", id, threatPath(id), got, code)
		}
		// As a template renders it.
		var b strings.Builder
		if err := page.Execute(&b, id); err != nil {
			t.Fatal(err)
		}
		link := html.UnescapeString(strings.TrimSuffix(strings.TrimPrefix(b.String(), `<a href="`), `">`))
		if code, got := route(link); code != http.StatusOK || got != id {
			t.Errorf("%q: the rendered link %q routes to %q (%d)", id, link, got, code)
		}
	}
}

func TestAThreatsPage(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Revision: "abc",
		Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash",
			Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Prototype pollution"}}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CVE-2026-1", "ghsa-1"} {
		res, raw := send(t, "GET", ts.URL+"/v1/threats/"+name, token, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d: %s", name, res.StatusCode, raw)
		}
		var d ThreatDetail
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		if d.ID != "CVE-2026-1" || len(d.Branches) != 1 || d.Branches[0].Maturity == "" ||
			len(d.Quality.Components) == 0 || d.Policy == "" {
			t.Errorf("%s = %+v", name, d)
		}
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/threats/CVE-2026-404", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown threat = %d, want 404", res.StatusCode)
	}
	// The history keeps its own route.
	if res, raw := send(t, "GET", ts.URL+"/v1/threats/history", token, ""); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), `"transitions"`) {
		t.Errorf("history = %d: %s", res.StatusCode, raw)
	}
	res, raw := send(t, "GET", ts.URL+"/threats/CVE-2026-1", token, "")
	page := string(raw)
	for _, want := range []string{"Prototype pollution", "acme-api/main", `class="triage-form"`, `data-threat="CVE-2026-1"`,
		"Quality of the evidence", "4.17.21", `class="threat-hero"`, `class="threat-facts"`, `class="quality-part"`,
		`class="swatch none" title="in no project"`} {
		if res.StatusCode != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("threat page = %d, without %q", res.StatusCode, want)
		}
	}
	// The threats page links each threat to its page.
	if _, raw := send(t, "GET", ts.URL+"/threats", token, ""); !strings.Contains(string(raw), `href="/threats/CVE-2026-1"`) {
		t.Error("the threats page does not link the threat's page")
	}
}

// An analyst overrides a maturity, dismisses on every branch of a repository, notes and
// follows a threat; opening its page marks it read.
func TestFullerTriage(t *testing.T) {
	ts, s, _ := setup(t)
	finding := store.Finding{OSVID: "GHSA-2", Aliases: []string{"CVE-2026-2"}, Ecosystem: "npm", Package: "qs",
		Version: "6.0.0", FixedVersion: "6.0.4", Severity: store.SeverityHigh, Summary: "Prototype pollution in qs"}
	for _, name := range []string{"main", "dev"} {
		b, _ := s.FindBranch("multi", name)
		check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err := s.CompleteCheck(check, store.Result{Revision: "abc", Findings: []store.Finding{finding}}); err != nil {
			t.Fatal(err)
		}
	}
	triage := func(body string) {
		t.Helper()
		if res, raw := send(t, "POST", ts.URL+"/v1/threats/triage", token, body); res.StatusCode != http.StatusCreated {
			t.Fatalf("triage %s = %d: %s", body, res.StatusCode, raw)
		}
	}
	detail := func() ThreatDetail {
		t.Helper()
		_, raw := send(t, "GET", ts.URL+"/v1/threats/CVE-2026-2", token, "")
		var d ThreatDetail
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	branchOf := func(d ThreatDetail, name string) store.ThreatBranch {
		for _, b := range d.Branches {
			if b.Branch == name {
				return b
			}
		}
		t.Fatalf("no branch %s in %+v", name, d.Branches)
		return store.ThreatBranch{}
	}

	triage(`{"repository": "multi", "branch": "main", "threat": "CVE-2026-2", "action": "override",
		"maturity": "LOW", "reason": "only reached behind the gateway"}`)
	if b := branchOf(detail(), "main"); b.Maturity != "LOW" || !strings.HasPrefix(b.Rule, "overridden by an analyst") {
		t.Errorf("overridden branch = %s (%s)", b.Maturity, b.Rule)
	}
	if res, _ := send(t, "POST", ts.URL+"/v1/threats/triage", token, `{"repository": "multi", "branch": "main",
		"threat": "CVE-2026-2", "action": "override", "reason": "x"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("an override without a maturity = %d", res.StatusCode)
	}

	triage(`{"repository": "multi", "branch": "main", "threat": "CVE-2026-2", "action": "dismiss",
		"scope": "repository", "reason": "the whole repository is archived"}`)
	if b := branchOf(detail(), "dev"); !b.Dismissed || b.Maturity != "OK" {
		t.Errorf("dev after the repository's dismissal: dismissed %v, %s", b.Dismissed, b.Maturity)
	}

	if res, raw := send(t, "POST", ts.URL+"/v1/threats/CVE-2026-2/notes", token, `{"body": "vendor says 6.0.4 fixes it"}`); res.StatusCode != http.StatusCreated {
		t.Fatalf("note = %d: %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "PUT", ts.URL+"/v1/threats/CVE-2026-2/follow", token, `{"followed": true}`); res.StatusCode != http.StatusOK {
		t.Fatalf("follow = %d", res.StatusCode)
	}
	if d := detail(); len(d.Notes) != 1 || !d.Followed || d.Read {
		t.Errorf("detail: notes %d, followed %v, read %v", len(d.Notes), d.Followed, d.Read)
	}
	_, raw := send(t, "GET", ts.URL+"/threats?past=1", token, "")
	if !strings.Contains(string(raw), "data-unread") || !strings.Contains(string(raw), "data-followed") {
		t.Error("the threats page does not mark the threat unread and followed")
	}
	_, raw = send(t, "GET", ts.URL+"/threats/CVE-2026-2", token, "")
	for _, want := range []string{"vendor says 6.0.4 fixes it", `<span class="glyph star filled" aria-hidden="true"></span>following`, "on every branch of multi", "overridden to LOW"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the threat's page lacks %q", want)
		}
	}
	if d := detail(); !d.Read {
		t.Error("opening the page did not mark the threat read")
	}
}

func TestAlertsThroughTheAPI(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(check, store.Result{Revision: "abc", Findings: []store.Finding{{OSVID: "GHSA-3", Aliases: []string{"CVE-2026-3"},
		Ecosystem: "npm", Package: "ws", Version: "8.0.0", FixedVersion: "8.17.1", Severity: store.SeverityHigh, Summary: "DoS in ws"}}})
	if _, err := s.OpenAlert(b.ID, "CVE-2026-3", []string{"CVE-2026-3", "GHSA-3"}, store.SeverityHigh, "DoS in ws", "HIGH", "told"); err != nil {
		t.Fatal(err)
	}
	res, raw := send(t, "GET", ts.URL+"/v1/alerts?state=open", token, "")
	var list struct{ Alerts []store.Alert }
	json.Unmarshal(raw, &list)
	if res.StatusCode != http.StatusOK || len(list.Alerts) != 1 || list.Alerts[0].Repository != "acme-api" {
		t.Fatalf("open alerts = %d: %s", res.StatusCode, raw)
	}
	id := strconv.FormatInt(list.Alerts[0].ID, 10)
	if res, _ := send(t, "GET", ts.URL+"/v1/alerts?state=forgotten", token, ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown state = %d", res.StatusCode)
	}
	_, raw = send(t, "GET", ts.URL+"/threats/CVE-2026-3", token, "")
	if !strings.Contains(string(raw), `value="acknowledge"`) {
		t.Error("the threat's page offers no acknowledgement")
	}
	// The threats page says an alert waits above the threats, and its pill keeps those alerted.
	if _, raw := send(t, "GET", ts.URL+"/threats", token, ""); !strings.Contains(string(raw), `id="alert-callout"`) ||
		!strings.Contains(string(raw), `<strong>1 open`) || !strings.Contains(string(raw), `data-count="alerted"`) {
		t.Error("the threats page does not say an alert waits")
	}
	if _, raw := send(t, "GET", ts.URL+"/dashboard", token, ""); !strings.Contains(string(raw), `open alert</span><b>1</b>`) {
		t.Error("the dashboard does not count the open alert")
	}
	res, raw = send(t, "POST", ts.URL+"/v1/alerts/"+id+"/acknowledge", token, `{"note": "on it"}`)
	var a store.Alert
	json.Unmarshal(raw, &a)
	if res.StatusCode != http.StatusOK || a.State != store.AlertAcknowledged || a.Events[1].Note != "on it" {
		t.Fatalf("acknowledge = %d: %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "POST", ts.URL+"/v1/alerts/"+id+"/acknowledge", token, ""); res.StatusCode != http.StatusConflict {
		t.Errorf("acknowledged twice = %d, want 409", res.StatusCode)
	}
	if res, _ := send(t, "POST", ts.URL+"/v1/alerts/"+id+"/resolve", token, ""); res.StatusCode != http.StatusOK {
		t.Errorf("resolve = %d", res.StatusCode)
	}
	if res, _ := send(t, "POST", ts.URL+"/v1/alerts/999/resolve", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown alert = %d", res.StatusCode)
	}
	_, raw = send(t, "GET", ts.URL+"/v1/threats/CVE-2026-3", token, "")
	var d ThreatDetail
	json.Unmarshal(raw, &d)
	if len(d.Alerts) != 1 || d.Alerts[0].State != store.AlertResolved || len(d.Alerts[0].Events) != 3 {
		t.Errorf("the threat's alerts = %+v", d.Alerts)
	}
}

// What a connected platform reports of a threat is shown with it, as evidence to compare.
func TestWhatAConnectorReportsOfAThreat(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	s.CompleteCheck(check, store.Result{Revision: "abc", Findings: []store.Finding{{OSVID: "GHSA-4", Aliases: []string{"CVE-2026-4"},
		Ecosystem: "npm", Package: "qs", Version: "6.0.0", FixedVersion: "6.0.4", Severity: store.SeverityHigh, Summary: "qs"}}})
	if err := s.ReplaceConnectorFindings("dependency-track", b.ID, []store.ConnectorFinding{{Vulnerability: "CVE-2026-4",
		Source: "NVD", Names: []string{"CVE-2026-4"}, Component: "qs", Version: "6.0.0", Severity: "high", Analysis: "IN_TRIAGE"}}); err != nil {
		t.Fatal(err)
	}
	_, raw := send(t, "GET", ts.URL+"/v1/threats/GHSA-4", token, "")
	var d ThreatDetail
	json.Unmarshal(raw, &d)
	if len(d.Reported) != 1 || d.Reported[0].Analysis != "IN_TRIAGE" || d.Reported[0].Repository != "acme-api" {
		t.Errorf("reported = %+v", d.Reported)
	}
	if _, raw := send(t, "GET", ts.URL+"/threats/GHSA-4", token, ""); !strings.Contains(string(raw), "analysed IN_TRIAGE") {
		t.Error("the threat's page does not show what Dependency-Track reports")
	}
	if res, raw := send(t, "GET", ts.URL+"/v1/connectors", token, ""); res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"connectors": []`) {
		t.Errorf("connectors = %d: %s", res.StatusCode, raw)
	}
}

// The assessment of every project is kept a minute, but a threat's page is what the store
// holds now: a decision just made shows at once, and a threat found since the assessment
// was made is found.
func TestAThreatIsReadAfreshPastTheKeptAssessment(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Timezone: "Europe/Paris",
		Quality: &quality.Cache{Store: s, TTL: time.Hour}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	b, _ := s.FindBranch("acme-api", "main")
	find := func(ids ...string) {
		t.Helper()
		var findings []store.Finding
		for _, id := range ids {
			findings = append(findings, store.Finding{OSVID: id, Ecosystem: "npm", Package: "lodash",
				Version: "4.17.20", Severity: store.SeverityHigh})
		}
		check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err := s.CompleteCheck(check, store.Result{Revision: "abc", Findings: findings}); err != nil {
			t.Fatal(err)
		}
	}
	detail := func(name string) (int, ThreatDetail) {
		t.Helper()
		res, raw := send(t, "GET", ts.URL+"/v1/threats/"+name, token, "")
		var d ThreatDetail
		if res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
		}
		return res.StatusCode, d
	}

	find("CVE-2026-1")
	if code, d := detail("CVE-2026-1"); code != http.StatusOK || len(d.Branches) != 1 || d.Branches[0].Decision != nil {
		t.Fatalf("before the decision = %d, %+v", code, d.Branches)
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/threats/triage", token, `{"repository": "acme-api", "branch": "main",
		"threat": "CVE-2026-1", "action": "confirm", "reason": "reproduced"}`); res.StatusCode != http.StatusCreated {
		t.Fatalf("triage = %d: %s", res.StatusCode, raw)
	}
	if code, d := detail("CVE-2026-1"); code != http.StatusOK || len(d.Branches) != 1 || d.Branches[0].Decision == nil {
		t.Errorf("after the decision = %d, %+v, want the decision shown", code, d.Branches)
	}

	find("CVE-2026-1", "CVE-2026-2")
	if code, d := detail("CVE-2026-2"); code != http.StatusOK || d.ID != "CVE-2026-2" {
		t.Errorf("a threat found since the assessment = %d, %+v", code, d.ID)
	}
}
