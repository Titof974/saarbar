package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/store"
)

func TestABranchsViewOfTheGraph(t *testing.T) {
	_, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Revision: "abc",
		Findings: []store.Finding{{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash",
			Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Prototype pollution"}},
		Packages: []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"}}}); err != nil {
		t.Fatal(err)
	}
	g, err := graph.Open(context.Background(), graph.SQLite, "", s.DB())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&graph.Builder{Store: s, Graph: g}).Build(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour, Graph: g,
		Timezone: "Europe/Paris", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	res, raw := send(t, "GET", ts.URL+"/v1/graph?asset=acme-api/main", token, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("branch view = %d: %s", res.StatusCode, raw)
	}
	var answer GraphAnswer
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, n := range answer.Nodes {
		ids = append(ids, n.ID)
	}
	for _, want := range []string{"asset:acme-api/main", "version:npm/lodash@4.17.20", "threat:CVE-2026-1", "mitigation:npm/lodash@4.17.21"} {
		if !slices.Contains(ids, want) {
			t.Errorf("branch view lacks %s: %v", want, ids)
		}
	}
	if answer.Center != "asset:acme-api/main" || answer.Revision.Revision == 0 {
		t.Errorf("answer = %s, revision %+v", answer.Center, answer.Revision)
	}
	// A branch the graph does not hold yet is said so, with when the graph was built.
	if res, raw := send(t, "GET", ts.URL+"/v1/graph?asset=nobody/main", token, ""); res.StatusCode != http.StatusNotFound ||
		!strings.Contains(string(raw), "nobody/main is not in the graph yet: a branch joins it at the build after its first check, and the graph was last built 1m ago.") {
		t.Errorf("unknown branch = %d %s, want 404 saying why", res.StatusCode, raw)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/graph", token, ""); res.StatusCode != http.StatusBadRequest {
		t.Errorf("nothing named = %d, want 400", res.StatusCode)
	}
	// The explorer offers the paths and the network of a branch, and the flow of every
	// branch, the paths and the flow drawn by scripts of their own.
	res, page := send(t, "GET", ts.URL+"/graph?asset=acme-api/main", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(page), `data-view="paths"`) ||
		!strings.Contains(string(page), `<script defer src="/static/paths.js"></script>`) {
		t.Errorf("explorer = %d, without the paths view", res.StatusCode)
	}
	if !strings.Contains(string(page), `data-view="flow"`) ||
		!strings.Contains(string(page), `<script defer src="/static/flow.js"></script>`) {
		t.Error("explorer without the flow view")
	}
}
