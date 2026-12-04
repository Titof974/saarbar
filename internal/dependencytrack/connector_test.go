package dependencytrack

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/vex"
)

const key = "odt_test_key"

// fake is a Dependency-Track: two active projects of three, one tagged, a BOM each, and
// findings whose analysis the test may change.
type fake struct {
	version  string
	analysis atomic.Value // the state of the lodash finding
	calls    atomic.Int64
	failing  atomic.Int64 // answers 503 to this many requests first
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if f.failing.Load() > 0 {
		f.failing.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/api/version" {
		json.NewEncoder(w).Encode(map[string]string{"version": f.version})
		return
	}
	if r.Header.Get("X-Api-Key") != key {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.URL.Path == "/api/v1/project":
		w.Header().Set("X-Total-Count", "3")
		json.NewEncoder(w).Encode([]map[string]any{
			{"uuid": "p1", "name": "Shop Front", "version": "1.0", "active": true, "tags": []map[string]string{{"name": "prod"}}},
			{"uuid": "p2", "name": "billing", "version": "", "active": true, "tags": []map[string]string{}},
			{"uuid": "p3", "name": "old", "version": "0.1", "active": false},
		})
	case strings.HasPrefix(r.URL.Path, "/api/v1/bom/cyclonedx/project/") && r.Header.Get("Accept") == "application/json":
		w.WriteHeader(http.StatusNotAcceptable) // as Dependency-Track 4.12 does
	case strings.HasPrefix(r.URL.Path, "/api/v1/bom/cyclonedx/project/"):
		io.WriteString(w, `{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
			"components": [{"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
			               {"type": "library", "name": "qs", "version": "6.0.0", "purl": "pkg:npm/qs@6.0.0"}]}`)
	case strings.HasPrefix(r.URL.Path, "/api/v1/finding/project/"):
		json.NewEncoder(w).Encode([]map[string]any{
			{"component": map[string]any{"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
				"vulnerability": map[string]any{"vulnId": "CVE-2021-23337", "source": "NVD", "severity": "HIGH",
					"aliases": []map[string]any{{"cveId": "CVE-2021-23337", "ghsaId": "GHSA-35jh-r3h4-6jhm"}}},
				"analysis": map[string]any{"state": f.analysis.Load(), "isSuppressed": f.analysis.Load() == "NOT_AFFECTED"}},
			{"component": map[string]any{"name": "qs", "version": "6.0.0", "purl": "pkg:npm/qs@6.0.0"},
				"vulnerability": map[string]any{"vulnId": "GHSA-hrpp-h998-j3pp", "source": "GITHUB", "severity": "HIGH"},
				"analysis":      map[string]any{"state": "NOT_SET"}},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type checks struct{ asked []string }

func (c *checks) Request(_ context.Context, b store.Branch, _, _ string) (int64, bool, error) {
	c.asked = append(c.asked, b.Repository+"/"+b.Name)
	return 1, false, nil
}

func setup(t *testing.T, version string, tags ...string) (*Connector, *fake, *checks, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &fake{version: version}
	f.analysis.Store("NOT_AFFECTED")
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	client := NewClient(srv.URL, key)
	client.Pause = time.Millisecond
	ch := &checks{}
	c := &Connector{Client: client, Store: s, Checks: ch, Prefix: "dt-", Issuer: "Dependency-Track", Tags: tags,
		Period: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return c, f, ch, s
}

func TestASynchronisation(t *testing.T) {
	c, f, ch, s := setup(t, "4.11.4")
	if err := c.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := c.Status()
	if !st.Healthy || st.Version != "4.11.4" || st.Projects != 2 || st.Updated != 2 || st.LastSuccess == "" {
		t.Fatalf("status = %+v", st)
	}
	if strings.Join(ch.asked, " ") != "dt-Shop-Front/1.0 dt-billing/latest" {
		t.Errorf("checks asked = %v", ch.asked)
	}
	b, err := s.FindBranch("dt-Shop-Front", "1.0")
	if err != nil || b.Source != store.SourceSBOM {
		t.Fatalf("subject = %+v (%v)", b, err)
	}
	doc, _ := s.SBOMOf(b.ID, true)
	if doc.Components != 2 || doc.UploadedBy != Name || doc.VEX == nil || doc.VEX.Statements != 1 || doc.VEX.Issuer != "Dependency-Track" {
		t.Errorf("SBOM = %+v, VEX %+v", doc, doc.VEX)
	}
	if n, issuer, err := vex.Read(doc.VEX.Body); err != nil || n != 1 || issuer != "Dependency-Track" {
		t.Errorf("the decisions' VEX reads %d %q (%v)", n, issuer, err)
	}
	found, _ := s.ConnectorFindings(store.Everywhere, b.ID)
	if len(found) != 2 || !found[0].Of([]string{"ghsa-35jh-r3h4-6jhm"}) || found[0].Analysis != "NOT_AFFECTED" || !found[0].Suppressed {
		t.Errorf("findings = %+v", found)
	}
	if cmp := st.Comparison[0]; cmp.SuppressedDTs != 1 || strings.Join(cmp.OnlyThere, " ") != "GHSA-hrpp-h998-j3pp" {
		t.Errorf("comparison = %+v", cmp)
	}

	// Nothing changed: no check asked for.
	c.Sync(context.Background())
	if len(ch.asked) != 2 || c.Status().Updated != 0 {
		t.Errorf("an unchanged synchronisation asked for %v", ch.asked[2:])
	}
	// An analyst changes a decision: its subject is checked again.
	f.analysis.Store("EXPLOITABLE")
	c.Sync(context.Background())
	if len(ch.asked) != 4 {
		t.Errorf("a changed decision asked for %v", ch.asked)
	}
	doc, _ = s.SBOMOf(b.ID, true)
	if !strings.Contains(string(doc.VEX.Body), `"status": "affected"`) {
		t.Errorf("VEX after the change: %s", doc.VEX.Body)
	}
	// No decision left: the VEX the connector made goes.
	f.analysis.Store("NOT_SET")
	c.Sync(context.Background())
	if doc, _ = s.SBOMOf(b.ID, false); doc.VEX != nil {
		t.Errorf("VEX with no decision = %+v", doc.VEX)
	}
}

func TestOnlyTheTaggedProjects(t *testing.T) {
	c, _, ch, _ := setup(t, "4.12.0", "PROD")
	c.Sync(context.Background())
	if strings.Join(ch.asked, " ") != "dt-Shop-Front/1.0" {
		t.Errorf("checks asked = %v", ch.asked)
	}
}

func TestAnUnknownVersionOrAFailureIsReported(t *testing.T) {
	c, _, _, _ := setup(t, "3.8.0")
	if err := c.Sync(context.Background()); err == nil || c.Status().Healthy || !strings.Contains(c.Status().Error, "no adapter") {
		t.Errorf("version 3 = %v, %+v", err, c.Status())
	}
	c, f, _, _ := setup(t, "4.11.4")
	f.failing.Store(2)
	if err := c.Sync(context.Background()); err != nil {
		t.Errorf("two failures within three tries: %v", err)
	}
	f.failing.Store(100)
	before := f.calls.Load()
	if err := c.Sync(context.Background()); err == nil || f.calls.Load()-before != 3 {
		t.Errorf("an unavailable server: %v after %d calls", err, f.calls.Load()-before)
	}
	if st := c.Status(); st.Healthy || st.LastSuccess == "" {
		t.Errorf("after a failure the status = %+v, the last success kept", st)
	}
	c.Client.Key = "wrong"
	f.failing.Store(0)
	before = f.calls.Load()
	if err := c.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "401") || f.calls.Load()-before != 2 {
		t.Errorf("a refused key: %v after %d calls", err, f.calls.Load()-before)
	}
}

func TestSubjectNames(t *testing.T) {
	c := &Connector{Prefix: "dt-"}
	for _, p := range []struct{ name, version, repo, branch string }{
		{"Shop Front", "1.0", "dt-Shop-Front", "1.0"},
		{"@acme/api", "v2 beta", "dt-acme-api", "v2-beta"},
		{"x", "", "dt-x", "latest"},
	} {
		if r, b := c.Subject(Project{Name: p.name, Version: p.version}); r != p.repo || b != p.branch {
			t.Errorf("%q %q = %q %q", p.name, p.version, r, b)
		}
	}
}
