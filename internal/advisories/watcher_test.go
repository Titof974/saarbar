package advisories

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// osv serves an index per ecosystem and advisories by id, as OSV does.
type osv struct {
	mu         sync.Mutex
	index      map[string][]string // ecosystem directory -> lines, most recent first
	advisories map[string]string   // id -> JSON
	failIndex  bool
	fetched    []string
}

func (o *osv) publish(dir, line string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.index[dir] = append([]string{line}, o.index[dir]...)
}

func (o *osv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
		o.fetched = append(o.fetched, id)
		body, ok := o.advisories[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, body)
		return
	}
	if dir, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/modified_id.csv"); ok {
		if o.failIndex {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		lines, ok := o.index[dir]
		if !ok {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, strings.Join(lines, "\n")+"\n")
		return
	}
	http.NotFound(w, r)
}

type notified struct {
	branch  store.Branch
	matches []store.AdvisoryMatch
}

type recorder struct{ calls []notified }

func (r *recorder) NotifyMatches(_ context.Context, b store.Branch, m []store.AdvisoryMatch) error {
	r.calls = append(r.calls, notified{b, m})
	return nil
}

const lodashAdvisory = `{"id": "GHSA-lodash", "modified": "2026-10-23T10:00:00Z",
	"summary": "Prototype pollution in lodash", "aliases": ["CVE-2026-1000"],
	"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
	"affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}`

// setup holds a branch whose last check found lodash 4.17.20 and minimist 1.2.0, and
// reported GHSA-minimist on the latter.
func setup(t *testing.T) (*Watcher, *store.Store, *osv, *recorder, store.Branch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	repo, _ := s.EnsureRepository(store.Unassigned, "shop", "https://git.example.org/shop")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{
		Findings: []store.Finding{{OSVID: "GHSA-minimist", Aliases: []string{"CVE-2021-44906"},
			Ecosystem: "npm", Package: "minimist", Version: "1.2.0", Severity: store.SeverityCritical}},
		Packages: []store.Package{
			{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
			{Ecosystem: "npm", Name: "minimist", Version: "1.2.0", SourcePath: "package-lock.json"},
		}}); err != nil {
		t.Fatal(err)
	}

	o := &osv{index: map[string][]string{"npm": {"2026-10-22T08:00:00Z,GHSA-before"}},
		advisories: map[string]string{"GHSA-lodash": lodashAdvisory}}
	ts := httptest.NewServer(o)
	t.Cleanup(ts.Close)
	rec := &recorder{}
	w := &Watcher{Store: s, Notifier: rec, Index: ts.URL, API: ts.URL, HTTP: ts.Client(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return w, s, o, rec, b
}

func TestFirstReadingStartsAtTheMostRecentAdvisory(t *testing.T) {
	w, s, o, rec, _ := setup(t)
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(o.fetched) != 0 || len(rec.calls) != 0 {
		t.Errorf("the history was read: fetched %v", o.fetched)
	}
	position, ok, _ := s.FeedPosition("osv/npm")
	if !ok || position != "2026-10-22T08:00:00Z" {
		t.Errorf("position = %q, %v", position, ok)
	}
}

func TestAnAdvisoryAffectingAnInstalledPackageIsNotified(t *testing.T) {
	w, s, o, rec, b := setup(t)
	ctx := context.Background()
	w.Poll(ctx)

	o.advisories["MAL-other"] = `{"id": "MAL-other", "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
		"versions": ["1.0.0"]}]}`
	// Reported by the check already, under another id.
	o.advisories["CVE-2021-44906"] = `{"id": "CVE-2021-44906", "affected": [{"package": {"ecosystem": "npm", "name": "minimist"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.6"}]}]}]}`
	o.advisories["GHSA-withdrawn"] = `{"id": "GHSA-withdrawn", "withdrawn": "2026-10-23T00:00:00Z",
		"affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "versions": ["4.17.20"]}]}`
	o.advisories["GHSA-fixed-below"] = `{"id": "GHSA-fixed-below", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
		"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.0"}]}]}]}`
	for _, line := range []string{"2026-10-23T09:00:00.5Z,MAL-other", "2026-10-23T09:30:00Z,CVE-2021-44906",
		"2026-10-23T09:45:00Z,GHSA-withdrawn", "2026-10-23T09:50:00Z,GHSA-fixed-below",
		"2026-10-23T09:55:00Z,GHSA-gone", "2026-10-23T10:00:00.123456789Z,GHSA-lodash"} {
		o.publish("npm", line)
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Fatalf("notified %d times, want once", len(rec.calls))
	}
	call := rec.calls[0]
	if call.branch.ID != b.ID || len(call.matches) != 1 {
		t.Fatalf("notified %+v", call)
	}
	m := call.matches[0]
	if m.OSVID != "GHSA-lodash" || m.Package != "lodash" || m.Version != "4.17.20" ||
		m.FixedVersion != "4.17.21" || m.Severity != store.SeverityCritical ||
		m.SourcePath != "package-lock.json" || m.Summary != "Prototype pollution in lodash" {
		t.Errorf("match = %+v", m)
	}
	position, _, _ := s.FeedPosition("osv/npm")
	if position != "2026-10-23T10:00:00.123456789Z" {
		t.Errorf("position = %q, want the most recent advisory read", position)
	}

	// Read again, and with the advisory modified once more: the match is not made twice.
	w.Poll(ctx)
	o.publish("npm", "2026-10-23T11:00:00Z,GHSA-lodash")
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Errorf("notified %d times, want once", len(rec.calls))
	}
	if matches, _ := s.Matches(store.Everywhere, store.MatchQuery{}); len(matches) != 1 {
		t.Errorf("matches = %d, want 1", len(matches))
	}
}

func TestAFailedReadingKeepsItsPosition(t *testing.T) {
	w, s, o, rec, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	o.publish("npm", "2026-10-23T10:00:00Z,GHSA-lodash")
	o.failIndex = true
	if err := w.Poll(ctx); err == nil {
		t.Fatal("a failed reading reported no error")
	}
	feeds, _ := s.Feeds()
	if len(feeds) != 1 || !strings.Contains(feeds[0].Error, "503") {
		t.Errorf("feeds = %+v, want the failure recorded", feeds)
	}
	o.failIndex = false
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 {
		t.Errorf("the advisory published during the failure was not matched: %+v", rec.calls)
	}
	if feeds, _ := s.Feeds(); feeds[0].Error != "" {
		t.Errorf("the error outlived the reading that succeeded: %+v", feeds)
	}
}

// A disabled branch is not checked, and the watch leaves it alone too.
func TestADisabledBranchIsNotMatched(t *testing.T) {
	w, s, o, rec, b := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	s.SetBranchDisabled(b.ID, true)
	o.publish("npm", "2026-10-23T10:00:00Z,GHSA-lodash")
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 0 {
		t.Errorf("a disabled branch was notified: %+v", rec.calls)
	}
}

// A machine's kernel is left out of its checks, and an advisory of it is told no one; the
// machine's other packages are watched as any.
func TestAMachinesKernelIsNotWatched(t *testing.T) {
	w, s, o, rec, _ := setup(t)
	b, err := s.EnsureSBOMBranch(store.Unassigned, "web-01", "production")
	if err != nil {
		t.Fatal(err)
	}
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Packages: []store.Package{
		{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.140-1", SourcePath: "bom.cdx.json"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1", SourcePath: "bom.cdx.json"}}}); err != nil {
		t.Fatal(err)
	}
	o.index["Debian"] = []string{"2026-10-22T08:00:00Z,DEBIAN-before"}
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"linux", "openssl"} {
		o.advisories["DEBIAN-"+name] = `{"id":"DEBIAN-` + name + `","affected":[{"package":{"ecosystem":"Debian:12","name":"` + name + `"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	}
	o.publish("Debian", "2026-10-23T08:00:00Z,DEBIAN-linux")
	o.publish("Debian", "2026-10-23T09:00:00Z,DEBIAN-openssl")
	if err := w.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 || len(rec.calls[0].matches) != 1 || rec.calls[0].matches[0].OSVID != "DEBIAN-openssl" {
		t.Errorf("notified %+v, want openssl's advisory alone", rec.calls)
	}
}
