package checker

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/vex"
)

// seed records a repository and its branches the way the dashboard does.
func seed(t *testing.T, s *store.Store, name, url string, branches ...string) {
	t.Helper()
	id, err := s.EnsureRepository(store.Unassigned, name, url)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range branches {
		if _, err := s.AddBranch(id, b, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func newStore(t *testing.T) (*store.Store, store.Branch) { return newStoreAt(t, "u") }

// newStoreAt seeds the one repository the checker tests use, at the address given.
func newStoreAt(t *testing.T, url string) (*store.Store, store.Branch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "p", url, "main")
	b, err := s.FindBranch("p", "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTarget(b.ID, store.MediumEmail, "sec@example.org"); err != nil {
		t.Fatal(err)
	}
	return s, b
}

func complete(t *testing.T, s *store.Store, b store.Branch, findings ...store.Finding) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartCheck(id); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: "c", Findings: findings}); err != nil {
		t.Fatal(err)
	}
	return id
}

func finding(pkg, id, version, severity string) store.Finding {
	return store.Finding{Ecosystem: "npm", Package: pkg, OSVID: id, Version: version,
		Severity: severity, SourcePath: "package-lock.json"}
}

func ids(fs []store.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.OSVID
	}
	return out
}

func TestAppeared(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}

	first := complete(t, s, b, finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh))
	got, err := c.Appeared(first, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("first check reported %v, want the baseline to be silent", ids(got))
	}

	second := complete(t, s, b,
		finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh),
		finding("minimist", "GHSA-2", "1.2.0", store.SeverityCritical))
	got, err = c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OSVID != "GHSA-2" {
		t.Errorf("appeared = %v, want only GHSA-2", ids(got))
	}
}

func TestAppearedIgnoresVersionBump(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	complete(t, s, b, finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh))
	// The dependency moved to another version that the same advisory still covers.
	second := complete(t, s, b, finding("lodash", "GHSA-1", "4.17.20", store.SeverityHigh))
	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("appeared = %v, want a version bump on the same advisory to be silent", ids(got))
	}
}

func TestAppearedSkipsFailedPredecessor(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	complete(t, s, b, finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh))
	failed, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.FailCheck(failed, io.EOF); err != nil {
		t.Fatal(err)
	}
	third := complete(t, s, b,
		finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh),
		finding("minimist", "GHSA-2", "1.2.0", store.SeverityLow))
	got, err := c.Appeared(third, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OSVID != "GHSA-2" {
		t.Errorf("appeared = %v, want the failed check to be skipped as a baseline", ids(got))
	}
}

func TestAppearedOnFirstCheckWhenConfigured(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s, NotifyOnFirstCheck: true}
	first := complete(t, s, b, finding("lodash", "GHSA-1", "4.17.15", store.SeverityHigh))
	got, err := c.Appeared(first, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("appeared = %v, want the baseline reported", ids(got))
	}
}

type recorder struct {
	calls    int
	appeared []store.Finding
}

func (r *recorder) Notify(_ context.Context, _ store.Check, _ store.Branch, appeared []store.Finding) error {
	r.calls++
	r.appeared = appeared
	return nil
}

// TestRunEndToEnd drives a real checkout and a real scanner.
func TestRunEndToEnd(t *testing.T) {
	scannerPath, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	lock := func(version string) {
		t.Helper()
		body := `{"name":"t","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
			`"":{"name":"t","version":"1.0.0","dependencies":{"minimist":"` + version + `"}},` +
			`"node_modules/minimist":{"version":"` + version + `"}}}`
		if err := os.WriteFile(filepath.Join(repo, "package-lock.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "--quiet", "--initial-branch", "main")
	lock("1.2.6") // no known vulnerability
	git("add", ".")
	git("commit", "--quiet", "-m", "clean")

	s, _ := newStoreAt(t, repo)
	b, _ := s.FindBranch("p", "main")

	notifier := &recorder{}
	c := &Checker{
		Store: s, Scanner: scanner.New(scannerPath), Notifier: notifier,
		Workdir: t.TempDir(), Timeout: 2 * time.Minute,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	first, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), first, b); err != nil {
		t.Fatalf("first run: %v", err)
	}
	got, _ := s.Check(first)
	if got.Status != store.StatusSucceeded {
		t.Fatalf("first check = %+v", got)
	}
	if got.Counts.Total() != 0 {
		t.Errorf("clean lockfile reported %d findings", got.Counts.Total())
	}
	if *got.Revision == "" || *got.ScannerVersion == "" {
		t.Errorf("check = %+v, want the commit and scanner version recorded", got)
	}
	if notifier.calls != 0 {
		t.Errorf("notified %d times on a clean check", notifier.calls)
	}

	// Downgrade to a version with a known advisory.
	lock("1.2.0")
	git("add", ".")
	git("commit", "--quiet", "-m", "vulnerable")

	second, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := c.Run(context.Background(), second, b); err != nil {
		t.Fatalf("second run: %v", err)
	}
	got, _ = s.Check(second)
	if got.Counts.Total() == 0 {
		t.Fatal("no findings for a known-vulnerable minimist")
	}
	if notifier.calls != 1 {
		t.Fatalf("notified %d times, want once", notifier.calls)
	}
	if len(notifier.appeared) != got.Counts.Total() {
		t.Errorf("notified about %d findings, check holds %d", len(notifier.appeared), got.Counts.Total())
	}

	// A third check over the same tree finds nothing new.
	third, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := c.Run(context.Background(), third, b); err != nil {
		t.Fatal(err)
	}
	if notifier.calls != 1 {
		t.Errorf("notified %d times, want the unchanged check to be silent", notifier.calls)
	}
}

func TestRunRecordsFailure(t *testing.T) {
	s, b := newStore(t) // the repository URL is "u", which is not a repository
	c := &Checker{
		Store: s, Scanner: scanner.New("osv-scanner"), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("checking an unreachable repository succeeded")
	}
	got, _ := s.Check(id)
	if got.Status != store.StatusFailed || got.Error == nil || *got.Error == "" {
		t.Fatalf("check = %+v, want a recorded failure", got)
	}
	if got.StartedAt == nil || got.FinishedAt == nil {
		t.Errorf("check = %+v, want both timestamps set", got)
	}
}

// aliased builds a finding of one package known by several ids.
func aliased(pkg, id string, aliases ...string) store.Finding {
	f := finding(pkg, id, "1.0.0", store.SeverityHigh)
	f.Aliases = aliases
	return f
}

func TestAppearedWhenAVulnerabilityGainsAnID(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}

	// The advisory is first known only to the Go database.
	complete(t, s, b, aliased("golang.org/x/crypto", "GO-2020-0036"))
	// A later scan reports it under a GHSA record too, which sorts lower and takes over
	// as the name of the group.
	second := complete(t, s, b,
		aliased("golang.org/x/crypto", "GHSA-wxc4-f4m6-wwqv", "CVE-2019-11254", "GO-2020-0036"))

	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("appeared = %v, want a vulnerability that gained an id to stay known", ids(got))
	}
}

func TestAppearedWhenAVulnerabilityLosesAnID(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	// The reverse order: the previous check knew the alias, the current one does not.
	complete(t, s, b,
		aliased("golang.org/x/crypto", "GHSA-wxc4-f4m6-wwqv", "CVE-2019-11254", "GO-2020-0036"))
	second := complete(t, s, b, aliased("golang.org/x/crypto", "GO-2020-0036"))

	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("appeared = %v, want the shared name to match", ids(got))
	}
}

func TestAppearedKeepsPackagesApart(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	complete(t, s, b, aliased("lodash", "GHSA-1", "CVE-2021-1"))
	// The same advisory, on a different package, is a different finding.
	second := complete(t, s, b,
		aliased("lodash", "GHSA-1", "CVE-2021-1"),
		aliased("underscore", "GHSA-1", "CVE-2021-1"))

	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Package != "underscore" {
		t.Errorf("appeared = %+v, want only the other package", got)
	}
}

func suppressed(pkg, id, reason, until string) store.Finding {
	f := finding(pkg, id, "1.0.0", store.SeverityHigh)
	f.IgnoreReason, f.IgnoreUntil = reason, until
	f.Ignored = until == "" || until > "2026-09-04"
	return f
}

func TestAppearedIgnoresSuppressedFindings(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	complete(t, s, b, finding("lodash", "GHSA-1", "1.0.0", store.SeverityHigh))
	// A newly appearing finding that the configuration suppresses must not notify.
	second := complete(t, s, b,
		finding("lodash", "GHSA-1", "1.0.0", store.SeverityHigh),
		suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01"))

	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("appeared = %v, want a suppressed finding to stay silent", ids(got))
	}
}

func TestAppearedWhenASuppressionLapses(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	// Suppressed when the first check ran.
	complete(t, s, b, suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01"))
	// Its date has passed by the second, so the scanner reports it active again.
	second := complete(t, s, b, suppressed("atk", "RUSTSEC-2", "unmaintained", "2020-01-01"))

	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OSVID != "RUSTSEC-2" {
		t.Fatalf("appeared = %v, want the lapsed suppression reported", ids(got))
	}
	if !got[0].IsLapsed() {
		t.Error("the finding is not marked as a lapsed suppression")
	}
	if !got[0].IsNew() {
		t.Error("a lapsed suppression is not reported as newly active")
	}
}

func TestAppearedKeepsSuppressedOutOfTheBaseline(t *testing.T) {
	s, b := newStore(t)
	c := &Checker{Store: s}
	// Suppressed in the first check, still suppressed in the second: nothing to say.
	complete(t, s, b, suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01"))
	second := complete(t, s, b, suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01"))
	got, err := c.Appeared(second, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("appeared = %v, want silence while the suppression holds", ids(got))
	}
}

// The server notifies on a branch's first check unless configured otherwise, and a
// suppressed finding stays silent there too, and on a later check where every finding is
// suppressed, which carries no comparison to tell it from a first one.
func TestAppearedKeepsSuppressedSilentWhenTheFirstCheckNotifies(t *testing.T) {
	for _, c := range []struct {
		name   string
		checks [][]store.Finding
		want   []string
	}{
		{"first check, one suppressed", [][]store.Finding{{
			finding("lodash", "GHSA-1", "1.0.0", store.SeverityHigh),
			suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01")}}, []string{"GHSA-1"}},
		{"first check, all suppressed", [][]store.Finding{{
			suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01")}}, nil},
		{"later check, all suppressed", [][]store.Finding{
			{finding("lodash", "GHSA-1", "1.0.0", store.SeverityHigh)},
			{suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01")}}, nil},
		{"later check, still all suppressed", [][]store.Finding{
			{suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01")},
			{suppressed("atk", "RUSTSEC-2", "unmaintained", "2027-03-01")}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, b := newStore(t)
			ch := &Checker{Store: s, NotifyOnFirstCheck: true}
			var last int64
			for _, findings := range c.checks {
				last = complete(t, s, b, findings...)
			}
			got, err := ch.Appeared(last, b.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(ids(got), c.want) {
				t.Errorf("appeared = %v, want %v", ids(got), c.want)
			}
		})
	}
}

// TestRunAppliesTheCheckoutConfiguration drives the real scanner over a checkout whose
// configuration sits at the root while a lockfile sits in a subdirectory, which is the
// arrangement the scanner's own discovery does not cover.
func TestRunAppliesTheCheckoutConfiguration(t *testing.T) {
	scannerPath, err := exec.LookPath("osv-scanner")
	if err != nil {
		t.Skip("osv-scanner not installed")
	}
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	lock := `{"name":"t","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
		`"":{"name":"t","version":"1.0.0","dependencies":{"minimist":"1.2.0"}},` +
		`"node_modules/minimist":{"version":"1.2.0"}}}`
	if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"package-lock.json", "sub/package-lock.json"} {
		if err := os.WriteFile(filepath.Join(repo, at), []byte(lock), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// One advisory of minimist suppressed, at the root, with a date still ahead.
	if err := os.WriteFile(filepath.Join(repo, "osv-scanner.toml"), []byte(
		"[[IgnoredVulns]]\nid = \"GHSA-xvch-5gv4-984h\"\n"+
			"reason = \"prototype pollution, unreachable here\"\nignoreUntil = 2099-01-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("init", "--quiet", "--initial-branch", "main")
	git("add", ".")
	git("commit", "--quiet", "-m", "with a scanner configuration")

	s, _ := newStoreAt(t, repo)
	b, _ := s.FindBranch("p", "main")

	workdir := t.TempDir()
	empty, err := scanner.WriteEmptyConfig(workdir)
	if err != nil {
		t.Fatal(err)
	}
	sc := scanner.New(scannerPath)
	sc.EmptyConfig = empty
	c := &Checker{Store: s, Scanner: sc, Workdir: workdir, Timeout: 2 * time.Minute,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	findings, err := s.Findings(id, "")
	if err != nil {
		t.Fatal(err)
	}

	var suppressedCount, activeCount int
	for _, f := range findings {
		if f.OSVID != "GHSA-xvch-5gv4-984h" {
			activeCount++
			continue
		}
		suppressedCount++
		if !f.Ignored {
			t.Errorf("%s in %s is not suppressed", f.OSVID, f.SourcePath)
		}
		if f.IgnoreReason != "prototype pollution, unreachable here" || f.IgnoreUntil != "2099-01-01" {
			t.Errorf("suppression = %q / %q", f.IgnoreReason, f.IgnoreUntil)
		}
	}
	// The root configuration covers both lockfiles, including the one in a
	// subdirectory, and the suppressed findings are still recorded rather than dropped.
	if suppressedCount != 2 {
		t.Errorf("suppressed = %d, want one per lockfile: %+v", suppressedCount, findings)
	}
	if activeCount == 0 {
		t.Error("the other advisories of the package were suppressed too")
	}
	check, _ := s.Check(id)
	if check.Counts.Ignored != 2 {
		t.Errorf("ignored tally = %d, want 2", check.Counts.Ignored)
	}
	if check.Counts.Total() != activeCount {
		t.Errorf("severity total = %d, want the %d active findings", check.Counts.Total(), activeCount)
	}
}

// A vulnerability the advisory watch already notified about on the branch is not notified
// again when a check reports it, under whatever id the check names it.
func TestUnannouncedDropsWhatTheWatchNotified(t *testing.T) {
	s, b := newStore(t)
	if _, _, err := s.RecordMatch(store.AdvisoryMatch{BranchID: b.ID, Finding: store.Finding{
		OSVID: "GHSA-lodash", Aliases: []string{"CVE-2026-1000"}, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh}}); err != nil {
		t.Fatal(err)
	}
	c := &Checker{Store: s}
	appeared := []store.Finding{
		{OSVID: "CVE-2026-1000", Ecosystem: "npm", Package: "lodash", Version: "4.17.20"},
		// The same advisory on another package is another finding.
		{OSVID: "GHSA-lodash", Ecosystem: "npm", Package: "lodash-es", Version: "4.17.20"},
		{OSVID: "GHSA-other", Ecosystem: "npm", Package: "lodash", Version: "4.17.20"},
	}
	got, err := c.unannounced(b.ID, appeared)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Package != "lodash-es" || got[1].OSVID != "GHSA-other" {
		t.Errorf("unannounced = %+v", got)
	}
}

func TestTheCheckoutsVEXIsApplied(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "osv-scanner.toml"), []byte(
		"[[IgnoredVulns]]\nid = \"GHSA-a\"\nreason = \"not reachable\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shop.openvex.json"), []byte(`{
	  "@context": "https://openvex.dev/ns/v0.2.0", "timestamp": "2026-10-01T00:00:00Z", "statements": [
	  {"vulnerability": {"name": "CVE-2026-1"}, "products": [{"@id": "pkg:npm/minimist@1.2.0"}],
	   "status": "not_affected", "justification": "vulnerable_code_not_present"},
	  {"vulnerability": {"name": "CVE-2026-2"}, "status": "affected"},
	  {"vulnerability": {"name": "GHSA-c"}, "status": "under_investigation"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := []store.Finding{
		{OSVID: "GHSA-b", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "minimist", Version: "1.2.0"},
		{OSVID: "GHSA-b", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "minimist", Version: "1.2.6"},
		// Suppressed by the configuration, while VEX says affected: both are kept.
		{OSVID: "GHSA-a", Aliases: []string{"CVE-2026-2"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20"},
		{OSVID: "GHSA-c", Ecosystem: "npm", Package: "debug", Version: "2.0.0"},
	}
	if err := applySuppressions(dir, findings, time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if f := findings[0]; !f.Ignored || f.IgnoreReason != "VEX not affected: vulnerable code not present" ||
		f.VEXStatus != "not_affected" || f.VEXFile != "shop.openvex.json" {
		t.Errorf("minimist 1.2.0 = %+v", f)
	}
	if f := findings[1]; f.Ignored || f.VEXStatus != "" {
		t.Errorf("minimist 1.2.6, which the statement does not name = %+v", f)
	}
	if f := findings[2]; !f.Ignored || f.IgnoreReason != "not reachable" || f.VEXStatus != "affected" || !f.VEXConflict() {
		t.Errorf("lodash = %+v, want the configuration's suppression and VEX's contradiction", f)
	}
	if f := findings[3]; f.Ignored || f.VEXStatus != "under_investigation" || f.VEXConflict() {
		t.Errorf("debug = %+v", f)
	}
}

// fakeScanner writes a scanner that answers with the output in testdata, as osv-scanner
// does an SBOM it recognises by name, and finds nothing to scan without one.
func fakeScanner(t *testing.T) string {
	t.Helper()
	fixture, err := filepath.Abs(filepath.Join("testdata", "sbom-scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "osv-scanner")
	script := `#!/bin/sh
case "$1" in
--version) echo "osv-scanner version: 2.5.1" ;;
scan)
	[ -f bom.cdx.json ] || [ -f bom.spdx.json ] || exit 128
	sed "s|DIR|$(pwd -P)|" '` + fixture + `'
	exit 1 ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunChecksAnSBOMSubject(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b, err := s.EnsureSBOMBranch(store.Unassigned, "api-image", "production")
	if err != nil {
		t.Fatal(err)
	}
	c := &Checker{Store: s, Scanner: scanner.New(fakeScanner(t)), Workdir: t.TempDir(),
		Timeout: 30 * time.Second, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	// Nothing uploaded yet: the check fails and says why.
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err == nil {
		t.Fatal("checking a subject without an SBOM succeeded")
	}
	if got, _ := s.Check(id); got.Error == nil || *got.Error != "no SBOM has been uploaded for this subject" {
		t.Errorf("error = %v", got.Error)
	}

	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6", Version: "4.2",
		Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	got, err := s.Check(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Revision == nil || *got.Revision != store.Digest(body) {
		t.Errorf("revision = %v, want the SBOM's digest", got.Revision)
	}
	if len(got.CommitTags) != 1 || got.CommitTags[0] != "4.2" {
		t.Errorf("tags = %v, want the version the SBOM describes", got.CommitTags)
	}
	findings, err := s.Findings(id, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].OSVID != "GHSA-29mw-wpgm-hmr9" || findings[0].SourcePath != "bom.cdx.json" ||
		findings[0].Ignored {
		t.Errorf("findings = %+v", findings)
	}

	// What the SBOM states of its vulnerabilities, CycloneDX's VEX, suppresses them.
	body = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
	  "components":[{"bom-ref":"lodash","name":"lodash","purl":"pkg:npm/lodash@4.17.15"}],
	  "vulnerabilities":[{"id":"CVE-2020-28500","affects":[{"ref":"lodash"}],
	    "analysis":{"state":"not_affected","justification":"code_not_reachable"}}]}`)
	if err := s.PutSBOM(b.ID, store.SBOM{Format: "cyclonedx", SpecVersion: "1.6",
		Digest: store.Digest(body), UploadedAt: store.Now(), Body: body}); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	if findings, _ = s.Findings(id, ""); len(findings) != 1 || !findings[0].Ignored ||
		findings[0].VEXStatus != "not_affected" || findings[0].VEXFile != "bom.cdx.json" {
		t.Errorf("findings = %+v, want the SBOM's analysis applied", findings)
	}

	// A VEX uploaded beside it, more recent, says otherwise than the SBOM's own analysis.
	upload := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2099-01-01T00:00:00Z",
	  "statements":[{"vulnerability":{"name":"CVE-2020-28500"},"products":[{"@id":"pkg:npm/lodash"}],
	    "status":"affected","action_statement":"upgrade lodash"}]}`)
	if err := s.PutVEX(b.ID, &store.VEXUpload{Statements: 1, Digest: store.Digest(upload),
		UploadedAt: store.Now(), Body: upload}); err != nil {
		t.Fatal(err)
	}
	id, _ = s.QueueCheck(b.ID, store.TriggerManual)
	if err := c.Run(context.Background(), id, b); err != nil {
		t.Fatal(err)
	}
	// The two disagree: the finding says so, and stays active.
	if findings, _ = s.Findings(id, ""); len(findings) != 1 || findings[0].Ignored ||
		findings[0].VEXStatus != "affected" || findings[0].VEXFile != "uploaded.vex.json" ||
		findings[0].VEXContradiction != "bom.cdx.json says not affected" {
		t.Errorf("findings = %+v, want the uploaded VEX applied, contradicted", findings)
	}
	packages, err := s.Packages(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(packages) != 2 {
		t.Errorf("packages = %+v, want lodash and requests", packages)
	}
}

func TestWhoseVEXIsTrusted(t *testing.T) {
	team, vendor := vex.Statement{Issuer: "Shop Team"}, vex.Statement{Issuer: "Acme Product Security"}
	trusted := &Checker{}
	if trusted.trust(true) != nil || trusted.trust(false) != nil {
		t.Error("a trusted repository with no issuer configured: everyone is to be trusted")
	}
	c := &Checker{VEXIssuers: []string{"acme product security"}}
	if c.trust(true) != nil || !c.trust(false)(vendor) || c.trust(false)(team) {
		t.Error("a trusted checkout's own statements, and the listed issuer's, are trusted; another's uploaded is not")
	}
	c.UntrustedRepositoryVEX = true
	if c.trust(true)(team) || !c.trust(true)(vendor) {
		t.Error("an untrusted repository's statements count by their issuer")
	}
	// With no issuer listed, an untrusted repository's statements suppress nothing, and an
	// upload's still do.
	untrusted := &Checker{UntrustedRepositoryVEX: true}
	if untrusted.trust(true)(team) || untrusted.trust(true)(vendor) || untrusted.trust(false) != nil {
		t.Error("an untrusted repository with no issuer listed is not to be taken at its word")
	}
}
