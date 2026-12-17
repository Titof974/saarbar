package store

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "saarbar.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// seed records a repository and its branches the way the dashboard does, and returns the
// repository.
func seed(t *testing.T, s *Store, name string, branches ...string) int64 {
	t.Helper()
	id, err := s.EnsureRepository(Unassigned, name, "https://git.example.org/"+name)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range branches {
		if _, err := s.AddBranch(id, b, nil); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func TestFindBranch(t *testing.T) {
	s := open(t)
	seed(t, s, "one", "main")
	seed(t, s, "two", "main", "dev")
	if b, err := s.FindBranch("one", ""); err != nil || b.Name != "main" {
		t.Errorf("one -> %+v, %v", b, err)
	}
	var ambiguous *ErrAmbiguous
	if _, err := s.FindBranch("two", ""); !errors.As(err, &ambiguous) {
		t.Errorf("two -> %v, want ErrAmbiguous", err)
	} else if len(ambiguous.Branches) != 2 {
		t.Errorf("ambiguous branches = %v", ambiguous.Branches)
	}
	if _, err := s.FindBranch("nope", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("nope -> %v, want ErrNotFound", err)
	}
	if _, err := s.FindBranch("two", "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("two/nope -> %v, want ErrNotFound", err)
	}
}

// emails returns e-mail targets of the addresses.
func emails(addresses ...string) []Target {
	out := make([]Target, len(addresses))
	for i, a := range addresses {
		out[i] = Target{Medium: MediumEmail, Address: a}
	}
	return out
}

func TestAddBranchRecordsItsTargets(t *testing.T) {
	s := open(t)
	id := seed(t, s, "one")
	if added, err := s.AddBranch(id, "main", emails("a@example.org", "b@example.org", "a@example.org")); err != nil || !added {
		t.Fatalf("adding = %v, %v", added, err)
	}
	// A branch already monitored keeps the targets it has.
	if added, err := s.AddBranch(id, "main", emails("c@example.org")); err != nil || added {
		t.Fatalf("adding again = %v, %v", added, err)
	}
	b, err := s.FindBranch("one", "main")
	if err != nil {
		t.Fatal(err)
	}
	targets, err := s.Targets(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Address != "a@example.org" || targets[1].Address != "b@example.org" {
		t.Errorf("targets = %v, want a@example.org and b@example.org", targets)
	}
}

func TestSetTargetsReplacesTheAddresses(t *testing.T) {
	s := open(t)
	id := seed(t, s, "one")
	webhook := Target{Medium: MediumGoogleChat, Address: "https://chat.googleapis.com/v1/spaces/X/messages?key=k&token=t"}
	if _, err := s.AddBranch(id, "main", append(emails("a@example.org", "b@example.org"), webhook)); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("one", "main")
	if err != nil {
		t.Fatal(err)
	}
	targets, err := s.Targets(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	// A notification recorded against the target removed goes with it.
	checkID, err := s.QueueCheck(b.ID, TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimNotification(checkID, targets[0].ID, 1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTargets(b.ID, MediumEmail, []string{"b@example.org", "c@example.org"}); err != nil {
		t.Fatal(err)
	}
	// The webhook, of another medium, stays.
	targets, err = s.Targets(b.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 3 || targets[0].Address != "b@example.org" || targets[1].Address != "c@example.org" ||
		targets[2] != (Target{ID: targets[2].ID, Medium: MediumGoogleChat, Address: webhook.Address}) {
		t.Errorf("targets = %v, want b@example.org, c@example.org and the webhook", targets)
	}
}

func TestRemoveTarget(t *testing.T) {
	s := open(t)
	id := seed(t, s, "one")
	for _, name := range []string{"main", "dev"} {
		if _, err := s.AddBranch(id, name, emails(name+"@example.org")); err != nil {
			t.Fatal(err)
		}
	}
	main, _ := s.FindBranch("one", "main")
	dev, _ := s.FindBranch("one", "dev")
	targets, _ := s.Targets(main.ID)
	checkID, err := s.QueueCheck(main.ID, TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimNotification(checkID, targets[0].ID, 1); err != nil {
		t.Fatal(err)
	}

	// The target of one branch is not found through another.
	if err := s.RemoveTarget(dev.ID, targets[0].ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("removing through another branch = %v, want ErrNotFound", err)
	}
	// It goes with the record of what was sent to it.
	if err := s.RemoveTarget(main.ID, targets[0].ID); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.Targets(main.ID); len(left) != 0 {
		t.Errorf("targets after removing = %v", left)
	}
	var notifications int
	if err := s.DB().QueryRow(`SELECT count(*) FROM notification`).Scan(&notifications); err != nil {
		t.Fatal(err)
	}
	if notifications != 0 {
		t.Errorf("notifications after removing their target = %d", notifications)
	}
	if left, _ := s.Targets(dev.ID); len(left) != 1 {
		t.Errorf("the other branch's targets = %v", left)
	}
}

func TestCheckLifecycle(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")

	id, err := s.QueueCheck(b.ID, TriggerManual)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := s.Check(id)
	if c.Status != StatusQueued || c.Trigger != TriggerManual || c.StartedAt != nil {
		t.Fatalf("queued check = %+v", c)
	}
	if err := s.StartCheck(id); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, Result{
		Revision:       "deadbeef",
		ScannerVersion: "2.5.1",
		RawOutput:      []byte(`{"results":[]}`),
		Findings: []Finding{
			{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash", Version: "4.17.15",
				FixedVersion: "4.17.21", Severity: SeverityHigh, CVSSScore: 8.1,
				Aliases: []string{"CVE-2021-23337"}, SourcePath: "package-lock.json"},
			{OSVID: "GHSA-2", Ecosystem: "npm", Package: "lodash", Version: "4.17.15",
				Severity: SeverityMedium},
			{OSVID: "GHSA-3", Ecosystem: "crates.io", Package: "time", Version: "0.1.0",
				Severity: SeverityUnknown},
		},
	}); err != nil {
		t.Fatal(err)
	}

	c, _ = s.Check(id)
	if c.Status != StatusSucceeded || c.Counts.High != 1 || c.Counts.Medium != 1 || c.Counts.Unknown != 1 {
		t.Fatalf("completed check = %+v", c)
	}
	if c.Counts.Total() != 3 || *c.Revision != "deadbeef" {
		t.Fatalf("completed check = %+v", c)
	}
	findings, err := s.Findings(id, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 || findings[0].OSVID != "GHSA-1" {
		t.Fatalf("findings = %+v, want the most severe first", findings)
	}
	if len(findings[0].Aliases) != 1 || findings[0].Aliases[0] != "CVE-2021-23337" {
		t.Errorf("aliases = %v", findings[0].Aliases)
	}
	if findings[2].Severity != SeverityUnknown {
		t.Errorf("last finding = %+v, want unknown last", findings[2])
	}
	npm, _ := s.Findings(id, "npm")
	if len(npm) != 2 {
		t.Errorf("npm findings = %d", len(npm))
	}
	eco, _ := s.Ecosystems(id)
	if len(eco) != 2 || eco[0] != "crates.io" || eco[1] != "npm" {
		t.Errorf("ecosystems = %v", eco)
	}
	if raw, _ := s.RawOutput(id); string(raw) != `{"results":[]}` {
		t.Errorf("raw output = %q", raw)
	}

	failed, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.FailCheck(failed, errors.New("clone failed: no such branch")); err != nil {
		t.Fatal(err)
	}
	c, _ = s.Check(failed)
	if c.Status != StatusFailed || *c.Error != "clone failed: no such branch" {
		t.Fatalf("failed check = %+v", c)
	}
	if latest, _ := s.LatestCheck(b.ID); latest.ID != failed {
		t.Errorf("latest = %d, want the failed one %d", latest.ID, failed)
	}
	prev, err := s.PreviousSucceeded(s.db, b.ID, failed)
	if err != nil || prev.ID != id {
		t.Errorf("previous succeeded = %+v, %v; want %d", prev, err, id)
	}
	if _, err := s.PreviousSucceeded(s.db, b.ID, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("first check has a predecessor: %v", err)
	}
}

func TestListChecksPages(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	base := time.Now().UTC().Add(-10 * time.Hour)
	var ids []int64
	for i := range 5 {
		id, err := s.QueueCheck(b.ID, TriggerSchedule)
		if err != nil {
			t.Fatal(err)
		}
		// Spread the timestamps so paging is not decided by insertion order alone.
		if _, err := s.DB().Exec(`UPDATE check_run SET queued_at = ? WHERE id = ?`,
			Stamp(base.Add(time.Duration(i)*time.Hour)), id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	page, err := s.ListChecks(b.ID, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || page[0].ID != ids[4] || page[1].ID != ids[3] {
		t.Fatalf("first page = %v, want the two most recent", idsOf(page))
	}
	next, err := s.ListChecks(b.ID, page[1].QueuedAt, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 2 || next[0].ID != ids[2] || next[1].ID != ids[1] {
		t.Fatalf("second page = %v", idsOf(next))
	}
	last, _ := s.ListChecks(b.ID, next[1].QueuedAt, 2)
	if len(last) != 1 || last[0].ID != ids[0] {
		t.Fatalf("last page = %v", idsOf(last))
	}
}

func idsOf(cs []Check) []int64 {
	out := make([]int64, len(cs))
	for i, c := range cs {
		out[i] = c.ID
	}
	return out
}

func TestPruneKeepsRecent(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	old := time.Now().UTC().Add(-400 * 24 * time.Hour)
	for i := range 5 {
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		s.DB().Exec(`UPDATE check_run SET queued_at = ? WHERE id = ?`,
			Stamp(old.Add(time.Duration(i)*time.Hour)), id)
	}
	recent, _ := s.QueueCheck(b.ID, TriggerSchedule)

	n, err := s.Prune(2, 365)
	if err != nil {
		t.Fatal(err)
	}
	// Six checks, the two most recent are kept, the remaining four are past the cutoff.
	if n != 4 {
		t.Errorf("pruned %d, want 4", n)
	}
	left, _ := s.ListChecks(b.ID, "", 100)
	if len(left) != 2 || left[0].ID != recent {
		t.Errorf("remaining = %v", idsOf(left))
	}
}

func TestKnownNames(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	id, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(id, Result{Findings: []Finding{
		{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash", Version: "1",
			Severity: SeverityHigh, Aliases: []string{"CVE-2021-1", "GO-1"}},
		{OSVID: "GHSA-2", Ecosystem: "npm", Package: "lodash", Version: "1",
			Severity: SeverityLow},
		{OSVID: "RUSTSEC-1", Ecosystem: "crates.io", Package: "time", Version: "1",
			Severity: SeverityUnknown},
	}}); err != nil {
		t.Fatal(err)
	}

	names, err := s.KnownNames(s.db, id)
	if err != nil {
		t.Fatal(err)
	}
	lodash := names[PackageKey{Ecosystem: "npm", Package: "lodash"}]
	for _, want := range []string{"GHSA-1", "CVE-2021-1", "GO-1", "GHSA-2"} {
		if !lodash[want] {
			t.Errorf("lodash names are missing %q: %v", want, lodash)
		}
	}
	if len(lodash) != 4 {
		t.Errorf("lodash names = %v, want the ids and their aliases", lodash)
	}
	if !names[PackageKey{Ecosystem: "crates.io", Package: "time"}]["RUSTSEC-1"] {
		t.Errorf("names = %v, want the other package kept apart", names)
	}
	if lodash["RUSTSEC-1"] {
		t.Error("names of different packages are merged")
	}
}

func TestSummariesCountConsecutiveFailures(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	failures := func() int {
		t.Helper()
		summaries, err := s.Summaries(Everywhere, "")
		if err != nil {
			t.Fatal(err)
		}
		return summaries[0].Failures
	}
	fail := func() {
		t.Helper()
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		if err := s.FailCheck(id, errors.New("boom")); err != nil {
			t.Fatal(err)
		}
	}
	succeed := func() {
		t.Helper()
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		if err := s.CompleteCheck(id, Result{Revision: "c"}); err != nil {
			t.Fatal(err)
		}
	}

	if got := failures(); got != 0 {
		t.Errorf("failures without a check = %d", got)
	}
	fail()
	if got := failures(); got != 1 {
		t.Errorf("failures = %d, want 1", got)
	}
	fail()
	fail()
	if got := failures(); got != 3 {
		t.Errorf("failures = %d, want 3", got)
	}
	// A success clears the run of failures.
	succeed()
	if got := failures(); got != 0 {
		t.Errorf("failures after a success = %d, want the run cleared", got)
	}
	fail()
	if got := failures(); got != 1 {
		t.Errorf("failures after a success then a failure = %d, want 1", got)
	}
}

func TestNewnessIsStoredWithTheCheck(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	complete := func(fs ...Finding) int64 {
		t.Helper()
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		if err := s.CompleteCheck(id, Result{Revision: "c", Findings: fs}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	f := func(pkg, id, version string, aliases ...string) Finding {
		return Finding{Ecosystem: "npm", Package: pkg, OSVID: id, Version: version,
			Severity: SeverityHigh, Aliases: aliases}
	}
	newness := func(checkID int64) map[string]*bool {
		t.Helper()
		fs, err := s.Findings(checkID, "")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]*bool{}
		for _, f := range fs {
			out[f.OSVID] = f.New
		}
		return out
	}

	// The first check of a branch is compared against nothing, which is neither new nor
	// not new.
	first := complete(f("lodash", "GHSA-1", "4.17.15"))
	if got := newness(first)["GHSA-1"]; got != nil {
		t.Errorf("the baseline check answers %v, want none", *got)
	}

	second := complete(
		f("lodash", "GHSA-1", "4.17.20"),   // carried over, version bumped
		f("minimist", "GHSA-2", "1.2.0"),   // genuinely new
		f("time", "GO-1", "1.0", "GHSA-3")) // new, and known by two ids
	for id, want := range map[string]bool{"GHSA-1": false, "GHSA-2": true, "GO-1": true} {
		got := newness(second)[id]
		if got == nil || *got != want {
			t.Errorf("%s new = %v, want %v", id, got, want)
		}
	}

	// A check whose findings all carry over flags none, matching on the whole id set.
	third := complete(f("lodash", "GHSA-1", "4.17.20"), f("minimist", "GHSA-2", "1.2.0"),
		f("time", "GHSA-3", "1.0", "GO-1"))
	for id, got := range newness(third) {
		if got == nil || *got {
			t.Errorf("%s new = %v, want the id set to match the previous check", id, got)
		}
	}
}

// The answer a check recorded is the answer it keeps: dropping the check it was compared
// against does not change what it says.
func TestNewnessSurvivesThePrunedCheckItComparedAgainst(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	complete := func(fs ...Finding) int64 {
		t.Helper()
		id, _ := s.QueueCheck(b.ID, TriggerSchedule)
		if err := s.CompleteCheck(id, Result{Revision: "c", Findings: fs}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	lodash := Finding{Ecosystem: "npm", Package: "lodash", OSVID: "GHSA-1", Version: "1",
		Severity: SeverityHigh}
	minimist := Finding{Ecosystem: "npm", Package: "minimist", OSVID: "GHSA-2", Version: "1",
		Severity: SeverityHigh}

	first := complete(lodash)
	second := complete(lodash, minimist)

	before, _ := s.Findings(second, "")
	if _, err := s.db.Exec(`DELETE FROM finding WHERE check_run_id = ?`, first); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM check_run WHERE id = ?`, first); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Findings(second, "")

	if len(before) != len(after) {
		t.Fatalf("findings = %d, want %d", len(after), len(before))
	}
	for i := range before {
		if before[i].IsNew() != after[i].IsNew() {
			t.Errorf("%s new = %v after the pruning, was %v",
				after[i].OSVID, after[i].IsNew(), before[i].IsNew())
		}
	}
	if !after[1].IsNew() {
		t.Error("minimist is no longer new once the check before it is gone")
	}
}

func TestCommitTagsRoundTrip(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")

	tagged, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(tagged, Result{Revision: "abc",
		CommitTags: []string{"release-1", "v1.0.0"}}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Check(tagged)
	if len(got.CommitTags) != 2 || got.CommitTags[0] != "release-1" || got.CommitTags[1] != "v1.0.0" {
		t.Errorf("tags = %v", got.CommitTags)
	}
	// The summary carries them too, so the reader of either sees the same check.
	summaries, _ := s.Summaries(Everywhere, "")
	if len(summaries[0].Latest.CommitTags) != 2 {
		t.Errorf("summary tags = %v", summaries[0].Latest.CommitTags)
	}

	untagged, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(untagged, Result{Revision: "def"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Check(untagged); len(got.CommitTags) != 0 {
		t.Errorf("tags on an untagged commit = %v", got.CommitTags)
	}
}

func TestMigrationsBringForwardAnExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saarbar.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, first, "p", "main")
	b, _ := first.FindBranch("p", "main")
	id, _ := first.QueueCheck(b.ID, TriggerSchedule)
	first.Close()

	// Reopening applies nothing new and keeps the history.
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := second.Check(id); err != nil {
		t.Errorf("history lost across a reopen: %v", err)
	}
	var applied int
	if err := second.DB().QueryRow(`SELECT count(*) FROM schema_migration`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	files, _ := fs.Glob(migrations, "migrations/*.sql")
	if applied != len(files) {
		t.Errorf("recorded %d migrations, want one per file (%d)", applied, len(files))
	}
}

// The machines' migration, 0044, was committed before the image watch's, 0043, so a database
// made between the two holds 0044 without 0043.  Opening it later applies 0043 and what came
// after, and keeps what 0044 holds.
func TestAMigrationNumberedBeforeOneAppliedIsAppliedLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saarbar.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.CreateMachine(Unassigned, "web-01", "production", "hash", "hint", "sam@example.org")
	if err != nil {
		t.Fatal(err)
	}
	// The database as the machines' commit left it: neither 0043 nor 0045, which needs it.
	for _, stmt := range []string{
		`DROP TABLE registry_login_project`,
		`DROP TABLE registry_login`,
		`DROP TABLE image_watch`,
		`DELETE FROM schema_migration WHERE version IN (43, 45)`,
	} {
		if _, err := s.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, table := range []string{"image_watch", "registry_login", "registry_login_project", "machine"} {
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`,
			table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s: %d, %v", table, n, err)
		}
	}
	if hash, err := s.MachineTokenHash(b.ID); err != nil || hash != "hash" {
		t.Errorf("the machine made before = %q, %v", hash, err)
	}
	var applied int
	if err := s.db.QueryRow(`SELECT count(*) FROM schema_migration WHERE version IN (43, 44, 45)`).
		Scan(&applied); err != nil || applied != 3 {
		t.Errorf("recorded %d of 43, 44 and 45, %v", applied, err)
	}
}

func TestSuppressedFindingsCountAsIgnored(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	id, _ := s.QueueCheck(b.ID, TriggerSchedule)
	if err := s.CompleteCheck(id, Result{Revision: "c", Findings: []Finding{
		{OSVID: "GHSA-active", Ecosystem: "npm", Package: "lodash", Version: "1",
			Severity: SeverityCritical},
		{OSVID: "RUSTSEC-off", Ecosystem: "crates.io", Package: "atk", Version: "0.18.2",
			Severity: SeverityHigh, Ignored: true,
			IgnoreReason: "unmaintained, Linux only", IgnoreUntil: "2027-03-01"},
		{OSVID: "RUSTSEC-lapsed", Ecosystem: "crates.io", Package: "rsa", Version: "0.9",
			Severity: SeverityMedium, IgnoreReason: "no fix", IgnoreUntil: "2020-01-01"},
	}}); err != nil {
		t.Fatal(err)
	}

	c, _ := s.Check(id)
	// The suppressed one is counted only as ignored; the lapsed one counts at its level.
	if c.Counts.Critical != 1 || c.Counts.Medium != 1 || c.Counts.High != 0 {
		t.Errorf("counts = %+v, want the suppressed finding out of the severities", c.Counts)
	}
	if c.Counts.Ignored != 1 {
		t.Errorf("ignored = %d, want 1", c.Counts.Ignored)
	}
	if c.Counts.Total() != 2 {
		t.Errorf("total = %d, want the active findings only", c.Counts.Total())
	}

	findings, _ := s.Findings(id, "")
	if len(findings) != 3 {
		t.Fatalf("findings = %d, want all three stored", len(findings))
	}
	// Active first, so a reader meets what the branch is answerable for.
	if findings[len(findings)-1].OSVID != "RUSTSEC-off" {
		t.Errorf("order = %v, want the suppressed one last", ids(findings))
	}
	byID := map[string]Finding{}
	for _, f := range findings {
		byID[f.OSVID] = f
	}
	if off := byID["RUSTSEC-off"]; !off.Ignored || off.IgnoreReason != "unmaintained, Linux only" ||
		off.IgnoreUntil != "2027-03-01" {
		t.Errorf("suppressed finding = %+v", off)
	}
	// A lapsed suppression keeps its reason, which is how it is told from one never made.
	if l := byID["RUSTSEC-lapsed"]; l.Ignored || l.IgnoreReason != "no fix" || !hasSuppression(l) {
		t.Errorf("lapsed finding = %+v", l)
	}
	if a := byID["GHSA-active"]; hasSuppression(a) {
		t.Errorf("an unsuppressed finding carries a suppression: %+v", a)
	}
	// The summary carries the tally too.
	summaries, _ := s.Summaries(Everywhere, "")
	if summaries[0].Latest.Counts.Ignored != 1 {
		t.Errorf("summary ignored = %d", summaries[0].Latest.Counts.Ignored)
	}
}

func TestCompleteCheckReplacesWhatTheIDAlreadyHolds(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	b, _ := s.FindBranch("p", "main")
	id, _ := s.QueueCheck(b.ID, TriggerSchedule)

	// Rows under this id from a check that no longer exists, one of which the scan below
	// also reports: the unique key would keep both under ON CONFLICT.
	if err := s.CompleteCheck(id, Result{Revision: "c", Findings: []Finding{
		{OSVID: "RUSTSEC-stale", Ecosystem: "crates.io", Package: "atk", Version: "0.18.2",
			Severity: SeverityHigh, Ignored: true, IgnoreReason: "another checkout", IgnoreUntil: "2027-03-01"},
		{OSVID: "GHSA-shared", Ecosystem: "npm", Package: "lodash", Version: "1",
			Severity: SeverityCritical},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, Result{Revision: "c", Findings: []Finding{
		{OSVID: "GHSA-shared", Ecosystem: "npm", Package: "lodash", Version: "1",
			Severity: SeverityCritical},
	}}); err != nil {
		t.Fatal(err)
	}

	findings, _ := s.Findings(id, "")
	if len(findings) != 1 || findings[0].OSVID != "GHSA-shared" {
		t.Errorf("findings = %v, want only what the scan reported", ids(findings))
	}
	c, _ := s.Check(id)
	if c.Counts.Total() != len(findings) || c.Counts.Ignored != 0 {
		t.Errorf("counts = %+v, want them to describe the stored findings", c.Counts)
	}
}

func ids(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.OSVID
	}
	return out
}

// hasSuppression reports whether a configuration names a finding, which says nothing
// about whether the suppression still holds: Ignored says that.  One that has lapsed
// leaves Ignored unset and keeps the date it lapsed on, which lapsing requires.
func hasSuppression(f Finding) bool { return f.Ignored || f.IgnoreUntil != "" }

func TestHasSuppressionWithoutReasonOrDate(t *testing.T) {
	// A configuration entry need name only the vulnerability.
	bare := Finding{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash", Version: "1",
		Severity: SeverityHigh, Ignored: true}
	if !hasSuppression(bare) {
		t.Error("a finding suppressed without a reason or a date carries no suppression")
	}
	// A suppression with no date never lapses, so an unsuppressed finding stays plain.
	if hasSuppression(Finding{OSVID: "GHSA-2"}) {
		t.Error("a finding no configuration names carries a suppression")
	}
}

func TestHasSuppressionCoversTheStates(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want bool
	}{
		{"never named", Finding{OSVID: "GHSA-1"}, false},
		{"in force, entry gave a reason and a date",
			Finding{Ignored: true, IgnoreReason: "r", IgnoreUntil: "2027-03-01"}, true},
		{"in force, entry gave only the id", Finding{Ignored: true}, true},
		{"in force, no date, so it never lapses",
			Finding{Ignored: true, IgnoreReason: "r"}, true},
		{"lapsed, which requires a date",
			Finding{IgnoreReason: "r", IgnoreUntil: "2020-01-01"}, true},
	}
	for _, tc := range cases {
		if got := hasSuppression(tc.f); got != tc.want {
			t.Errorf("%s: hasSuppression = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRepositoryByAddressMatchesAnySpelling(t *testing.T) {
	s := open(t)
	if _, err := s.EnsureRepository(Unassigned, "widgets", "git@github.com:acme/widgets.git"); err != nil {
		t.Fatal(err)
	}
	for _, spelling := range []string{
		"git@github.com:acme/widgets.git",
		"https://github.com/acme/widgets",
		"ssh://git@github.com/acme/widgets.git",
	} {
		id, name, err := s.RepositoryByAddress(spelling)
		if err != nil || name != "widgets" || id == 0 {
			t.Errorf("%s -> %d, %q, %v", spelling, id, name, err)
		}
	}
	if _, _, err := s.RepositoryByAddress("git@github.com:someone/else.git"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unconfigured repository = %v, want ErrNotFound", err)
	}
}

func TestEnsureBranchAndItsSource(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	id, _, err := s.RepositoryByAddress("https://git.example.org/p")
	if err != nil {
		t.Fatal(err)
	}

	// A branch the dashboard added keeps its source.
	monitored, err := s.EnsureBranch(id, "main")
	if err != nil {
		t.Fatal(err)
	}
	if monitored.Source != SourceDashboard {
		t.Errorf("main is %q, want %q", monitored.Source, SourceDashboard)
	}
	// One it did not is the request's.
	requested, err := s.EnsureBranch(id, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	if requested.Source != SourceRequest {
		t.Errorf("pr-42 is %q, want %q", requested.Source, SourceRequest)
	}
	// Asking again returns the same branch rather than another.
	again, _ := s.EnsureBranch(id, "pr-42")
	if again.ID != requested.ID {
		t.Errorf("pr-42 came back as %d, was %d", again.ID, requested.ID)
	}
	// A disabled branch stays so when asked for again.
	if err := s.SetBranchDisabled(monitored.ID, true); err != nil {
		t.Fatal(err)
	}
	if again, err := s.EnsureBranch(id, "main"); err != nil || !again.Disabled {
		t.Errorf("a disabled branch asked for again came back disabled=%v, err=%v", again.Disabled, err)
	}

	// The listings can be asked for one kind or the other.
	all, _ := s.Summaries(Everywhere, "")
	added, _ := s.Summaries(Everywhere, SourceDashboard)
	req, _ := s.Summaries(Everywhere, SourceRequest)
	if len(all) != 2 || len(added) != 1 || len(req) != 1 {
		t.Errorf("summaries: all=%d dashboard=%d request=%d", len(all), len(added), len(req))
	}
	if added[0].Branch.Name != "main" || req[0].Branch.Name != "pr-42" {
		t.Errorf("filtered summaries = %q, %q", added[0].Branch.Name, req[0].Branch.Name)
	}
}

func TestPruneBranchesDropsSpentRequests(t *testing.T) {
	s := open(t)
	seed(t, s, "p", "main")
	id, _, _ := s.RepositoryByAddress("https://git.example.org/p")
	requested, _ := s.EnsureBranch(id, "pr-42")
	checked, _ := s.EnsureBranch(id, "pr-43")
	check, _ := s.QueueCheck(checked.ID, TriggerRequest)
	if err := s.CompleteCheck(check, Result{Revision: "c"}); err != nil {
		t.Fatal(err)
	}

	n, err := s.PruneBranches()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("pruned %d branches, want the one with no checks", n)
	}
	if _, err := s.FindBranch("p", "pr-42"); !errors.Is(err, ErrNotFound) {
		t.Error("the spent requested branch is still there")
	}
	if _, err := s.FindBranch("p", "pr-43"); err != nil {
		t.Error("a requested branch with a check was pruned")
	}
	// A configured branch with no checks is not the pruner's to take.
	if _, err := s.FindBranch("p", "main"); err != nil {
		t.Error("a configured branch was pruned")
	}
	_ = requested
}
