package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

type sent struct {
	to string
	Message
}

type fake struct {
	messages []sent
	err      error
}

func (f *fake) Send(_ context.Context, to string, m Message) error {
	if f.err != nil {
		return f.err
	}
	f.messages = append(f.messages, sent{to, m})
	return nil
}

func setup(t *testing.T, transport Transport, addresses ...string) (*Notifier, *store.Store, store.Branch) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "acme-api", "u")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	b, _ := s.FindBranch("acme-api", "main")
	for _, a := range addresses {
		if _, err := s.AddTarget(b.ID, store.MediumEmail, a); err != nil {
			t.Fatal(err)
		}
	}
	n := &Notifier{
		Store:      s,
		Transports: map[string]Transport{store.MediumEmail: transport},
		BaseURL:    "https://saarbar.example.org",
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return n, s, b
}

func check(t *testing.T, s *store.Store, b store.Branch, findings ...store.Finding) store.Check {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	sha := "0123456789abcdef"
	if err := s.CompleteCheck(id, store.Result{Revision: sha, Findings: findings}); err != nil {
		t.Fatal(err)
	}
	c, _ := s.Check(id)
	return c
}

var appeared = []store.Finding{
	{OSVID: "GHSA-1", Ecosystem: "npm", Package: "lodash", Version: "4.17.15",
		FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Command injection"},
	{OSVID: "RUSTSEC-1", Ecosystem: "crates.io", Package: "time", Version: "0.1.44",
		Severity: store.SeverityCritical},
}

func TestNotifyEachTargetOnce(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "a@example.org", "b@example.org")
	c := check(t, s, b, appeared...)

	if err := n.Notify(context.Background(), c, b, appeared); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 2 {
		t.Fatalf("sent %d messages, want one per target", len(f.messages))
	}
	m := f.messages[0]
	if !strings.Contains(m.Subject, "acme-api/main") ||
		!strings.Contains(m.Subject, "1 critical") || !strings.Contains(m.Subject, "1 high") {
		t.Errorf("subject = %q", m.Subject)
	}
	// A finding is its severity, its package and its summary, or its id without one; the
	// link opens the check on its branch's page.
	link := fmt.Sprintf("https://saarbar.example.org/dashboard/acme-api/main#check=%d", c.ID)
	want := fmt.Sprintf(`2 new vulnerabilities in acme-api (main).

Checked at %s.
Totals for this check: 1 critical, 1 high, 0 medium, 0 low, 0 unknown.

  [critical] time - RUSTSEC-1
  [high] lodash - Command injection

%s
`, c.QueuedAt, link)
	if m.Text != want {
		t.Errorf("text =\n%s\nwant\n%s", m.Text, want)
	}
	// The card colours the totals above zero only.
	for _, want := range []string{
		`<font color="#dd24e0"><b>1 critical</b></font>`,
		`<font color="#ff2b3d"><b>1 high</b></font>`,
		", 0 medium, 0 low, 0 unknown.",
		"<br>[high] lodash - Command injection",
		`<a href="` + link + `">`,
	} {
		if !strings.Contains(m.HTML, want) {
			t.Errorf("card is missing %q:\n%s", want, m.HTML)
		}
	}
	if strings.Contains(m.Text, "<font") {
		t.Error("the text carries colours")
	}

	// A replay after a restart does not send again.
	if err := n.Notify(context.Background(), c, b, appeared); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 2 {
		t.Errorf("sent %d messages after a replay, want the claim to hold", len(f.messages))
	}
}

func TestNotifySingularSubjectAndBody(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f, "a@example.org")
	one := appeared[:1]
	c := check(t, s, b, one...)
	if err := n.Notify(context.Background(), c, b, one); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.messages[0].Text, "1 new vulnerability in acme-api (main).\n\nChecked") {
		t.Errorf("text = %q", f.messages[0].Text)
	}
}

func TestNotifyReportsTransportFailure(t *testing.T) {
	f := &fake{err: errors.New("connection refused")}
	n, s, b := setup(t, f, "a@example.org")
	c := check(t, s, b, appeared...)

	err := n.Notify(context.Background(), c, b, appeared)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("Notify = %v, want the transport failure reported", err)
	}
	var sentAt, errText *string
	row := s.DB().QueryRow(`SELECT sent_at, error FROM notification WHERE check_run_id = ?`, c.ID)
	if err := row.Scan(&sentAt, &errText); err != nil {
		t.Fatal(err)
	}
	if sentAt != nil || errText == nil || !strings.Contains(*errText, "connection refused") {
		t.Errorf("notification row = %v, %v; want the failure recorded", sentAt, errText)
	}
}

func TestNotifyWithoutTargets(t *testing.T) {
	f := &fake{}
	n, s, b := setup(t, f)
	c := check(t, s, b, appeared...)
	if err := n.Notify(context.Background(), c, b, appeared); err != nil {
		t.Fatal(err)
	}
	if len(f.messages) != 0 {
		t.Errorf("sent %d messages with no target configured", len(f.messages))
	}
}

func TestMessageHeaders(t *testing.T) {
	m := message("from@example.org", "to@example.org", "subject", "line one\nline two")
	for _, want := range []string{"From: from@example.org\r\n", "To: to@example.org\r\n",
		"Subject: subject\r\n", "Content-Type: text/plain; charset=utf-8\r\n\r\n",
		"line one\r\nline two"} {
		if !strings.Contains(m, want) {
			t.Errorf("message is missing %q:\n%q", want, m)
		}
	}
}

// Each target goes to the transport of its medium, and a failed webhook is logged and
// recorded by its label, never by its URL.
func TestNotifyByMediumWithoutGivingTheWebhook(t *testing.T) {
	mail := &fake{}
	chat := &fake{err: errors.New("503 Service Unavailable")}
	n, s, b := setup(t, mail, "a@example.org")
	var logged bytes.Buffer
	n.Log = slog.New(slog.NewTextHandler(&logged, nil))
	n.Transports[store.MediumGoogleChat] = chat
	if _, err := s.AddTarget(b.ID, store.MediumGoogleChat, canonical); err != nil {
		t.Fatal(err)
	}
	c := check(t, s, b, appeared...)

	notifyErr := n.Notify(context.Background(), c, b, appeared)
	if notifyErr == nil || !strings.Contains(notifyErr.Error(), "space "+space) {
		t.Fatalf("Notify = %v, want the webhook failure reported by its space", notifyErr)
	}
	if len(mail.messages) != 1 {
		t.Errorf("sent %d e-mails, want 1", len(mail.messages))
	}
	rows, err := s.DB().Query(`SELECT coalesce(error, '') FROM notification WHERE check_run_id = ?`, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var recorded []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		recorded = append(recorded, e)
	}
	for _, text := range append(recorded, notifyErr.Error(), logged.String()) {
		if strings.Contains(text, key) || strings.Contains(text, "token=") {
			t.Errorf("the webhook URL is given in %q", text)
		}
	}
}

func TestNotifyMatchesOncePerTarget(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org", "b@example.org")
	record := func(id string, m store.AdvisoryMatch) store.AdvisoryMatch {
		m.BranchID, m.OSVID = b.ID, id
		m.ID, _, _ = s.RecordMatch(m)
		return m
	}
	first := record("GHSA-lodash", store.AdvisoryMatch{Finding: store.Finding{
		Aliases: []string{"CVE-2026-1000"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		FixedVersion: "4.17.21", Severity: store.SeverityCritical, Summary: "Prototype pollution",
		SourcePath: "package-lock.json"}})
	odd := record("MAL-2026-1", store.AdvisoryMatch{Undetermined: true, Finding: store.Finding{
		Ecosystem: "npm", Package: "evil", Version: "weird", Severity: store.SeverityUnknown}})

	if err := n.NotifyMatches(context.Background(), b, []store.AdvisoryMatch{first, odd}); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 2 {
		t.Fatalf("sent %d messages, want one per target", len(transport.messages))
	}
	m := transport.messages[0]
	if m.Subject != "[saarbar] acme-api/main: new advisories, 1 critical, 1 unknown" {
		t.Errorf("subject = %q", m.Subject)
	}
	for _, want := range []string{"2 advisories published since the last check of acme-api (main)",
		"[critical] npm lodash 4.17.20 (package-lock.json) - Prototype pollution",
		"GHSA-lodash, CVE-2026-1000; fixed in 4.17.21", "https://osv.dev/vulnerability/GHSA-lodash",
		"could not be compared", "https://saarbar.example.org/advisories"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, m.Text)
		}
	}
	if !strings.Contains(m.HTML, `<a href="https://osv.dev/vulnerability/GHSA-lodash">GHSA-lodash</a>`) {
		t.Errorf("card = %s", m.HTML)
	}

	// Sent once: a second notification of the same matches sends nothing.
	n.NotifyMatches(context.Background(), b, []store.AdvisoryMatch{first, odd})
	if len(transport.messages) != 2 {
		t.Errorf("sent %d messages after notifying again, want 2", len(transport.messages))
	}
}

func TestNotifyArticleMatches(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	id, _ := s.AddArticle(store.Article{Source: "oss-security", GUID: "g", URL: "https://example.org/1",
		Title: "CVE-2026-9: prototype pollution in lodash", State: store.ArticlePending})
	s.ArticleExtracted(id, "ollama:gpt-oss:20b", "", store.Extraction{Vulnerability: true,
		Summary: "Prototype pollution.", Severity: "high", IDs: []string{"CVE-2026-9"}})
	article, _ := s.Article(id)
	m := store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm", Package: "lodash",
		Version: "4.17.20", SourcePath: "package-lock.json", FixedVersion: "4.17.21"}
	m.ID, _, _ = s.RecordArticleMatch(m)
	odd := store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "Go", Package: "frob",
		Version: "2.3.0", Undetermined: true}
	odd.ID, _, _ = s.RecordArticleMatch(odd)

	if err := n.NotifyArticleMatches(context.Background(), b, article, []store.ArticleMatch{m, odd}); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 1 {
		t.Fatalf("sent %d messages", len(transport.messages))
	}
	msg := transport.messages[0]
	if msg.Subject != "[saarbar] acme-api/main: unconfirmed, CVE-2026-9: prototype pollution in lodash" {
		t.Errorf("subject = %q", msg.Subject)
	}
	for _, want := range []string{"Unconfirmed: an article from oss-security", "ollama:gpt-oss:20b",
		"https://example.org/1", "Severity: high (CVE-2026-9)",
		"npm lodash 4.17.20 (package-lock.json); fixed in 4.17.21", "check it by hand",
		"https://saarbar.example.org/articles"} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, msg.Text)
		}
	}
	n.NotifyArticleMatches(context.Background(), b, article, []store.ArticleMatch{m, odd})
	if len(transport.messages) != 1 {
		t.Error("a match was sent twice")
	}
	if strings.Contains(msg.Text, "historical") {
		t.Errorf("a match made when its article was read says it is historical:\n%s", msg.Text)
	}
}

func TestAMatchFoundInTheArticlesAlreadyReadSaysSo(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	id, _ := s.AddArticle(store.Article{Source: "oss-security", GUID: "g", URL: "https://example.org/1",
		Title: "left-pad flaw", Published: "2026-01-02T03:04:05Z", State: store.ArticlePending})
	s.ArticleExtracted(id, "ollama:gpt-oss:20b", "", store.Extraction{Vulnerability: true, Severity: "critical"})
	article, _ := s.Article(id)
	m := store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm", Package: "left-pad",
		Version: "1.2.0", FixedVersion: "1.3.0", Origin: store.OriginInventory, MatchedAt: "2026-12-09T10:00:00Z"}
	m.ID, _, _ = s.RecordArticleMatch(m)
	if err := n.NotifyArticleMatches(context.Background(), b, article, []store.ArticleMatch{m}); err != nil {
		t.Fatal(err)
	}
	msg := transport.messages[0]
	if msg.Subject != "[saarbar] acme-api/main: unconfirmed, historical, left-pad flaw" {
		t.Errorf("subject = %q", msg.Subject)
	}
	for _, want := range []string{"Detection: historical intelligence", "Published: 2026-01-02",
		"Detected: 2026-12-09", "npm left-pad 1.2.0; fixed in 1.3.0", "Severity: critical"} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, msg.Text)
		}
	}
	for _, want := range []string{"historical intelligence", "Published: 2026-01-02", "Detected: 2026-12-09"} {
		if !strings.Contains(msg.HTML, want) {
			t.Errorf("card lacks %q:\n%s", want, msg.HTML)
		}
	}
}

// listLog4j has CISA list log4j's CVE, and FIRST score it and another.
func listLog4j(t *testing.T, s *store.Store) {
	t.Helper()
	if err := s.ReplaceKEV([]store.KEVEntry{{CVE: "CVE-2021-44228", KEV: store.KEV{DateAdded: "2021-12-10",
		Ransomware: true}}}); err != nil {
		t.Fatal(err)
	}
	s.ReplaceEPSS(func(add func(string, store.EPSS) error) error {
		add("CVE-2021-44228", store.EPSS{Score: 0.94358, Percentile: 0.99958})
		return add("CVE-2026-0001", store.EPSS{Score: 0.42, Percentile: 0.97})
	})
}

var log4j = store.Finding{OSVID: "GHSA-jfh8", Aliases: []string{"CVE-2021-44228"}, Ecosystem: "Maven",
	Package: "log4j-core", Version: "2.14.1", FixedVersion: "2.15.0", Severity: store.SeverityHigh,
	Summary: "Remote code execution"}

func TestWhatIsExploitedIsListedFirstAndToldOnce(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	listLog4j(t, s)
	likely := store.Finding{OSVID: "GHSA-likely", Aliases: []string{"CVE-2026-0001"}, Ecosystem: "npm",
		Package: "express", Version: "4.0.0", Severity: store.SeverityCritical, Summary: "Path traversal"}
	unscored := store.Finding{OSVID: "GHSA-cold", Ecosystem: "npm", Package: "debug", Version: "2.0.0",
		Severity: store.SeverityCritical, Summary: "ReDoS"}
	c := check(t, s, b, unscored, log4j, likely)
	found, _ := s.Findings(c.ID, "")
	if err := n.Notify(context.Background(), c, b, found); err != nil {
		t.Fatal(err)
	}
	m := transport.messages[0]
	if m.Subject != "[saarbar] acme-api/main: known exploited, 2 critical, 1 high" {
		t.Errorf("subject = %q", m.Subject)
	}
	// Known exploited first, though only high; then the critical FIRST scores likelier.
	exploited := strings.Index(m.Text, "[high] [known exploited] log4j-core - Remote code execution")
	scored := strings.Index(m.Text, "[critical] express - Path traversal")
	cold := strings.Index(m.Text, "[critical] debug - ReDoS")
	if exploited < 0 || scored < exploited || cold < scored {
		t.Errorf("order: exploited at %d, scored at %d, unscored at %d:\n%s", exploited, scored, cold, m.Text)
	}
	for _, want := range []string{
		"CISA lists CVE-2021-44228 as exploited since 2021-12-10, in ransomware too; EPSS 94%, 99th percentile",
		"EPSS 42% for CVE-2026-0001, 97th percentile"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, m.Text)
		}
	}
	if !strings.Contains(m.HTML, `<font color="#8b0000"><b>[known exploited]</b></font>`) {
		t.Errorf("card = %s", m.HTML)
	}

	// The check told the target: log4j is not told again on its own.
	items, _ := s.Exploited(b.ID)
	if len(items) != 1 {
		t.Fatalf("exploited = %+v", items)
	}
	if err := n.NotifyExploited(context.Background(), b, items); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 1 {
		t.Errorf("told again: %q", transport.messages[1].Subject)
	}
}

func TestNotifyExploited(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org", "b@example.org")
	check(t, s, b, log4j)
	// CISA lists it after the check notified.
	listLog4j(t, s)
	items, _ := s.Exploited(b.ID)
	article := &store.Article{URL: "https://news.example.org/log4shell", Extraction: store.Extraction{
		Summary: "Log4Shell in a fork", IDs: []string{"CVE-2021-44228"}}}
	items = append(items, store.ExploitedItem{Article: article, Finding: store.Finding{OSVID: "CVE-2021-44228",
		Ecosystem: "Maven", Package: "log4j-fork", Version: "1.0", Severity: store.SeverityUnknown,
		Summary: article.Summary, Exploitation: items[0].Exploitation}})
	if err := n.NotifyExploited(context.Background(), b, items); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 2 {
		t.Fatalf("sent %d messages, want one per target", len(transport.messages))
	}
	m := transport.messages[0]
	if m.Subject != "[saarbar] acme-api/main: known exploited, CVE-2021-44228" {
		t.Errorf("subject = %q", m.Subject)
	}
	for _, want := range []string{
		"Known exploited: CISA lists 2 vulnerabilities that acme-api (main) installs as exploited in the wild.",
		"[high] Maven log4j-core 2.14.1 - Remote code execution",
		"CISA lists CVE-2021-44228 as exploited since 2021-12-10, in ransomware too; EPSS 94%, 99th percentile; fixed in 2.15.0",
		"https://osv.dev/vulnerability/GHSA-jfh8",
		"[unknown] [unconfirmed] Maven log4j-fork 1.0 - Log4Shell in a fork",
		"https://news.example.org/log4shell",
		"https://saarbar.example.org/dashboard/acme-api/main"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("text lacks %q:\n%s", want, m.Text)
		}
	}
	n.NotifyExploited(context.Background(), b, items)
	if len(transport.messages) != 2 {
		t.Errorf("sent %d messages after telling again, want 2", len(transport.messages))
	}
}

func TestAnAdvisorySaysWhichArticleReportedItFirst(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	id, _ := s.AddArticle(store.Article{Source: "oss-security", GUID: "g", URL: "https://seclists.org/1",
		Title: "lodash flaw", State: store.ArticlePending})
	s.ArticleExtracted(id, "openai:m", "", store.Extraction{Vulnerability: true, IDs: []string{"cve-2026-1000"}})
	s.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20"})
	article, _ := s.Article(id)
	m := store.AdvisoryMatch{BranchID: b.ID, Finding: store.Finding{OSVID: "GHSA-lodash",
		Aliases: []string{"CVE-2026-1000"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		Severity: store.SeverityHigh}}
	m.ID, _, _ = s.RecordMatch(m)
	if err := n.NotifyMatches(context.Background(), b, []store.AdvisoryMatch{m}); err != nil {
		t.Fatal(err)
	}
	want := "First reported, unconfirmed, by oss-security on " + strings.SplitN(article.SeenAt, "T", 2)[0] + ": lodash flaw"
	if got := transport.messages[0]; !strings.Contains(got.Text, want) ||
		!strings.Contains(got.HTML, `<a href="https://seclists.org/1">lodash flaw</a>`) {
		t.Errorf("message lacks %q:\n%s\n%s", want, got.Text, got.HTML)
	}
}

func TestADismissedThreatIsNotNotifiedUnlessExploited(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	c := check(t, s, b, log4j)
	s.AddTriage(b.ID, store.Triage{IDs: []string{"CVE-2021-44228"}, Action: store.TriageDismiss,
		Reason: "JNDI lookups disabled", By: "ana@example.org"})
	found, _ := s.Findings(c.ID, "")
	if err := n.Notify(context.Background(), c, b, found); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 0 {
		t.Fatalf("a dismissed threat was notified: %q", transport.messages[0].Subject)
	}
	// CISA lists it: told nonetheless, saying it was dismissed.
	listLog4j(t, s)
	items, _ := s.Exploited(b.ID)
	n.NotifyExploited(context.Background(), b, items)
	if len(transport.messages) != 1 || !strings.Contains(transport.messages[0].Text,
		"Dismissed on ") || !strings.Contains(transport.messages[0].Text, "by ana@example.org: JNDI lookups disabled. Known to be exploited, it is told nonetheless.") {
		t.Errorf("messages = %+v", transport.messages)
	}
}
