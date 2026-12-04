package notify

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// failsFor fails the sends to one address, and keeps the others.
type failsFor struct {
	fake
	address string
}

func (f *failsFor) Send(ctx context.Context, to string, m Message) error {
	if to == f.address {
		return errors.New("connection refused")
	}
	return f.fake.Send(ctx, to, m)
}

// Each kind of message goes to the other targets when one fails, says which failed, and
// counts both.
func TestAFailedSendIsReportedAndTheOthersStillGo(t *testing.T) {
	for _, c := range []struct {
		kind string
		send func(n *Notifier, s *store.Store, b store.Branch) error
	}{
		{"check", func(n *Notifier, s *store.Store, b store.Branch) error {
			checked := check(t, s, b, appeared...)
			found, err := s.Findings(checked.ID, "")
			if err != nil {
				t.Fatal(err)
			}
			return n.Notify(context.Background(), checked, b, found)
		}},
		{"advisory", func(n *Notifier, s *store.Store, b store.Branch) error {
			m := store.AdvisoryMatch{BranchID: b.ID, Finding: store.Finding{OSVID: "GHSA-1", Ecosystem: "npm",
				Package: "lodash", Version: "4.17.20", Severity: store.SeverityHigh}}
			m.ID, _, _ = s.RecordMatch(m)
			return n.NotifyMatches(context.Background(), b, []store.AdvisoryMatch{m})
		}},
		{"article", func(n *Notifier, s *store.Store, b store.Branch) error {
			id, _ := s.AddArticle(store.Article{Source: "oss-security", GUID: "g", URL: "https://example.org/1",
				Title: "A vulnerability", State: store.ArticlePending})
			s.ArticleExtracted(id, "ollama:model", "", store.Extraction{Vulnerability: true, Severity: "high",
				IDs: []string{"CVE-2026-9"}})
			article, _ := s.Article(id)
			m := store.ArticleMatch{ArticleID: id, BranchID: b.ID, Ecosystem: "npm", Package: "lodash", Version: "4.17.20"}
			m.ID, _, _ = s.RecordArticleMatch(m)
			return n.NotifyArticleMatches(context.Background(), b, article, []store.ArticleMatch{m})
		}},
		{"exploited", func(n *Notifier, s *store.Store, b store.Branch) error {
			check(t, s, b, log4j)
			listLog4j(t, s)
			items, err := s.Exploited(b.ID)
			if err != nil {
				t.Fatal(err)
			}
			return n.NotifyExploited(context.Background(), b, items)
		}},
	} {
		t.Run(c.kind, func(t *testing.T) {
			transport := &failsFor{address: "a@example.org"}
			n, s, b := setup(t, transport, "a@example.org", "b@example.org")
			n.Metrics = metrics.New()
			err := c.send(n, s, b)
			if err == nil || !strings.Contains(err.Error(), "notifying: a@example.org: connection refused") {
				t.Fatalf("err = %v", err)
			}
			if len(transport.messages) != 1 || transport.messages[0].to != "b@example.org" {
				t.Fatalf("sent = %+v", transport.messages)
			}
			var exposition bytes.Buffer
			n.Metrics.Write(metrics.NewWriter(&exposition))
			for _, result := range []string{"failed", "ok"} {
				want := `saarbar_notifications_total{kind="` + c.kind + `",medium="email",result="` + result + `"} 1`
				if !strings.Contains(exposition.String(), want) {
					t.Errorf("no %s in:\n%s", want, exposition.String())
				}
			}
		})
	}
}

// A target of a medium the server has no transport for is passed over.
func TestATargetWithNoTransportIsPassedOver(t *testing.T) {
	transport := &fake{}
	n, s, b := setup(t, transport, "a@example.org")
	if _, err := s.AddTarget(b.ID, store.MediumGoogleChat, "https://chat.example.org/hook"); err != nil {
		t.Fatal(err)
	}
	checked := check(t, s, b, appeared...)
	found, _ := s.Findings(checked.ID, "")
	if err := n.Notify(context.Background(), checked, b, found); err != nil {
		t.Fatal(err)
	}
	if len(transport.messages) != 1 || transport.messages[0].to != "a@example.org" {
		t.Errorf("sent = %+v", transport.messages)
	}
}
