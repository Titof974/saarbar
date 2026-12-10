package quality

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// The assessment of every project is kept for its TTL and made again after it, and each
// caller has threats of its own to set the maturity of.
func TestAnAssessmentIsKeptAWhile(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	read := func(source string) {
		id, _ := s.AddArticle(store.Article{Source: source, GUID: source, State: store.ArticlePending})
		if err := s.ArticleExtracted(id, "test:model", "p", store.Extraction{Vulnerability: true,
			IDs: []string{"CVE-2026-1"}}); err != nil {
			t.Fatal(err)
		}
	}
	read("first")
	c := &Cache{Store: s, TTL: time.Minute}
	at := time.Now()
	a, err := c.Assess(s, store.Everywhere, at)
	if err != nil || len(a.Sources) != 1 {
		t.Fatalf("assessment = %+v, %v", a, err)
	}

	read("second")
	if a, _ := c.Assess(s, store.Everywhere, at.Add(30*time.Second)); len(a.Sources) != 1 {
		t.Errorf("within its TTL, the assessment was made again: %d sources", len(a.Sources))
	}
	if a, _ := c.Assess(s, store.Everywhere, at.Add(2*time.Minute)); len(a.Sources) != 2 {
		t.Errorf("past its TTL, the assessment was kept: %d sources", len(a.Sources))
	}
	// A clock set back makes it again rather than keep one from the future.
	if a, _ := c.Assess(s, store.Everywhere, at.Add(-time.Hour)); a == nil {
		t.Error("no assessment for a clock set back")
	}

	one, _ := c.Assess(s, store.Everywhere, at.Add(2*time.Minute))
	other, _ := c.Assess(s, store.Everywhere, at.Add(2*time.Minute))
	if len(one.Threats) > 0 && len(one.Threats[0].Branches) > 0 && &one.Threats[0].Branches[0] == &other.Threats[0].Branches[0] {
		t.Error("two callers share a threat's branches")
	}
	if &one.Threats == &other.Threats {
		t.Error("two callers share the threats")
	}

	// A nil cache assesses anew; a narrower scope has its own threats.
	if a, err := (*Cache)(nil).Assess(s, store.Everywhere, at); err != nil || len(a.Sources) != 2 {
		t.Errorf("nil cache = %+v, %v", a, err)
	}
	if a, err := c.Assess(s, store.Within(999), at.Add(2*time.Minute)); err != nil || len(a.Threats) != 0 || len(a.Sources) != 2 {
		t.Errorf("a project of nothing = %+v, %v", a, err)
	}
}
