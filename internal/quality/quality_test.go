package quality

import (
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

var at = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

func value(t *testing.T, s Score) int {
	t.Helper()
	if s.Value == nil {
		t.Fatalf("score not evaluated: %+v", s)
	}
	return *s.Value
}

func TestBands(t *testing.T) {
	for v, want := range map[int]string{0: Poor, 39: Poor, 40: Limited, 59: Limited, 60: Good, 79: Good, 80: Strong, 100: Strong} {
		if got := Band(v); got != want {
			t.Errorf("Band(%d) = %s, want %s", v, got, want)
		}
	}
}

func article(id int64, source string, ids []string, links []string) store.Article {
	return store.Article{ID: id, Source: source, State: store.ArticleExtracted, Published: "2026-10-24T10:00:00Z",
		SeenAt: "2026-10-24T12:00:00Z", Fingerprint: "00ff", Links: links, Extraction: store.Extraction{
			Vulnerability: true, Summary: "A flaw.", Severity: "high", IDs: ids,
			Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}}}
}

func TestArticleScoresWhatItGives(t *testing.T) {
	rich := article(1, "a", []string{"CVE-2026-1"}, []string{"x", "y", "z"})
	vague := store.Article{ID: 2, State: store.ArticleExtracted, SeenAt: "2026-10-24T12:00:00Z",
		Extraction: store.Extraction{Vulnerability: true, Packages: []store.ArticlePackage{{Name: "lodash"}}}}
	r, v := Article(rich, ArticleFacts{Confirmed: true}, at), Article(vague, ArticleFacts{}, at)
	if value(t, r) < 80 || value(t, v) >= 40 || r.Band != Strong || v.Band != Poor {
		t.Errorf("rich %d %s, vague %d %s", value(t, r), r.Band, value(t, v), v.Band)
	}
	// Same evidence, same policy: same score.
	if again := Article(rich, ArticleFacts{Confirmed: true}, at); value(t, again) != value(t, r) || again.Explanation != r.Explanation {
		t.Error("the same article scored twice differs")
	}
	if c := Article(rich, ArticleFacts{Contradict: true}, at); value(t, c) >= value(t, r) {
		t.Error("a database contradicting the article's fix did not lower it")
	}
	if n := Article(store.Article{ID: 3, State: store.ArticleExtracted}, ArticleFacts{}, at); n.Value != nil || n.Band != NotEvaluated {
		t.Errorf("an article reporting nothing = %+v", n)
	}
	if r.Policy != Policy || r.EvaluatedAt != "2026-10-25T12:00:00Z" || len(r.Evidence) != 1 {
		t.Errorf("score lacks its policy, time or evidence: %+v", r)
	}
}

func TestASourceOnAShortRecordIsProvisional(t *testing.T) {
	var arts []store.Article
	confirmed := map[int64]bool{}
	for i := int64(1); i <= 6; i++ {
		arts = append(arts, article(i, "good", []string{"CVE-2026-1"}, []string{"x"}))
		confirmed[i] = true
	}
	long := Source("good", SourceRecord{Articles: arts, Confirmed: confirmed}, at)
	short := Source("good", SourceRecord{Articles: arts[:2], Confirmed: confirmed}, at)
	if long.Provisional || !short.Provisional || value(t, long) < 80 {
		t.Errorf("long %+v, short provisional %v", long, short.Provisional)
	}
	if n := Source("none", SourceRecord{}, at); n.Band != NotEvaluated {
		t.Errorf("a source with no report = %s", n.Band)
	}
}

func threat(articles int, lineages int) store.Threat {
	t := store.Threat{ID: "CVE-2026-1", IDs: []string{"CVE-2026-1"}, Lineages: lineages,
		Branches: []store.ThreatBranch{{Packages: []store.ThreatPackage{{Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21"}}}}}
	for i := 0; i < articles; i++ {
		t.Articles = append(t.Articles, store.ThreatArticle{ID: int64(i + 1), Source: "news"})
	}
	return t
}

func TestAThreatCountsLineagesNotArticles(t *testing.T) {
	sources := map[string]Score{}
	one, many := Threat(threat(1, 1), sources, at), Threat(threat(8, 1), sources, at)
	if value(t, one) != value(t, many) {
		t.Errorf("eight articles of one story scored %d, one article %d", value(t, many), value(t, one))
	}
	if two := Threat(threat(2, 2), sources, at); value(t, two) <= value(t, one) {
		t.Error("a second independent lineage did not raise the score")
	}
	confirmed := threat(1, 1)
	confirmed.Confirmed = true
	if value(t, Threat(confirmed, sources, at)) <= value(t, one) {
		t.Error("a database's record did not raise the score")
	}
	contradicted := threat(1, 1)
	contradicted.Contradictions = []string{"the fix for lodash 4.17.20: a says 1; b says 2"}
	if value(t, Threat(contradicted, sources, at)) >= value(t, one) {
		t.Error("a contradiction did not lower the score")
	}
}

func TestAProvisionalSourceBringsAThreatLittle(t *testing.T) {
	strong := 95
	provisional := map[string]Score{"news": {Value: &strong, Band: Strong, Provisional: true}}
	established := map[string]Score{"news": {Value: &strong, Band: Strong}}
	p, e := Threat(threat(1, 1), provisional, at), Threat(threat(1, 1), established, at)
	var pc, ec int
	for i, c := range p.Components {
		if c.Name == "source quality" {
			pc, ec = *c.Value, *e.Components[i].Value
		}
	}
	if pc != provisionalCap || ec != strong {
		t.Errorf("source quality: provisional %d, established %d", pc, ec)
	}
}
