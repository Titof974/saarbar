package httpapi

import (
	"cmp"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// levelRank orders the severities, the worst first; one the articles do not give is last.
func levelRank(level string) int {
	if i := slices.Index([]string{"critical", "high", "medium", "low"}, strings.ToLower(level)); i >= 0 {
		return i
	}
	return 4
}

// worse is the worse of two severities, "unknown" when neither is given.
func worse(a, b string) string {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if levelRank(b) < levelRank(a) {
		a = b
	}
	if levelRank(a) == 4 {
		return "unknown"
	}
	return a
}

// boolFirst orders a true before a false: -1 for the one that is set.
func boolFirst(set bool) int {
	if set {
		return -1
	}
	return 1
}

// boolCompare orders false before true.
func boolCompare(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// weekPackages counts the articles reporting each package, the most reported first.
func weekPackages(articles []store.Article, matched map[string]bool) []WeekPackage {
	by := map[string]*WeekPackage{}
	for _, a := range articles {
		if a.State != store.ArticleExtracted || !a.Vulnerability {
			continue
		}
		seen := map[string]bool{}
		for _, p := range a.Packages {
			name := strings.TrimSpace(p.Name)
			key := p.Ecosystem + "\x00" + name
			if name == "" || seen[key] {
				continue
			}
			seen[key] = true
			if by[key] == nil {
				by[key] = &WeekPackage{Ecosystem: p.Ecosystem, Name: name, Matched: matched[key]}
			}
			by[key].Articles++
		}
	}
	out := make([]WeekPackage, 0, len(by))
	for _, p := range by {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b WeekPackage) int {
		return cmp.Or(cmp.Compare(b.Articles, a.Articles), boolCompare(b.Matched, a.Matched),
			cmp.Compare(a.Ecosystem+a.Name, b.Ecosystem+b.Name))
	})
	if len(out) > maxWeekPackages {
		out = out[:maxWeekPackages]
	}
	return out
}

// weekSources counts what each source gave, the one with the most vulnerabilities first.
func weekSources(articles []store.Article) []WeekSource {
	by := map[string]*WeekSource{}
	for _, a := range articles {
		if by[a.Source] == nil {
			by[a.Source] = &WeekSource{Source: a.Source}
		}
		by[a.Source].Seen++
		if a.State == store.ArticleExtracted && a.Vulnerability {
			by[a.Source].Vulnerabilities++
		}
	}
	out := make([]WeekSource, 0, len(by))
	for _, s := range by {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b WeekSource) int {
		return cmp.Or(cmp.Compare(b.Vulnerabilities, a.Vulnerabilities), cmp.Compare(b.Seen, a.Seen),
			cmp.Compare(a.Source, b.Source))
	})
	return out
}

// Shown is what a line of the page lists of something: the first few Items, and how many
// More are left out.
type Shown[T any] struct {
	Items []T
	More  int
}

func shown[T any](list []T, n int) Shown[T] {
	if len(list) <= n {
		return Shown[T]{Items: list}
	}
	return Shown[T]{Items: list[:n], More: len(list) - n}
}

// ShownIDs, ShownPackages, ShownProducts and ShownArticles are what the page lists of a vulnerability,
// the rest counted; the API answers them all.
func (v WeekVulnerability) ShownIDs() Shown[string]           { return shown(v.IDs, 6) }
func (v WeekVulnerability) ShownPackages() Shown[string]      { return shown(v.Packages, 6) }
func (v WeekVulnerability) ShownProducts() Shown[string]      { return shown(v.Products, 4) }
func (v WeekVulnerability) ShownArticles() Shown[WeekArticle] { return shown(v.Articles, 5) }
