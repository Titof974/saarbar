package httpapi

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// joinArticles joins the articles reporting a vulnerability into one group per
// vulnerability: two articles are one when they share an identifier, a CVE and a GHSA of
// one flaw included, or belong to one family, which tells one story.  The groups come in
// the order of their first article.
func joinArticles(articles []store.Article) [][]*store.Article {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if p, ok := parent[x]; ok && p != x {
			parent[x] = find(p)
			return parent[x]
		}
		parent[x] = x
		return x
	}
	union := func(a, b string) { parent[find(a)] = find(b) }
	var read []*store.Article
	for i := range articles {
		a := &articles[i]
		if a.State != store.ArticleExtracted || !a.Vulnerability {
			continue
		}
		read = append(read, a)
		self := articleKey(a.ID)
		find(self)
		if ids := validIDs(a.IDs); len(ids) <= maxJoiningIDs {
			for _, id := range ids {
				union(self, "id:"+id)
			}
		}
		union(self, "family:"+strconv.FormatInt(cmp.Or(a.Family, a.ID), 10))
	}
	at := map[string]int{}
	var groups [][]*store.Article
	for _, a := range read {
		root := find(articleKey(a.ID))
		i, ok := at[root]
		if !ok {
			i = len(groups)
			at[root] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], a)
	}
	return groups
}

// groupIDs are the identifiers a database gives that the articles of a group give, a CVE
// first, as the threats are named.
func groupIDs(group []*store.Article) []string {
	var ids []string
	for _, a := range group {
		for _, id := range validIDs(a.IDs) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.SortFunc(ids, func(a, b string) int {
		return cmp.Or(boolCompare(strings.HasPrefix(b, "CVE-"), strings.HasPrefix(a, "CVE-")), cmp.Compare(a, b))
	})
	return ids
}

// weekVulnerabilities makes a line of each vulnerability the articles report, joined as
// joinArticles joins them.  Those installed on a branch come first, then those known
// exploited, then by severity and by how many independent accounts there are.
func weekVulnerabilities(articles []store.Article, installed map[string]bool) []WeekVulnerability {
	groups := joinArticles(articles)
	out := make([]WeekVulnerability, 0, len(groups))
	for _, group := range groups {
		out = append(out, weekVulnerability(group, installed))
	}
	slices.SortStableFunc(out, func(a, b WeekVulnerability) int {
		return cmp.Or(boolCompare(b.Installed, a.Installed),
			boolCompare(b.Exploited || b.ExploitedReported, a.Exploited || a.ExploitedReported),
			cmp.Compare(levelRank(a.Severity), levelRank(b.Severity)), cmp.Compare(b.Lineages, a.Lineages),
			cmp.Compare(a.Name, b.Name))
	})
	return out
}

// weekVulnerability is the line of one group of articles: named by a CVE, as the threats
// are, or by its first article's title when none gives an identifier.
func weekVulnerability(group []*store.Article, installed map[string]bool) WeekVulnerability {
	v := WeekVulnerability{Severity: "unknown", IDs: groupIDs(group)}
	lineages := map[int64]bool{}
	for _, id := range v.IDs {
		v.Installed = v.Installed || installed[id]
	}
	for _, a := range group {
		lineages[cmp.Or(a.Family, a.ID)] = true
		v.Installed = v.Installed || installed[articleKey(a.ID)]
		v.Summary = cmp.Or(v.Summary, a.Summary)
		if at := reportedAt(a); v.Reported == "" || at < v.Reported {
			v.Reported = at
		}
		if v.Found == "" || a.SeenAt < v.Found {
			v.Found = a.SeenAt
		}
		v.Severity = worse(v.Severity, a.Severity)
		v.ExploitedReported = v.ExploitedReported || a.Exploited
		for _, p := range a.Products {
			if !slices.Contains(v.Products, p) {
				v.Products = append(v.Products, p)
			}
		}
		if e := a.Exploitation; e != nil {
			v.Exploited = v.Exploited || e.Known()
			if e.EPSS != nil && e.EPSS.Score > v.EPSS {
				v.EPSS = e.EPSS.Score
			}
		}
		for _, p := range a.Packages {
			name := strings.TrimSpace(p.Ecosystem + " " + p.Name)
			if name != "" && !slices.Contains(v.Packages, name) {
				v.Packages = append(v.Packages, name)
			}
		}
		v.Articles = addArticle(v.Articles, a)
	}
	v.Lineages = len(lineages)
	v.Name = v.Articles[0].Title
	if len(v.IDs) > 0 {
		v.Name = v.IDs[0]
	}
	return v
}
