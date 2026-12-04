package rag

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// candidates is what the lookups found, by threat and by article.
type candidates struct {
	threats  map[string]*found
	articles map[int64]*found
	explain  Explanation
}

type found struct {
	score float64
	why   []string
}

func (c *candidates) threat(id string, score float64, why string) {
	f := c.threats[id]
	if f == nil {
		f = &found{}
		c.threats[id] = f
	}
	f.score += score
	f.why = append(f.why, why)
}

func (c *candidates) article(id int64, score float64, why string) {
	f := c.articles[id]
	if f == nil {
		f = &found{}
		c.articles[id] = f
	}
	f.score += score
	f.why = append(f.why, why)
}

func count(terms []string, text string) int {
	n := 0
	for _, t := range terms {
		if strings.Contains(text, t) {
			n++
		}
	}
	return n
}

func rankThreats(found map[string]*found) []string {
	var ids []string
	for id := range found {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int {
		if d := found[b].score - found[a].score; d != 0 {
			if d > 0 {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	})
	return ids
}

// items turns the candidates into evidence: each threat kept as its record, its findings,
// VEX statements, exploitation and contradictions, and the articles found, a source family
// once.
func (e *Engine) items(c *candidates, ranked []string, threats map[string]store.Threat, articles map[int64]store.Article,
	a *quality.Assessment, pkg *Package) []Item {
	var out []Item
	high := cmp.Or(e.HighQuality, maturity.DefaultHighQuality)
	for rank, id := range ranked {
		t := threats[id]
		q := a.Threat(t)
		base := c.threats[id].score
		authority, source := Commentary, "threat:"+t.ID
		if t.Confirmed && len(t.Advisories) > 0 {
			authority, source = Authoritative, "advisory:"+t.Advisories[0]
		}
		var also []string
		for _, id := range t.IDs {
			if id != t.ID {
				also = append(also, id)
			}
		}
		text := fmt.Sprintf("%s (also %s). Severity %s. %s. %s.", t.ID, strings.Join(also, ", "), t.Severity,
			cmp.Or(t.Summary, "No summary"), map[bool]string{true: "A vulnerability database records it",
				false: "No vulnerability database records it yet; only articles report it"}[t.Confirmed])
		// The threat's own record first, then what contradicts it, then the rest.
		out = append(out, Item{Kind: KindThreat, Authority: authority, Source: source, Text: text, Quality: q.Label(),
			Score: base + 4, Why: c.threats[id].why, threat: id, pinned: rank == 0})
		for i, as := range maturity.Assess(t, q, high) {
			b := t.Branches[i]
			var installed []string
			for _, p := range b.Packages {
				s := fmt.Sprintf("%s %s %s (%s)", p.Ecosystem, p.Package, p.Version, p.State)
				if p.FixedVersion != "" {
					s += ", fixed in " + p.FixedVersion
				}
				if p.Undetermined {
					s += ", version not compared"
					pkg.Uncertainties = append(pkg.Uncertainties, fmt.Sprintf("%s on %s/%s: the installed version could not be compared",
						p.Package, b.Repository, b.Branch))
				}
				installed = append(installed, s)
				product := p.Ecosystem + " " + p.Package
				if !slices.Contains(pkg.Products, product) {
					pkg.Products = append(pkg.Products, product)
				}
			}
			asset := b.Repository + "/" + b.Branch
			if !slices.Contains(pkg.Assets, asset) {
				pkg.Assets = append(pkg.Assets, asset)
			}
			out = append(out, Item{Kind: KindFinding, Authority: Authoritative, Source: "branch:" + asset,
				Text: fmt.Sprintf("On %s, %s is %s, maturity %s (%s). Installed: %s.", asset, t.ID, as.Impact,
					as.Maturity, as.Rule, strings.Join(installed, "; ")),
				Score: base + 1, Why: []string{"the threat's finding on a branch"}, threat: id})
			for _, p := range b.Packages {
				if p.VEX != "" {
					out = append(out, Item{Kind: KindVEX, Authority: Authoritative, Source: "vex:" + asset + "/" + p.Package,
						Text: fmt.Sprintf("A VEX statement for %s on %s says %s.", p.Package, asset,
							strings.ReplaceAll(p.VEX, "_", " ")),
						Score: base + 1, Why: []string{"a VEX statement on the threat"}, threat: id})
				}
			}
		}
		if x := t.Exploitation; x != nil {
			out = append(out, Item{Kind: KindExploit, Authority: Authoritative, Source: "catalog:" + x.CVE,
				Text: x.Describe(), Score: base + 1, Why: []string{"exploitation of the threat"}, threat: id})
		}
		for _, cf := range t.Conflicts {
			pkg.Contradictions = append(pkg.Contradictions, cf.Text)
			out = append(out, Item{Kind: KindContradiction, Authority: Authoritative, Source: strings.Join(cf.Refs, " vs "),
				Text: "The evidence disagrees: " + cf.Text + ".", Score: base + 3, Why: []string{"a contradiction, kept"},
				threat: id, pinned: true})
		}
		for _, ta := range t.Articles {
			if _, ok := c.articles[ta.ID]; !ok {
				c.article(ta.ID, 0.3, "reports "+t.ID)
			}
		}
	}
	return append(out, articleItems(c, articles, a, pkg)...)
}

// articleItems is the articles found as evidence, what vouches for each adding to its score.
func articleItems(c *candidates, articles map[int64]store.Article, a *quality.Assessment, pkg *Package) []Item {
	var out []Item
	for id, f := range c.articles {
		art, ok := articles[id]
		if !ok {
			continue
		}
		var claims []string
		for _, p := range art.Packages {
			s := p.Name
			if p.Fixed != "" {
				s += " fixed in " + p.Fixed
			}
			claims = append(claims, s)
		}
		text := fmt.Sprintf("%s (%s). %s", art.Title, art.Source, art.Summary)
		if len(claims) > 0 {
			text += " Packages it reports affected: " + strings.Join(claims, "; ") + "."
		}
		if len(art.IDs) > 0 {
			text += " Identifiers: " + strings.Join(art.IDs, ", ") + "."
		}
		score := f.score
		aq := a.Article(art)
		if aq.Value != nil {
			score += float64(*aq.Value) / 200
		}
		if seen, err := store.ParseTime(art.SeenAt); err == nil && time.Since(seen) < 30*24*time.Hour {
			score += 0.2
		}
		if !slices.ContainsFunc(f.why, func(w string) bool { return !strings.HasPrefix(w, "semantic") }) {
			// A likeness of meaning alone never outranks what was found by name, by word
			// or through the graph, whatever its quality.
			score = min(score, 0.5)
			pkg.Uncertainties = append(pkg.Uncertainties, fmt.Sprintf("article %d was found by likeness of meaning alone", id))
		} else {
			score++
		}
		out = append(out, Item{Kind: KindArticle, Authority: Commentary, Source: fmt.Sprintf("article:%d", id), URL: art.URL,
			Text: text, Quality: aq.Label(), Score: score, Why: f.why, family: cmp.Or(art.Family, art.ID)})
	}
	return out
}

// bound orders the items and keeps what fits: the pinned first, then by score; a source
// family once; at most four articles of one threat, so that the context is diverse.
func bound(items []Item, l Limits, ex *Explanation) []Item {
	slices.SortStableFunc(items, func(a, b Item) int {
		if a.pinned != b.pinned {
			if a.pinned {
				return -1
			}
			return 1
		}
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return strings.Compare(a.Source, b.Source)
	})
	var out []Item
	families := map[int64]string{}
	tokens := 0
	for _, it := range items {
		if it.Kind == KindArticle {
			if first, ok := families[it.family]; ok {
				ex.Excluded = append(ex.Excluded, it.Source+": the same story as "+first)
				continue
			}
			families[it.family] = it.Source
		}
		cost := len(it.Text)/4 + 20
		if len(out) >= l.Candidates || tokens+cost > l.ContextTokens {
			ex.Excluded = append(ex.Excluded, it.Source+": past the context's bounds")
			continue
		}
		tokens += cost
		out = append(out, it)
	}
	for i := range out {
		out[i].Ref = fmt.Sprintf("E%d", i+1)
	}
	return out
}
