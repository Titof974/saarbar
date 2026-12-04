package evaluation

import (
	"fmt"
	"strings"

	"github.com/canarytech-io/saarbar/internal/families"
)

// FamiliesCorpus is labeled articles, each of a story: an original disclosure and what
// was derived from it.
type FamiliesCorpus struct {
	Version  string    `json:"version"`
	Labeled  string    `json:"labeled"`
	Articles []Article `json:"articles"`
}

// Article is an article as the grouping reads it, with the story it truly belongs to.
type Article struct {
	ID       int64    `json:"id"`
	Story    string   `json:"story"`
	Source   string   `json:"source"`
	URL      string   `json:"url"`
	Day      int      `json:"day"`
	IDs      []string `json:"ids"`
	Packages []string `json:"packages"`
	Text     string   `json:"text"`
	Links    []string `json:"links"`
	Note     string   `json:"note"`
}

// FamiliesReport compares, for every pair of articles, whether the grouping put them in
// one family with whether they tell one story.
type FamiliesReport struct {
	Version           string
	Articles, Stories int
	Precision, Recall float64
	// FalseJoins are pairs grouped though they tell different stories; Missed pairs of one
	// story left apart.
	FalseJoins, Missed []string
}

// Families groups the articles without the embedding signal, which needs a model.
func Families(c FamiliesCorpus) FamiliesReport {
	r := FamiliesReport{Version: c.Version, Articles: len(c.Articles)}
	stories := map[string]bool{}
	members := make([]families.Member, len(c.Articles))
	for i, a := range c.Articles {
		stories[a.Story] = true
		links := make([]string, len(a.Links))
		for j, l := range a.Links {
			links[j] = families.Canonical(l)
		}
		ids := make([]string, len(a.IDs))
		for j, id := range a.IDs {
			ids[j] = strings.ToUpper(id)
		}
		pkgs := make([]string, len(a.Packages))
		for j, p := range a.Packages {
			pkgs[j] = strings.ToLower(p)
		}
		members[i] = families.Member{ID: a.ID, Source: a.Source, URL: families.Canonical(a.URL), Day: a.Day,
			IDs: ids, Packages: pkgs, Fingerprint: families.Fingerprint(a.Text), Sketch: families.Sketch(a.Text), Links: links}
	}
	r.Stories = len(stories)
	assigned := families.Resolve(members, nil)
	var tp, fp, fn int
	for i, a := range c.Articles {
		for _, b := range c.Articles[i+1:] {
			grouped := assigned[a.ID].Family == assigned[b.ID].Family
			same := a.Story == b.Story
			pair := fmt.Sprintf("%d-%d", a.ID, b.ID)
			switch {
			case grouped && same:
				tp++
			case grouped:
				fp++
				r.FalseJoins = append(r.FalseJoins, pair)
			case same:
				fn++
				r.Missed = append(r.Missed, pair)
			}
		}
	}
	r.Precision, r.Recall = ratio(tp, tp+fp), ratio(tp, tp+fn)
	return r
}

func (r FamiliesReport) write(b *strings.Builder) {
	fmt.Fprintf(b, "Source families, corpus version %s, policy %s, without the embedding signal: %d articles, %d stories\n",
		r.Version, families.Policy, r.Articles, r.Stories)
	fmt.Fprintf(b, "pairwise precision %s, recall %s; false joins %v, missed %v\n", pct(r.Precision), pct(r.Recall),
		r.FalseJoins, r.Missed)
}
