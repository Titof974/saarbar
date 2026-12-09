package articles

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

// Matcher matches the packages the articles read report affected with the packages the
// branches install, in both directions: an article read against the current inventories,
// and a new inventory against the articles already read.  Both decide alike, record alike
// and notify alike.  Notifier nil notifies nothing.
type Matcher struct {
	Store    *store.Store
	Notifier Notifier
	// Settings gives how inventories are matched against the articles already read, at
	// each matching; nil, DefaultRetrospective.
	Settings func() Retrospective
	// BatchSize bounds how many packages of an inventory, and how many branches of a
	// reconciliation, are read at once; zero, 500.
	BatchSize int
	// ReconcileOnStart has Run reconcile at once, rather than after its first period.
	ReconcileOnStart bool
	Log              *slog.Logger
	Metrics          *metrics.Set // nil counts nothing

	// wake cuts Run's wait short, made at the first Wake or Run.
	wake     chan struct{}
	wakeOnce sync.Once
}

// matcher is the watch's Matcher, or one made of its own fields.
func (w *Watcher) matcher() *Matcher {
	if w.Matcher != nil {
		return w.Matcher
	}
	return &Matcher{Store: w.Store, Notifier: w.Notifier, Log: w.Log, Metrics: w.Metrics}
}

// pair names a group of matches told in one message: the packages one article reports
// affected on one branch.
type pair struct{ branch, article int64 }

// found gathers the new matches to notify, in the order they were first made.
type found struct {
	order  []pair
	groups map[pair][]store.ArticleMatch
}

func (f *found) add(m store.ArticleMatch) {
	k := pair{m.BranchID, m.ArticleID}
	if f.groups == nil {
		f.groups = map[pair][]store.ArticleMatch{}
	}
	if _, ok := f.groups[k]; !ok {
		f.order = append(f.order, k)
	}
	f.groups[k] = append(f.groups[k], m)
}

// MatchArticle records, per branch, the installed packages an article reports affected,
// and notifies about them.
func (m *Matcher) MatchArticle(ctx context.Context, articleID int64, e store.Extraction) error {
	var news found
	for _, p := range e.Packages {
		usages, err := m.Store.Usages(store.Everywhere, store.PackageQuery{Name: p.Name, Source: store.Monitored})
		if err != nil {
			return err
		}
		for _, u := range usages {
			if u.Disabled {
				continue
			}
			match, tell, err := m.consider(articleID, e.IDs, p, u, store.OriginArticle)
			if err != nil {
				return err
			}
			if tell {
				news.add(match)
			}
		}
	}
	return m.notify(ctx, news)
}

// consider decides whether an article's package is matched on an installed package, and
// records the match as made the way origin says.  It answers the match, its ID set when it
// is new, and whether the branch is to be told of it: a match made before, or one repeating
// what an earlier article reported, is not.
func (m *Matcher) consider(articleID int64, ids []string, p store.ArticlePackage, u store.Usage, origin string) (store.ArticleMatch, bool, error) {
	if !sameEcosystem(p.Ecosystem, u.Ecosystem) {
		return store.ArticleMatch{}, false, nil
	}
	hit, undetermined := affects(p, u)
	if !hit {
		return store.ArticleMatch{}, false, nil
	}
	known, err := m.known(u, ids)
	if err != nil || known {
		// A check or the advisory watch reports it: the branch heard of it.
		return store.ArticleMatch{}, false, err
	}
	match := store.ArticleMatch{ArticleID: articleID, BranchID: u.BranchID,
		Repository: u.Repository, Branch: u.Branch, CheckID: u.CheckID,
		Ecosystem: u.Ecosystem, Package: u.Name, Version: u.Version,
		SourcePath: u.SourcePath, FixedVersion: p.Fixed,
		Undetermined: undetermined || p.Ecosystem == "", Origin: origin, Current: true}
	id, created, err := m.Store.RecordArticleMatch(match)
	if err != nil || !created {
		return match, false, err
	}
	match.ID, match.MatchedAt = id, store.Now()
	if origin != store.OriginArticle && m.Metrics != nil {
		m.Metrics.RetrospectiveMatches.Inc(origin)
	}
	m.Log.Info("article matched", "article", articleID, "repository", u.Repository,
		"branch", u.Branch, "package", u.Name, "version", u.Version,
		"undetermined", match.Undetermined, "origin", origin)
	repeated, err := m.repeated(u, articleID, ids)
	if err != nil {
		return match, false, err
	}
	if repeated {
		// Kept as further evidence of the threat; the branch heard of it from the
		// earlier article.
		m.Log.Info("article repeats an earlier one", "article", articleID,
			"repository", u.Repository, "branch", u.Branch, "package", u.Name)
		return match, false, nil
	}
	return match, true, nil
}

// notify tells each branch of its new matches, one message per article.  A message that
// fails is reported; the others are sent whatever it did.
func (m *Matcher) notify(ctx context.Context, news found) error {
	if m.Notifier == nil || len(news.order) == 0 {
		return nil
	}
	articles := map[int64]store.Article{}
	var failures []error
	for _, k := range news.order {
		matches := news.groups[k]
		article, ok := articles[k.article]
		if !ok {
			read, err := m.Store.Article(k.article)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			article, articles[k.article] = read, read
		}
		b, err := m.Store.FindBranch(matches[0].Repository, matches[0].Branch)
		if err == nil {
			err = m.Notifier.NotifyArticleMatches(ctx, b, article, matches)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// sameEcosystem reports whether an article's ecosystem names the one a package is installed
// from, which the scanner may qualify with a release, as Debian:12.  An article that gives
// none names every ecosystem, which leaves the match undetermined.
func sameEcosystem(article, installed string) bool {
	ecosystem, _, _ := strings.Cut(installed, ":")
	return article == "" || ecosystem == article
}

// affects says whether the installed version lies in the versions the article gives, and
// whether that is undetermined: the article gives none, or gives versions the installed
// one cannot be compared with.  An undetermined package is reported.
func affects(p store.ArticlePackage, u store.Usage) (hit, undetermined bool) {
	if p.Introduced == "" && p.Fixed == "" && p.LastAffected == "" && len(p.Versions) == 0 {
		return true, true
	}
	var ranges []versions.OSVRange
	if p.Introduced != "" || p.Fixed != "" || p.LastAffected != "" {
		r := versions.OSVRange{Type: "ECOSYSTEM",
			Events: []versions.Event{{Introduced: p.Introduced}}}
		if p.Introduced == "" {
			r.Events[0].Introduced = "0"
		}
		if p.Fixed != "" {
			r.Events = append(r.Events, versions.Event{Fixed: p.Fixed})
		}
		if p.LastAffected != "" {
			r.Events = append(r.Events, versions.Event{LastAffected: p.LastAffected})
		}
		ranges = append(ranges, r)
	}
	hit, err := versions.Affected(u.Ecosystem, u.Version, ranges, p.Versions)
	if err != nil {
		return true, true
	}
	return hit, false
}

// known says whether the branch's last check, or the advisory watch, already reports the
// vulnerability on the package, under one of the ids the article gives it.
func (m *Matcher) known(u store.Usage, ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	key := store.PackageKey{Ecosystem: u.Ecosystem, Package: u.Name}
	reported, err := m.Store.ReportedNames(u.CheckID)
	if err != nil {
		return false, err
	}
	matched, err := m.Store.MatchedNames(u.BranchID)
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		if _, ok := reported[key][id]; ok || matched[key][id] {
			return true, nil
		}
	}
	return false, nil
}

// repeated reports whether an earlier article reported one of the ids for the same package
// of the branch: the branch was told of it then, unconfirmed as it still is.
func (m *Matcher) repeated(u store.Usage, articleID int64, ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	earlier, err := m.Store.ArticleNames(u.BranchID, articleID)
	if err != nil {
		return false, err
	}
	key := store.PackageKey{Ecosystem: u.Ecosystem, Package: u.Name}
	for _, id := range ids {
		if earlier[key][strings.ToUpper(strings.TrimSpace(id))] {
			return true, nil
		}
	}
	return false, nil
}

// mentions are the words an article names an installed package by.
type mentions []string

// newMentions derives, from the package names, the words an article would write them as:
// the name itself, and the last part of a scoped, a path-like or a Maven name, which is
// what prose calls it.  A name shorter than three letters says too little to be looked
// for, and so does a part shorter than four: golang.org/x/net is not looked for as "net",
// which every article about .NET would name.
func newMentions(names []string) mentions {
	seen := map[string]bool{}
	var out mentions
	add := func(w string, min int) {
		w = strings.ToLower(strings.TrimSpace(w))
		if len(w) >= min && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, n := range names {
		add(n, 3)
		parts := strings.FieldsFunc(n, func(r rune) bool { return r == '/' || r == ':' })
		if len(parts) > 1 {
			last := parts[len(parts)-1]
			// A Go module's major version suffix names no package.
			if len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" && len(parts) > 2 {
				last = parts[len(parts)-2]
			}
			add(last, 4)
		}
	}
	return out
}

// in reports whether the text names one of the words, as a word of its own.
func (m mentions) in(text string) bool {
	text = strings.ToLower(text)
	for _, w := range m {
		for at := 0; ; {
			i := strings.Index(text[at:], w)
			if i < 0 {
				break
			}
			start, end := at+i, at+i+len(w)
			if (start == 0 || !wordByte(text[start-1])) && (end == len(text) || !wordByte(text[end])) {
				return true
			}
			at = start + 1
		}
	}
	return false
}

func wordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}
