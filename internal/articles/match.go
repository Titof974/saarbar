package articles

import (
	"context"
	"errors"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

// match records, per branch, the installed packages the article reports affected, and
// notifies about them.
func (w *Watcher) match(ctx context.Context, articleID int64, e store.Extraction) error {
	found := map[int64][]store.ArticleMatch{}
	var order []int64
	for _, p := range e.Packages {
		usages, err := w.Store.Usages(store.Everywhere, store.PackageQuery{Name: p.Name, Source: store.Monitored})
		if err != nil {
			return err
		}
		for _, u := range usages {
			if u.Disabled {
				continue
			}
			ecosystem, _, _ := strings.Cut(u.Ecosystem, ":")
			if p.Ecosystem != "" && ecosystem != p.Ecosystem {
				continue
			}
			hit, undetermined := affects(p, u)
			if !hit {
				continue
			}
			known, err := w.known(u, e.IDs)
			if err != nil {
				return err
			}
			if known {
				// A check or the advisory watch reports it: the branch heard of it.
				continue
			}
			m := store.ArticleMatch{ArticleID: articleID, BranchID: u.BranchID,
				Repository: u.Repository, Branch: u.Branch, CheckID: u.CheckID,
				Ecosystem: u.Ecosystem, Package: u.Name, Version: u.Version,
				SourcePath: u.SourcePath, FixedVersion: p.Fixed,
				Undetermined: undetermined || p.Ecosystem == ""}
			id, created, err := w.Store.RecordArticleMatch(m)
			if err != nil {
				return err
			}
			if !created {
				continue
			}
			m.ID = id
			w.Log.Info("article matched", "article", articleID, "repository", u.Repository,
				"branch", u.Branch, "package", u.Name, "version", u.Version,
				"undetermined", m.Undetermined)
			repeated, err := w.repeated(u, articleID, e.IDs)
			if err != nil {
				return err
			}
			if repeated {
				// Kept as further evidence of the threat; the branch heard of it from the
				// earlier article.
				w.Log.Info("article repeats an earlier one", "article", articleID,
					"repository", u.Repository, "branch", u.Branch, "package", u.Name)
				continue
			}
			if _, ok := found[u.BranchID]; !ok {
				order = append(order, u.BranchID)
			}
			found[u.BranchID] = append(found[u.BranchID], m)
		}
	}
	if w.Notifier == nil || len(order) == 0 {
		return nil
	}
	article, err := w.Store.Article(articleID)
	if err != nil {
		return err
	}
	var failures []error
	for _, branchID := range order {
		matches := found[branchID]
		b, err := w.Store.FindBranch(matches[0].Repository, matches[0].Branch)
		if err == nil {
			err = w.Notifier.NotifyArticleMatches(ctx, b, article, matches)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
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
func (w *Watcher) known(u store.Usage, ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	key := store.PackageKey{Ecosystem: u.Ecosystem, Package: u.Name}
	reported, err := w.Store.ReportedNames(u.CheckID)
	if err != nil {
		return false, err
	}
	matched, err := w.Store.MatchedNames(u.BranchID)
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
func (w *Watcher) repeated(u store.Usage, articleID int64, ids []string) (bool, error) {
	if len(ids) == 0 {
		return false, nil
	}
	earlier, err := w.Store.ArticleNames(u.BranchID, articleID)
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
