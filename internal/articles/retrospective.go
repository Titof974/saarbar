package articles

import (
	"context"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Retrospective is how the inventories are matched against the articles already read:
// whether they are, whether a match so found is notified, and how often every branch is
// reconciled with the articles, to find what a failed or interrupted matching missed.
type Retrospective struct {
	Enabled bool
	Notify  bool
	Period  time.Duration
}

// DefaultRetrospective is what applies when nothing is set: on, notified, once a day.
var DefaultRetrospective = Retrospective{Enabled: true, Notify: true, Period: 24 * time.Hour}

// defaultBatch is how many packages of an inventory are matched at once unless set.
const defaultBatch = 500

// retrospective is the settings that apply now.
func (m *Matcher) retrospective() Retrospective {
	if m.Settings == nil {
		return DefaultRetrospective
	}
	return m.Settings()
}

func (m *Matcher) batch() int {
	if m.BatchSize > 0 {
		return m.BatchSize
	}
	return defaultBatch
}

// MatchInventory matches the inventory a check recorded against the articles already read,
// once the check is stored: what it installs that the branch's previous inventory did not,
// against every article, and the rest against the articles read since.  It asks no model and
// reads no page.  A check a later one has superseded is left to that one.
func (m *Matcher) MatchInventory(ctx context.Context, checkID int64, b store.Branch) error {
	settings := m.retrospective()
	if !settings.Enabled {
		return nil
	}
	started := time.Now()
	// Until a reconciliation has completed, what a check finds is part of the history it
	// records quietly.
	silent, err := m.quiet(settings)
	if err == nil {
		err = m.matchBranch(ctx, b.ID, checkID, store.OriginInventory, silent)
	}
	m.ran("check", started, err)
	return err
}

// ran counts a matching of inventories, by what started it, and how long it took.
func (m *Matcher) ran(trigger string, started time.Time, err error) {
	if m.Metrics == nil {
		return
	}
	m.Metrics.RetrospectiveRuns.Inc(trigger, metrics.Result(err))
	m.Metrics.RetrospectiveSeconds.Observe(time.Since(started).Seconds(), trigger)
}

// matchBranch matches a branch's inventory, as a check recorded it, against the articles
// already read, and records what it matched against.  A package is matched against every
// article when the inventory last matched lacks it, and otherwise against the articles
// indexed since; an inventory matched against every article already is not read again.
// Silent records the matches without notifying them.
func (m *Matcher) matchBranch(ctx context.Context, branchID, checkID int64, origin string, silent bool) error {
	b, err := m.Store.BranchByID(branchID)
	if err != nil {
		return err
	}
	if b.Disabled || !b.Monitored() {
		return nil
	}
	latest, err := m.Store.LatestSucceeded(b.ID)
	if err != nil || latest != checkID {
		return err
	}
	was, err := m.Store.BranchReconciliation(b.ID)
	if err != nil {
		return err
	}
	digest, err := m.Store.InventoryDigest(checkID)
	if err != nil {
		return err
	}
	upTo, err := m.Store.PackageMark()
	if err != nil {
		return err
	}
	// What the inventory still installs stays current, whatever is matched below.
	if _, err := m.Store.RefreshArticleMatches(b.ID, checkID); err != nil {
		return err
	}
	now := store.Reconciliation{CheckID: checkID, Digest: digest, Mark: upTo}
	if was.Digest == digest && was.Mark >= upTo {
		if was.CheckID == checkID {
			return nil
		}
		return m.Store.SetBranchReconciliation(b.ID, now)
	}
	started := time.Now()
	var news found
	evaluated, matched := 0, 0
	var after store.Package
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		rows, err := m.Store.InventoryPage(checkID, was.Digest, after, m.batch())
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		after = rows[len(rows)-1].Package
		n, err := m.matchRows(b, checkID, rows, was.Mark, upTo, origin, &news, &matched)
		if err != nil {
			return err
		}
		evaluated += n
		if len(rows) < m.batch() {
			break
		}
	}
	if m.Metrics != nil {
		m.Metrics.RetrospectivePackages.Add(float64(evaluated))
	}
	m.Log.Info("inventory matched against the articles read", "repository", b.Repository, "branch", b.Name,
		"check", checkID, "origin", origin, "packages", evaluated, "matches", matched,
		"seconds", time.Since(started).Seconds())
	var notified error
	if !silent {
		notified = m.notify(ctx, news)
	}
	// The matches are recorded, and each target claims a match once: a failed message is
	// reported, and not looked for again by matching the inventory anew.
	if err := m.Store.SetBranchReconciliation(b.ID, now); err != nil {
		return err
	}
	return notified
}

// matchRows matches a page of an inventory against the packages of the index that name its
// packages, and answers how many of its packages it matched against any.
func (m *Matcher) matchRows(b store.Branch, checkID int64, rows []store.InventoryRow, mark, upTo int64,
	origin string, news *found, matched *int) (int, error) {
	var names []string
	seen := map[string]bool{}
	evaluated := 0
	for _, r := range rows {
		if !r.Fresh && mark >= upTo {
			continue
		}
		evaluated++
		if key := strings.ToLower(r.Name); !seen[key] {
			seen[key] = true
			names = append(names, r.Name)
		}
	}
	indexed, err := m.Store.ArticlePackagesNamed(names, upTo)
	if err != nil {
		return 0, err
	}
	byName := map[string][]store.IndexedPackage{}
	for _, p := range indexed {
		key := strings.ToLower(p.Name)
		byName[key] = append(byName[key], p)
	}
	for _, r := range rows {
		for _, p := range byName[strings.ToLower(r.Name)] {
			// A package the inventory last matched held was matched then against the
			// articles indexed up to its mark.
			if !r.Fresh && p.ID <= mark {
				continue
			}
			u := store.Usage{BranchID: b.ID, Repository: b.Repository, Branch: b.Name, Source: b.Source,
				CheckID: checkID, Package: r.Package}
			match, tell, err := m.consider(p.ArticleID, p.IDs, p.ArticlePackage, u, origin)
			if err != nil {
				return evaluated, err
			}
			if match.ID != 0 {
				*matched++
			}
			if tell {
				news.add(match)
			}
		}
	}
	return evaluated, nil
}
