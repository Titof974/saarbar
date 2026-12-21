// Package advisories watches the OSV advisory feeds and matches what they publish against
// the inventories the checks recorded, so a branch hears of an advisory affecting it when
// the advisory is published rather than at its next check.
package advisories

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

// The OSV addresses read by default.  The index lists, per ecosystem, every advisory with
// the time it was last modified, most recent first; the API serves one advisory by id.
const (
	DefaultIndex = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultAPI   = "https://api.osv.dev"
)

// Notifier is told about the advisories newly found to affect a branch.
type Notifier interface {
	NotifyMatches(ctx context.Context, branch store.Branch, matches []store.AdvisoryMatch) error
}

// Watcher reads the feeds of the ecosystems the inventories hold, on a period.
type Watcher struct {
	Store    *store.Store
	Notifier Notifier
	Index    string
	API      string
	HTTP     *http.Client
	Period   time.Duration
	Log      *slog.Logger
	Metrics  *metrics.Set // nil counts nothing
}

// Run reads the feeds at once, then on every period, until the context ends.
func (w *Watcher) Run(ctx context.Context) {
	periodic.Run(ctx, w.Period, func() {
		if err := w.Poll(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("advisory watch", "err", err)
		}
	})
}

// feedName is how the feed of an ecosystem's directory is recorded.
func feedName(dir string) string { return "osv/" + dir }

// directory is the index directory of an ecosystem: OSV files a release of a distribution,
// "Debian:12", under the distribution.
func directory(ecosystem string) string {
	dir, _, _ := strings.Cut(ecosystem, ":")
	return dir
}

// Poll reads every feed once, records the matches it finds and notifies about the new ones.
// A feed that fails is reported and keeps the position it reached; the others are read
// whatever it did.
func (w *Watcher) Poll(ctx context.Context) error {
	ecosystems, err := w.Store.InventoryEcosystems()
	if err != nil {
		return err
	}
	var dirs []string
	for _, e := range ecosystems {
		if d := directory(e); d != "" && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	p := &poll{Watcher: w, reported: map[int64]map[store.PackageKey]map[string]bool{},
		found: map[int64][]store.AdvisoryMatch{}}
	var failures []error
	for _, dir := range dirs {
		err := p.read(ctx, dir)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if w.Metrics != nil {
			w.Metrics.FeedReadings.Inc("osv", metrics.Result(err))
		}
		if recordErr := w.Store.FeedPolled(feedName(dir), err); recordErr != nil {
			return recordErr
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", feedName(dir), err))
		}
	}
	return errors.Join(append(failures, p.notify(ctx))...)
}

// poll is the state of one reading of the feeds: what each check already reported, read
// once, and the matches found per branch, notified together.
type poll struct {
	*Watcher
	reported map[int64]map[store.PackageKey]map[string]bool
	found    map[int64][]store.AdvisoryMatch
	order    []int64
}

// entry is one line of an index: an advisory and when it was last modified.
type entry struct {
	modified time.Time
	raw      string // the time as the index writes it, kept as the feed's position
	id       string
}

// read reads one ecosystem's feed from the position it was left at.  A feed never read
// starts at its most recent advisory: the history before it is what the checks report.
func (p *poll) read(ctx context.Context, dir string) error {
	name := feedName(dir)
	position, known, err := p.Store.FeedPosition(name)
	if err != nil {
		return err
	}
	var since time.Time
	if known {
		if since, err = time.Parse(time.RFC3339Nano, position); err != nil {
			return fmt.Errorf("stored position %q: %w", position, err)
		}
	}
	entries, err := p.index(ctx, dir, since, known)
	if err != nil {
		return err
	}
	if !known {
		if len(entries) == 0 {
			return nil
		}
		p.Log.Info("advisory feed starts", "feed", name, "at", entries[0].raw)
		return p.Store.SetFeedPosition(name, entries[0].raw)
	}
	// Oldest first, so the position moves forward advisory by advisory and a failure
	// leaves it after the last one read.
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if err := p.advisory(ctx, dir, e.id); err != nil {
			return fmt.Errorf("%s: %w", e.id, err)
		}
		if err := p.Store.SetFeedPosition(name, e.raw); err != nil {
			return err
		}
	}
	if len(entries) > 0 {
		p.Log.Info("advisory feed read", "feed", name, "advisories", len(entries), "to", entries[0].raw)
	}
	return nil
}

// get sends a GET, failing on any status but 200 and, when allowed, 404, which it answers
// with a nil body.
func (p *poll) get(ctx context.Context, address string, notFound bool) (io.ReadCloser, error) {
	// The index is served with a public max-age; what is wanted is what it says now.
	res, err := fetch.Get(ctx, p.HTTP, address, http.Header{"Cache-Control": {"no-cache"}})
	if err != nil {
		return nil, err
	}
	if res.StatusCode == http.StatusNotFound && notFound {
		res.Body.Close()
		return nil, nil
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", address, res.Status)
	}
	return res.Body, nil
}

// index returns the advisories of an ecosystem modified after since, most recent first,
// or only the most recent one when the feed was never read.  The index is read only as far
// as needed, so a reading costs what changed rather than the ecosystem's whole history.
func (p *poll) index(ctx context.Context, dir string, since time.Time, known bool) ([]entry, error) {
	body, err := p.get(ctx, strings.TrimRight(p.Index, "/")+"/"+url.PathEscape(dir)+"/modified_id.csv", true)
	if err != nil {
		return nil, err
	}
	if body == nil {
		// An ecosystem OSV holds no advisories for.
		return nil, nil
	}
	defer body.Close()
	var out []entry
	lines := bufio.NewScanner(body)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" {
			continue
		}
		raw, id, ok := strings.Cut(line, ",")
		if !ok {
			return nil, fmt.Errorf("index line %q is not <time>,<id>", line)
		}
		modified, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return nil, fmt.Errorf("index line %q: %w", line, err)
		}
		if known && !modified.After(since) {
			break
		}
		out = append(out, entry{modified: modified, raw: raw, id: id})
		if !known {
			break
		}
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// advisory is the part of an OSV advisory the matching reads.
type advisory struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Aliases   []string `json:"aliases"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges   []versions.OSVRange `json:"ranges"`
		Versions []string            `json:"versions"`
	} `json:"affected"`
}

// advisory reads one advisory and matches it against the current inventory of every
// branch checked on a period.
func (p *poll) advisory(ctx context.Context, dir, id string) error {
	body, err := p.get(ctx, strings.TrimRight(p.API, "/")+"/v1/vulns/"+url.PathEscape(id), true)
	if err != nil {
		return err
	}
	if body == nil {
		// Listed in the index and since removed from the database.
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(body, 16<<20))
	body.Close()
	if err != nil {
		return err
	}
	var a advisory
	if err := json.Unmarshal(raw, &a); err != nil {
		return fmt.Errorf("parsing: %w", err)
	}
	if a.Withdrawn != "" {
		return nil
	}
	names := append([]string{a.ID}, a.Aliases...)
	for _, affected := range a.Affected {
		pkg := affected.Package
		if pkg.Name == "" || directory(pkg.Ecosystem) != dir {
			continue
		}
		usages, err := p.Store.Usages(store.Everywhere, store.PackageQuery{Name: pkg.Name,
			Ecosystem: pkg.Ecosystem, Source: store.Monitored})
		if err != nil {
			return err
		}
		for _, u := range usages {
			// The kernel of a machine is left out of its checks, and so of this watch: it would
			// tell each flaw of the kernel as it is published, dozens a week.
			if u.Disabled || u.Source == store.SourceSBOM && kernel.Is(u.Ecosystem, u.Name) {
				continue
			}
			hit, err := versions.Affected(u.Ecosystem, u.Version, affected.Ranges, affected.Versions)
			undetermined := err != nil
			if !hit && !undetermined {
				continue
			}
			known, err := p.reportedBy(u.CheckID)
			if err != nil {
				return err
			}
			if intersects(known[store.PackageKey{Ecosystem: u.Ecosystem, Package: u.Name}], names) {
				// The check already reports it, and notified about it if it was new.
				continue
			}
			f, err := scanner.Describe(raw, u.Ecosystem, u.Name, u.Version)
			if err != nil {
				return err
			}
			f.SourcePath = u.SourcePath
			m := store.AdvisoryMatch{BranchID: u.BranchID, Repository: u.Repository,
				Branch: u.Branch, CheckID: u.CheckID, Finding: f, Modified: a.Modified,
				Undetermined: undetermined}
			id, created, err := p.Store.RecordMatch(m)
			if err != nil {
				return err
			}
			if !created {
				continue
			}
			m.ID = id
			p.Log.Info("advisory matched", "advisory", a.ID, "repository", u.Repository,
				"branch", u.Branch, "package", u.Name, "version", u.Version,
				"undetermined", undetermined)
			if _, seen := p.found[u.BranchID]; !seen {
				p.order = append(p.order, u.BranchID)
			}
			p.found[u.BranchID] = append(p.found[u.BranchID], m)
		}
	}
	return nil
}

// reportedBy returns what a check reported, read once per poll.
func (p *poll) reportedBy(checkID int64) (map[store.PackageKey]map[string]bool, error) {
	if known, ok := p.reported[checkID]; ok {
		return known, nil
	}
	known, err := p.Store.ReportedNames(checkID)
	if err != nil {
		return nil, err
	}
	p.reported[checkID] = known
	return known, nil
}

func intersects(known map[string]bool, names []string) bool {
	for _, n := range names {
		if known[n] {
			return true
		}
	}
	return false
}

// notify sends, per branch, the matches the poll found.
func (p *poll) notify(ctx context.Context) error {
	if p.Notifier == nil {
		return nil
	}
	var failures []error
	for _, branchID := range p.order {
		matches := p.found[branchID]
		b, err := p.Store.FindBranch(matches[0].Repository, matches[0].Branch)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err := p.Notifier.NotifyMatches(ctx, b, matches); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
