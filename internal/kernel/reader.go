package kernel

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/versions"
)

const (
	// atOnce is how many advisories are read at once, which bounds the memory a reading
	// takes, whatever the number of flaws.
	atOnce = 10
	// batch is how many are kept together, all that an interrupted reading reads again.
	batch = 100
	// again is how long a reading holds, and retry how long one that failed waits.
	again = 24 * time.Hour
	retry = 5 * time.Minute
	// forget is how long a kernel no branch lists any more is kept, so that a machine disabled
	// for a while does not have everything downloaded twice.
	forget = 30 * 24 * time.Hour
	// maxPages bounds the list of a kernel's flaws, a thousand to a page.
	maxPages = 200
)

// Reader reads every flaw of the kernels the checks leave out of their scan, apart from the
// checks: a first reading downloads thousands of advisories, and a check neither waits for it
// nor fails with it.  It keeps a line of each, so that the next reading downloads those new or
// modified alone, and one that was interrupted goes on where it stopped.
type Reader struct {
	Store *store.Store
	// Lookup reads the advisories.
	Lookup *Lookup
	Log    *slog.Logger
	// Pause is how long a failed request waits before it is made again, longer each time.
	Pause time.Duration
}

// Run reads what is due every minute, which is how soon a new machine's kernel is,
// until the context ends.
func (r *Reader) Run(ctx context.Context) {
	periodic.Run(ctx, time.Minute, func() {
		if err := r.Poll(ctx); err != nil && ctx.Err() == nil {
			r.Log.Error("reading the kernels' advisories", "err", err)
		}
	})
}

// Poll reads the kernels that are due, one after the other.  One that fails is recorded with
// the reason, and the others are read whatever it did.
func (r *Reader) Poll(ctx context.Context) error {
	checks, err := r.Store.KernelScanChecks()
	if err != nil {
		return err
	}
	var kernels []store.Package
	for _, id := range checks {
		packages, err := r.Store.Packages(id)
		if err != nil {
			return err
		}
		kernels = append(kernels, Of(packages)...)
	}
	var failures []error
	for _, k := range distinct(kernels) {
		if err := r.readDue(ctx, k); err != nil {
			failures = append(failures, fmt.Errorf("%s %s of %s: %w", k.Name, k.Version, k.Ecosystem, err))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return errors.Join(append(failures, r.Store.PruneKernelReadings(store.Stamp(time.Now().Add(-forget))))...)
}

// distinct is the kernels to read, each once: a version is read for all the machines that have it.
func distinct(kernels []store.Package) []store.Package {
	order := func(a, b store.Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	}
	kernels = slices.DeleteFunc(kernels, func(k store.Package) bool { return k.Version == "" })
	slices.SortFunc(kernels, order)
	return slices.CompactFunc(kernels, func(a, b store.Package) bool { return order(a, b) == 0 })
}

// readDue reads a kernel unless its last reading still holds.
func (r *Reader) readDue(ctx context.Context, k store.Package) error {
	reading, err := r.Store.KernelReadingOf(k)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err == nil {
		started, err := store.ParseTime(reading.StartedAt)
		if err != nil {
			return err
		}
		wait := again
		if reading.Error != "" {
			wait = retry
		}
		// One without an error that never ended was interrupted, by a restart.
		interrupted := reading.Error == "" && reading.ReadAt < reading.StartedAt
		if !interrupted && time.Since(started) < wait {
			return nil
		}
	}
	reading.StartedAt, reading.Error = store.Now(), ""
	failure := r.read(ctx, k, &reading)
	if ctx.Err() != nil {
		// The server stops: what is read is kept, and the next start goes on from it.
		return ctx.Err()
	}
	if failure != nil {
		reading.Error = failure.Error()
	}
	return errors.Join(failure, r.Store.PutKernelReading(reading))
}

// flaw is an advisory OSV answers a kernel with, and when it was last modified.
type flaw struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

// read reads the advisories of a kernel that are not kept yet, or were modified since, then
// counts what they say of it.
func (r *Reader) read(ctx context.Context, k store.Package, reading *store.KernelReading) error {
	flaws, err := r.flaws(ctx, k)
	if err != nil {
		return err
	}
	kept, err := r.Store.KernelAdvisories(k.Ecosystem, k.Name)
	if err != nil {
		return err
	}
	var missing []flaw
	for _, f := range flaws {
		if a, ok := kept[f.ID]; !ok || a.Modified != f.Modified {
			missing = append(missing, f)
		}
	}
	reading.Flaws, reading.Read = len(flaws), len(flaws)-len(missing)
	if err := r.Store.PutKernelReading(*reading); err != nil {
		return err
	}
	r.Log.Info("reading a kernel's advisories", "kernel", k.Name, "version", k.Version, "ecosystem", k.Ecosystem,
		"flaws", len(flaws), "to_read", len(missing))
	for part := range slices.Chunk(missing, batch) {
		read, err := r.readBatch(ctx, k, part)
		if err != nil {
			return err
		}
		if err := r.Store.PutKernelAdvisories(k.Ecosystem, k.Name, read); err != nil {
			return err
		}
		for _, a := range read {
			kept[a.ID] = a
		}
		reading.Read += len(part)
		if err := r.Store.PutKernelReading(*reading); err != nil {
			return err
		}
	}
	reading.Fixable, reading.Unfixed = store.Counts{}, store.Counts{}
	for _, f := range flaws {
		a := kept[f.ID]
		if fixedLater(k, a.Fixed) {
			reading.Fixable.Add(a.Severity)
		} else {
			reading.Unfixed.Add(a.Severity)
		}
	}
	reading.ReadAt = store.Now()
	return nil
}

// fixedLater reports whether one of the versions that fix a flaw is later than the kernel.
// One that cannot be compared is taken for later: OSV names the kernel among those affected.
func fixedLater(k store.Package, fixed string) bool {
	for _, version := range strings.Fields(fixed) {
		past, err := (versions.Range{Introduced: version}).Contains(k.Ecosystem, k.Version)
		if err != nil || !past {
			return true
		}
	}
	return false
}

// readBatch reads advisories, atOnce of them side by side, and answers what is kept of each.
func (r *Reader) readBatch(ctx context.Context, k store.Package, flaws []flaw) ([]store.KernelAdvisory, error) {
	read, failures := make([]store.KernelAdvisory, len(flaws)), make([]error, len(flaws))
	next := make(chan int)
	var reading sync.WaitGroup
	for range atOnce {
		reading.Go(func() {
			for i := range next {
				read[i], failures[i] = r.advisory(ctx, k, flaws[i])
			}
		})
	}
	for i := range flaws {
		next <- i
	}
	close(next)
	reading.Wait()
	return read, errors.Join(failures...)
}

// advisory reads one advisory, and answers what is kept of it.  One OSV lists and does not
// hold any more is kept as a flaw nothing more is known of.
func (r *Reader) advisory(ctx context.Context, k store.Package, f flaw) (store.KernelAdvisory, error) {
	kept := store.KernelAdvisory{ID: f.ID, Modified: f.Modified, Severity: store.SeverityUnknown}
	raw, err := patiently(ctx, r.Pause, func() ([]byte, error) { return r.Lookup.get(ctx, f.ID) })
	if err != nil || raw == nil {
		return kept, err
	}
	var a struct {
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []versions.OSVRange `json:"ranges"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return kept, fmt.Errorf("parsing %s: %w", f.ID, err)
	}
	var fixed []string
	for _, affected := range a.Affected {
		if affected.Package.Name != k.Name || affected.Package.Ecosystem != k.Ecosystem {
			continue
		}
		for _, in := range affected.Ranges {
			for _, e := range in.Events {
				if e.Fixed != "" && !slices.Contains(fixed, e.Fixed) {
					fixed = append(fixed, e.Fixed)
				}
			}
		}
	}
	found, err := scanner.Describe(raw, k.Ecosystem, k.Name, k.Version)
	kept.Severity, kept.Fixed = found.Severity, strings.Join(fixed, " ")
	return kept, err
}

// flaws lists the advisories OSV matches a kernel with, by id alone.
func (r *Reader) flaws(ctx context.Context, k store.Package) ([]flaw, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
		Token   string `json:"page_token,omitempty"`
	}
	q := query{Version: k.Version}
	q.Package.Name, q.Package.Ecosystem = k.Name, k.Ecosystem
	seen := map[string]bool{}
	var out []flaw
	for range maxPages {
		body, err := json.Marshal(map[string][]query{"queries": {q}})
		if err != nil {
			return nil, err
		}
		raw, err := patiently(ctx, r.Pause, func() ([]byte, error) { return r.Lookup.post(ctx, "/v1/querybatch", body) })
		if err != nil {
			return nil, err
		}
		var answer struct {
			Results []struct {
				Vulns []flaw `json:"vulns"`
				Next  string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, fmt.Errorf("parsing the list of flaws: %w", err)
		}
		if len(answer.Results) != 1 {
			return nil, fmt.Errorf("OSV answered one question with %d lists of flaws", len(answer.Results))
		}
		for _, f := range answer.Results[0].Vulns {
			if !seen[f.ID] {
				seen[f.ID] = true
				out = append(out, f)
			}
		}
		if q.Token = answer.Results[0].Next; q.Token == "" {
			return out, nil
		}
	}
	return nil, fmt.Errorf("the list of flaws runs past %d pages", maxPages)
}

// post sends OSV a question in JSON.
func (l *Lookup) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	address := strings.TrimRight(l.API, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "saarbar/"+logging.Version)
	res, err := l.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s: %s", address, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxAdvisory))
}

// patiently makes a request up to four times, waiting longer after each failure: among
// thousands some fail, and a service that limits its callers lets them in again later.
func patiently(ctx context.Context, pause time.Duration, request func() ([]byte, error)) ([]byte, error) {
	for tries := 1; ; tries++ {
		raw, err := request()
		if err == nil || tries == 4 || ctx.Err() != nil {
			return raw, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause * time.Duration(tries*tries)):
		}
	}
}
