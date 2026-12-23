// Package checker runs one vulnerability check end to end and reports what it found that
// the previous check did not.
package checker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/ignores"
	"github.com/canarytech-io/saarbar/internal/images"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/scanner"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/vex"
)

// Notifier is told about the vulnerabilities a check found that its predecessor did not.
type Notifier interface {
	Notify(ctx context.Context, check store.Check, branch store.Branch, appeared []store.Finding) error
}

// Access is how a repository added by hand is reached: false for one that is not, which
// the organization's token reaches.  The host keys are those an SSH host answered with at
// the first contact, kept so that a later contact is held to them.
type Access interface {
	Auth(ctx context.Context, repository string) (git.Auth, bool, error)
	RecordHostKeys(repository, keys string) error
}

// Checker performs checks.
type Checker struct {
	Store    *store.Store
	Scanner  *scanner.Scanner
	Notifier Notifier
	Workdir  string
	// GitHubToken authenticates the fetches from github.com over HTTPS, which is how a
	// private repository of the organization is cloned.
	GitHubToken string
	// Access gives a repository added by hand its own key or credentials, which it is
	// cloned with instead of the token.  nil means none is.
	Access             Access
	Timeout            time.Duration
	NotifyOnFirstCheck bool
	Log                *slog.Logger
	Metrics            *metrics.Set // nil counts nothing
	// VEXIssuers are the issuers whose VEX statements suppress a finding.  An uploaded
	// document's suppress whoever issued them while the list is empty.  A checkout's own
	// documents are held to the list when UntrustedRepositoryVEX is set, so that with an
	// empty list they suppress nothing: a pull request could otherwise carry the statement
	// that hides the vulnerability it adds.  Unset, they are the team's statements about
	// its product, and suppress.
	VEXIssuers             []string
	UntrustedRepositoryVEX bool
	// Inventoried is given each inventory a check stored, to match it against the articles
	// already read; nil, none is.
	Inventoried Inventoried
	// Images pulls the image a branch of an image watched names; nil, such a branch fails.
	Images Images
	// Kernels looks up the exploited flaws of the kernels left out of a scan; nil looks up
	// none.
	Kernels *kernel.Lookup
}

// Images pulls the image a branch of an image watched names, as the tarball the scanner reads,
// and is told when the scanner is done with it, so that it may delete it.
type Images interface {
	Pull(ctx context.Context, b store.Branch) (images.Pulled, error)
	Done(p images.Pulled)
}

// Inventoried matches the inventory a succeeded check stored.
type Inventoried interface {
	MatchInventory(ctx context.Context, checkID int64, b store.Branch) error
}

// trust says whose statements are authoritative, for a checkout or for an SBOM subject,
// whose documents were uploaded by someone holding sbom on its project.  nil trusts every
// statement.
func (c *Checker) trust(checkout bool) func(vex.Statement) bool {
	switch {
	case checkout && !c.UntrustedRepositoryVEX:
		return nil
	case !checkout && len(c.VEXIssuers) == 0:
		return nil
	}
	return func(st vex.Statement) bool {
		return slices.ContainsFunc(c.VEXIssuers, func(i string) bool { return strings.EqualFold(i, st.Issuer) })
	}
}

// licensesMissed logs a check whose scan could not read the licences, which succeeds
// without them.
func (c *Checker) licensesMissed(b store.Branch, report scanner.Report) {
	if report.LicensesError != nil {
		c.Log.Warn("scanned without the licences", "repository", b.Repository, "branch", b.Name,
			"err", report.LicensesError)
	}
}

// ended counts a check that ended, and how long it took.
func (c *Checker) ended(status string, started time.Time) {
	if c.Metrics != nil {
		c.Metrics.Checks.Inc(status)
		c.Metrics.CheckSeconds.Observe(time.Since(started).Seconds(), status)
	}
}

// Run performs a queued check: it updates the checkout, scans it, stores the result and
// notifies about newly appeared vulnerabilities.  A failure is recorded on the check and
// returned.
func (c *Checker) Run(ctx context.Context, checkID int64, b store.Branch) error {
	return c.RunAt(ctx, checkID, b, "")
}

// RunAt performs a queued check of a named commit.  An empty commit checks the branch's
// tip, which is what a scheduled check wants.
func (c *Checker) RunAt(ctx context.Context, checkID int64, b store.Branch, commit string) error {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	if err := c.Store.StartCheck(checkID); err != nil {
		return err
	}
	started := time.Now()
	result, err := c.scan(ctx, b, commit)
	if err != nil {
		c.ended(store.StatusFailed, started)
		c.Log.Error("check failed", "repository", b.Repository, "branch", b.Name, "check", checkID, "err", err)
		if failErr := c.Store.FailCheck(checkID, err); failErr != nil {
			return failErr
		}
		return err
	}
	if err := c.Store.CompleteCheck(checkID, result); err != nil {
		return err
	}
	c.ended(store.StatusSucceeded, started)
	c.Log.Info("check succeeded", "repository", b.Repository, "branch", b.Name, "check", checkID,
		"findings", len(result.Findings), "packages", len(result.Packages), "revision", result.Revision)

	if c.Inventoried != nil {
		// The check stands whatever comes of it: what this matching misses, the next
		// reconciliation finds.
		if err := c.Inventoried.MatchInventory(ctx, checkID, b); err != nil {
			c.Log.Error("matching the inventory against the articles read", "repository", b.Repository,
				"branch", b.Name, "check", checkID, "err", err)
		}
	}
	return c.notify(ctx, checkID, b)
}

func (c *Checker) scan(ctx context.Context, b store.Branch, commit string) (store.Result, error) {
	switch b.Source {
	case store.SourceSBOM:
		return c.scanSBOM(ctx, b)
	case store.SourceImage:
		return c.scanImage(ctx, b)
	}
	auth := git.Auth{GitHubToken: c.GitHubToken}
	if c.Access != nil {
		own, ok, err := c.Access.Auth(ctx, b.Repository)
		if err != nil {
			return store.Result{}, err
		}
		if ok {
			auth = own
		}
	}
	// A tag's branch is fetched by the tag's ref and any other by the branch's, so that
	// neither is checked in the place of the other where the remote has both of one name.
	var checkout git.Checkout
	var err error
	if b.Source == store.SourceTag {
		checkout, err = git.FetchRef(ctx, c.Workdir, b.Repository, b.RepoURL, b.Name, "refs/tags/"+b.Name, commit, auth)
	} else {
		checkout, err = git.Fetch(ctx, c.Workdir, b.Repository, b.RepoURL, b.Name, commit, auth)
	}
	if err != nil {
		return store.Result{}, err
	}
	if checkout.HostKeys != "" {
		// A failure to keep them costs only the check of the next contact against them.
		if err := c.Access.RecordHostKeys(b.Repository, checkout.HostKeys); err != nil {
			c.Log.Warn("keeping the host keys", "repository", b.Repository, "err", err)
		}
	}
	version, err := c.Scanner.Version(ctx)
	if err != nil {
		return store.Result{}, err
	}
	report, err := c.Scanner.Scan(ctx, checkout.Dir)
	// Lockfiles that list no dependency are a project with nothing to be vulnerable in,
	// not one that hides its dependencies: the check succeeds, empty, and picks up the
	// first dependency added.
	var none *scanner.NoDependencies
	if errors.As(err, &none) {
		c.Log.Info("the lockfiles list no dependency", "repository", b.Repository, "branch", b.Name,
			"lockfiles", none.Lockfiles)
		report, err = scanner.Report{Raw: []byte(`{"results":[]}`)}, nil
	}
	if err != nil {
		return store.Result{}, err
	}
	c.licensesMissed(b, report)
	if err := applySuppressions(checkout.Dir, report.Findings, time.Now(), c.trust(true)); err != nil {
		return store.Result{}, err
	}
	return store.Result{
		Revision:       checkout.Commit,
		CommitTags:     checkout.Tags,
		ScannerVersion: version,
		Findings:       report.Findings,
		Packages:       report.Packages,
		RawOutput:      report.Raw,
	}, nil
}

// scanSBOM scans the SBOM last uploaded for a subject.  The scanner tells an SBOM from
// another file by its name, so the document is written under the one its format goes by,
// alone in a directory of its own.  Its digest is the revision checked, and the version
// it describes its tag.
func (c *Checker) scanSBOM(ctx context.Context, b store.Branch) (store.Result, error) {
	doc, err := c.Store.SBOMOf(b.ID, true)
	if errors.Is(err, store.ErrNotFound) {
		return store.Result{}, errors.New("no SBOM has been uploaded for this subject")
	}
	if err != nil {
		return store.Result{}, err
	}
	version, err := c.Scanner.Version(ctx)
	if err != nil {
		return store.Result{}, err
	}
	dir, err := os.MkdirTemp("", "saarbar-sbom-")
	if err != nil {
		return store.Result{}, err
	}
	defer os.RemoveAll(dir)
	// The scanner reports the path it read without symbolic links, which the temporary
	// directory may sit behind; the source paths are made relative to the same.
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return store.Result{}, err
	}
	name := sbom.Document{Format: doc.Format}.FileName()
	if err := os.WriteFile(filepath.Join(dir, name), doc.Body, 0o600); err != nil {
		return store.Result{}, err
	}
	// The VEX uploaded beside it is read as a checkout's would be.
	if doc.VEX != nil {
		if err := os.WriteFile(filepath.Join(dir, vex.UploadName), doc.VEX.Body, 0o600); err != nil {
			return store.Result{}, err
		}
	}
	// An RPM machine is scanned from rpm's database it reported with the SBOM, any other
	// subject from the SBOM, without the kernel.
	var report scanner.Report
	var left *store.KernelScan
	db, err := c.Store.PackageDatabaseOf(b.ID, doc.Digest)
	switch {
	case err == nil:
		report, err = c.scanPackageDatabase(ctx, db)
	case errors.Is(err, store.ErrNotFound):
		report, left, err = c.scanDocument(ctx, dir, name, doc.Body)
	}
	if err != nil {
		return store.Result{}, err
	}
	c.licensesMissed(b, report)
	// A CycloneDX SBOM may state what its vulnerabilities do to it, as VEX does, and so
	// may the VEX uploaded beside it.
	if err := applySuppressions(dir, report.Findings, time.Now(), c.trust(false)); err != nil {
		return store.Result{}, fmt.Errorf("the SBOM's VEX: %w", err)
	}
	var tags []string
	if doc.Version != "" {
		tags = []string{doc.Version}
	}
	return store.Result{
		Revision:       doc.Digest,
		CommitTags:     tags,
		ScannerVersion: version,
		Findings:       report.Findings,
		Packages:       report.Packages,
		RawOutput:      report.Raw,
		Kernel:         left,
	}, nil
}

// scanImage pulls the image a branch of an image watched names and scans it.  The digest its
// tag points to is the revision checked, and the tag its tag.  An image carries no scanner
// configuration or VEX document the server reads, so no finding of it is suppressed.
func (c *Checker) scanImage(ctx context.Context, b store.Branch) (store.Result, error) {
	if c.Images == nil {
		return store.Result{}, errors.New("this server pulls no image")
	}
	version, err := c.Scanner.Version(ctx)
	if err != nil {
		return store.Result{}, err
	}
	pulled, err := c.Images.Pull(ctx, b)
	if err != nil {
		return store.Result{}, err
	}
	defer c.Images.Done(pulled)
	report, err := c.Scanner.ScanImage(ctx, pulled.Archive)
	if errors.Is(err, scanner.ErrNothingToScan) {
		return store.Result{}, errors.New("the scanner found no package it knows in the image: " +
			"neither a distribution's package database nor a language's manifest or binary")
	}
	if err != nil {
		return store.Result{}, err
	}
	c.licensesMissed(b, report)
	var tags []string
	if pulled.Tag != "" {
		tags = []string{pulled.Tag}
	}
	return store.Result{
		Revision:       pulled.Digest,
		CommitTags:     tags,
		ScannerVersion: version,
		Findings:       report.Findings,
		Packages:       report.Packages,
		RawOutput:      report.Raw,
	}, nil
}

// applySuppressions marks the findings the checkout's own scanner configuration
// suppresses.  The reason and the date are kept whether or not the suppression still
// holds, so a lapsed one is told from a finding that was never suppressed.  Then it records
// what the checkout's VEX documents state of each: a not_affected or fixed statement
// suppresses a finding the configuration does not, and any other status is kept to be
// shown, beside a suppression it contradicts.
//
// A statement from an issuer trust does not take is recorded as evidence and suppresses
// nothing; one another authoritative statement contradicts is recorded with the
// contradiction, and leaves the finding active rather than settling it.
func applySuppressions(dir string, findings []store.Finding, at time.Time, trust func(vex.Statement) bool) error {
	set, err := ignores.Load(dir)
	if err != nil {
		return err
	}
	statements, err := vex.Load(dir)
	if err != nil {
		return err
	}
	statements.Trust = trust
	for i := range findings {
		f := &findings[i]
		if s, ok := set.Lookup(f.SourcePath, f.Ecosystem, f.Package, f.Version, f.OSVID, f.Aliases); ok {
			f.IgnoreReason, f.IgnoreUntil = s.Reason, s.Until
			f.Ignored = !ignores.Lapsed(s.Until, at)
		}
		st, ok := statements.Lookup(f.Ecosystem, f.Package, f.Version, f.OSVID, f.Aliases)
		if !ok {
			continue
		}
		f.VEXStatus, f.VEXNote, f.VEXFile = st.Status, st.Note, st.File
		f.VEXIssuer, f.VEXUnauthoritative, f.VEXContradiction = st.Issuer, st.Unauthoritative, st.Contradiction
		if vex.Suppresses(st.Status) && !f.Ignored && !st.Unauthoritative && st.Contradiction == "" {
			f.Ignored, f.IgnoreUntil = true, ""
			f.IgnoreReason = "VEX " + strings.ReplaceAll(st.Status, "_", " ")
			if st.Note != "" {
				f.IgnoreReason += ": " + st.Note
			}
		}
	}
	return nil
}

func (c *Checker) notify(ctx context.Context, checkID int64, b store.Branch) error {
	appeared, err := c.Appeared(checkID, b.ID)
	if err != nil {
		return err
	}
	if appeared, err = c.unannounced(b.ID, appeared); err != nil {
		return err
	}
	if len(appeared) == 0 || c.Notifier == nil {
		return nil
	}
	check, err := c.Store.Check(checkID)
	if err != nil {
		return err
	}
	return c.Notifier.Notify(ctx, check, b, appeared)
}

// unannounced drops the findings the advisory watch already notified about: it matched the
// advisory against the same package of the branch when the advisory was published, and the
// targets heard of it then.  They remain new on the check itself.
func (c *Checker) unannounced(branchID int64, appeared []store.Finding) ([]store.Finding, error) {
	if len(appeared) == 0 {
		return appeared, nil
	}
	matched, err := c.Store.MatchedNames(branchID)
	if err != nil {
		return nil, err
	}
	var out []store.Finding
	for _, f := range appeared {
		known := matched[f.PackageKey()]
		if !slices.ContainsFunc(f.Names(), func(n string) bool { return known[n] }) {
			out = append(out, f)
		}
	}
	return out, nil
}

// Appeared returns the findings of a check whose vulnerability is absent from the
// previous succeeded check of the same branch, matching on any of the ids a vulnerability
// is known by rather than on the one that names it.  The first check of a branch establishes
// the baseline, and reports nothing unless the server is configured to notify on it.  A
// finding the checkout's configuration or VEX suppresses is never reported: suppressing it
// was the decision not to hear of it.
func (c *Checker) Appeared(checkID, branchID int64) ([]store.Finding, error) {
	all, err := c.Store.Findings(checkID, "")
	if err != nil {
		return nil, err
	}
	current := slices.DeleteFunc(all, func(f store.Finding) bool { return f.Ignored })
	if len(current) == 0 {
		return nil, nil
	}
	// An active finding carries no answer when the check had nothing to compare against,
	// which is the first check of the branch.  A suppressed one never carries one, so it
	// says nothing of which check this is.
	if current[0].New == nil {
		if c.NotifyOnFirstCheck {
			return current, nil
		}
		return nil, nil
	}
	var appeared []store.Finding
	for _, f := range current {
		if f.IsNew() {
			appeared = append(appeared, f)
		}
	}
	return appeared, nil
}
