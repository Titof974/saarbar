package tagwatch

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/store"
)

// DefaultPeriod is how often the repositories' tags are read.
const DefaultPeriod = 15 * time.Minute

// DefaultListTimeout is how long the reading of one repository's tags may take: a host that
// answers slowly holds up the watches read after it no longer.
const DefaultListTimeout = time.Minute

// Access is how a repository added by hand is reached, as the checker reaches it: false for
// one that is not, which the organization's token reaches.
type Access interface {
	Auth(ctx context.Context, repository string) (git.Auth, bool, error)
	RecordHostKeys(repository, keys string) error
}

// Watcher reads the tags of the repositories watched, and gives each the branches its rules
// select.
type Watcher struct {
	Store *store.Store
	// GitHubToken reads the organization's repositories, as their checks clone them.
	GitHubToken string
	// Access gives a repository added by hand its own key or credentials; nil means none is.
	Access Access
	Period time.Duration
	// ListTimeout bounds the reading of one repository's tags; zero is DefaultListTimeout.
	ListTimeout time.Duration
	// Workdir holds the checkouts, of which those of the tags no longer followed are dropped;
	// empty drops none.
	Workdir string
	Log     *slog.Logger
}

// Run reads every watch's tags at once, then on every period, until the context ends.
func (w *Watcher) Run(ctx context.Context) {
	periodic.Run(ctx, w.Period, func() {
		if err := w.ListAll(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("tag watch", "err", err)
		}
	})
}

// ListAll reads the tags of every repository watched, each whatever the others did.
func (w *Watcher) ListAll(ctx context.Context) error {
	watches, err := w.Store.TagWatches(store.Everywhere)
	if err != nil {
		return err
	}
	for _, watch := range watches {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := w.listWithin(ctx, watch); err != nil {
			return err
		}
	}
	return nil
}

// listWithin is List, given up on after ListTimeout, which the watch then records.
func (w *Watcher) listWithin(ctx context.Context, watch store.TagWatch) error {
	timeout := w.ListTimeout
	if timeout <= 0 {
		timeout = DefaultListTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, _, err := w.List(ctx, watch)
	return err
}

// List reads the tags of one repository watched, and gives it a branch per tag its rules
// select, deleting those of the tags they no longer select.  A repository that could not be
// read is recorded on the watch and changes no branch, and a watch changed while its tags
// were read is left to the reading the change makes; only a failure of the store is
// returned.
func (w *Watcher) List(ctx context.Context, watch store.TagWatch) (added, removed []string, err error) {
	listing := store.TagListing{Watch: watch}
	listing.Branches, listing.Note, _, listing.Error = w.Preview(ctx, watch.Repository, watch.Address, watch.Rules)
	if listing.Error != "" {
		w.Log.Warn("reading a repository's tags", "repository", watch.Repository, "err", listing.Error)
	}
	added, removed, err = w.Store.SetTagBranches(watch.RepositoryID, listing)
	if errors.Is(err, store.ErrWatchChanged) {
		w.Log.Info("tags read for a watch changed since, dropped", "repository", watch.Repository)
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if len(added) > 0 || len(removed) > 0 {
		w.Log.Info("tags followed", "repository", watch.Repository, "added", added, "removed", removed)
	}
	// The checkouts outlive the branches deleted, and one left behind is disk rather than a
	// failed reading.
	for _, name := range removed {
		if w.Workdir == "" {
			break
		}
		if err := git.RemoveBranch(w.Workdir, watch.Repository, name); err != nil {
			w.Log.Error("removing the checkout of a tag no longer followed", "repository", watch.Repository,
				"branch", name, "err", err)
		}
	}
	return added, removed, nil
}

// Preview reads the tags of the repository at an address and says which the rules select,
// what they left out, and how many tags the repository holds, changing nothing; or why the
// repository could not be read, or the rules applied.
func (w *Watcher) Preview(ctx context.Context, repository, address string, rules []store.TagRule) (
	followed []string, note string, held int, failure string) {
	tags, err := w.tags(ctx, repository, address)
	if err != nil {
		return nil, "", 0, err.Error()
	}
	followed, note, err = Select(rules, tags)
	if err != nil {
		return nil, "", len(tags), err.Error()
	}
	return followed, note, len(tags), ""
}

// tags reads the repository's tags as its checks clone it: with its own key or credentials
// where it was added by hand, and the organization's token otherwise.
func (w *Watcher) tags(ctx context.Context, repository, address string) ([]string, error) {
	auth := git.Auth{GitHubToken: w.GitHubToken}
	if w.Access != nil {
		own, ok, err := w.Access.Auth(ctx, repository)
		if err != nil {
			return nil, err
		}
		if ok {
			auth = own
		}
	}
	tags, hostKeys, err := git.Tags(ctx, address, auth)
	if err != nil {
		return nil, err
	}
	if hostKeys != "" && w.Access != nil {
		// A failure to keep them costs only the check of the next contact against them.
		if err := w.Access.RecordHostKeys(repository, hostKeys); err != nil {
			w.Log.Warn("keeping the host keys", "repository", repository, "err", err)
		}
	}
	return tags, nil
}
