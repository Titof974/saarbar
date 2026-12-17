package images

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/registry"
	"github.com/canarytech-io/saarbar/internal/store"
)

// DefaultPeriod is how often the registries' tags are read.
const DefaultPeriod = 15 * time.Minute

// DefaultListTimeout is how long the reading of one image's tags may take: a registry that
// answers slowly, or gives page after page, holds up the watches read after it no longer.
const DefaultListTimeout = time.Minute

// MaxSize is the most an image's blobs may weigh, compressed, for the server to pull it.
const MaxSize int64 = 8 << 30

// Watcher reads the tags of the images watched, and pulls the image a branch names.
type Watcher struct {
	Store    *store.Store
	Registry *registry.Client
	Period   time.Duration
	// ListTimeout bounds the reading of one image's tags; zero is DefaultListTimeout.
	ListTimeout time.Duration
	// Dir holds the images pulled, one per branch, kept while its digest is the one its tag
	// points to.
	Dir string
	// MaxDisk bounds the bytes the images in Dir take together: the least recently used are
	// deleted to make room for another, and an image that cannot fit is not pulled.  Zero
	// keeps none once its check is done.
	MaxDisk int64
	Log     *slog.Logger

	mu sync.Mutex
	// reading counts, for each archive, the checks pulling or scanning it, none of which is
	// deleted while one does.
	reading map[string]int
	// reserved is what the pulls under way are to write, in bytes.
	reserved int64
}

// Run reads every watch's tags at once, then on every period, until the context ends.
func (w *Watcher) Run(ctx context.Context) {
	periodic.Run(ctx, w.Period, func() {
		if err := w.ListAll(ctx); err != nil && ctx.Err() == nil {
			w.Log.Error("image watch", "err", err)
		}
	})
}

// ListAll reads the tags of every image watched, each whatever the others did, then drops
// the images pulled for a branch that is gone.
func (w *Watcher) ListAll(ctx context.Context) error {
	watches, err := w.Store.ImageWatches(store.Everywhere)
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
	return w.prune()
}

// listWithin is List, given up on after ListTimeout, which the watch then records.
func (w *Watcher) listWithin(ctx context.Context, watch store.ImageWatch) error {
	timeout := w.ListTimeout
	if timeout <= 0 {
		timeout = DefaultListTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, _, err := w.List(ctx, watch)
	return err
}

// List reads the tags of one image watched, and gives the watch a branch per tag it follows,
// deleting those of the tags it no longer follows.  A registry that could not be read is
// recorded on the watch and changes no branch, and a watch changed while its tags were read
// is left to the reading the change makes; only a failure of the store is returned.
func (w *Watcher) List(ctx context.Context, watch store.ImageWatch) (added, removed []string, err error) {
	listing := w.listing(ctx, watch)
	listing.Watch = watch
	if listing.Error != "" {
		w.Log.Warn("reading an image's tags", "repository", watch.Repository, "image", watch.Reference, "err", listing.Error)
	}
	added, removed, err = w.Store.SetImageBranches(watch.RepositoryID, listing)
	if errors.Is(err, store.ErrWatchChanged) {
		w.Log.Info("image tags read for a watch changed since, dropped", "repository", watch.Repository)
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if len(added) > 0 || len(removed) > 0 {
		w.Log.Info("image tags followed", "repository", watch.Repository, "image", watch.Reference,
			"added", added, "removed", removed)
	}
	return added, removed, nil
}

func (w *Watcher) listing(ctx context.Context, watch store.ImageWatch) store.Listing {
	ref, err := referenceOf(watch)
	if err != nil {
		return store.Listing{Error: err.Error()}
	}
	switch watch.Mode {
	case store.WatchTag, store.WatchDigest:
		// One version is followed: the registry has only to hold it.
		if _, err := w.Registry.Digest(ctx, ref.At(watch.Pattern)); err != nil {
			return store.Listing{Error: err.Error()}
		}
		return store.Listing{Branches: []string{watch.Pattern}}
	}
	tags, truncated, err := w.Registry.Tags(ctx, ref)
	if err != nil {
		return store.Listing{Error: err.Error()}
	}
	followed, note, err := Select(watch, tags, truncated)
	if err != nil {
		return store.Listing{Error: err.Error()}
	}
	if len(followed) == 0 && note == "" {
		note = fmt.Sprintf("none of the %d tags the registry lists matches", len(tags))
	}
	return store.Listing{Branches: followed, Note: note}
}

// referenceOf is the image a watch names, read for the watch's project: with the login given
// to that project, and no other.
func referenceOf(watch store.ImageWatch) (registry.Reference, error) {
	ref, err := registry.Parse(watch.Reference)
	ref.Project = watch.ProjectID
	return ref, err
}

// Pulled is an image pulled for a branch's check.
type Pulled struct {
	// Archive is the image as the tarball `docker save` makes.
	Archive string
	// Digest is what the branch's tag points to, or the branch's digest.
	Digest string
	// Tag is the branch's tag, empty for a digest.
	Tag string
}

// Pull pulls the image a branch of an image watched names, for its platform, unless the
// image pulled for it before is still the one its tag points to.  The archive is kept from
// being deleted until Done is given it.
func (w *Watcher) Pull(ctx context.Context, b store.Branch) (Pulled, error) {
	watch, err := w.Store.ImageWatchNamed(b.Repository)
	if errors.Is(err, store.ErrNotFound) {
		return Pulled{}, fmt.Errorf("%s is no longer an image watched", b.Repository)
	}
	if err != nil {
		return Pulled{}, err
	}
	ref, err := referenceOf(watch)
	if err != nil {
		return Pulled{}, err
	}
	ref = ref.At(b.Name)
	platform, err := registry.ParsePlatform(watch.Platform)
	if err != nil {
		return Pulled{}, err
	}
	digest, err := w.Registry.Digest(ctx, ref)
	if err != nil {
		return Pulled{}, err
	}
	dir := filepath.Join(w.Dir, strconv.FormatInt(b.ID, 10))
	// The platform is in the name: an image read for another before is another image.
	name := strings.TrimPrefix(digest, "sha256:") + "-" + strings.ReplaceAll(platform.String(), "/", "-") + ".tar"
	pulled := Pulled{Archive: filepath.Join(dir, name), Digest: digest, Tag: ref.Tag}
	if w.reuse(pulled.Archive) {
		return pulled, nil
	}
	// Read by the digest found, so that the image pulled is the one the revision names even
	// if the tag moves meanwhile.
	im, err := w.Registry.Resolve(ctx, ref.At(digest), platform)
	if err != nil {
		return Pulled{}, err
	}
	im.Reference = ref
	size, err := w.reserve(pulled.Archive, im)
	if err != nil {
		return Pulled{}, err
	}
	err = w.Registry.Pull(ctx, im, pulled.Archive, w.limit())
	w.pulled(pulled.Archive, size, err)
	if err != nil {
		return Pulled{}, err
	}
	return pulled, nil
}

// Done says a check has finished with the image Pull gave it, which may then be deleted to
// make room for another, or at once where no image is kept.
func (w *Watcher) Done(p Pulled) {
	if p.Archive == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.unread(p.Archive)
	if w.MaxDisk > 0 || w.held(p.Archive) {
		return
	}
	if err := os.Remove(p.Archive); err != nil && !errors.Is(err, os.ErrNotExist) {
		w.Log.Warn("deleting an image scanned", "archive", p.Archive, "err", err)
	}
}

// prune drops the images pulled for branches that no longer exist, then brings what is left
// under MaxDisk, which may have been lowered since they were pulled.
func (w *Watcher) prune() error {
	entries, err := os.ReadDir(w.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	watches, err := w.Store.ImageWatches(store.Everywhere)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, watch := range watches {
		for _, name := range watch.Branches {
			b, err := w.Store.FindBranch(watch.Repository, name)
			if err != nil {
				return err
			}
			keep[strconv.FormatInt(b.ID, 10)] = true
		}
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			if err := os.RemoveAll(filepath.Join(w.Dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return w.tidy()
}
