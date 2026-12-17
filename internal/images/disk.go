package images

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/registry"
)

// ErrNoRoom is an image that would fit under the bound on the images pulled, but not beside
// those the checks under way are reading.
var ErrNoRoom = errors.New("no room for the image")

// archiveOverhead is what the tarball adds to the blobs it holds, reserved beside them: a
// header and its padding per blob, and manifest.json, about a KiB a layer.
const archiveOverhead = 1 << 20

// partial is the suffix of an archive being written, as the registry's client names it.
const partial = ".partial"

// archive is a file under the images' directory.
type archive struct {
	path string
	size int64
	used time.Time
}

// limit is the most one image may weigh: MaxSize, or less where every image together may
// weigh less.
func (w *Watcher) limit() int64 {
	if w.MaxDisk > 0 && w.MaxDisk < MaxSize {
		return w.MaxDisk
	}
	return MaxSize
}

// reuse marks an archive pulled before as read by one more check, and as used now, if it is
// still there.
func (w *Watcher) reuse(path string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := os.Stat(path); err != nil {
		return false
	}
	// The time of use orders the eviction, and a file that keeps its old one is only
	// evicted sooner: no reason to fail a check.
	now := time.Now()
	if err := os.Chtimes(path, now, now); err != nil {
		w.Log.Warn("marking an image as used", "archive", path, "err", err)
	}
	w.read(path)
	return true
}

// reserve makes room for an image about to be pulled to path, and holds it until pulled is
// told the pull ended.  What the branch's tag pointed to before is deleted first, then the
// least recently used of the other images, as long as no check is reading them.  It returns
// the bytes reserved.
func (w *Watcher) reserve(path string, im registry.Image) (int64, error) {
	if limit := w.limit(); im.Size() > limit {
		return 0, fmt.Errorf("%w: %s weighs %d MiB, more than the %d MiB the server pulls",
			registry.ErrTooLarge, im.Reference.String(), im.Size()>>20, limit>>20)
	}
	size := im.Size() + archiveOverhead
	w.mu.Lock()
	defer w.mu.Unlock()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	if old, err := os.ReadDir(dir); err == nil {
		for _, e := range old {
			if p := filepath.Join(dir, e.Name()); !w.held(p) {
				if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
					return 0, err
				}
			}
		}
	}
	held, err := w.makeRoom(size)
	if err != nil {
		return 0, err
	}
	if w.MaxDisk > 0 && held+w.reserved+size > w.MaxDisk {
		return 0, fmt.Errorf("%w: %s needs %d MiB, and the checks under way hold %d MiB of the %d MiB the "+
			"images pulled may take; it is pulled again at its next check", ErrNoRoom, im.Reference.String(),
			size>>20, (held+w.reserved)>>20, w.MaxDisk>>20)
	}
	w.reserved += size
	w.read(path)
	return size, nil
}

// pulled ends a pull's reservation: the archive written is now counted by its size on disk,
// and one that failed is no longer read.
func (w *Watcher) pulled(path string, size int64, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reserved -= size
	if err != nil {
		w.unread(path)
	}
}

// makeRoom deletes the least recently used archives no check reads, and those a pull that
// stopped half way left, until need more bytes fit under MaxDisk beside the pulls under way,
// or none is left to delete.  Under a MaxDisk of zero, every one goes.  It returns the
// bytes the archives being read hold, which are not its to delete.  The caller holds mu.
func (w *Watcher) makeRoom(need int64) (int64, error) {
	var held int64
	var free []archive
	err := filepath.WalkDir(w.Dir, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		switch {
		case w.held(p) && strings.HasSuffix(p, partial):
			// A pull under way: its reservation counts it whole.
		case w.held(p):
			held += info.Size()
		default:
			free = append(free, archive{path: p, size: info.Size(), used: info.ModTime()})
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	slices.SortFunc(free, func(a, b archive) int { return a.used.Compare(b.used) })
	used := held + w.reserved
	for _, a := range free {
		used += a.size
	}
	for _, a := range free {
		if w.MaxDisk > 0 && used+need <= w.MaxDisk {
			break
		}
		if err := os.Remove(a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		used -= a.size
	}
	return held, nil
}

// tidy deletes what pulls stopped half way left, by a crash or a restart, and the least
// recently used archives beyond MaxDisk.
func (w *Watcher) tidy() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	err := filepath.WalkDir(w.Dir, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(p, partial) || w.held(p) {
			return err
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = w.makeRoom(0)
	return err
}

// held says whether a check pulls or reads an archive, or the archive a partial file is
// becoming.
func (w *Watcher) held(path string) bool {
	return w.reading[strings.TrimSuffix(path, partial)] > 0
}

func (w *Watcher) read(path string) {
	if w.reading == nil {
		w.reading = map[string]int{}
	}
	w.reading[path]++
}

func (w *Watcher) unread(path string) {
	if w.reading[path]--; w.reading[path] <= 0 {
		delete(w.reading, path)
	}
}
