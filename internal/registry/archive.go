package registry

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ErrTooLarge is an image heavier than the server pulls.
var ErrTooLarge = errors.New("the image is too large")

// Pull writes an image to path as the tarball `docker save` makes, which the scanner reads
// with --archive: its configuration and its layers, each checked against its digest, and
// manifest.json naming them.  The layers are written as the registry compresses them, and
// an image whose blobs weigh more than max bytes is refused before anything is read.  The
// file appears whole or not at all.
func (c *Client) Pull(ctx context.Context, im Image, path string, max int64) error {
	if size := im.Size(); max > 0 && size > max {
		return fmt.Errorf("%w: %s weighs %d MiB, more than the %d MiB the server pulls",
			ErrTooLarge, im.Reference.String(), size>>20, max>>20)
	}
	partial := path + ".partial"
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(partial)
	if err := c.writeArchive(ctx, im, f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

// archiveManifest is an entry of a docker save tarball's manifest.json.
type archiveManifest struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

func (c *Client) writeArchive(ctx context.Context, im Image, w io.Writer) error {
	tw := tar.NewWriter(w)
	entry := archiveManifest{Config: hexOf(im.Config.Digest) + ".json", RepoTags: []string{}}
	if im.Reference.Tag != "" {
		entry.RepoTags = []string{im.Reference.String()}
	}
	if err := c.writeBlob(ctx, tw, im.Reference, im.Config, entry.Config); err != nil {
		return fmt.Errorf("the image's configuration: %w", err)
	}
	written := map[string]bool{}
	for i, l := range im.Layers {
		name := hexOf(l.Digest) + ".tar"
		entry.Layers = append(entry.Layers, name)
		// An image may list one layer twice; the tarball holds it once.
		if written[name] {
			continue
		}
		written[name] = true
		if err := c.writeBlob(ctx, tw, im.Reference, l, name); err != nil {
			return fmt.Errorf("layer %d of %d: %w", i+1, len(im.Layers), err)
		}
	}
	body, err := json.Marshal([]archiveManifest{entry})
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(body)),
		ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	if _, err := tw.Write(body); err != nil {
		return err
	}
	return tw.Close()
}

// writeBlob copies a blob into the tarball under a name, and fails if what the registry sent
// is not the size or the digest the manifest says.
func (c *Client) writeBlob(ctx context.Context, tw *tar.Writer, ref Reference, d Descriptor, name string) error {
	if d.Size < 0 {
		return fmt.Errorf("%s gives a negative size", d.Digest)
	}
	res, err := c.get(ctx, ref, http.MethodGet, "/v2/"+ref.Repository+"/blobs/"+d.Digest)
	if err != nil {
		return err
	}
	defer drain(res)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: d.Size, ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(tw, io.TeeReader(io.LimitReader(res.Body, d.Size), sum))
	if err != nil {
		return fmt.Errorf("reading %s: %w", d.Digest, err)
	}
	if n != d.Size {
		return fmt.Errorf("%s ended after %d of its %d bytes", d.Digest, n, d.Size)
	}
	if got := "sha256:" + hex.EncodeToString(sum.Sum(nil)); got != d.Digest {
		return fmt.Errorf("the registry sent %s for %s", got, d.Digest)
	}
	return nil
}

func hexOf(digest string) string { return strings.TrimPrefix(digest, "sha256:") }
