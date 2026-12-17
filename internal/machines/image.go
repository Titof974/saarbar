package machines

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// WriteImage writes, in dir, the image an RPM machine is scanned from, as the tarball
// `docker save` makes: one layer holding the os-release given and rpm's database at the path
// the machine keeps it.  The scanner matches no RPM package an SBOM names, but reads rpm's
// database in an image as it does any distribution's.  It answers the tarball's path.
func WriteImage(dir, osRelease string, db Database) (string, error) {
	// The layer is written apart first: the configuration names its digest, and the
	// database may be large.
	layer, err := os.CreateTemp(dir, "layer-*.tar")
	if err != nil {
		return "", err
	}
	defer layer.Close()
	h := sha256.New()
	size := &counter{}
	if err := writeLayer(io.MultiWriter(layer, h, size), osRelease, db); err != nil {
		return "", err
	}
	archive := filepath.Join(dir, "image.tar")
	out, err := os.Create(archive)
	if err != nil {
		return "", err
	}
	defer out.Close()
	if err := writeArchive(out, hex.EncodeToString(h.Sum(nil)), io.NewSectionReader(layer, 0, size.n), size.n); err != nil {
		return "", err
	}
	return archive, out.Close()
}

// counter counts the bytes written through it.
type counter struct{ n int64 }

func (c *counter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// writeArchive writes the tarball of an image of one layer, whose digest is given: its
// configuration, the layer, and the manifest naming them.  The configuration's history names
// the layer, without which the scanner warns that it has none.  Every value written into the
// JSON is the package's own or hexadecimal, which needs no escaping.
func writeArchive(w io.Writer, layerDigest string, layer io.Reader, layerSize int64) error {
	config := `{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:` + layerDigest + `"]},` +
		`"history":[{"created_by":"saarbar: the package database a machine reported"}]}`
	configSum := sha256.Sum256([]byte(config))
	configName := hex.EncodeToString(configSum[:]) + ".json"
	manifest := `[{"Config":"` + configName + `","RepoTags":null,"Layers":["layer.tar"]}]`
	tw := tar.NewWriter(w)
	for _, f := range []struct {
		name string
		size int64
		r    io.Reader
	}{
		{configName, int64(len(config)), strings.NewReader(config)},
		{"layer.tar", layerSize, layer},
		{"manifest.json", int64(len(manifest)), strings.NewReader(manifest)},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: f.size, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		if _, err := io.Copy(tw, f.r); err != nil {
			return err
		}
	}
	return tw.Close()
}

// writeLayer writes the layer's tarball: the directories, os-release, and the database
// unpacked, which must be what was recorded of it.
func writeLayer(w io.Writer, osRelease string, db Database) error {
	tw := tar.NewWriter(w)
	file := strings.TrimPrefix(db.Path, "/")
	dirs := []string{"etc/"}
	for d := path.Dir(file); d != "."; d = path.Dir(d) {
		dirs = append(dirs, d+"/")
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dirs[i], Mode: 0o755, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
	}
	if err := tw.WriteHeader(&tar.Header{Name: "etc/os-release", Mode: 0o644, Size: int64(len(osRelease)), ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	if _, err := io.WriteString(tw, osRelease); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: file, Mode: 0o644, Size: db.Size, ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	size, digest, err := unpacked(db.Gzip, tw)
	if err != nil {
		return err
	}
	if size != db.Size || digest != db.Digest {
		return fmt.Errorf("rpm's database unpacked to %d bytes, %s, where %d, %s were recorded", size, digest, db.Size, db.Digest)
	}
	return tw.Close()
}
