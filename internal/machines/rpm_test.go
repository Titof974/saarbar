package machines

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRPMPackages(t *testing.T) {
	for line, want := range map[string]*Package{
		"openssl-libs\t1\t3.0.1-43.el9_0\tx86_64\topenssl-3.0.1-43.el9_0.src.rpm": {Name: "openssl-libs",
			Version: "1:3.0.1-43.el9_0", Arch: "x86_64", Source: "openssl", SourceVersion: "1:3.0.1-43.el9_0"},
		"glibc-common\t\t2.34-28.el9_0.2\tx86_64\tglibc-2.34-28.el9_0.2.src.rpm": {Name: "glibc-common",
			Version: "2.34-28.el9_0.2", Arch: "x86_64", Source: "glibc", SourceVersion: "2.34-28.el9_0.2"},
		"kernel-firmware\t\t2.0-1\tnoarch\tlinux-firmware-2.0-1.nosrc.rpm": {Name: "kernel-firmware",
			Version: "2.0-1", Arch: "noarch", Source: "linux-firmware", SourceVersion: "2.0-1"},
		// A key rpm imported is built from no source, and is no software.
		"gpg-pubkey\t\t8483c65d-5ccc5b19\t(none)\t(none)": nil,
		"broken\t\t1-1\tx86_64\tnot-a-file":               nil,
		"short\t1-1":                                      nil,
		"x\t\t1-1\tx86_64\tnoversion.src.rpm":             nil,
		"x\t\t1-1\tx86_64\tnorelease-1.src.rpm":           nil,
	} {
		got, ok := rpmPackage(line)
		if want == nil {
			if ok {
				t.Errorf("%q = %+v, want none", line, got)
			}
			continue
		}
		if !ok || got != *want {
			t.Errorf("%q = %+v, %v, want %+v", line, got, ok, *want)
		}
	}
}

// encoded is a database as the script sends it: compressed with gzip, in base64.
func encoded(t *testing.T, db []byte) string {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(db)
	zw.Close()
	return base64.StdEncoding.EncodeToString(b.Bytes())
}

// rocky is a report from Rocky Linux 9, its database the bytes given.
func rocky(t *testing.T, path string, db []byte) string {
	return Header + "\nhostname: db-01\n[os-release]\nNAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.0\"\n" +
		"PRETTY_NAME=\"Rocky Linux 9.0 (Blue Onyx)\"\n[rpm]\n" +
		"openssl-libs\t1\t3.0.1-43.el9_0\tx86_64\topenssl-3.0.1-43.el9_0.src.rpm\n" +
		"openssl\t1\t3.0.1-43.el9_0\tx86_64\topenssl-3.0.1-43.el9_0.src.rpm\n" +
		"gpg-pubkey\t\t8483c65d-5ccc5b19\t(none)\t(none)\n" +
		"[rpmdb " + path + "]\n" + encoded(t, db) + "\n"
}

func TestARockyReport(t *testing.T) {
	db := []byte("SQLite format 3\x00 and the packages")
	r, err := Read([]byte(rocky(t, "/var/lib/rpm/rpmdb.sqlite", db)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(db)
	if r.Database == nil || r.Database.Path != "/var/lib/rpm/rpmdb.sqlite" || r.Database.Size != int64(len(db)) ||
		r.Database.Digest != hex.EncodeToString(sum[:]) || len(r.Packages) != 2 {
		t.Fatalf("report = %+v, database %+v", r, r.Database)
	}
	raw, err := r.SBOM()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"purl": "pkg:rpm/rocky/openssl@3.0.1-43.el9_0?epoch=1\u0026distro=rocky-9"`,
		`"value": "openssl-libs"`,
		`"value": "/var/lib/rpm/rpmdb.sqlite sha256:` + hex.EncodeToString(sum[:]) + `"`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the SBOM lacks %s:\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), "saarbar:matched-as") {
		t.Errorf("Rocky Linux is matched as itself:\n%s", raw)
	}
	// Another database is another SBOM, and so another check.
	again, err := Read([]byte(rocky(t, "/var/lib/rpm/rpmdb.sqlite", append(db, '!'))))
	if err != nil {
		t.Fatal(err)
	}
	if raw2, _ := again.SBOM(); bytes.Equal(raw, raw2) {
		t.Error("another database wrote the same SBOM")
	}
}

// A machine without gzip sends the database as it is, which the server keeps compressed.
func TestAPlainRPMDatabase(t *testing.T) {
	db := []byte("SQLite format 3\x00 and the packages")
	report := strings.Split(rocky(t, "/var/lib/rpm/rpmdb.sqlite", db), "[rpmdb")[0] +
		"[rpmdb /usr/lib/sysimage/rpm/Packages.db plain]\n" + base64.StdEncoding.EncodeToString(db) + "\n"
	r, err := Read([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if r.Database == nil || r.Database.Path != "/usr/lib/sysimage/rpm/Packages.db" || r.Database.Size != int64(len(db)) {
		t.Fatalf("database = %+v", r.Database)
	}
	var kept bytes.Buffer
	if _, _, err := unpacked(r.Database.Gzip, &kept); err != nil || !bytes.Equal(kept.Bytes(), db) {
		t.Errorf("kept %q, %v", kept.Bytes(), err)
	}
}

func TestWhatIsNoRPMDatabase(t *testing.T) {
	db := []byte("SQLite format 3\x00")
	gzipped := strings.Split(rocky(t, "/var/lib/rpm/rpmdb.sqlite", db), "[rpmdb")[0]
	for name, c := range map[string]struct{ report, want string }{
		"no database":    {gzipped, "holds no rpm database"},
		"elsewhere":      {rocky(t, "/etc/shadow", db), `from "/etc/shadow", where rpm keeps none`},
		"not base64":     {gzipped + "[rpmdb /var/lib/rpm/Packages]\n!!!\n", "not in base64"},
		"not gzip":       {gzipped + "[rpmdb /var/lib/rpm/Packages]\n" + base64.StdEncoding.EncodeToString(db) + "\n", "not compressed with gzip"},
		"empty":          {rocky(t, "/var/lib/rpm/Packages", nil), "is empty"},
		"truncated gzip": {gzipped + "[rpmdb /var/lib/rpm/Packages]\n" + encoded(t, db)[:20] + "\n", "unpacking"},
		"plain, empty":   {gzipped + "[rpmdb /var/lib/rpm/Packages plain]\n\n", "is empty"},
	} {
		if _, err := Read([]byte(c.report)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, c.want)
		}
	}
}

// CentOS is matched as Red Hat Enterprise Linux of its major release: the scanner is given
// that os-release, and the SBOM says so.
func TestCentOSIsMatchedAsRHEL(t *testing.T) {
	for version, want := range map[string]string{"7": "7", "9": "9", "8.5.2111": "8"} {
		r := Report{OS: map[string]string{"ID": "centos", "VERSION_ID": version, "NAME": "CentOS Stream"},
			Packages: []Package{{Name: "bash", Version: "5.1-1", Source: "bash", SourceVersion: "5.1-1"}}}
		got, err := r.OSRelease()
		if err != nil || got != "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\nVERSION_ID=\""+want+"\"\n"+
			"PRETTY_NAME=\"Red Hat Enterprise Linux "+want+"\"\n" {
			t.Errorf("CentOS %s: %v\n%s", version, err, got)
		}
		if as := r.MatchedAs(); as != "Red Hat Enterprise Linux "+want {
			t.Errorf("CentOS %s is matched as %q", version, as)
		}
		if raw, _ := r.SBOM(); !strings.Contains(string(raw), `"value": "Red Hat Enterprise Linux `+want+`"`) {
			t.Errorf("CentOS %s's SBOM:\n%s", version, raw)
		}
	}
	r := Report{OS: map[string]string{"ID": "rocky", "VERSION_ID": "9.0", "PRETTY_NAME": `Rocky "$Linux"`}}
	if got, _ := r.OSRelease(); got != "ID=\"rocky\"\nVERSION_ID=\"9.0\"\nPRETTY_NAME=\"Rocky \\\"\\$Linux\\\"\"\n" {
		t.Errorf("Rocky Linux's os-release:\n%s", got)
	}
	if as := r.MatchedAs(); as != "" {
		t.Errorf("Rocky Linux is matched as %q", as)
	}
	if _, err := (Report{OS: map[string]string{"ID": "fedora"}}).OSRelease(); err == nil {
		t.Error("Fedora has an os-release to be scanned with")
	}
}

// The image is what `docker save` writes: a manifest naming the configuration and the layer,
// the layer's digest in the configuration, and in the layer os-release and the database.
func TestTheImageOfADatabase(t *testing.T) {
	db := bytes.Repeat([]byte("rpm "), 5000)
	r, err := Read([]byte(rocky(t, "/usr/lib/sysimage/rpm/Packages.db", db)))
	if err != nil {
		t.Fatal(err)
	}
	osRelease, _ := r.OSRelease()
	archive, err := WriteImage(t.TempDir(), osRelease, *r.Database)
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, mustOpen(t, archive))
	var manifest []struct {
		Config string
		Layers []string
	}
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil || len(manifest) != 1 || len(manifest[0].Layers) != 1 {
		t.Fatalf("manifest = %s, %v", files["manifest.json"], err)
	}
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(files[manifest[0].Config], &config); err != nil {
		t.Fatal(err)
	}
	layer := files[manifest[0].Layers[0]]
	sum := sha256.Sum256(layer)
	if len(config.RootFS.DiffIDs) != 1 || config.RootFS.DiffIDs[0] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("diff_ids = %v, layer sha256:%x", config.RootFS.DiffIDs, sum)
	}
	inLayer := untar(t, bytes.NewReader(layer))
	if string(inLayer["etc/os-release"]) != osRelease || !bytes.Equal(inLayer["usr/lib/sysimage/rpm/Packages.db"], db) {
		t.Errorf("layer holds %d files: os-release %q", len(inLayer), inLayer["etc/os-release"])
	}
	for _, dir := range []string{"etc/", "usr/", "usr/lib/", "usr/lib/sysimage/", "usr/lib/sysimage/rpm/"} {
		if _, ok := inLayer[dir]; !ok {
			t.Errorf("the layer lacks %s", dir)
		}
	}

	// A database that is not what was recorded writes no image.
	wrong := *r.Database
	wrong.Digest = strings.Repeat("0", 64)
	if _, err := WriteImage(t.TempDir(), osRelease, wrong); err == nil || !strings.Contains(err.Error(), "were recorded") {
		t.Errorf("another database: %v", err)
	}
}

func mustOpen(t *testing.T, path string) io.Reader {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// untar reads a tarball's entries, a directory's as empty.
func untar(t *testing.T, r io.Reader) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.ToSlash(h.Name)] = body
	}
}

// failing is a writer that takes n bytes, then fails.
type failing struct{ n int }

func (f *failing) Write(p []byte) (int, error) {
	if len(p) > f.n {
		written := f.n
		f.n = 0
		return written, errors.New("disk full")
	}
	f.n -= len(p)
	return len(p), nil
}

// A write that fails, wherever it does, fails the image: none is written half.
func TestAnImageThatCannotBeWritten(t *testing.T) {
	db := []byte("SQLite format 3\x00")
	r, err := Read([]byte(rocky(t, "/var/lib/rpm/rpmdb.sqlite", db)))
	if err != nil {
		t.Fatal(err)
	}
	var layer bytes.Buffer
	if err := writeLayer(&layer, "ID=rocky\n", *r.Database); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < layer.Len(); n += 256 {
		if err := writeLayer(&failing{n}, "ID=rocky\n", *r.Database); err == nil {
			t.Fatalf("the layer written to a disk full after %d bytes", n)
		}
	}
	var archive bytes.Buffer
	if err := writeArchive(&archive, "00", bytes.NewReader(layer.Bytes()), int64(layer.Len())); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < archive.Len(); n += 256 {
		if err := writeArchive(&failing{n}, "00", bytes.NewReader(layer.Bytes()), int64(layer.Len())); err == nil {
			t.Fatalf("the archive written to a disk full after %d bytes", n)
		}
	}
	if _, err := WriteImage(filepath.Join(t.TempDir(), "gone"), "ID=rocky\n", *r.Database); err == nil {
		t.Error("an image written in a directory that is not")
	}
	// The archive's place is taken.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "image.tar"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteImage(dir, "ID=rocky\n", *r.Database); err == nil {
		t.Error("an image written over a directory")
	}
}
