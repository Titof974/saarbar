package machines

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// MaxDatabase bounds rpm's database once uncompressed.  A server's runs to a few hundred
// megabytes at most; more is a report that would fill the disk it is unpacked on.
const MaxDatabase = 1 << 30

// databasePaths are where rpm keeps its database, in the formats the scanner reads:
// SQLite from RHEL 9, Berkeley DB before, and openSUSE's NDB.  A report naming another path
// is refused: the path is where the server writes the database in the image it builds.
var databasePaths = []string{
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/var/lib/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages.db",
}

// Database is rpm's database as a machine sent it: where rpm keeps it, compressed with gzip,
// with the size and the SHA-256 digest of what it holds uncompressed.
type Database struct {
	Path   string
	Gzip   []byte
	Size   int64
	Digest string
}

// readDatabase reads the database the report sent at a path, in base64, compressed with
// gzip unless plain, and checks it is within MaxDatabase.  It is kept compressed.
func readDatabase(path, encoded string, plain bool) (Database, error) {
	if !slices.Contains(databasePaths, path) {
		return Database{}, fmt.Errorf("the report sends rpm's database from %q, where rpm keeps none", path)
	}
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Database{}, fmt.Errorf("rpm's database is not in base64: %w", err)
	}
	if plain {
		if len(compressed) > MaxDatabase {
			return Database{}, fmt.Errorf("rpm's database is more than %d MiB", MaxDatabase>>20)
		}
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		if _, err := zw.Write(compressed); err != nil {
			return Database{}, err
		}
		if err := zw.Close(); err != nil {
			return Database{}, err
		}
		compressed = b.Bytes()
	}
	size, digest, err := unpacked(compressed, io.Discard)
	if err != nil {
		return Database{}, err
	}
	if size == 0 {
		return Database{}, errors.New("rpm's database is empty")
	}
	return Database{Path: path, Gzip: compressed, Size: size, Digest: digest}, nil
}

// unpacked writes what compressed holds to w, and answers its size and SHA-256 digest.
func unpacked(compressed []byte, w io.Writer) (int64, string, error) {
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return 0, "", fmt.Errorf("rpm's database is not compressed with gzip: %w", err)
	}
	defer zr.Close()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(zr, MaxDatabase+1))
	if err != nil {
		return 0, "", fmt.Errorf("unpacking rpm's database: %w", err)
	}
	if size > MaxDatabase {
		return 0, "", fmt.Errorf("rpm's database is more than %d MiB", MaxDatabase>>20)
	}
	return size, hex.EncodeToString(h.Sum(nil)), nil
}

// rpmPackage reads a line of rpm's: NAME, EPOCH, VERSION-RELEASE, ARCH and SOURCERPM.  A
// package built from no source, as the keys rpm imported are, is none.
func rpmPackage(line string) (Package, bool) {
	fields := strings.Split(line, "\t")
	if len(fields) != 5 || fields[0] == "" || fields[2] == "" {
		return Package{}, false
	}
	name, epoch, version, arch, srpm := fields[0], fields[1], fields[2], fields[3], fields[4]
	source, sourceVersion, ok := sourceRPM(srpm)
	if !ok {
		return Package{}, false
	}
	if epoch != "" {
		version, sourceVersion = epoch+":"+version, epoch+":"+sourceVersion
	}
	return Package{Name: name, Version: version, Arch: arch, Source: source, SourceVersion: sourceVersion}, true
}

// sourceRPM reads the name and the version of the source package a binary was built from, as
// rpm names its file: openssl-3.0.1-43.el9_0.src.rpm.
func sourceRPM(file string) (name, version string, ok bool) {
	base, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		if base, ok = strings.CutSuffix(file, ".nosrc.rpm"); !ok {
			return "", "", false
		}
	}
	i := strings.LastIndexByte(base, '-')
	if i <= 0 {
		return "", "", false
	}
	j := strings.LastIndexByte(base[:i], '-')
	if j <= 0 {
		return "", "", false
	}
	return base[:j], base[j+1:], true
}

// OSRelease is the os-release the image the machine is scanned from holds: what the machine
// said, or for CentOS, Red Hat Enterprise Linux of the same major release, which the scanner
// then matches Red Hat's advisories against.
func (r Report) OSRelease() (string, error) {
	d, err := r.distro()
	if err != nil {
		return "", err
	}
	values := map[string]string{"ID": r.OS["ID"], "VERSION_ID": r.OS["VERSION_ID"], "NAME": r.OS["NAME"],
		"PRETTY_NAME": r.OS["PRETTY_NAME"]}
	if d.AsRHEL {
		values = map[string]string{"ID": "rhel", "VERSION_ID": d.Release, "NAME": "Red Hat Enterprise Linux",
			"PRETTY_NAME": "Red Hat Enterprise Linux " + d.Release}
	}
	var b strings.Builder
	for _, key := range []string{"NAME", "ID", "VERSION_ID", "PRETTY_NAME"} {
		if values[key] != "" {
			fmt.Fprintf(&b, "%s=%s\n", key, osQuote(values[key]))
		}
	}
	return b.String(), nil
}

// osQuote quotes a value of os-release as a shell would read it.
func osQuote(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "\n", " ").Replace(v) + `"`
}

// MatchedAs names the distribution whose advisories the machine is matched against, when it
// is another than its own: CentOS's are Red Hat Enterprise Linux's.  It is empty otherwise.
func (r Report) MatchedAs() string {
	if d, err := r.distro(); err == nil && d.AsRHEL {
		return "Red Hat Enterprise Linux " + d.Release
	}
	return ""
}
