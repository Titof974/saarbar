// Package machines reads what a machine reports of itself, its operating system and the
// packages installed on it, and writes that as the CycloneDX SBOM the server checks the
// machine from.  It also writes the shell script a machine reports with.
//
// A report is plain text, made by the script with the machine's own tools, so that the
// machine needs nothing installed: a first line naming the format, a "hostname:" line, then
// sections, each a line "[name]" followed by what one tool printed.
//
//	# saarbar machine report 1
//	hostname: web-01
//	[os-release]
//	ID=debian
//	VERSION_ID="12"
//	[kernel]
//	6.1.0-28-amd64
//	[dpkg]
//	ii <tab> libssl3 <tab> 3.0.11-1~deb12u2 <tab> amd64 <tab> openssl <tab> 3.0.11-1~deb12u2
//
// The kernel section is the kernel that runs, as uname -r prints it, which the scripts
// installed before it was read do not send.  The sections modules, modules-dep,
// modules-builtin and modules-blocked name that kernel's modules, one to a line: those loaded,
// those it can load, those built in it, and those modprobe is told never to load.  The dpkg
// section is dpkg-query's ${db:Status-Abbrev}, ${Package}, ${Version}, ${Architecture},
// ${source:Package} and ${source:Version}, separated by tabs; the apk
// section is the P:, V:, A: and o: lines of /lib/apk/db/installed, a blank line between
// packages.  The rpm section is rpm's NAME, EPOCH, VERSION-RELEASE, ARCH and SOURCERPM,
// separated by tabs, and the section "[rpmdb <path>]" the database rpm keeps at that path,
// compressed with gzip and written in base64, or "[rpmdb <path> plain]" not compressed, from
// a machine without gzip.  A section this server does not know is skipped, so that a newer
// script can report more to an older server.
package machines

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Header is the first line of a report, which names its format and the format's version.
const Header = "# saarbar machine report 1"

// MaxPackages bounds the packages a report may list: a server's runs to a few thousand.
const MaxPackages = 100000

// Report is what a machine reported of itself.
type Report struct {
	// Hostname is the name the machine gives itself, empty where it gave none that is one.
	Hostname string
	// OS is /etc/os-release, its keys and their values unquoted.
	OS map[string]string
	// Running is the release of the kernel the machine runs, empty where it did not say.
	Running string
	// Modules are the modules of that kernel, nil for a report that lists none.
	Modules *Modules
	// Packages are the packages installed, from dpkg's database, apk's or rpm's.
	Packages []Package
	// Database is rpm's database, which an RPM distribution is matched from; nil for none.
	Database *Database
}

// Package is a package installed: the binary package, as the package manager lists it, and
// the source package it was built from, which is what the distributions' advisories name.
type Package struct {
	Name, Version, Arch   string
	Source, SourceVersion string
}

// hostnameRE is a host's name as DNS allows it, which is what a report's is held to before
// the pages show it.
var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)

// Read reads a report.  What it cannot read, or a report from a machine whose packages no
// advisory this server reads could match, is an error saying why.
func Read(body []byte) (Report, error) {
	r := Report{OS: map[string]string{}}
	lines := bufio.NewScanner(bytes.NewReader(body))
	lines.Buffer(make([]byte, 64<<10), 1<<20)
	if !lines.Scan() || strings.TrimSpace(lines.Text()) != Header {
		return Report{}, fmt.Errorf("not a machine report: its first line is not %q", Header)
	}
	section, dbPath, dbPlain := "", "", false
	var apk []string
	var db strings.Builder
	for lines.Scan() {
		line := strings.TrimRight(lines.Text(), "\r")
		if name, ok := strings.CutPrefix(line, "["); ok && strings.HasSuffix(name, "]") {
			section = strings.TrimSuffix(name, "]")
			if path, ok := strings.CutPrefix(section, "rpmdb "); ok {
				path, dbPlain = strings.CutSuffix(path, " plain")
				section, dbPath = "rpmdb", path
			}
			continue
		}
		switch section {
		case "":
			if name, ok := strings.CutPrefix(line, "hostname:"); ok {
				if name = strings.TrimSpace(name); hostnameRE.MatchString(name) {
					r.Hostname = name
				}
			}
		case "os-release":
			if key, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(key, "#") {
				r.OS[strings.TrimSpace(key)] = unquote(strings.TrimSpace(value))
			}
		case "kernel":
			if release := strings.TrimSpace(line); releaseRE.MatchString(release) {
				r.Running = release
			}
		case "modules", "modules-dep", "modules-builtin", "modules-blocked":
			if err := r.module(section, line); err != nil {
				return Report{}, err
			}
		case "dpkg":
			if p, ok := dpkgPackage(line); ok {
				r.Packages = append(r.Packages, p)
			}
		case "apk":
			apk = append(apk, line)
		case "rpm":
			if p, ok := rpmPackage(line); ok {
				r.Packages = append(r.Packages, p)
			}
		case "rpmdb":
			db.WriteString(strings.TrimSpace(line))
		}
		if len(r.Packages) > MaxPackages {
			return Report{}, fmt.Errorf("the report lists more than %d packages", MaxPackages)
		}
	}
	if err := lines.Err(); err != nil {
		return Report{}, fmt.Errorf("reading the report: %w", err)
	}
	if r.Modules != nil {
		r.Modules.sort()
	}
	r.Packages = append(r.Packages, apkPackages(apk)...)
	if len(r.Packages) > MaxPackages {
		return Report{}, fmt.Errorf("the report lists more than %d packages", MaxPackages)
	}
	// The distribution is told first, so that a report refused for it is not unpacked.
	d, err := r.distro()
	if err != nil {
		return Report{}, err
	}
	if dbPath != "" {
		database, err := readDatabase(dbPath, db.String(), dbPlain)
		if err != nil {
			return Report{}, err
		}
		r.Database = &database
	}
	if len(r.Packages) == 0 {
		return Report{}, errors.New("the report lists no package: neither dpkg's database, apk's nor rpm's was read")
	}
	if d.Type == "rpm" && r.Database == nil {
		return Report{}, errors.New("the report holds no rpm database, which an RPM distribution is matched from: " +
			"the script found none of /var/lib/rpm/rpmdb.sqlite, Packages or Packages.db readable, " +
			"nor their like in /usr/lib/sysimage/rpm")
	}
	return r, nil
}

// dpkgPackage reads a line of dpkg-query's.  A package removed with its configuration kept,
// or not installed, is none: dpkg still lists it, but nothing of it runs.
func dpkgPackage(line string) (Package, bool) {
	fields := strings.Split(line, "\t")
	if len(fields) != 6 || len(fields[0]) < 2 || fields[1] == "" || fields[2] == "" {
		return Package{}, false
	}
	if status := fields[0][1]; status == 'n' || status == 'c' {
		return Package{}, false
	}
	p := Package{Name: fields[1], Version: fields[2], Arch: fields[3], Source: fields[4], SourceVersion: fields[5]}
	if p.Source == "" {
		p.Source = p.Name
	}
	if p.SourceVersion == "" {
		p.SourceVersion = p.Version
	}
	return p, true
}

// apkPackages reads the lines of apk's database the script sends: a package's P:, V:, A:
// and o: lines, a blank line ending each.  Its origin is the source package, which Alpine's
// advisories name.
func apkPackages(lines []string) []Package {
	var out []Package
	var p Package
	flush := func() {
		if p.Name != "" && p.Version != "" {
			if p.Source == "" {
				p.Source = p.Name
			}
			p.SourceVersion = p.Version
			out = append(out, p)
		}
		p = Package{}
	}
	for _, line := range lines {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			flush()
			continue
		}
		switch key {
		case "P":
			p.Name = value
		case "V":
			p.Version = value
		case "A":
			p.Arch = value
		case "o":
			p.Source = value
		}
	}
	flush()
	return out
}

// unquote reads a value of os-release, which is written as a shell would read it: in double
// quotes with \", \\, \$ and \` escaped, in single quotes, or bare.
func unquote(v string) string {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1]
	}
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v
	}
	var b strings.Builder
	inner := v[1 : len(v)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) && strings.IndexByte("\"\\$`", inner[i+1]) >= 0 {
			i++
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

// Distro is a distribution whose advisories OSV publishes and the scanner matches: the purl
// type and namespace of its packages, and the release they are kept by.  A deb or apk
// distribution is matched by purl from the SBOM; an RPM one from rpm's database, in an image
// the server builds of it, since the scanner matches no rpm purl.
type Distro struct {
	Type, Namespace, Release string
	// AsRHEL is a distribution OSV keeps no advisories of, which rebuilds Red Hat Enterprise
	// Linux's sources at its versions: it is matched against Red Hat's.
	AsRHEL bool
}

// distro tells the distribution a machine runs, by its os-release.  A derivative, which
// rebuilds the packages of another at its own versions, is none of them: matched against the
// one it derives from, its packages would be reported wrongly either way.  CentOS is the one
// exception: OSV has no advisories of its own for it, and its packages are Red Hat
// Enterprise Linux's, so that it is matched as RHEL of the same major release, and says so.
func (r Report) distro() (Distro, error) {
	id, version := strings.ToLower(r.OS["ID"]), r.OS["VERSION_ID"]
	if id == "" {
		return Distro{}, errors.New("the report names no operating system: /etc/os-release was not read")
	}
	major, _, _ := strings.Cut(version, ".")
	var d Distro
	switch id {
	case "debian":
		// Debian keeps its advisories by major release: "Debian:12", never "Debian:12.5".
		d = Distro{Type: "deb", Namespace: "debian", Release: major}
	case "ubuntu":
		d = Distro{Type: "deb", Namespace: "ubuntu", Release: version}
	case "alpine":
		// Alpine keeps them by minor release, "Alpine:v3.18", whatever its patch.
		parts := strings.SplitN(version, ".", 3)
		d = Distro{Type: "apk", Namespace: "alpine", Release: strings.Join(parts[:min(len(parts), 2)], ".")}
	case "wolfi", "chainguard":
		// Rolling distributions, kept by none: their purl names no release.
		return Distro{Type: "apk", Namespace: id}, nil
	case "rocky":
		d = Distro{Type: "rpm", Namespace: "rocky", Release: major}
	case "almalinux":
		d = Distro{Type: "rpm", Namespace: "almalinux", Release: major}
	case "rhel":
		d = Distro{Type: "rpm", Namespace: "redhat", Release: major}
	case "centos":
		d = Distro{Type: "rpm", Namespace: "centos", Release: major, AsRHEL: true}
	case "opensuse-leap":
		// openSUSE keeps them by release, "openSUSE:Leap 15.5".
		d = Distro{Type: "rpm", Namespace: "opensuse", Release: version}
	default:
		return Distro{}, fmt.Errorf("this server checks the packages of %s, and this machine runs %s", Checked, r.Name())
	}
	if d.Release == "" {
		return Distro{}, fmt.Errorf("%s names no release in its os-release, as testing and unstable do, "+
			"and the advisories are kept by release", r.Name())
	}
	return d, nil
}

// Checked names the distributions a machine may run, as people know them.
const Checked = "Debian, Ubuntu, Alpine, Wolfi, Chainguard, Rocky Linux, AlmaLinux, Red Hat Enterprise Linux, " +
	"CentOS (as Red Hat Enterprise Linux) and openSUSE Leap"

// Name is how the machine names its operating system, as people know it.
func (r Report) Name() string {
	for _, key := range []string{"PRETTY_NAME", "NAME", "ID"} {
		if v := r.OS[key]; v != "" {
			return v
		}
	}
	return "an operating system it does not name"
}
