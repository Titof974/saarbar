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
//	[dpkg]
//	ii <tab> libssl3 <tab> 3.0.11-1~deb12u2 <tab> amd64 <tab> openssl <tab> 3.0.11-1~deb12u2
//
// The dpkg section is dpkg-query's ${db:Status-Abbrev}, ${Package}, ${Version},
// ${Architecture}, ${source:Package} and ${source:Version}, separated by tabs; the apk
// section is the P:, V:, A: and o: lines of /lib/apk/db/installed, a blank line between
// packages.  A section this server does not know is skipped, so that a newer script can
// report more to an older server.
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
	// Packages are the packages installed, from dpkg's database or apk's.
	Packages []Package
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
	section := ""
	var apk []string
	for lines.Scan() {
		line := strings.TrimRight(lines.Text(), "\r")
		if name, ok := strings.CutPrefix(line, "["); ok && strings.HasSuffix(name, "]") {
			section = strings.TrimSuffix(name, "]")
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
		case "dpkg":
			if p, ok := dpkgPackage(line); ok {
				r.Packages = append(r.Packages, p)
			}
		case "apk":
			apk = append(apk, line)
		}
		if len(r.Packages) > MaxPackages {
			return Report{}, fmt.Errorf("the report lists more than %d packages", MaxPackages)
		}
	}
	if err := lines.Err(); err != nil {
		return Report{}, fmt.Errorf("reading the report: %w", err)
	}
	r.Packages = append(r.Packages, apkPackages(apk)...)
	if len(r.Packages) > MaxPackages {
		return Report{}, fmt.Errorf("the report lists more than %d packages", MaxPackages)
	}
	if _, err := r.distro(); err != nil {
		return Report{}, err
	}
	if len(r.Packages) == 0 {
		return Report{}, errors.New("the report lists no package: neither dpkg's database nor apk's was read")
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

// Distro is a distribution whose advisories OSV publishes and the scanner matches by purl:
// the purl type and namespace of its packages, and the release they are kept by.
type Distro struct {
	Type, Namespace, Release string
}

// distro tells the distribution a machine runs, by its os-release.  A derivative, which
// rebuilds the packages of another at its own versions, is none of them: matched against the
// one it derives from, its packages would be reported wrongly either way.
func (r Report) distro() (Distro, error) {
	id, version := strings.ToLower(r.OS["ID"]), r.OS["VERSION_ID"]
	if id == "" {
		return Distro{}, errors.New("the report names no operating system: /etc/os-release was not read")
	}
	var d Distro
	switch id {
	case "debian":
		// Debian keeps its advisories by major release: "Debian:12", never "Debian:12.5".
		major, _, _ := strings.Cut(version, ".")
		d = Distro{"deb", "debian", major}
	case "ubuntu":
		d = Distro{"deb", "ubuntu", version}
	case "alpine":
		// Alpine keeps them by minor release, "Alpine:v3.18", whatever its patch.
		parts := strings.SplitN(version, ".", 3)
		d = Distro{"apk", "alpine", strings.Join(parts[:min(len(parts), 2)], ".")}
	default:
		return Distro{}, fmt.Errorf("this server checks the packages of Debian, Ubuntu and Alpine, and this machine runs %s",
			r.Name())
	}
	if d.Release == "" {
		return Distro{}, fmt.Errorf("%s names no release in its os-release, as testing and unstable do, "+
			"and the advisories are kept by release", r.Name())
	}
	return d, nil
}

// Name is how the machine names its operating system, as people know it.
func (r Report) Name() string {
	for _, key := range []string{"PRETTY_NAME", "NAME", "ID"} {
		if v := r.OS[key]; v != "" {
			return v
		}
	}
	return "an operating system it does not name"
}
