package machines

import (
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/versions"
)

// releaseRE is a kernel's release as uname -r prints it, which is what a report's is held to
// before the pages show it.
var releaseRE = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~_-]{0,127}$`)

// imageRE is a package holding a kernel that starts the machine, Debian's or Ubuntu's, named
// by the release it runs as.  The packages that only bring the last one, linux-image-generic
// or linux-image-6.1-amd64, name no whole release and are none.
var imageRE = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+~-]*)$`)

// image answers the release of the kernel a package holds, empty for any other package.  Its
// debugging symbols are none.
func (p Package) image() string {
	m := imageRE.FindStringSubmatch(p.Name)
	if m == nil || strings.HasSuffix(m[1], "-dbg") || strings.HasSuffix(m[1], "-dbgsym") {
		return ""
	}
	return strings.TrimSuffix(m[1], "-unsigned")
}

// NewestKernel is the release of the newest kernel installed, which the machine runs once
// rebooted: the one it runs already when none is newer.  It is empty where that cannot be
// told: for a machine that did not say what it runs, for a distribution other than Debian
// and Ubuntu, and for a machine whose kernel is no package of its own, as in a container.
func (r Report) NewestKernel() string {
	d, err := r.distro()
	if err != nil || d.Type != "deb" || r.Running == "" {
		return ""
	}
	version := ""
	for _, p := range r.Packages {
		if p.image() == r.Running {
			version = p.Version
		}
	}
	if version == "" {
		return ""
	}
	newest := r.Running
	for _, p := range r.Packages {
		release := p.image()
		if release == "" || p.Version == version {
			continue
		}
		// Ubuntu orders versions as Debian does.  One that cannot be compared is no reason to
		// ask for a reboot.
		if newer, err := (versions.Range{Introduced: version}).Contains("Debian", p.Version); err == nil && newer {
			newest, version = release, p.Version
		}
	}
	return newest
}
