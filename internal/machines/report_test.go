package machines

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/sbom"
)

// debian is a report as the script sends it from a Debian machine: two binaries of
// openssl, a package removed with its configuration kept, and one whose source names no
// version of its own.
const debian = Header + `
hostname: web-01.example.org
[os-release]
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
# a comment
HOME_URL="https://www.debian.org/"

[dpkg]
ii ` + "\tlibssl3\t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2" + `
ii ` + "\topenssl\t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2" + `
rc ` + "\told-daemon\t1.0-1\tamd64\told-daemon\t1.0-1" + `
ii ` + "\tbash\t5.2.15-2+b2\tamd64\tbash\t5.2.15-2" + `
ii ` + "\tzlib1g\t1:1.2.13.dfsg-1\tamd64\t\t" + `
[later]
what a newer script reports
`

func TestADebianReport(t *testing.T) {
	r, err := Read([]byte(debian))
	if err != nil {
		t.Fatal(err)
	}
	if r.Hostname != "web-01.example.org" || r.Name() != "Debian GNU/Linux 12 (bookworm)" || r.OS["VERSION_ID"] != "12" {
		t.Errorf("report = %+v", r)
	}
	if len(r.Packages) != 4 {
		t.Fatalf("packages = %+v, want 4: the removed one is none", r.Packages)
	}
	if z := r.Packages[3]; z.Source != "zlib1g" || z.SourceVersion != "1:1.2.13.dfsg-1" {
		t.Errorf("a package naming no source is its own: %+v", z)
	}

	raw, err := r.SBOM()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := sbom.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	// openssl's two binaries are one source package.
	if doc.Format != sbom.CycloneDX || doc.Name != "Debian GNU/Linux" || doc.Version != "12" ||
		doc.Components != 3 || doc.Identified != 3 {
		t.Errorf("document = %+v", doc)
	}
	var written struct {
		Metadata struct {
			Component sbom.Component `json:"component"`
		} `json:"metadata"`
		Components []sbom.Component `json:"components"`
	}
	if err := json.Unmarshal(raw, &written); err != nil {
		t.Fatal(err)
	}
	purls := map[string][]sbom.Property{}
	for _, c := range written.Components {
		purls[c.Purl] = c.Properties
	}
	for purl, binaries := range map[string][]string{
		// Debian's advisories are kept by major release and source package.
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12": {"libssl3", "openssl"},
		// A binary rebuilt from the same source has its own version, kept beside its name.
		"pkg:deb/debian/bash@5.2.15-2?distro=debian-12":          {"bash 5.2.15-2+b2"},
		"pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?distro=debian-12": {"zlib1g"},
	} {
		got, ok := purls[purl]
		if !ok {
			t.Errorf("no component %s among %v", purl, purls)
			continue
		}
		var names []string
		for _, p := range got {
			names = append(names, p.Value)
		}
		if strings.Join(names, ",") != strings.Join(binaries, ",") {
			t.Errorf("%s built %v, want %v", purl, names, binaries)
		}
	}
	if m := written.Metadata.Component; m.Type != "operating-system" || len(m.Properties) != 2 ||
		m.Properties[0].Value != "web-01.example.org" {
		t.Errorf("what it describes = %+v", m)
	}

	// The same packages write the same SBOM, which the check then records as the same
	// revision.
	again, _ := Read([]byte(debian))
	if raw2, _ := again.SBOM(); !bytes.Equal(raw, raw2) {
		t.Error("the same report wrote another SBOM")
	}
}

func TestTheDistributionsReleases(t *testing.T) {
	for _, c := range []struct{ id, version, want string }{
		{"debian", "12", "pkg:deb/debian/openssl@1.0?distro=debian-12"},
		{"debian", "12.5", "pkg:deb/debian/openssl@1.0?distro=debian-12"},
		{"ubuntu", "22.04", "pkg:deb/ubuntu/openssl@1.0?distro=ubuntu-22.04"},
		{"alpine", "3.18.4", "pkg:apk/alpine/openssl@1.0?distro=alpine-3.18"},
		{"alpine", "3.20", "pkg:apk/alpine/openssl@1.0?distro=alpine-3.20"},
		{"wolfi", "20230201", "pkg:apk/wolfi/openssl@1.0"},
		{"chainguard", "", "pkg:apk/chainguard/openssl@1.0"},
		{"rocky", "9.0", "pkg:rpm/rocky/openssl@1.0?distro=rocky-9"},
		{"almalinux", "8.6", "pkg:rpm/almalinux/openssl@1.0?distro=almalinux-8"},
		{"rhel", "9.4", "pkg:rpm/redhat/openssl@1.0?distro=redhat-9"},
		{"centos", "7", "pkg:rpm/centos/openssl@1.0?distro=centos-7"},
		{"opensuse-leap", "15.5", "pkg:rpm/opensuse/openssl@1.0?distro=opensuse-15.5"},
	} {
		r := Report{OS: map[string]string{"ID": c.id, "VERSION_ID": c.version}}
		d, err := r.distro()
		if err != nil {
			t.Errorf("%s %s: %v", c.id, c.version, err)
			continue
		}
		if got := d.purl("openssl", "1.0"); got != c.want {
			t.Errorf("%s %s = %s, want %s", c.id, c.version, got, c.want)
		}
	}
}

func TestAnAlpineReport(t *testing.T) {
	r, err := Read([]byte(Header + `
hostname: -not a host name-
[os-release]
NAME="Alpine Linux"
ID=alpine
VERSION_ID=3.18.4
[apk]
P:libcrypto3
V:3.1.4-r1
A:x86_64
o:openssl

P:musl
V:1.2.4-r2
A:x86_64

P:incomplete
`))
	if err != nil {
		t.Fatal(err)
	}
	if r.Hostname != "" {
		t.Errorf("hostname = %q, want none: what the machine sent is no host's name", r.Hostname)
	}
	want := []Package{
		{Name: "libcrypto3", Version: "3.1.4-r1", Arch: "x86_64", Source: "openssl", SourceVersion: "3.1.4-r1"},
		{Name: "musl", Version: "1.2.4-r2", Arch: "x86_64", Source: "musl", SourceVersion: "1.2.4-r2"},
	}
	if len(r.Packages) != len(want) || r.Packages[0] != want[0] || r.Packages[1] != want[1] {
		t.Errorf("packages = %+v, want %+v", r.Packages, want)
	}
	raw, err := r.SBOM()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"purl": "pkg:apk/alpine/openssl@3.1.4-r1?distro=alpine-3.18"`) {
		t.Errorf("SBOM = %s", raw)
	}
}

func TestWhatIsNoReportOrCannotBeChecked(t *testing.T) {
	dpkg := "\n[dpkg]\nii \tbash\t5.2\tamd64\tbash\t5.2\n"
	for name, c := range map[string]struct{ body, want string }{
		"another format":   {`{"bomFormat":"CycloneDX"}`, "not a machine report"},
		"empty":            {"", "not a machine report"},
		"no os-release":    {Header + dpkg, "names no operating system"},
		"a derivative":     {Header + "\n[os-release]\nID=linuxmint\nPRETTY_NAME=\"Linux Mint 21.2\"" + dpkg, "this machine runs Linux Mint 21.2"},
		"fedora":           {Header + "\n[os-release]\nID=fedora\nNAME=Fedora" + dpkg, "this server checks the packages of " + Checked},
		"testing":          {Header + "\n[os-release]\nID=debian\nPRETTY_NAME=\"Debian GNU/Linux trixie/sid\"" + dpkg, "names no release"},
		"no package":       {Header + "\n[os-release]\nID=debian\nVERSION_ID=12\n[dpkg]\n", "lists no package"},
		"a line too long":  {Header + "\n" + strings.Repeat("x", 2<<20), "reading the report"},
		"too many at once": {Header + "\n[os-release]\nID=debian\nVERSION_ID=12\n[dpkg]\n" + strings.Repeat("ii \tbash\t5.2\tamd64\tbash\t5.2\n", MaxPackages+1), "more than"},
	} {
		if _, err := Read([]byte(c.body)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one saying %q", name, err, c.want)
		}
	}
}

func TestOSReleaseValues(t *testing.T) {
	for in, want := range map[string]string{
		`"Debian GNU/Linux"`:     "Debian GNU/Linux",
		`'single quoted'`:        "single quoted",
		`bare`:                   "bare",
		`"say \"hi\" \$HOME \\"`: `say "hi" $HOME \`,
		`"\n stays"`:             `\n stays`,
		`"`:                      `"`,
	} {
		if got := unquote(in); got != want {
			t.Errorf("unquote(%s) = %q, want %q", in, got, want)
		}
	}
}
