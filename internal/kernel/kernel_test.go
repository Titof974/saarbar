package kernel

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

func TestIs(t *testing.T) {
	for _, c := range []struct {
		ecosystem, name string
		want            bool
	}{
		{"Ubuntu:24.04:LTS", "linux", true},
		{"Ubuntu:24.04:LTS", "linux-aws", true},
		{"Ubuntu:22.04:LTS", "linux-hwe-6.8", true},
		{"Ubuntu:22.04:LTS", "linux-lowlatency-hwe-6.8", true},
		{"Ubuntu:20.04:LTS", "linux-intel-iotg-5.15", true},
		{"Ubuntu", "linux", true},
		{"Debian:12", "linux", true},
		{"Debian:11", "linux-6.1", true},
		// These begin alike and are no kernel: their advisories are few, and scanned.
		{"Ubuntu:24.04:LTS", "linux-firmware", false},
		{"Ubuntu:24.04:LTS", "linux-base", false},
		{"Ubuntu:24.04:LTS", "linux-atm", false},
		{"Ubuntu:24.04:LTS", "linuxptp", false},
		{"Ubuntu:24.04:LTS", "util-linux", false},
		// Elsewhere the kernel is scanned as any package, and a package named so is another.
		{"Rocky Linux:9", "kernel", false},
		{"Alpine:v3.22", "linux-lts", false},
		{"npm", "linux", false},
	} {
		if got := Is(c.ecosystem, c.name); got != c.want {
			t.Errorf("Is(%q, %q) = %v, want %v", c.ecosystem, c.name, got, c.want)
		}
	}
	got := Of([]store.Package{{Ecosystem: "Debian:12", Name: "bash"}, {Ecosystem: "Debian:12", Name: "linux", Version: "6.1.140-1"}})
	if len(got) != 1 || got[0].Version != "6.1.140-1" {
		t.Errorf("Of = %+v", got)
	}
}

func TestStrip(t *testing.T) {
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"name":"linux","version":"6.8.0-124.124","purl":"pkg:deb/ubuntu/linux@6.8.0-124.124?distro=ubuntu-24.04"},
		{"name":"openssl","version":"3.0.13-0ubuntu3","purl":"pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?distro=ubuntu-24.04","x":1.50},
		{"name":"host","type":"operating-system","components":[
			{"name":"linux-aws","version":"6.8.0-1021.23","purl":"pkg:deb/ubuntu/linux-aws@6.8.0-1021.23?distro=noble"},
			{"name":"bash","version":"5.2","purl":"pkg:deb/ubuntu/bash@5.2?distro=ubuntu-24.04"}]}]}`
	out, kernels, err := Strip([]byte(cdx))
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Package{{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Version: "6.8.0-124.124"},
		{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux-aws", Version: "6.8.0-1021.23"}}
	if !reflect.DeepEqual(kernels, want) {
		t.Errorf("kernels = %+v, want %+v", kernels, want)
	}
	if !json.Valid(out) || strings.Contains(string(out), "/linux") {
		t.Errorf("a kernel is left: %s", out)
	}
	// The rest is as it was written.
	for _, kept := range []string{`"bomFormat":"CycloneDX"`, `"name":"openssl"`, `"x":1.50`, `"name":"bash"`, `"type":"operating-system"`} {
		if !strings.Contains(string(out), kept) {
			t.Errorf("%s is gone: %s", kept, out)
		}
	}

	const spdx = `{"spdxVersion":"SPDX-2.3","packages":[
		{"name":"linux","externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:o:linux"},
			{"referenceType":"purl","referenceLocator":"pkg:deb/debian/linux@6.1.140-1?distro=debian-12"}]},
		{"name":"bash","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/bash@5.2?distro=debian-12"}]}]}`
	out, kernels, err = Strip([]byte(spdx))
	if err != nil || !reflect.DeepEqual(kernels, []store.Package{{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.140-1"}}) {
		t.Errorf("SPDX: %+v, %v", kernels, err)
	}
	if strings.Contains(string(out), "debian/linux") || !strings.Contains(string(out), "debian/bash") {
		t.Errorf("SPDX: %s", out)
	}
}

// An SBOM without a kernel is scanned as it was uploaded, to the byte.
func TestStripLeavesTheRestAlone(t *testing.T) {
	for _, body := range []string{
		`{"bomFormat":"CycloneDX",  "components":[{"purl":"pkg:deb/ubuntu/bash@5.2"}]}`,
		`{"bomFormat":"CycloneDX",  "components":[{"purl":"pkg:deb/ubuntu/linux-firmware@2024"}, {"purl":"pkg:deb/%zz/linux"}, {"purl":"pkg:npm/a/linux@1"}]}`,
		`{"bomFormat":"CycloneDX",  "components":null, "x":"/linux"}`,
		`{"bomFormat":"CycloneDX",  "x":"/linux"}`,
	} {
		out, kernels, err := Strip([]byte(body))
		if err != nil || len(kernels) != 0 || string(out) != body {
			t.Errorf("Strip(%s) = %s, %+v, %v", body, out, kernels, err)
		}
	}
	for _, body := range []string{`/linux`, `{"components":"/linux"}`, `{"components":["/linux"]}`,
		`{"components":[{"components":{"x":"/linux"}}]}`} {
		if _, _, err := Strip([]byte(body)); err == nil {
			t.Errorf("Strip(%s) gave no error", body)
		}
	}
}
