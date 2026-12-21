// Package kernel keeps the Linux kernel of a Debian or an Ubuntu machine out of a scan.
//
// Both distributions record each flaw of the kernel as an advisory of its own, thousands for
// one version, and Ubuntu's take half a megabyte each, since each lists every version of
// every flavour of the kernel.  The scanner reads them all at once: the check of one Ubuntu
// machine took several gigabytes.  Thousands are left on the last kernel released, which
// nothing fixes yet.  The scanner itself leaves the kernel out of a container's image, which
// runs its host's.
//
// The kernels of the RPM distributions are named by about a hundred small advisories, one per
// release that fixes them, and are scanned as any package.
package kernel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/purl/ecosystem"
)

// sourceRE is the name of a source package the kernel is built from: "linux", or that name
// with the flavour or the version Ubuntu and Debian keep apart, "linux-aws-6.8" and
// "linux-6.1".  The flavours are named, since other packages begin so too: linux-firmware,
// linux-base and linux-atm are none, and are scanned.
var sourceRE = regexp.MustCompile(`^linux(-[0-9]+\.[0-9]+|-(allwinner|aws|azure|bluefield|fips|gcp|gke|gkeop|hwe|ibm|` +
	`intel|iot|kvm|laptop|lowlatency|lts|nvidia|oem|oracle|qcom|raspi|raspi2|realtime|riscv|snapdragon|starfive|` +
	`vmware|xilinx)(-[a-z0-9.-]+)?)?$`)

// Is reports whether a package, as an inventory names it, is a kernel left out of the scan:
// a source package the kernel is built from, of Ubuntu or Debian.
func Is(ecosystem, name string) bool {
	distribution, _, _ := strings.Cut(ecosystem, ":")
	return (distribution == "Ubuntu" || distribution == "Debian") && sourceRE.MatchString(name)
}

// Of answers the kernels among an inventory's packages.
func Of(packages []store.Package) []store.Package {
	var out []store.Package
	for _, p := range packages {
		if Is(p.Ecosystem, p.Name) {
			out = append(out, p)
		}
	}
	return out
}

// Strip answers an SBOM, CycloneDX or SPDX in JSON, without the kernels it lists, and those
// kernels, each named as the scanner would have.  An SBOM that lists none is answered as it
// is, to the byte.
func Strip(body []byte) ([]byte, []store.Package, error) {
	// Most SBOMs name no kernel, and are not worth reading whole a second time.
	if !bytes.Contains(body, []byte("/linux")) {
		return body, nil, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, nil, fmt.Errorf("reading the SBOM: %w", err)
	}
	var kernels []store.Package
	for _, list := range []string{"components", "packages"} {
		kept, found, err := strip(doc[list])
		if err != nil {
			return nil, nil, fmt.Errorf("reading the SBOM's %s: %w", list, err)
		}
		if len(found) > 0 {
			doc[list] = kept
			kernels = append(kernels, found...)
		}
	}
	if len(kernels) == 0 {
		return body, nil, nil
	}
	out, err := json.Marshal(doc)
	return out, kernels, err
}

// listed is what tells a kernel among a CycloneDX document's components, which nest, and an
// SPDX document's packages.
type listed struct {
	Purl       string          `json:"purl"`
	Components json.RawMessage `json:"components"`
	Refs       []struct {
		Type    string `json:"referenceType"`
		Locator string `json:"referenceLocator"`
	} `json:"externalRefs"`
}

// strip takes the kernels out of a list, at whatever depth.  A list that holds none is
// answered as it is.
func strip(list json.RawMessage) (json.RawMessage, []store.Package, error) {
	if len(list) == 0 || bytes.Equal(list, []byte("null")) {
		return list, nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(list, &items); err != nil {
		return nil, nil, err
	}
	var kernels []store.Package
	kept := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		var l listed
		if err := json.Unmarshal(item, &l); err != nil {
			return nil, nil, err
		}
		if k, ok := l.kernel(); ok {
			kernels = append(kernels, k)
			continue
		}
		within, found, err := strip(l.Components)
		if err != nil {
			return nil, nil, err
		}
		if len(found) > 0 {
			kernels = append(kernels, found...)
			var whole map[string]json.RawMessage
			if err := json.Unmarshal(item, &whole); err != nil {
				return nil, nil, err
			}
			whole["components"] = within
			if item, err = json.Marshal(whole); err != nil {
				return nil, nil, err
			}
		}
		kept = append(kept, item)
	}
	if len(kernels) == 0 {
		return list, nil, nil
	}
	out, err := json.Marshal(kept)
	return out, kernels, err
}

// kernel answers the kernel a component is, by its purl.
func (l listed) kernel() (store.Package, bool) {
	address := l.Purl
	for _, r := range l.Refs {
		if r.Type == "purl" {
			address = r.Locator
		}
	}
	if !strings.HasPrefix(address, "pkg:deb/") {
		return store.Package{}, false
	}
	p, err := purl.FromString(address)
	if err != nil {
		// The scanner matches no purl it cannot read either.
		return store.Package{}, false
	}
	k := store.Package{Ecosystem: ecosystem.FromPURL(&p).String(), Name: p.Name, Version: p.Version}
	return k, Is(k.Ecosystem, k.Name)
}
