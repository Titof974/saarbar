package kernel

import (
	"regexp"
	"slices"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A flaw is told by the module it is in, and by how that stands on the machine: nothing is
// said of a flaw in no module, of a package that is no kernel, nor where the machine does not
// list what its kernel can load.
func TestTheModuleAFlawIsIn(t *testing.T) {
	finding := func(pkg, id string) store.Finding {
		return store.Finding{Ecosystem: "Ubuntu:24.04:LTS", Package: pkg, OSVID: id}
	}
	findings := []store.Finding{finding("linux", "UBUNTU-CVE-2024-1086"), finding("linux", "UBUNTU-CVE-2024-1086"),
		{Ecosystem: "Debian:12", Package: "linux", OSVID: "DEBIAN-CVE-2025-39682"}, finding("linux", "UBUNTU-CVE-2026-53362"),
		finding("openssl", "UBUNTU-CVE-2023-0386"), finding("linux", "odd")}
	all := []string{"nf_tables", "overlay", "tls"}
	for name, c := range map[string]struct {
		m    *store.MachineModules
		want []FlawModule
	}{
		"nothing reported": {nil, nil},
		"loaded, and not": {&store.MachineModules{Loaded: []string{"nf_tables"}, Installed: all}, []FlawModule{
			{"UBUNTU-CVE-2024-1086", "nf_tables", ModuleLoaded}, {"DEBIAN-CVE-2025-39682", "tls", ModuleLoadable}}},
		// Blocked since it was loaded, it is in the kernel still.
		"blocked": {&store.MachineModules{Loaded: []string{"nf_tables"}, Installed: all, Blocked: all}, []FlawModule{
			{"UBUNTU-CVE-2024-1086", "nf_tables", ModuleLoaded}, {"DEBIAN-CVE-2025-39682", "tls", ModuleBlocked}}},
		"built in, and missing": {&store.MachineModules{Installed: []string{"overlay"}, Builtin: []string{"nf_tables"}, Blocked: all}, []FlawModule{
			{"UBUNTU-CVE-2024-1086", "nf_tables", ModuleBuiltin}, {"DEBIAN-CVE-2025-39682", "tls", ModuleAbsent}}},
		"a container": {&store.MachineModules{Loaded: []string{"tls"}}, []FlawModule{{"DEBIAN-CVE-2025-39682", "tls", ModuleLoaded}}},
	} {
		if got := ModulesOf(findings, c.m); !slices.Equal(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// The modules are named as the kernel names them loaded, which is how a machine's are compared.
func TestTheModulesAreNamedAsLoaded(t *testing.T) {
	cve, name := regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`), regexp.MustCompile(`^[a-z0-9_]+$`)
	for id, module := range modules {
		if !cve.MatchString(id) || !name.MatchString(module) {
			t.Errorf("%s: %s", id, module)
		}
	}
}
