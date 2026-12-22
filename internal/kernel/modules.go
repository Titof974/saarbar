package kernel

import (
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// modules names the module each of the kernel's flaws known to be exploited is in, by CVE, for
// those that are in one.  No advisory says it: it is read from the files the fix changes.  A
// flaw in the kernel's own code, which nothing unloads, is not here, nor is one the catalog
// lists since: of neither is anything said.
var modules = map[string]string{
	"CVE-2010-3904":  "rds",
	"CVE-2019-2215":  "binder_linux",
	"CVE-2020-0041":  "binder_linux",
	"CVE-2021-22555": "x_tables",
	"CVE-2021-3493":  "overlay",
	"CVE-2022-2586":  "nf_tables",
	"CVE-2023-0266":  "snd",
	"CVE-2023-0386":  "overlay",
	"CVE-2024-1086":  "nf_tables",
	"CVE-2024-50302": "hid",
	"CVE-2024-53104": "uvcvideo",
	"CVE-2024-53150": "snd_usb_audio",
	"CVE-2024-53197": "snd_usb_audio",
	"CVE-2025-39682": "tls",
	"CVE-2025-39964": "af_alg",
	"CVE-2026-31431": "algif_aead",
	"CVE-2026-53266": "ebt_snat",
}

// What a machine last reported of a module.
const (
	// ModuleLoaded is in the kernel that runs, whatever modprobe is told since.
	ModuleLoaded = "loaded"
	// ModuleBuiltin is part of that kernel, and can be neither unloaded nor blocked.
	ModuleBuiltin = "builtin"
	// ModuleLoadable is not loaded, and can be: the kernel loads many as a program asks for
	// what they do, whoever runs it.
	ModuleLoadable = "loadable"
	// ModuleBlocked is not loaded, and modprobe is told never to load it.
	ModuleBlocked = "blocked"
	// ModuleAbsent is not installed for that kernel.
	ModuleAbsent = "not_installed"
)

// FlawModule is the module a flaw of the kernel is in, and what the machine last said of it.
type FlawModule struct {
	Advisory string `json:"advisory"`
	Module   string `json:"module"`
	Status   string `json:"status"`
}

// ModulesOf answers, for the findings on a machine's kernels, the module each is in and how it
// stands on the machine, each advisory once.  It says nothing of a flaw in no module it knows,
// nor of a module the report does not tell enough of.
func ModulesOf(findings []store.Finding, m *store.MachineModules) []FlawModule {
	if m == nil {
		return nil
	}
	var out []FlawModule
	for _, f := range findings {
		if !Is(f.Ecosystem, f.Package) || slices.ContainsFunc(out, func(o FlawModule) bool { return o.Advisory == f.OSVID }) {
			continue
		}
		// UBUNTU-CVE-2024-1086 and DEBIAN-CVE-2024-1086 are the same flaw.
		_, cve, _ := strings.Cut(f.OSVID, "-")
		module, known := modules[cve]
		if !known {
			continue
		}
		if status := statusOf(module, m); status != "" {
			out = append(out, FlawModule{Advisory: f.OSVID, Module: module, Status: status})
		}
	}
	return out
}

// statusOf says how a module stands, empty where the machine did not list what its kernel can
// load, as a container does not: a module missing from no list is not a module missing.
func statusOf(module string, m *store.MachineModules) string {
	switch {
	case slices.Contains(m.Loaded, module):
		return ModuleLoaded
	case slices.Contains(m.Builtin, module):
		return ModuleBuiltin
	case slices.Contains(m.Installed, module) && slices.Contains(m.Blocked, module):
		return ModuleBlocked
	case slices.Contains(m.Installed, module):
		return ModuleLoadable
	case len(m.Installed) > 0:
		return ModuleAbsent
	}
	return ""
}
