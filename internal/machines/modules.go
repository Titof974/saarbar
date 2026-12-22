package machines

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// MaxModules bounds each list of modules a report may hold: Ubuntu's kernel has some six
// thousand.
const MaxModules = 50000

// Modules is the modules of the kernel a machine runs, by name, each list sorted.
type Modules struct {
	// Loaded are those loaded when it reported, Installed those it can load, Builtin those that
	// are part of the kernel, and Blocked those modprobe is told never to load.
	Loaded, Installed, Builtin, Blocked []string
}

// moduleRE is a module's name, which is what a report's is held to before the pages show it.
var moduleRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// list is the list a section of a report fills, nil for a section that is none of them.
func (m *Modules) list(section string) *[]string {
	switch section {
	case "modules":
		return &m.Loaded
	case "modules-dep":
		return &m.Installed
	case "modules-builtin":
		return &m.Builtin
	case "modules-blocked":
		return &m.Blocked
	}
	return nil
}

// module reads a line of one of those sections.  The kernel takes '-' and '_' in a module's
// name for the same, and names the ones loaded with '_'.
func (r *Report) module(section, line string) error {
	if r.Modules == nil {
		r.Modules = &Modules{}
	}
	list := r.Modules.list(section)
	if name := strings.ReplaceAll(strings.TrimSpace(line), "-", "_"); moduleRE.MatchString(name) {
		*list = append(*list, name)
	}
	if len(*list) > MaxModules {
		return fmt.Errorf("the report lists more than %d modules", MaxModules)
	}
	return nil
}

// sort puts each list in order, and each name in it once.
func (m *Modules) sort() {
	for _, list := range []*[]string{&m.Loaded, &m.Installed, &m.Builtin, &m.Blocked} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
}
