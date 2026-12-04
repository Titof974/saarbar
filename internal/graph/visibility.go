package graph

import (
	"strconv"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Visibility says which nodes of the graph a scope sees, nil where it is every project.  A
// node made of what a project holds is seen by that project alone: its assets, their impact
// findings and VEX statements, its research campaigns and its own node.  A node that exists
// because some project's branches have it is seen by the projects whose branches do: a
// threat, a component, a version of it and its upgrade.  Public intelligence is seen by
// everyone: articles and what was read in them, advisories, sources, exploitation and the
// identifiers vulnerabilities go by.
func Visibility(st *store.Store, scope store.Scope) (func(id string) bool, error) {
	if scope.All() {
		return nil, nil
	}
	v := visibility{assets: map[string]bool{}, projects: map[string]bool{}, research: map[string]bool{},
		threats: map[string]bool{}, components: map[string]bool{}, versions: map[string]bool{}}
	summaries, err := st.Summaries(scope, "")
	if err != nil {
		return nil, err
	}
	for _, sum := range summaries {
		b := sum.Branch
		v.assets[b.Repository+"/"+b.Name] = true
		v.projects[b.Project] = true
		check, err := st.LatestSucceeded(b.ID)
		if err != nil {
			return nil, err
		}
		if check == 0 {
			continue
		}
		packages, err := st.Packages(check)
		if err != nil {
			return nil, err
		}
		for _, p := range packages {
			v.components[strings.TrimPrefix(componentID(p.Ecosystem, p.Name), "component:")] = true
			v.versions[strings.TrimPrefix(versionID(p.Ecosystem, p.Name, p.Version), "version:")] = true
		}
	}
	campaigns, err := st.Campaigns(scope)
	if err != nil {
		return nil, err
	}
	for _, c := range campaigns {
		v.research[strconv.FormatInt(c.ID, 10)] = true
	}
	threats, err := st.Threats(scope, store.ThreatQuery{Past: true})
	if err != nil {
		return nil, err
	}
	for _, t := range threats {
		v.threats[strings.ToUpper(t.ID)] = true
		for _, n := range t.Names {
			v.threats[strings.ToUpper(n)] = true
		}
		for _, b := range t.Branches {
			for _, p := range b.Packages {
				v.components[strings.TrimPrefix(componentID(p.Ecosystem, p.Package), "component:")] = true
				v.versions[strings.TrimPrefix(versionID(p.Ecosystem, p.Package, p.Version), "version:")] = true
			}
		}
	}
	return v.sees, nil
}

type visibility struct {
	assets, projects, research, threats, components, versions map[string]bool
}

func (v visibility) sees(id string) bool {
	kind, rest, _ := strings.Cut(id, ":")
	switch kind {
	case "asset":
		return v.assets[rest]
	case "finding", "vex":
		// finding:<repository>/<branch>/<threat>, vex:<repository>/<branch>/<threat>/<package>:
		// a branch's name may hold slashes, so the asset is found by prefix.
		for asset := range v.assets {
			if strings.HasPrefix(rest, asset+"/") {
				return true
			}
		}
		return false
	case "project":
		return v.projects[rest]
	case "research":
		return v.research[rest]
	case "threat":
		return v.threats[strings.ToUpper(rest)]
	case "component":
		return v.components[rest]
	case "version":
		return v.versions[rest]
	case "mitigation":
		// mitigation:<ecosystem>/<package>@<fixed>: an upgrade of a package the scope has.
		if i := strings.LastIndex(rest, "@"); i > 0 {
			return v.components[rest[:i]]
		}
		return false
	case "org":
		// The organization's node of the graphs built before projects.
		return false
	}
	return true
}
