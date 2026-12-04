package store

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Conflict is where a threat's evidence disagrees, and between which records.
type Conflict struct {
	// Kind is fix (two records give different fixes), vex-suppression (the checkout's VEX
	// against its configuration) or vex-article (a VEX statement against an article).
	Kind    string `json:"kind"`
	Package string `json:"package"`
	Version string `json:"version"`
	// Refs name the records that disagree: advisory:<id>, article:<id>, vex:<status>.
	Refs []string `json:"refs"`
	Text string   `json:"text"`
}

// conflicts says where a threat's evidence disagrees.
func conflicts(group []evidence) []Conflict {
	var out []Conflict
	add := func(c Conflict) {
		if !slices.ContainsFunc(out, func(o Conflict) bool { return o.Text == c.Text }) {
			out = append(out, c)
		}
	}
	type key struct{ ecosystem, pkg, version string }
	type claim struct{ who, ref string }
	fixes := map[key]map[string][]claim{} // fixed version -> who says so
	var order []key
	notAffected := map[key]bool{}
	reported := map[key][]claim{}
	for _, e := range group {
		k := key{e.pkg.Ecosystem, e.pkg.Package, e.pkg.Version}
		c := claim{who: e.osvID, ref: "advisory:" + e.osvID}
		if e.article != nil {
			c = claim{who: fmt.Sprintf("article %d", e.article.ID), ref: fmt.Sprintf("article:%d", e.article.ID)}
		}
		if f := e.pkg.FixedVersion; f != "" && c.who != "" {
			if fixes[k] == nil {
				fixes[k] = map[string][]claim{}
				order = append(order, k)
			}
			if !slices.Contains(fixes[k][f], c) {
				fixes[k][f] = append(fixes[k][f], c)
			}
		}
		if e.vexConflict {
			add(Conflict{Kind: "vex-suppression", Package: e.pkg.Package, Version: e.pkg.Version,
				Refs: []string{"vex:" + e.vex, "advisory:" + e.osvID},
				Text: fmt.Sprintf("%s %s: the checkout's VEX says %s, its configuration suppresses it",
					e.pkg.Package, e.pkg.Version, strings.ReplaceAll(e.vex, "_", " "))})
		}
		if e.vexContradiction != "" {
			add(Conflict{Kind: "vex-vex", Package: e.pkg.Package, Version: e.pkg.Version,
				Refs: []string{"vex:contradicted", "advisory:" + e.osvID},
				Text: fmt.Sprintf("%s %s: VEX statements disagree: %s", e.pkg.Package, e.pkg.Version, e.vexContradiction)})
		}
		if e.vex == "not_affected" {
			notAffected[k] = true
		}
		if e.article != nil && !slices.Contains(reported[k], c) {
			reported[k] = append(reported[k], c)
		}
	}
	for _, k := range order {
		if len(fixes[k]) < 2 {
			continue
		}
		var parts, refs []string
		for _, f := range slices.Sorted(maps.Keys(fixes[k])) {
			var who []string
			for _, c := range fixes[k][f] {
				who = append(who, c.who)
				refs = append(refs, c.ref)
			}
			parts = append(parts, strings.Join(who, ", ")+" says "+f)
		}
		add(Conflict{Kind: "fix", Package: k.pkg, Version: k.version, Refs: refs,
			Text: fmt.Sprintf("the fix for %s %s: %s", k.pkg, k.version, strings.Join(parts, "; "))})
	}
	for k, claims := range reported {
		if !notAffected[k] {
			continue
		}
		var who, refs []string
		for _, c := range claims {
			who = append(who, c.who)
			refs = append(refs, c.ref)
		}
		add(Conflict{Kind: "vex-article", Package: k.pkg, Version: k.version, Refs: append([]string{"vex:not_affected"}, refs...),
			Text: fmt.Sprintf("%s %s: VEX says not affected, %s reports it affected", k.pkg, k.version, strings.Join(who, ", "))})
	}
	slices.SortFunc(out, func(a, b Conflict) int { return strings.Compare(a.Text, b.Text) })
	return out
}
