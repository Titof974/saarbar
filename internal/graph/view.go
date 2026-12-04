package graph

import (
	"context"
	"maps"
	"slices"
	"strings"
)

// Branch is an asset's view of the graph: the package versions it installs that threats
// affect, those threats, what the evidence establishes about each there, whether they are
// known exploited, the upgrades that fix them and the VEX statements made about them.
// It answers which packages bring which threats, and what to upgrade first.
//
// The impact findings are folded into their threats, whose attributes gain the finding's
// impact, maturity and rule, and the exploitation scores into theirs too; only a CISA KEV
// listing stays a node.  The relationships are the graph's own, but for a VEX statement's,
// drawn from the threat rather than the finding, and a threat's finding drawn from the
// asset when no installed version of it is known.
//
// visible says which nodes the asker may see, as Query.Visible does.
func Branch(ctx context.Context, s Store, asset string, visible func(string) bool) (Subgraph, error) {
	if !strings.HasPrefix(asset, "asset:") {
		asset = "asset:" + asset
	}
	found, err := s.Subgraph(ctx, Query{Center: asset, Depth: 3, EdgeTypes: []string{HasFinding, Concerns, HasVEX},
		NodeTypes: []string{NodeAsset, NodeImpactFinding, NodeThreat, NodeVEX}, Visible: visible})
	if err != nil {
		return Subgraph{}, err
	}
	if found.Center != asset {
		return Subgraph{}, ErrNoNode // an identifier, not an asset
	}
	out := Subgraph{Center: asset, Truncated: found.Truncated}
	byID := map[string]Node{}
	for _, n := range found.Nodes {
		byID[n.ID] = n
	}
	threatOf := map[string]string{} // finding -> threat
	findingOf := map[string]Edge{}  // threat -> the asset's HAS_FINDING
	for _, e := range found.Edges {
		if e.Type == Concerns {
			threatOf[e.From] = e.To
		}
	}
	for _, e := range found.Edges {
		if e.Type == HasFinding && e.From == asset {
			findingOf[threatOf[e.To]] = e
		}
	}
	nodes := map[string]Node{asset: byID[asset]}
	var edges []Edge
	for _, e := range found.Edges {
		if e.Type == HasVEX && threatOf[e.From] != "" {
			e.From = threatOf[e.From]
			nodes[e.To] = byID[e.To]
			edges = append(edges, e)
		}
	}
	if edges, err = aroundThreats(ctx, s, asset, visible, byID, findingOf, nodes, edges); err != nil {
		return Subgraph{}, err
	}

	for _, id := range slices.Sorted(maps.Keys(nodes)) {
		out.Nodes = append(out.Nodes, nodes[id])
	}
	seen := map[string]bool{}
	for _, e := range edges {
		if !seen[e.ID+e.From] {
			seen[e.ID+e.From] = true
			out.Edges = append(out.Edges, e)
		}
	}
	slices.SortFunc(out.Edges, func(a, b Edge) int { return strings.Compare(a.ID+a.From, b.ID+b.From) })
	return out, nil
}

// aroundThreats adds each threat with its finding's assessment, and the versions, exploits
// and fixes around it; a version kept when the asset installs it.
func aroundThreats(ctx context.Context, s Store, asset string, visible func(string) bool, byID map[string]Node,
	findingOf map[string]Edge, nodes map[string]Node, edges []Edge) ([]Edge, error) {
	contains := map[string]*Edge{} // version -> the asset's CONTAINS_COMPONENT, nil if not installed
	for _, threat := range slices.Sorted(maps.Keys(findingOf)) {
		if threat == "" {
			continue
		}
		t := byID[threat]
		attrs := maps.Clone(t.Attrs)
		if attrs == nil {
			attrs = map[string]string{}
		}
		finding := findingOf[threat]
		for _, k := range []string{"impact", "maturity", "rule"} {
			if v := byID[finding.To].Attrs[k]; v != "" {
				attrs[k] = v
			}
		}
		around, err := s.Subgraph(ctx, Query{Center: threat, Depth: 1,
			EdgeTypes: []string{AffectsVersion, HasExploit, HasMitigation}, Visible: visible})
		if err != nil {
			return nil, err
		}
		near := map[string]Node{}
		for _, n := range around.Nodes {
			near[n.ID] = n
		}
		installed := map[string]bool{} // ecosystem/package of the versions kept
		for _, e := range around.Edges {
			if e.Type != AffectsVersion {
				continue
			}
			c, seen := contains[e.To]
			if !seen {
				if c, err = containment(ctx, s, asset, e.To, visible); err != nil {
					return nil, err
				}
				contains[e.To] = c
			}
			if c == nil {
				continue
			}
			nodes[e.To] = near[e.To]
			edges = append(edges, *c, e)
			installed[packageOf(e.To)] = true
		}
		for _, e := range around.Edges {
			switch {
			case e.Type == HasMitigation && installed[packageOf(e.To)]:
				nodes[e.To] = near[e.To]
				edges = append(edges, e)
			case e.Type == HasExploit && strings.HasPrefix(e.To, "exploit:kev:"):
				attrs["kev"] = near[e.To].Attrs["date_added"]
				nodes[e.To] = near[e.To]
				edges = append(edges, e)
			case e.Type == HasExploit && strings.HasPrefix(e.To, "exploit:epss:"):
				attrs["epss"] = near[e.To].Attrs["score"]
			}
		}
		if len(installed) == 0 {
			finding.To = threat
			edges = append(edges, finding)
		}
		t.Attrs = attrs
		nodes[threat] = t
	}
	return edges, nil
}

// containment is the asset's CONTAINS_COMPONENT of a version, nil if it does not install it.
func containment(ctx context.Context, s Store, asset, version string, visible func(string) bool) (*Edge, error) {
	sub, err := s.Subgraph(ctx, Query{Center: version, Depth: 1, EdgeTypes: []string{ContainsComp}, Visible: visible})
	if err != nil {
		return nil, err
	}
	for _, e := range sub.Edges {
		if e.From == asset {
			return &e, nil
		}
	}
	return nil, nil
}

// packageOf is the ecosystem/package of a version's or a mitigation's id.
func packageOf(id string) string {
	_, rest, _ := strings.Cut(id, ":")
	if i := strings.LastIndex(rest, "@"); i > 0 {
		return rest[:i]
	}
	return rest
}
