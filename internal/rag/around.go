package rag

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/store"
)

// byGraph walks what lies around the threats kept, of what the scope sees.
func (e *Engine) byGraph(ctx context.Context, c *candidates, pkg *Package, scope store.Scope, articles map[int64]store.Article, l Limits, now time.Time) error {
	near := map[string]int{} // node -> distance
	visible, err := graph.Visibility(e.Store, scope)
	if err != nil {
		return err
	}
	if e.Graph != nil {
		c.explain.Methods = append(c.explain.Methods, "graph")
		for _, id := range pkg.Threats[:min(len(pkg.Threats), 3)] {
			sub, err := e.Graph.Subgraph(ctx, graph.Query{Center: "threat:" + id, Depth: l.Depth, Limit: 200, Visible: visible})
			if err != nil {
				c.explain.Missing = append(c.explain.Missing, "the graph around "+id+": "+err.Error())
				continue
			}
			c.explain.Graph = append(c.explain.Graph, fmt.Sprintf("around %s: %d nodes, %d relationships, depth %d",
				id, len(sub.Nodes), len(sub.Edges), l.Depth))
			for _, ed := range sub.Edges {
				if ed.From == sub.Center || ed.To == sub.Center {
					for _, n := range []string{ed.From, ed.To} {
						if _, ok := near[n]; !ok && n != sub.Center {
							near[n] = 1
						}
					}
				}
				if len(pkg.Paths) < 40 {
					pkg.Paths = append(pkg.Paths, fmt.Sprintf("%s -%s (%s, %s)-> %s", ed.From, ed.Type, ed.Status, ed.Method, ed.To))
				}
			}
		}
		for n := range near {
			if strings.HasPrefix(n, "article:") {
				if id, err := strconv.ParseInt(strings.TrimPrefix(n, "article:"), 10, 64); err == nil {
					if _, ok := articles[id]; ok {
						c.article(id, 0.5, "next to the threat in the graph")
					}
				}
			}
		}
		if last, err := e.Graph.Last(ctx); err == nil && last.At != "" {
			if at, err := time.Parse(graph.TimeFormat, last.At); err == nil && now.Sub(at) > 30*time.Minute {
				pkg.Uncertainties = append(pkg.Uncertainties, fmt.Sprintf("the threat graph was built %s ago: it may lag the records",
					now.Sub(at).Round(time.Minute)))
			}
		}
	} else {
		c.explain.Missing = append(c.explain.Missing, "no threat graph: no relationship was walked")
	}
	return nil
}
