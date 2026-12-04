package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/metrics"
)

// GraphAnswer is a subgraph, with how fresh the graph is: built from the records at its
// last revision, it can lag them by up to a period.
type GraphAnswer struct {
	graph.Subgraph
	Revision graph.Stats `json:"revision"`
	// Lag is how long ago the last revision was built, in seconds.
	Lag    float64 `json:"lag_seconds"`
	Schema string  `json:"schema"`
}

// handleGraph answers the threat graph around a node: GET /v1/graph?node=<id or CVE>,
// with depth, edge_types, node_types, limit, history=1 and as_of; or a branch's view of it,
// GET /v1/graph?asset=<repository>/<branch>.
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	if s.Graph == nil {
		s.fail(w, http.StatusNotFound, errors.New("the threat graph is not built"))
		return
	}
	v := r.URL.Query()
	// What of the graph the caller's projects see: their own nodes, and public intelligence.
	visible, err := graph.Visibility(s.Store, callerOf(r).scope())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if asset := strings.TrimSpace(v.Get("asset")); asset != "" {
		began := time.Now()
		sub, err := graph.Branch(r.Context(), s.Graph, asset, visible)
		if errors.Is(err, graph.ErrNoNode) {
			err = s.notInGraph(r, asset)
		}
		s.answerGraph(w, r, asset, sub, err, began)
		return
	}
	q := graph.Query{Center: strings.TrimSpace(v.Get("node")), Depth: 2, History: v.Get("history") == "1", Visible: visible}
	if q.Center == "" {
		s.fail(w, http.StatusBadRequest, errors.New("name the node: node=threat:CVE-2024-5535, or an identifier; or the branch: asset=repository/branch"))
		return
	}
	if raw := v.Get("depth"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > graph.MaxDepth {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("depth is 1 to %d", graph.MaxDepth))
			return
		}
		q.Depth = n
	}
	if raw := v.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("limit %q is not a positive integer", raw))
			return
		}
		q.Limit = n
	}
	if q.EdgeTypes, err = typesOf(v.Get("edge_types"), graph.EdgeTypes); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if q.NodeTypes, err = typesOf(v.Get("node_types"), graph.NodeTypes); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if raw := v.Get("as_of"); raw != "" {
		if q.AsOf, err = time.Parse(time.RFC3339, raw); err != nil {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("as_of %q is not an RFC 3339 time", raw))
			return
		}
	}
	began := time.Now()
	sub, err := s.Graph.Subgraph(r.Context(), q)
	s.answerGraph(w, r, q.Center, sub, err, began)
}

// answerGraph writes a subgraph, with how fresh the graph is.
// notYet is a branch the graph does not hold, said as the page shows it.
type notYet struct{ text string }

func (e notYet) Error() string { return e.text }
func (e notYet) Unwrap() error { return graph.ErrNoNode }

// notInGraph says why a branch is not in the graph: the graph is built on a period, from
// what the checks recorded, so a branch added since its last build is not in it yet.
func (s *Server) notInGraph(r *http.Request, asset string) error {
	when := ""
	if last, err := s.Graph.Last(r.Context()); err == nil {
		if at, err := time.Parse(graph.TimeFormat, last.At); err == nil {
			ago := max(time.Since(at), time.Minute).Round(time.Minute)
			when = fmt.Sprintf(", and the graph was last built %s ago", strings.TrimSuffix(ago.String(), "0s"))
		}
	}
	return notYet{fmt.Sprintf("%s is not in the graph yet: a branch joins it at the build after its first check%s.", asset, when)}
}

func (s *Server) answerGraph(w http.ResponseWriter, r *http.Request, center string, sub graph.Subgraph, err error, began time.Time) {
	if s.Metrics != nil {
		s.Metrics.GraphTraversals.Inc(metrics.Result(err))
		s.Metrics.GraphQuerySeconds.Observe(time.Since(began).Seconds())
	}
	if errors.As(err, new(notYet)) {
		s.fail(w, http.StatusNotFound, err)
		return
	}
	if errors.Is(err, graph.ErrNoNode) {
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s: %w", center, err))
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	last, err := s.Graph.Last(r.Context())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	answer := GraphAnswer{Subgraph: sub, Revision: last, Schema: graph.Schema}
	if at, err := time.Parse(graph.TimeFormat, last.At); err == nil {
		answer.Lag = time.Since(at).Seconds()
	}
	writeJSON(w, http.StatusOK, answer)
}

// typesOf reads a comma-separated list of types, each one of those known.
func typesOf(raw string, known []string) ([]string, error) {
	var out []string
	for _, t := range strings.Split(raw, ",") {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		found := false
		for _, k := range known {
			if strings.EqualFold(k, t) {
				out, found = append(out, k), true
			}
		}
		if !found {
			return nil, fmt.Errorf("%q is no type of the graph", t)
		}
	}
	return out, nil
}

type graphView struct {
	Node  string
	Asset string
	pageHead
}

// handleGraphDashboard is the explorer: a branch's view of the graph, or the graph around a
// node, drawn and expanded in the browser from what GET /v1/graph answers.
func (s *Server) handleGraphDashboard(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	view := graphView{Node: q.Get("node"), Asset: q.Get("asset"), pageHead: s.pageHead()}
	if s.Graph == nil {
		view.Warning = "The threat graph is not built."
	}
	s.render(w, r, "graph.html", view)
}
