package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// started is when the server started, which a scrape reports.
var started = time.Now()

// handleMetrics answers GET /metrics in the Prometheus text exposition format: what the
// server counted since it started, and what the database holds now.  Every label takes a
// bounded set of values; a branch is one the server checks on a period.  The metrics
// name every project's branches, so they are the admins' and Prometheus's, which
// presents the metrics token.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if token, _ := tokenOf(r); !callerOf(r).admin && (s.MetricsToken == "" || !equal(token, s.MetricsToken)) {
		s.fail(w, http.StatusForbidden, errAdminOnly)
		return
	}
	var b bytes.Buffer
	m := metrics.NewWriter(&b)
	m.Family("build_info", "The running build, by version.", "gauge")
	m.Sample("build_info", 1, "version", logging.Version)
	m.Family("start_time_seconds", "When the server started, in seconds since the epoch.", "gauge")
	m.Sample("start_time_seconds", float64(started.Unix()))
	s.Metrics.Write(m)
	if err := s.writeState(m); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := m.Err(); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write(b.Bytes())
}

// writeState writes what the database holds: each branch's current vulnerabilities and
// checks, each feed's last reading, the threats and the articles.
func (s *Server) writeState(m *metrics.Writer) error {
	for _, write := range []func(*metrics.Writer) error{
		s.writeBranches, s.writeFeeds, s.writeConnector, s.writeThreats, s.writeArticles, s.writeGraph, s.writeEmbeddings,
	} {
		if err := write(m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) writeBranches(m *metrics.Writer) error {
	// The metrics are the server's own, which only its operators read.
	summaries, err := s.Store.Summaries(store.Everywhere, store.Monitored)
	if err != nil {
		return err
	}
	type branchState struct {
		labels   []string
		counts   store.Counts
		success  time.Time
		failures int
	}
	var branches []branchState
	for _, sum := range summaries {
		if sum.Branch.Disabled {
			continue
		}
		st := branchState{labels: []string{"repository", sum.Branch.Repository, "branch", sum.Branch.Name},
			failures: sum.Failures}
		id, err := s.Store.LatestSucceeded(sum.Branch.ID)
		if err != nil {
			return err
		}
		if id != 0 {
			check, err := s.Store.Check(id)
			if err != nil {
				return err
			}
			st.counts = check.Counts
			if check.FinishedAt != nil {
				st.success, _ = store.ParseTime(*check.FinishedAt)
			}
		}
		branches = append(branches, st)
	}
	m.Family("branch_vulnerabilities", "Vulnerabilities the last succeeded check of a branch reports, by severity; "+
		"suppressed ones count under suppressed only.", "gauge")
	for _, st := range branches {
		c := st.counts
		for _, level := range []struct {
			name string
			n    int
		}{{"critical", c.Critical}, {"high", c.High}, {"medium", c.Medium}, {"low", c.Low},
			{"unknown", c.Unknown}, {"suppressed", c.Ignored}} {
			m.Sample("branch_vulnerabilities", float64(level.n), append(slices.Clone(st.labels), "severity", level.name)...)
		}
	}
	m.Family("branch_last_success_timestamp_seconds", "When the last succeeded check of a branch ended; "+
		"absent for a branch never checked successfully.", "gauge")
	for _, st := range branches {
		if !st.success.IsZero() {
			m.Sample("branch_last_success_timestamp_seconds", float64(st.success.Unix()), st.labels...)
		}
	}
	m.Family("branch_failed_checks", "Checks of a branch that failed in a row since its last success.", "gauge")
	for _, st := range branches {
		m.Sample("branch_failed_checks", float64(st.failures), st.labels...)
	}
	return nil
}

func (s *Server) writeFeeds(m *metrics.Writer) error {
	feeds, err := s.Store.Feeds()
	if err != nil {
		return err
	}
	m.Family("feed_up", "Whether the last reading of a feed succeeded.", "gauge")
	for _, f := range feeds {
		up := 0.0
		if f.Error == "" && f.PolledAt != "" {
			up = 1
		}
		m.Sample("feed_up", up, "feed", f.Name)
	}
	m.Family("feed_last_read_timestamp_seconds", "When a feed was last read, successfully or not.", "gauge")
	for _, f := range feeds {
		if at, err := store.ParseTime(f.PolledAt); err == nil {
			m.Sample("feed_last_read_timestamp_seconds", float64(at.Unix()), "feed", f.Name)
		}
	}
	return nil
}

func (s *Server) writeConnector(m *metrics.Writer) error {
	if s.DependencyTrack != nil {
		st := s.DependencyTrack.Status()
		up := 0.0
		if st.Healthy {
			up = 1
		}
		m.Family("connector_up", "Whether the last synchronisation of a connector succeeded.", "gauge")
		m.Sample("connector_up", up, "connector", st.Name)
		if at, err := store.ParseTime(st.LastSuccess); err == nil {
			m.Family("connector_last_success_timestamp_seconds", "When a connector last synchronised successfully.", "gauge")
			m.Sample("connector_last_success_timestamp_seconds", float64(at.Unix()), "connector", st.Name)
		}
	}
	return nil
}

func (s *Server) writeThreats(m *metrics.Writer) error {
	threats, err := s.Store.Threats(store.Everywhere, store.ThreatQuery{})
	if err != nil {
		return err
	}
	counts := map[[2]bool]int{}
	dismissed := 0
	for _, t := range threats {
		counts[[2]bool{t.Confirmed, t.Exploitation.Known()}]++
		for _, b := range t.Branches {
			if b.Dismissed {
				dismissed++
			}
		}
	}
	yes := map[bool]string{true: "true", false: "false"}
	m.Family("threats", "Threats some branch is affected by now and has not dismissed, by whether a database "+
		"records them and whether CISA lists them as exploited.", "gauge")
	for _, confirmed := range []bool{true, false} {
		for _, exploited := range []bool{true, false} {
			m.Sample("threats", float64(counts[[2]bool{confirmed, exploited}]),
				"confirmed", yes[confirmed], "exploited", yes[exploited])
		}
	}
	m.Family("threat_dismissals", "Branches on which a current threat is dismissed.", "gauge")
	m.Sample("threat_dismissals", float64(dismissed))

	// Exposure: how strongly the current threats are tied to the branches, what the
	// evidence establishes of them, and how good it is.
	now := time.Now()
	assessment, err := quality.Assess(s.Store, store.Everywhere, now)
	if err != nil {
		return err
	}
	matur, impact, bands := map[string]int{}, map[string]int{}, map[string]int{}
	for _, t := range threats {
		q := assessment.Threat(t)
		bands[q.Band]++
		for _, as := range maturity.Assess(t, q, s.highQuality()) {
			matur[as.Maturity]++
			impact[as.Impact]++
		}
	}
	m.Family("threat_maturity", "Current threats on branches, by maturity.", "gauge")
	for _, l := range []string{maturity.Unknown, maturity.OK, maturity.Low, maturity.Medium, maturity.High} {
		m.Sample("threat_maturity", float64(matur[l]), "maturity", l)
	}
	m.Family("impact_findings", "Current threats on branches, by impact.", "gauge")
	for _, l := range []string{maturity.Affected, maturity.PotentiallyAffected, maturity.NotAffected, maturity.ImpactUnknown} {
		m.Sample("impact_findings", float64(impact[l]), "impact", l)
	}
	m.Family("threat_quality", "Current threats, by the quality band of their evidence.", "gauge")
	for _, l := range []string{quality.Poor, quality.Limited, quality.Good, quality.Strong, quality.NotEvaluated} {
		m.Sample("threat_quality", float64(bands[l]), "band", l)
	}
	transitions, err := s.Store.Transitions(store.Everywhere, 0)
	if err != nil {
		return err
	}
	newlyHigh := 0
	for _, tr := range transitions {
		if at, err := store.ParseTime(tr.At); err == nil && now.Sub(at) <= 24*time.Hour &&
			tr.Maturity == maturity.High && tr.PreviousMaturity != maturity.High {
			newlyHigh++
		}
	}
	m.Family("threat_maturity_newly_high", "Threats whose maturity on a branch became HIGH in the last 24 hours.", "gauge")
	m.Sample("threat_maturity_newly_high", float64(newlyHigh))
	return nil
}

func (s *Server) writeArticles(m *metrics.Writer) error {
	states, err := s.Store.ArticleStates()
	if err != nil {
		return err
	}
	m.Family("articles", "Articles seen, by state.", "gauge")
	for _, state := range []string{store.ArticleBaseline, store.ArticleUnrelated, store.ArticlePending,
		store.ArticleExtracted, store.ArticleFailed} {
		m.Sample("articles", float64(states[state]), "state", state)
	}
	indexed, err := s.Store.IndexedPackages()
	if err != nil {
		return err
	}
	m.Family("article_indexed_packages", "Packages the articles read report affected, indexed to match new inventories against.", "gauge")
	m.Sample("article_indexed_packages", float64(indexed))
	state, err := s.Store.Retrospective()
	if err != nil {
		return err
	}
	if at, err := store.ParseTime(state.LastSuccessAt); err == nil {
		m.Family("article_retrospective_last_success_timestamp_seconds",
			"When a reconciliation of the inventories with the articles read last completed.", "gauge")
		m.Sample("article_retrospective_last_success_timestamp_seconds", float64(at.Unix()))
	}
	return nil
}

func (s *Server) writeGraph(m *metrics.Writer) error {
	if s.Graph != nil {
		nodes, edges, err := s.Graph.Counts(context.Background())
		if err != nil {
			return err
		}
		last, err := s.Graph.Last(context.Background())
		if err != nil {
			return err
		}
		m.Family("graph_nodes", "Current nodes of the threat graph, by type.", "gauge")
		for _, t := range graph.NodeTypes {
			m.Sample("graph_nodes", float64(nodes[t]), "type", t)
		}
		m.Family("graph_edges", "Current relationships of the threat graph, by type.", "gauge")
		for _, t := range graph.EdgeTypes {
			m.Sample("graph_edges", float64(edges[t]), "type", t)
		}
		m.Family("graph_orphan_references", "Relationships the last revision left out, an end being no node.", "gauge")
		m.Sample("graph_orphan_references", float64(last.Orphans))
		if at, err := time.Parse(graph.TimeFormat, last.At); err == nil {
			m.Family("graph_sync_lag_seconds", "How long ago the threat graph was last built from the records.", "gauge")
			m.Sample("graph_sync_lag_seconds", time.Since(at).Seconds())
		}
	}
	return nil
}

func (s *Server) writeEmbeddings(m *metrics.Writer) error {
	if s.Embeddings != nil {
		st := s.Embeddings.State()
		counts, err := s.Embeddings.Counts()
		if err != nil {
			return err
		}
		m.Family("embeddings", "Chunks the current embedding model has indexed, by kind of object.", "gauge")
		for _, kind := range []string{embed.KindArticle, embed.KindThreat} {
			m.Sample("embeddings", float64(counts[kind]), "kind", kind)
		}
		m.Family("embedding_queue_depth", "Chunks the last indexing pass left to embed, a failure having stopped it.", "gauge")
		m.Sample("embedding_queue_depth", float64(st.Pending))
		if !st.LastPass.IsZero() {
			m.Family("embedding_last_pass_timestamp_seconds", "When the vectors were last brought in step.", "gauge")
			m.Sample("embedding_last_pass_timestamp_seconds", float64(st.LastPass.Unix()))
		}
	}
	return nil
}
