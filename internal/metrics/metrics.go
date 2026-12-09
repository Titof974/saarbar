// Package metrics counts what the server does, for a Prometheus server to scrape at
// /metrics in its text exposition format.  Every label takes a bounded set of values: a
// kind, a status, a monitored branch, never an advisory id, a URL or a user.  What
// changes as the server runs is counted here; what the database holds is read when
// scraped.
package metrics

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Namespace prefixes every metric the server exposes.
const Namespace = "saarbar_"

// Set holds the counters and histograms the server updates.  A nil set, and a nil counter
// or histogram, counts nothing, so a component given none still works.
type Set struct {
	// Checks counts the checks that ended, by status; CheckSeconds how long they took.
	Checks       *Counter
	CheckSeconds *Histogram
	// LLMRequests counts what a model was asked to do, by task (extract: read an
	// article), the family of model server (openai, ollama, claude) and the result;
	// LLMSeconds how long it took.  LLMTokens counts the tokens it read (input) and
	// wrote (output), by task, and LLMDeferred what a spent budget left for a later
	// cycle, by task.
	LLMRequests *Counter
	LLMSeconds  *Histogram
	LLMTokens   *Counter
	LLMDeferred *Counter
	// EmbeddingRequests counts the requests to the embedding model, by result, and
	// EmbeddingSeconds how long they took; EmbeddingsIndexed the chunks embedded, by kind
	// of object.  VectorSearches counts the searches by meaning, by result, and
	// VectorSearchSeconds how long they took, the query's embedding included.
	// GraphUpdates counts the revisions of the threat graph, by result; GraphTraversals
	// its queries, by result, and GraphQuerySeconds how long they took.
	GraphUpdates      *Counter
	GraphTraversals   *Counter
	GraphQuerySeconds *Histogram
	// RetrievalRequests counts the questions retrieved for, by result, RetrievalSeconds
	// how long retrieving took, RetrievalCandidates the evidence items it kept and
	// RetrievalEmpty the questions it found nothing for; RAGContextSeconds is how long
	// a context package took to put in words for the model.
	RetrievalRequests   *Counter
	RetrievalSeconds    *Histogram
	RetrievalCandidates *Counter
	RetrievalEmpty      *Counter
	RAGContextSeconds   *Histogram
	// ResearchCampaigns counts the campaigns run, by result, and ResearchSeconds how long
	// they took; ResearchQueries their queries, by search and result;
	// ResearchCandidates what the searches returned, and ResearchFindings the articles
	// found that a model read as reporting a vulnerability in an installed package.
	ResearchCampaigns   *Counter
	ResearchSeconds     *Histogram
	ResearchQueries     *Counter
	ResearchCandidates  *Counter
	ResearchFindings    *Counter
	EmbeddingRequests   *Counter
	EmbeddingSeconds    *Histogram
	EmbeddingsIndexed   *Counter
	VectorSearches      *Counter
	VectorSearchSeconds *Histogram
	// Notifications counts the messages sent, by kind of message, medium and result.
	Notifications *Counter
	// Requests counts the API and dashboard requests answered, by status code.
	Requests *Counter
	// FeedReadings counts the readings of the advisory and exploitation feeds, by feed
	// family and result.
	FeedReadings *Counter
	// ConnectorSyncs counts the synchronisations of the connectors, by connector and result.
	ConnectorSyncs *Counter
	// RetrospectiveRuns counts the matchings of inventories against the articles already
	// read, by what started them (check, start, period, manual) and result, and RetrospectiveSeconds
	// how long they took; RetrospectivePackages the packages of the inventories matched,
	// and RetrospectiveMatches the matches they found, by origin (inventory, reconcile).
	RetrospectiveRuns     *Counter
	RetrospectiveSeconds  *Histogram
	RetrospectivePackages *Counter
	RetrospectiveMatches  *Counter
}

// New returns the set of a server.
func New() *Set {
	return &Set{
		Checks: NewCounter("checks_total", "Checks that ended, by status.", "status"),
		CheckSeconds: NewHistogram("check_duration_seconds", "How long a check took, by status.",
			[]float64{5, 15, 30, 60, 120, 300, 600, 1200}, "status"),
		LLMRequests: NewCounter("llm_requests_total",
			"Requests to a model, by task (extract), model server family and result.", "task", "family", "result"),
		LLMSeconds: NewHistogram("llm_request_duration_seconds",
			"How long a model took to answer, by task and model server family.",
			[]float64{1, 2, 5, 10, 20, 30, 60, 120, 300}, "task", "family"),
		LLMTokens: NewCounter("llm_tokens_total",
			"Tokens a model read (input) and wrote (output), by task.", "task", "direction"),
		LLMDeferred: NewCounter("llm_budget_exhaustions_total",
			"Requests left for a later cycle because the cycle's budget was spent, by task.", "task"),
		GraphUpdates:    NewCounter("graph_updates_total", "Revisions of the threat graph applied, by result.", "result"),
		GraphTraversals: NewCounter("graph_traversals_total", "Queries of the threat graph, by result.", "result"),
		GraphQuerySeconds: NewHistogram("graph_query_duration_seconds", "How long a query of the threat graph took.",
			[]float64{.005, .01, .025, .05, .1, .25, .5, 1, 5}),
		RetrievalRequests:   NewCounter("retrieval_requests_total", "Questions retrieved for, by result.", "result"),
		RetrievalSeconds:    NewHistogram("retrieval_duration_seconds", "How long retrieving for a question took.", []float64{.05, .1, .25, .5, 1, 2, 5, 10, 20}),
		RetrievalCandidates: NewCounter("retrieval_candidates_total", "Evidence items kept in the context packages."),
		RetrievalEmpty:      NewCounter("retrieval_empty_results_total", "Questions nothing was found for."),
		RAGContextSeconds:   NewHistogram("rag_context_build_duration_seconds", "How long a context package took to write out.", []float64{.001, .005, .01, .05, .1, .5}),
		ResearchCampaigns:   NewCounter("research_campaigns_total", "Research campaigns run, by result.", "result"),
		ResearchSeconds:     NewHistogram("research_duration_seconds", "How long a research campaign took.", []float64{10, 30, 60, 300, 900, 1800, 3600}),
		ResearchQueries:     NewCounter("research_queries_total", "Queries of the research searches, by search and result.", "search", "result"),
		ResearchCandidates:  NewCounter("research_candidates_total", "Items the research searches returned."),
		ResearchFindings:    NewCounter("research_findings_total", "Articles research found that report a vulnerability in an installed package: candidates, not verified threats."),
		EmbeddingRequests: NewCounter("embedding_requests_total",
			"Requests to the embedding model, by result.", "result"),
		EmbeddingSeconds: NewHistogram("embedding_duration_seconds",
			"How long the embedding model took to answer a request.",
			[]float64{.05, .1, .25, .5, 1, 2, 5, 10, 30}),
		EmbeddingsIndexed: NewCounter("embedding_documents_indexed_total",
			"Chunks embedded, by kind of object (article, threat).", "kind"),
		VectorSearches: NewCounter("vector_searches_total",
			"Searches by meaning, by result.", "result"),
		VectorSearchSeconds: NewHistogram("vector_search_duration_seconds",
			"How long a search by meaning took, the query's embedding included.",
			[]float64{.01, .025, .05, .1, .25, .5, 1, 2}),
		ConnectorSyncs: NewCounter("connector_syncs_total", "Synchronisations of the connectors, by connector and result.",
			"connector", "result"),
		Notifications: NewCounter("notifications_total",
			"Messages sent, by kind (check, advisory, article, exploited, change, digest, escalation, test), medium and result.",
			"kind", "medium", "result"),
		Requests: NewCounter("http_requests_total", "Requests answered, by status code.", "code"),
		RetrospectiveRuns: NewCounter("article_retrospective_runs_total",
			"Matchings of inventories against the articles already read, by trigger (check, start, period, manual) and result.",
			"trigger", "result"),
		RetrospectiveSeconds: NewHistogram("article_retrospective_duration_seconds",
			"How long matching inventories against the articles already read took, by trigger.",
			[]float64{.01, .05, .1, .5, 1, 5, 30, 120, 600}, "trigger"),
		RetrospectivePackages: NewCounter("article_retrospective_packages_total",
			"Packages of the inventories matched against the articles already read."),
		RetrospectiveMatches: NewCounter("article_retrospective_matches_total",
			"Matches found in the articles already read, by origin (inventory, reconcile).", "origin"),
		FeedReadings: NewCounter("feed_readings_total",
			"Readings of a feed, by family (osv, cisa, first) and result.", "family", "result"),
	}
}

// Result is the result label of an operation that may fail.
func Result(err error) string {
	if err != nil {
		return "failed"
	}
	return "ok"
}

// Counter is a count that only grows, per set of label values.
type Counter struct {
	name, help string
	labels     []string
	mu         sync.Mutex
	values     map[string]float64
}

// NewCounter returns a counter named name, without the namespace.
func NewCounter(name, help string, labels ...string) *Counter {
	return &Counter{name: name, help: help, labels: labels, values: map[string]float64{}}
}

// Add counts v under the label values, given in the order the labels were declared.
func (c *Counter) Add(v float64, values ...string) {
	if c == nil {
		return
	}
	key := keyOf(c.labels, values)
	c.mu.Lock()
	c.values[key] += v
	c.mu.Unlock()
}

// Inc counts one.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

func (c *Counter) write(w *Writer) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Family(c.name, c.help, "counter")
	for _, key := range sortedKeys(c.values) {
		w.sample(c.name, pairs(c.labels, key), c.values[key])
	}
}

// Histogram counts observations into buckets, per set of label values.
type Histogram struct {
	name, help string
	labels     []string
	buckets    []float64
	mu         sync.Mutex
	series     map[string]*series
}

type series struct {
	counts []uint64 // per bucket, not cumulative
	sum    float64
	count  uint64
}

// NewHistogram returns a histogram named name, without the namespace, whose buckets have
// the given upper bounds.
func NewHistogram(name, help string, buckets []float64, labels ...string) *Histogram {
	return &Histogram{name: name, help: help, labels: labels, buckets: slices.Sorted(slices.Values(buckets)),
		series: map[string]*series{}}
}

// Observe counts v under the label values.
func (h *Histogram) Observe(v float64, values ...string) {
	if h == nil {
		return
	}
	key := keyOf(h.labels, values)
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.series[key]
	if !ok {
		s = &series{counts: make([]uint64, len(h.buckets))}
		h.series[key] = s
	}
	if i, _ := slices.BinarySearch(h.buckets, v); i < len(h.buckets) {
		s.counts[i]++
	}
	s.sum += v
	s.count++
}

func (h *Histogram) write(w *Writer) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	w.Family(h.name, h.help, "histogram")
	for _, key := range sortedKeys(h.series) {
		s, base := h.series[key], pairs(h.labels, key)
		var cumulative uint64
		for i, bound := range h.buckets {
			cumulative += s.counts[i]
			w.sample(h.name+"_bucket", append(slices.Clone(base), "le", formatFloat(bound)), float64(cumulative))
		}
		w.sample(h.name+"_bucket", append(slices.Clone(base), "le", "+Inf"), float64(s.count))
		w.sample(h.name+"_sum", base, s.sum)
		w.sample(h.name+"_count", base, float64(s.count))
	}
}

// Write writes every counter and histogram of the set.
func (s *Set) Write(w *Writer) {
	if s == nil {
		return
	}
	for _, c := range []*Counter{s.Checks, s.LLMRequests, s.LLMTokens, s.LLMDeferred, s.GraphUpdates, s.GraphTraversals,
		s.RetrievalRequests, s.RetrievalCandidates, s.RetrievalEmpty, s.ResearchCampaigns, s.ResearchQueries,
		s.ResearchCandidates, s.ResearchFindings, s.EmbeddingRequests,
		s.EmbeddingsIndexed, s.VectorSearches, s.Notifications, s.Requests, s.FeedReadings, s.ConnectorSyncs,
		s.RetrospectiveRuns, s.RetrospectivePackages, s.RetrospectiveMatches} {
		c.write(w)
	}
	for _, h := range []*Histogram{s.CheckSeconds, s.LLMSeconds, s.GraphQuerySeconds, s.RetrievalSeconds, s.ResearchSeconds,
		s.RAGContextSeconds, s.EmbeddingSeconds, s.VectorSearchSeconds, s.RetrospectiveSeconds} {
		h.write(w)
	}
}

// Writer writes the text exposition format: a family's HELP and TYPE, then its samples.
type Writer struct {
	w   io.Writer
	err error
}

// NewWriter writes to w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Err is the first error writing met.
func (w *Writer) Err() error { return w.err }

// Family starts a family of samples: name, without the namespace, of type counter, gauge
// or histogram.
func (w *Writer) Family(name, help, kind string) {
	w.printf("# HELP %s%s %s\n# TYPE %s%s %s\n", Namespace, name, escapeHelp(help), Namespace, name, kind)
}

// Sample writes a sample of the family started last, its labels given as name, value
// pairs.
func (w *Writer) Sample(name string, value float64, labels ...string) {
	w.sample(name, labels, value)
}

func (w *Writer) sample(name string, labels []string, value float64) {
	var b strings.Builder
	b.WriteString(Namespace + name)
	if len(labels) > 0 {
		b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%s=\"%s\"", labels[i], escapeValue(labels[i+1]))
		}
		b.WriteByte('}')
	}
	w.printf("%s %s\n", b.String(), formatFloat(value))
}

func (w *Writer) printf(format string, args ...any) {
	if w.err == nil {
		_, w.err = fmt.Fprintf(w.w, format, args...)
	}
}

// keyOf joins label values into a map key; a missing value is empty.
func keyOf(labels, values []string) string {
	full := make([]string, len(labels))
	copy(full, values)
	return strings.Join(full, "\x00")
}

// pairs turns a key back into name, value pairs.
func pairs(labels []string, key string) []string {
	if len(labels) == 0 {
		return nil
	}
	values := strings.Split(key, "\x00")
	out := make([]string, 0, 2*len(labels))
	for i, l := range labels {
		out = append(out, l, values[i])
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func escapeValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}
