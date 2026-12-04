// Package rag answers questions about the threats from the evidence the server holds:
// Hybrid GraphRAG.  A question is looked up four ways, by the identifiers and packages it
// names, by its words, by its meaning, and through the threat graph from what those found;
// the candidates are merged, a story repeated by several outlets kept once, ranked, and
// bounded into a context package of numbered evidence.  A model answers from that package
// alone, citing the evidence by number, and the citations are checked.
//
// The graph and the vectors find evidence; they are not evidence.  What the model may
// cite are the records: a database's, an article's, a check's, a VEX statement, CISA's
// catalog.  A graph path is given to it as context, never as something to cite.
package rag

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/graph"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Policy is the version of the retrieval and ranking below.
const Policy = "r2"

// Limits bound a question.
type Limits struct {
	// Candidates bounds the evidence items of a context package, and ContextTokens its
	// size, as about four characters a token.
	Candidates    int
	ContextTokens int
	// Depth is how far the graph is walked from a threat found.
	Depth int
	// Timeout bounds the retrieval, and the model's answer apart.
	Timeout time.Duration
	// RequestsPerHour and TokensPerHour are the model's budget for questions; zero, no
	// bound.  Past it, a question is answered with its context and no model's answer.
	RequestsPerHour int
	TokensPerHour   int
}

// DefaultLimits are the limits unless configured.
var DefaultLimits = Limits{Candidates: 24, ContextTokens: 6000, Depth: 2, Timeout: 20 * time.Second,
	RequestsPerHour: 30}

// Semantic searches by meaning.
type Semantic interface {
	Search(ctx context.Context, query string, kinds []string, limit int) ([]store.Hit, error)
}

// Engine answers questions.
type Engine struct {
	Store *store.Store
	// Graph, Semantic and Model may be nil: the retrieval does without, and says so.
	Graph       graph.Store
	Semantic    Semantic
	Model       llm.Client
	HighQuality int
	Limits      Limits
	Metrics     *metrics.Set // nil counts nothing
	Log         *slog.Logger

	mu    sync.Mutex
	hour  time.Time
	asked int
	spent int
}

// Item is a piece of evidence in a context package.
type Item struct {
	// Ref is how the model cites it: E1, E2…
	Ref  string `json:"ref"`
	Kind string `json:"kind"`
	// Authority tells a record (a database's, a check's, a VEX statement, a catalog's)
	// from commentary (an article).
	Authority string `json:"authority"`
	// Source names the record, as the graph and the API do: advisory:GHSA-…, article:12.
	Source  string   `json:"source"`
	URL     string   `json:"url,omitempty"`
	Text    string   `json:"text"`
	Quality string   `json:"quality,omitempty"`
	Score   float64  `json:"score"`
	Why     []string `json:"why"`
	// threat is the threat it belongs to, for keeping a threat's items together.
	threat string
	pinned bool
	family int64
}

// Kinds and authority of an item.
const (
	KindThreat        = "threat"
	KindArticle       = "article"
	KindFinding       = "finding"
	KindVEX           = "vex"
	KindExploit       = "exploitation"
	KindContradiction = "contradiction"

	Authoritative = "authoritative"
	Commentary    = "commentary"
)

// Package is the bounded context a model is given.
type Package struct {
	QueryID  string   `json:"query_id"`
	Policy   string   `json:"policy"`
	Question string   `json:"question"`
	Threats  []string `json:"threats"`
	Items    []Item   `json:"items"`
	// Paths are graph relationships around the threats: context, not evidence.
	Paths          []string `json:"graph_paths,omitempty"`
	Products       []string `json:"products,omitempty"`
	Assets         []string `json:"assets,omitempty"`
	Contradictions []string `json:"contradictions,omitempty"`
	Uncertainties  []string `json:"uncertainties,omitempty"`
}

// Explanation says how the context was made.
type Explanation struct {
	Queries  []string `json:"queries"`
	Methods  []string `json:"methods"`
	Graph    []string `json:"graph,omitempty"`
	Selected []string `json:"selected"`
	Excluded []string `json:"excluded,omitempty"`
	Missing  []string `json:"missing,omitempty"`
}

// Answer is what a question gets.
type Answer struct {
	QueryID  string `json:"query_id"`
	Question string `json:"question"`
	// Answer is the model's, empty when no model answered; Citations the evidence it
	// cites; Ungrounded the sentences of it citing nothing; Rejected what it cited that
	// is no evidence of the package.
	Answer      string           `json:"answer,omitempty"`
	Citations   []string         `json:"citations,omitempty"`
	Ungrounded  []string         `json:"ungrounded,omitempty"`
	Rejected    []string         `json:"rejected_citations,omitempty"`
	Missing     string           `json:"missing,omitempty"`
	Model       string           `json:"model,omitempty"`
	Usage       store.ModelUsage `json:"usage,omitzero"`
	Prompt      string           `json:"prompt,omitempty"`
	Context     Package          `json:"context"`
	Explanation Explanation      `json:"explanation"`
}

var (
	identifierRE = regexp.MustCompile(`(?i)\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4}|DSA-\d{4,}-\d+|DLA-\d{4,}-\d+|USN-\d+-\d+|OSV-\d{4}-\d+)\b`)
	purlRE       = regexp.MustCompile(`\bpkg:[a-z]+/[^\s"'<>]+`)
	wordRE       = regexp.MustCompile(`[\p{L}\p{N}][\p{L}\p{N}._+-]*`)
)

// stopwords are left out of the lexical lookup.
var stopwords = map[string]bool{"the": true, "and": true, "for": true, "are": true, "our": true, "with": true,
	"what": true, "which": true, "does": true, "this": true, "that": true, "how": true, "any": true, "have": true,
	"has": true, "was": true, "were": true, "from": true, "about": true, "into": true, "there": true,
	"who": true, "why": true, "when": true, "where": true, "can": true, "should": true, "would": true, "could": true}

// Ask answers a question, about one threat when focus names one, from what the scope's
// projects hold and public intelligence alone.
func (e *Engine) Ask(ctx context.Context, scope store.Scope, question, focus string) (Answer, error) {
	return e.Converse(ctx, scope, question, focus, nil)
}

// Converse answers a question that follows the exchanges given, the earliest first: the
// model reads them as the conversation so far, and the lookup carries the threats they were
// about.  The evidence is found again, so the answer cites only what this turn was given.
func (e *Engine) Converse(ctx context.Context, scope store.Scope, question, focus string, history []Exchange) (Answer, error) {
	began := time.Now()
	limits := e.limits()
	queryID := queryID(question, focus, began)
	a, err := e.retrieve(ctx, scope, lookup(question, history), focus, queryID, limits)
	carry(&a, question, history)
	if e.Metrics != nil {
		e.Metrics.RetrievalRequests.Inc(metrics.Result(err))
		e.Metrics.RetrievalSeconds.Observe(time.Since(began).Seconds())
		if err == nil {
			e.Metrics.RetrievalCandidates.Add(float64(len(a.Context.Items)))
			if len(a.Context.Items) == 0 {
				e.Metrics.RetrievalEmpty.Inc()
			}
		}
	}
	if err != nil {
		return Answer{}, err
	}
	if len(a.Context.Items) == 0 {
		a.Missing = "nothing the server holds bears on the question"
		return a, nil
	}
	if !e.hasModel() {
		a.Explanation.Missing = append(a.Explanation.Missing, "no model is set for answering questions: the context is answered alone")
		return a, nil
	}
	if !e.afford(limits) {
		a.Explanation.Missing = append(a.Explanation.Missing, "the model's budget for this hour is spent: the context is answered alone")
		if e.Metrics != nil {
			e.Metrics.LLMDeferred.Inc("ask")
		}
		return a, nil
	}
	e.answer(ctx, &a, limits, history)
	return a, nil
}

func (e *Engine) limits() Limits {
	l := e.Limits
	d := DefaultLimits
	l.Candidates = cmp.Or(l.Candidates, d.Candidates)
	l.ContextTokens = cmp.Or(l.ContextTokens, d.ContextTokens)
	l.Depth = min(cmp.Or(l.Depth, d.Depth), graph.MaxDepth)
	l.Timeout = cmp.Or(l.Timeout, d.Timeout)
	return l
}

func queryID(question, focus string, at time.Time) string {
	sum := sha256.Sum256([]byte(question + "\x1f" + focus + "\x1f" + at.Format(time.RFC3339Nano)))
	return "q-" + hex.EncodeToString(sum[:])[:12]
}

// afford reports whether the hour's budget allows another question, and counts it.
func (e *Engine) afford(l Limits) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if hour := time.Now().Truncate(time.Hour); !hour.Equal(e.hour) {
		e.hour, e.asked, e.spent = hour, 0, 0
	}
	if (l.RequestsPerHour > 0 && e.asked >= l.RequestsPerHour) || (l.TokensPerHour > 0 && e.spent >= l.TokensPerHour) {
		return false
	}
	e.asked++
	return true
}

func (e *Engine) spend(tokens int) {
	e.mu.Lock()
	e.spent += tokens
	e.mu.Unlock()
}

// retrieve runs the lookups and builds the context package.
func (e *Engine) retrieve(ctx context.Context, scope store.Scope, question, focus, queryID string, l Limits) (Answer, error) {
	ctx, cancel := context.WithTimeout(ctx, l.Timeout)
	defer cancel()
	now := time.Now()
	assessment, err := quality.Assess(e.Store, scope, now)
	if err != nil {
		return Answer{}, err
	}
	read, err := e.Store.Articles(store.ArticleQuery{Read: true})
	if err != nil {
		return Answer{}, err
	}
	articles := map[int64]store.Article{}
	for _, a := range read {
		if a.State == store.ArticleExtracted {
			articles[a.ID] = a
		}
	}
	threats := map[string]store.Threat{}
	for _, t := range assessment.Threats {
		threats[t.ID] = t
	}
	c := &candidates{threats: map[string]*found{}, articles: map[int64]*found{}}

	purls := purlRE.FindAllString(question, -1)
	words := wordRE.FindAllString(strings.ToLower(question), -1)
	byIdentifier(c, assessment, articles, question, focus, purls)
	if err := e.byPackage(c, assessment, scope, purls, words); err != nil {
		return Answer{}, err
	}
	byRepository(c, assessment, words)
	byWord(c, assessment, articles, words)
	e.byMeaning(ctx, c, threats, articles, question)

	// The articles found lead to their threats.
	for id, f := range c.articles {
		for _, t := range assessment.Threats {
			if slices.ContainsFunc(t.Articles, func(a store.ThreatArticle) bool { return a.ID == id }) {
				c.threat(t.ID, f.score/2, fmt.Sprintf("reported in article %d", id))
			}
		}
	}

	pkg := Package{QueryID: queryID, Policy: Policy, Question: question}
	ranked := rankThreats(c.threats)
	if len(ranked) > 5 {
		for _, id := range ranked[5:] {
			c.explain.Excluded = append(c.explain.Excluded, "threat "+id+": ranked below the five kept")
		}
		ranked = ranked[:5]
	}
	pkg.Threats = ranked
	if err := e.byGraph(ctx, c, &pkg, scope, articles, l, now); err != nil {
		return Answer{}, err
	}

	items := e.items(c, ranked, threats, articles, assessment, &pkg)
	pkg.Items = bound(items, l, &c.explain)
	for _, it := range pkg.Items {
		c.explain.Selected = append(c.explain.Selected, fmt.Sprintf("%s %s %s (%.2f: %s)", it.Ref, it.Kind, it.Source,
			it.Score, strings.Join(it.Why, ", ")))
	}
	return Answer{QueryID: queryID, Question: question, Context: pkg, Explanation: c.explain}, nil
}

// byIdentifier is the structured lookup: the identifiers and purls named, and the threat
// the question is about.
func byIdentifier(c *candidates, assessment *quality.Assessment, articles map[int64]store.Article, question, focus string, purls []string) {
	ids := identifierRE.FindAllString(question+" "+focus, -1)
	c.explain.Queries = append(c.explain.Queries, fmt.Sprintf("identifiers %v", ids), fmt.Sprintf("purls %v", purls))
	// A vulnerability asked about by its nickname is asked about by its identifiers.
	if nicks, named := nicknamed(question); len(nicks) > 0 {
		c.explain.Queries = append(c.explain.Queries, fmt.Sprintf("nicknames %v: %v", nicks, named))
		ids = append(ids, named...)
	}
	c.explain.Methods = append(c.explain.Methods, "structured")
	if focus != "" {
		for _, t := range assessment.Threats {
			if t.Named(focus) || t.ID == focus {
				c.threat(t.ID, 5, "the threat asked about")
			}
		}
	}
	for _, id := range ids {
		for _, t := range assessment.Threats {
			if t.Named(id) {
				c.threat(t.ID, 4, "names "+strings.ToUpper(id))
			}
		}
		for _, art := range articles {
			if slices.ContainsFunc(art.IDs, func(x string) bool { return strings.EqualFold(x, id) }) {
				c.article(art.ID, 3, "gives "+strings.ToUpper(id))
			}
		}
	}
}

// byPackage is the structured lookup of the packages named, by purl or by a word that is
// the name of one installed.
func (e *Engine) byPackage(c *candidates, assessment *quality.Assessment, scope store.Scope, purls, words []string) error {
	names, err := e.Store.InventoryNames(scope)
	if err != nil {
		return err
	}
	installed := map[string]bool{}
	for _, n := range names {
		installed[strings.ToLower(n)] = true
	}
	var packages []string
	for _, p := range purls {
		name := strings.SplitN(strings.SplitN(p, "@", 2)[0], "/", 2)
		if len(name) == 2 {
			packages = append(packages, strings.ToLower(name[1][strings.LastIndex(name[1], "/")+1:]))
		}
	}
	for _, w := range words {
		if installed[w] && len(w) >= 3 {
			packages = append(packages, w)
		}
	}
	slices.Sort(packages)
	packages = slices.Compact(packages)
	if len(packages) > 0 {
		c.explain.Queries = append(c.explain.Queries, fmt.Sprintf("installed packages %v", packages))
	}
	for _, t := range assessment.Threats {
		for _, b := range t.Branches {
			for _, p := range b.Packages {
				if slices.Contains(packages, strings.ToLower(p.Package)) {
					c.threat(t.ID, 2, "concerns "+p.Package)
				}
			}
		}
	}
	return nil
}

// byRepository is the structured lookup of a repository named: the threats affecting its
// branches now.
func byRepository(c *candidates, assessment *quality.Assessment, words []string) {
	repositories := map[string]bool{}
	for _, t := range assessment.Threats {
		for _, b := range t.Branches {
			repositories[strings.ToLower(b.Repository)] = true
		}
	}
	var named []string
	for _, w := range words {
		if repositories[w] && len(w) >= 3 && !slices.Contains(named, w) {
			named = append(named, w)
		}
	}
	if len(named) > 0 {
		c.explain.Queries = append(c.explain.Queries, fmt.Sprintf("repositories %v", named))
		for _, t := range assessment.Threats {
			for _, b := range t.Branches {
				if slices.Contains(named, strings.ToLower(b.Repository)) && b.State == store.ThreatAffected {
					c.threat(t.ID, 2, "affects "+b.Repository+"/"+b.Branch)
				}
			}
		}
	}
}

// byWord is the lexical lookup: the question's words in the threats and the articles.
func byWord(c *candidates, assessment *quality.Assessment, articles map[int64]store.Article, words []string) {
	var terms []string
	for _, w := range words {
		if len(w) >= 3 && !stopwords[w] {
			terms = append(terms, w)
		}
	}
	if len(terms) > 0 {
		c.explain.Methods = append(c.explain.Methods, "lexical")
		c.explain.Queries = append(c.explain.Queries, fmt.Sprintf("terms %v", terms))
		for _, t := range assessment.Threats {
			if hits := count(terms, strings.ToLower(strings.Join(append([]string{t.Summary}, t.IDs...), " "))); hits > 0 {
				c.threat(t.ID, float64(hits)/float64(len(terms)), fmt.Sprintf("%d of the question's terms", hits))
			}
		}
		for _, art := range articles {
			text := strings.ToLower(art.Title + " " + art.Summary + " " + strings.Join(art.IDs, " "))
			for _, p := range art.Packages {
				text += " " + strings.ToLower(p.Name)
			}
			if hits := count(terms, text); hits > 0 {
				c.article(art.ID, float64(hits)/float64(len(terms)), fmt.Sprintf("%d of the question's terms", hits))
			}
		}
	}
}

// byMeaning is the semantic lookup: the closest in meaning, when the server embeds.
func (e *Engine) byMeaning(ctx context.Context, c *candidates, threats map[string]store.Threat, articles map[int64]store.Article, question string) {
	if e.Semantic != nil {
		hits, err := e.Semantic.Search(ctx, question, nil, 10)
		switch {
		case errors.Is(err, embed.ErrNoModel):
			c.explain.Missing = append(c.explain.Missing, "no embedding model is set: nothing was searched by meaning")
		case err != nil:
			c.explain.Missing = append(c.explain.Missing, "the search by meaning failed: "+err.Error())
		default:
			c.explain.Methods = append(c.explain.Methods, "semantic")
			for _, h := range hits {
				why := fmt.Sprintf("semantic %.2f", h.Score)
				switch h.Kind {
				case "threat":
					if _, ok := threats[h.Ref]; ok {
						c.threat(h.Ref, h.Score*1.5, why)
					}
				case "article":
					if id, err := strconv.ParseInt(h.Ref, 10, 64); err == nil {
						if _, ok := articles[id]; ok {
							c.article(id, h.Score*1.5, why)
						}
					}
				}
			}
		}
	} else {
		c.explain.Missing = append(c.explain.Missing, "no embedding model: nothing was searched by meaning")
	}
}

// hasModel reports whether a model answers: one is held, and, where it stands in for the
// one the settings choose, the settings choose one.
func (e *Engine) hasModel() bool {
	if e.Model == nil {
		return false
	}
	if r, ok := e.Model.(interface{ Ready() bool }); ok {
		return r.Ready()
	}
	return true
}
