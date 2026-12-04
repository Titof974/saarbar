package embed

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/periodic"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The kinds of object embedded.
const (
	KindArticle = "article"
	KindThreat  = "threat"
)

// batch is how many chunks one request embeds.
const batch = 32

// VectorStore holds the vectors and searches them: the database's own, or another backend
// answering the same.
type VectorStore interface {
	// Hashes returns the content hash of each chunk a namespace holds of a kind, by ref
	// and chunk.
	Hashes(namespace, kind string) (map[string]map[int]string, error)
	Put(es []store.Embedding) error
	Validated(namespace, kind string, refs []string, at string) error
	// Drop removes an object's chunks from one on, -1 for all of them.
	Drop(namespace, kind, ref string, from int) error
	// DropNamespaces removes every namespace but the one kept.
	DropNamespaces(keep string) (int64, error)
	Counts(namespace string) (map[string]int, error)
	Search(namespace string, query []float32, kinds []string, limit int) ([]store.Hit, error)
	Similar(namespace, kind, ref string, kinds []string, limit int) ([]store.Hit, error)
	// Cosine says how alike two objects of a kind are, false when either is not held.
	Cosine(namespace, kind, a, b string) (float64, bool, error)
}

// Indexer keeps the vectors of the articles and the threats in step with them, and
// searches them.
type Indexer struct {
	// Store is where the articles and the threats are read.
	Store *store.Store
	// Vectors holds their vectors: the database's own unless set.
	Vectors  VectorStore
	Provider Provider
	// Period is how often the objects are compared with their vectors.
	Period  time.Duration
	Log     *slog.Logger
	Metrics *metrics.Set // nil counts nothing

	mu    sync.Mutex
	state State
}

// State is what the last pass of the indexer found.
type State struct {
	// Namespace is empty until the model has answered once.
	Namespace string    `json:"namespace,omitempty"`
	Model     string    `json:"model"`
	Dimension int       `json:"dimension,omitempty"`
	LastPass  time.Time `json:"last_pass,omitzero"`
	// Pending is how many chunks the last pass left to embed, a failure having stopped
	// it; Error says which.
	Pending int    `json:"pending"`
	Error   string `json:"error,omitempty"`
}

// State returns what the last pass found.
func (x *Indexer) State() State {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.state
}

// Run indexes at once, then on every period, until the context ends.  The model is asked
// for its dimension first, and again each period until it answers.
func (x *Indexer) Run(ctx context.Context) {
	periodic.Run(ctx, x.Period, func() {
		if err := x.Index(ctx); err != nil && ctx.Err() == nil {
			x.Log.Error("embedding index", "err", err)
		}
	})
}

// document is an object to embed, cut into chunks.
type document struct {
	kind, ref string
	chunks    []string
}

// documents returns the objects to embed: the articles a model read and the threats.
func (x *Indexer) documents() ([]document, error) {
	articles, err := x.Store.Articles(store.ArticleQuery{Read: true})
	if err != nil {
		return nil, err
	}
	var out []document
	for _, a := range articles {
		if a.State != store.ArticleExtracted {
			continue
		}
		out = append(out, document{kind: KindArticle, ref: fmt.Sprint(a.ID), chunks: Chunk(ArticleText(a))})
	}
	threats, err := x.Store.Threats(store.Everywhere, store.ThreatQuery{Past: true})
	if err != nil {
		return nil, err
	}
	for _, t := range threats {
		out = append(out, document{kind: KindThreat, ref: t.ID, chunks: Chunk(ThreatText(t))})
	}
	return out, nil
}

// ArticleText is what an article is embedded as: what the server keeps of it, its title
// and what the model read in it, the article's own text not being kept.
func ArticleText(a store.Article) string {
	var b strings.Builder
	b.WriteString(a.Title)
	if a.Summary != "" {
		b.WriteString("\n\n" + a.Summary)
	}
	if len(a.IDs) > 0 {
		b.WriteString("\n\nIdentifiers: " + strings.Join(a.IDs, ", "))
	}
	if len(a.Packages) > 0 {
		var pkgs []string
		for _, p := range a.Packages {
			s := p.Name
			if p.Ecosystem != "" {
				s += " (" + p.Ecosystem + ")"
			}
			switch {
			case p.Fixed != "":
				s += " fixed in " + p.Fixed
			case p.LastAffected != "":
				s += " up to " + p.LastAffected
			}
			pkgs = append(pkgs, s)
		}
		b.WriteString("\nAffected packages: " + strings.Join(pkgs, "; "))
	}
	return b.String()
}

// ThreatText is what a threat is embedded as: its ids, its summary, and the titles of the
// articles that report it.
func ThreatText(t store.Threat) string {
	var b strings.Builder
	b.WriteString(strings.Join(t.IDs, ", "))
	if len(t.IDs) == 0 {
		b.WriteString(t.ID)
	}
	if t.Summary != "" {
		b.WriteString("\n\n" + t.Summary)
	}
	var titles []string
	for _, a := range t.Articles {
		if a.Title != "" && !slices.Contains(titles, a.Title) {
			titles = append(titles, a.Title)
		}
	}
	if len(titles) > 0 {
		b.WriteString("\n\nReported as: " + strings.Join(titles, "; "))
	}
	return b.String()
}

// pendingChunk is a chunk whose vector is missing or stale.
type pendingChunk struct {
	kind, ref string
	chunk     int
	text      string
}

// Index brings the vectors in step with the objects: it embeds the chunks that are new or
// changed, keeps the unchanged, and drops those of objects that are gone.  A namespace
// completed drops every older one.
func (x *Indexer) Index(ctx context.Context) error {
	if !ready(x.Provider) {
		// Nothing to embed with: the vectors kept stay, for a model set again later.
		x.record(State{})
		return nil
	}
	info := x.Provider.Info()
	if info.Dimension == 0 {
		if err := x.Provider.Probe(ctx); err != nil {
			x.record(State{Model: info.Model, Error: err.Error()})
			return fmt.Errorf("asking the embedding model for its dimension: %w", err)
		}
		info = x.Provider.Info()
	}
	ns := Namespace(info)
	docs, err := x.documents()
	if err != nil {
		return err
	}
	vectors := x.vectors()
	now := store.Now()
	var todo []pendingChunk
	for _, kind := range []string{KindArticle, KindThreat} {
		hashes, err := vectors.Hashes(ns, kind)
		if err != nil {
			return err
		}
		present := map[string]bool{}
		var unchanged []string
		for _, d := range docs {
			if d.kind != kind {
				continue
			}
			present[d.ref] = true
			same := len(hashes[d.ref]) == len(d.chunks)
			for i, c := range d.chunks {
				if hashes[d.ref][i] != Hash(c) {
					same = false
					todo = append(todo, pendingChunk{kind: kind, ref: d.ref, chunk: i, text: c})
				}
			}
			if same {
				unchanged = append(unchanged, d.ref)
			} else if len(hashes[d.ref]) > len(d.chunks) {
				if err := vectors.Drop(ns, kind, d.ref, len(d.chunks)); err != nil {
					return err
				}
			}
		}
		for ref := range hashes {
			if !present[ref] {
				if err := vectors.Drop(ns, kind, ref, -1); err != nil {
					return err
				}
			}
		}
		if err := vectors.Validated(ns, kind, unchanged, now); err != nil {
			return err
		}
	}
	return x.embedChunks(ctx, info, ns, todo, vectors, now)
}

// embedChunks embeds what the pass found to do, a batch at a time, and drops what an
// earlier model or policy left.
func (x *Indexer) embedChunks(ctx context.Context, info Info, ns string, todo []pendingChunk, vectors VectorStore, now string) error {
	st := State{Namespace: ns, Model: info.Model, Dimension: info.Dimension, LastPass: time.Now()}
	for start := 0; start < len(todo); start += batch {
		part := todo[start:min(start+batch, len(todo))]
		texts := make([]string, len(part))
		for i, p := range part {
			texts[i] = p.text
		}
		began := time.Now()
		got, err := x.Provider.EmbedDocuments(ctx, texts)
		if x.Metrics != nil && ctx.Err() == nil {
			x.Metrics.EmbeddingRequests.Inc(metrics.Result(err))
			x.Metrics.EmbeddingSeconds.Observe(time.Since(began).Seconds())
		}
		if err == nil && len(got) > 0 && len(got[0]) != info.Dimension {
			err = fmt.Errorf("the model answered vectors of %d dimensions, not %d: its model changed",
				len(got[0]), info.Dimension)
		}
		if err != nil {
			st.Pending, st.Error = len(todo)-start, err.Error()
			x.record(st)
			return fmt.Errorf("embedding %d chunks: %w", len(part), err)
		}
		es := make([]store.Embedding, len(part))
		for i, p := range part {
			es[i] = store.Embedding{Namespace: ns, Kind: p.kind, Ref: p.ref, Chunk: p.chunk,
				Span: fmt.Sprintf("%s %s chunk %d", p.kind, p.ref, p.chunk), ContentHash: Hash(p.text),
				Model: info.Model, Revision: info.Revision, Dimension: info.Dimension,
				Policy: ChunkPolicy + "; " + info.Preprocessing, Vector: got[i], CreatedAt: now, ValidatedAt: now}
		}
		if err := vectors.Put(es); err != nil {
			return err
		}
		if x.Metrics != nil {
			for _, p := range part {
				x.Metrics.EmbeddingsIndexed.Inc(p.kind)
			}
		}
	}
	if n, err := vectors.DropNamespaces(ns); err != nil {
		return err
	} else if n > 0 {
		x.Log.Info("embeddings of an earlier model or policy dropped", "chunks", n, "namespace", ns)
	}
	if len(todo) > 0 {
		x.Log.Info("embeddings indexed", "chunks", len(todo), "namespace", ns)
	}
	x.record(st)
	return nil
}

func (x *Indexer) record(st State) {
	x.mu.Lock()
	x.state = st
	x.mu.Unlock()
}

// ErrNotReady is answered by a search before the model has answered once.
var ErrNotReady = errors.New("the embedding model has not answered yet: nothing is indexed")

// ErrNoModel is answered by a search, and by a provider standing in for the model, when no
// embedding model is set.
var ErrNoModel = errors.New("no embedding model is set: an admin sets one on the settings page")

// ready reports whether a provider has a model: one standing in for the model the settings
// choose says so, any other has one.
func ready(p Provider) bool {
	if r, ok := p.(interface{ Ready() bool }); ok {
		return r.Ready()
	}
	return true
}

// Search returns the objects closest in meaning to a query, of the kinds given or all.
func (x *Indexer) Search(ctx context.Context, query string, kinds []string, limit int) ([]store.Hit, error) {
	if !ready(x.Provider) {
		return nil, ErrNoModel
	}
	st := x.State()
	// A model changed since the last pass embeds queries in another space than the one
	// indexed: the search waits for the pass that indexes with it.  A model not yet asked
	// for its dimension is compared at the dimension indexed.
	info := x.Provider.Info()
	if info.Dimension == 0 {
		info.Dimension = st.Dimension
	}
	if st.Namespace == "" || Namespace(info) != st.Namespace {
		return nil, ErrNotReady
	}
	began := time.Now()
	hits, err := x.search(ctx, st.Namespace, query, kinds, limit)
	if x.Metrics != nil {
		x.Metrics.VectorSearches.Inc(metrics.Result(err))
		x.Metrics.VectorSearchSeconds.Observe(time.Since(began).Seconds())
	}
	return hits, err
}

func (x *Indexer) search(ctx context.Context, ns, query string, kinds []string, limit int) ([]store.Hit, error) {
	v, err := x.Provider.EmbedQuery(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("embedding the query: %w", err)
	}
	return x.vectors().Search(ns, v, kinds, limit)
}

func (x *Indexer) vectors() VectorStore {
	if x.Vectors != nil {
		return x.Vectors
	}
	return x.Store.Vectors()
}

// Counts returns how many chunks the current namespace holds, by kind.
func (x *Indexer) Counts() (map[string]int, error) {
	st := x.State()
	if st.Namespace == "" {
		return map[string]int{}, nil
	}
	return x.vectors().Counts(st.Namespace)
}

// Similar returns the objects closest in meaning to one already indexed, itself left out.
func (x *Indexer) Similar(kind, ref string, kinds []string, limit int) ([]store.Hit, error) {
	if !ready(x.Provider) {
		return nil, ErrNoModel
	}
	st := x.State()
	if st.Namespace == "" {
		return nil, ErrNotReady
	}
	return x.vectors().Similar(st.Namespace, kind, ref, kinds, limit)
}

// Cosine says how alike two objects of a kind are, false when either is not embedded yet
// or the model has not answered.
func (x *Indexer) Cosine(kind, a, b string) (float64, bool) {
	st := x.State()
	if st.Namespace == "" {
		return 0, false
	}
	s, ok, err := x.vectors().Cosine(st.Namespace, kind, a, b)
	if err != nil {
		x.Log.Warn("comparing two embeddings", "kind", kind, "a", a, "b", b, "err", err)
		return 0, false
	}
	return s, ok
}
