package embed

import (
	"cmp"
	"context"
	"encoding/json"
	"hash/fnv"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// words embeds a text as the words it holds, hashed into 64 dimensions: texts sharing
// words are close, which is enough to tell a search's order.
type words struct {
	dimension int
	calls     int
	embedded  []string
	fail      error
}

func (w *words) Info() Info {
	return Info{Model: "words", Family: "test", Dimension: w.dimension, Preprocessing: "none"}
}

func (w *words) Probe(context.Context) error {
	if w.fail != nil {
		return w.fail
	}
	w.dimension = 64
	return nil
}

func vector(text string) []float32 {
	v := make([]float32, 64)
	for _, word := range strings.Fields(strings.ToLower(text)) {
		h := fnv.New32a()
		h.Write([]byte(strings.Trim(word, ".,;:()")))
		v[h.Sum32()%64]++
	}
	return v
}

func (w *words) EmbedDocuments(_ context.Context, texts []string) ([][]float32, error) {
	if w.fail != nil {
		return nil, w.fail
	}
	w.calls++
	w.embedded = append(w.embedded, texts...)
	out := make([][]float32, len(texts))
	for i, t := range texts {
		out[i] = vector(t)
	}
	return out, nil
}

func (w *words) EmbedQuery(_ context.Context, text string) ([]float32, error) {
	return vector(text), nil
}

func TestChunkKeepsParagraphsAndBoundsLength(t *testing.T) {
	short := "Title\n\nA summary."
	if got := Chunk(short); len(got) != 1 || got[0] != short {
		t.Errorf("short text = %q", got)
	}
	para := strings.Repeat("openssl heap overflow in the handshake. ", 40) // ~1600 bytes
	got := Chunk(para + "\n\n" + para + "\n\n" + strings.Repeat("x", 4500))
	if len(got) < 4 {
		t.Fatalf("chunks = %d, want the two paragraphs apart and the long word cut", len(got))
	}
	for i, c := range got {
		if len(c) > maxChunk {
			t.Errorf("chunk %d is %d bytes, over %d", i, len(c), maxChunk)
		}
	}
	if !strings.HasPrefix(got[0], "openssl") || strings.Contains(got[0], "\n\n") {
		t.Errorf("first chunk does not hold the first paragraph alone: %.60q", got[0])
	}
}

func TestANamespaceChangesWithWhatTheVectorsDependOn(t *testing.T) {
	base := Info{Model: "nomic-embed-text", Dimension: 768, Preprocessing: "a"}
	ns := Namespace(base)
	for name, other := range map[string]Info{
		"revision":      {Model: "nomic-embed-text", Revision: "v2", Dimension: 768, Preprocessing: "a"},
		"dimension":     {Model: "nomic-embed-text", Dimension: 512, Preprocessing: "a"},
		"preprocessing": {Model: "nomic-embed-text", Dimension: 768, Preprocessing: "b"},
	} {
		if Namespace(other) == ns {
			t.Errorf("a change of %s keeps the namespace %s", name, ns)
		}
	}
	if !strings.HasPrefix(ns, "nomic-embed-text/768/") || Namespace(base) != ns {
		t.Errorf("namespace = %q", ns)
	}
}

func TestOpenAIEmbedsInOrderWithItsPrefixes(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string   `json:"model"`
			Input []string `json:"input"`
		}
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &req)
		got = append(got, req.Input...)
		// The answer lists the vectors out of order, each with its index.
		type item struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}
		var data []item
		for i := len(req.Input) - 1; i >= 0; i-- {
			data = append(data, item{Index: i, Embedding: []float32{float32(i), 1, 0}})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	document, query := Prefixes("nomic-embed-text:latest")
	o := &OpenAI{URL: srv.URL + "/v1", Model: "nomic-embed-text", DocumentPrefix: document, QueryPrefix: query, HTTP: srv.Client()}
	if err := o.Probe(context.Background()); err != nil || o.Info().Dimension != 3 {
		t.Fatalf("probe: %v, dimension %d", err, o.Info().Dimension)
	}
	vs, err := o.EmbedDocuments(context.Background(), []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if vs[0][0] != 0 || vs[1][0] != 1 {
		t.Errorf("vectors out of order: %v", vs)
	}
	if strings.Join(got, "|") != "search_query: probe|search_document: a|search_document: b" {
		t.Errorf("sent %q", got)
	}
}

// seeded holds an extracted article about lodash, another about openssl, and a threat a
// check reports on lodash.
func seeded(t *testing.T) (*store.Store, map[string]int64) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ids := map[string]int64{}
	for guid, e := range map[string]store.Extraction{
		"lodash": {Vulnerability: true, Summary: "Prototype pollution in lodash merge.", IDs: []string{"CVE-2026-1"},
			Packages: []store.ArticlePackage{{Ecosystem: "npm", Name: "lodash", Fixed: "4.17.21"}}},
		"openssl": {Vulnerability: true, Summary: "Heap overflow in the openssl TLS handshake.",
			Packages: []store.ArticlePackage{{Name: "openssl"}}},
	} {
		id, err := s.AddArticle(store.Article{Source: "news", GUID: guid, Title: guid + " flaw", State: store.ArticlePending})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ArticleExtracted(id, "test:model", "p", e); err != nil {
			t.Fatal(err)
		}
		ids[guid] = id
	}
	repo, _ := s.EnsureRepository(store.Unassigned, "shop", "https://git.example.org/shop")
	s.AddBranch(repo, "main", nil)
	b, _ := s.FindBranch("shop", "main")
	check, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(check, store.Result{Findings: []store.Finding{{OSVID: "GHSA-lodash",
		Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
		Severity: store.SeverityHigh, Summary: "Prototype pollution in lodash"}}}); err != nil {
		t.Fatal(err)
	}
	return s, ids
}

func TestTheIndexKeepsInStepAndSearchesByMeaning(t *testing.T) {
	s, ids := seeded(t)
	p := &words{}
	x := &Indexer{Store: s, Provider: p, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if _, err := x.Search(ctx, "x", nil, 5); err != ErrNotReady {
		t.Errorf("search before indexing: err = %v", err)
	}
	if err := x.Index(ctx); err != nil {
		t.Fatal(err)
	}
	st := x.State()
	if st.Namespace == "" || st.Dimension != 64 || st.Pending != 0 || len(p.embedded) != 3 {
		t.Fatalf("state = %+v after embedding %d chunks, want two articles and a threat", st, len(p.embedded))
	}

	hits, err := x.Search(ctx, "openssl handshake overflow", nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) == 0 || hits[0].Kind != KindArticle || hits[0].Ref != itoa(ids["openssl"]) {
		t.Errorf("hits = %+v, want the openssl article first", hits)
	}
	if hits, _ := x.Search(ctx, "lodash prototype pollution", []string{KindThreat}, 5); len(hits) != 1 || hits[0].Ref != "CVE-2026-1" {
		t.Errorf("threat hits = %+v", hits)
	}
	similar, err := x.Similar(KindArticle, itoa(ids["lodash"]), nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(similar) == 0 || similar[0].Kind != KindThreat || similar[0].Ref != "CVE-2026-1" {
		t.Errorf("similar to the lodash article = %+v, want the lodash threat first and not itself", similar)
	}

	// Nothing changed: nothing is embedded again.
	p.embedded = nil
	if err := x.Index(ctx); err != nil || len(p.embedded) != 0 {
		t.Errorf("second pass embedded %d chunks (%v)", len(p.embedded), err)
	}
	// An article changed is embedded again; a model of another dimension indexes
	// everything anew and the old vectors go.
	if err := s.ArticleExtracted(ids["openssl"], "test:model", "p", store.Extraction{Vulnerability: true,
		Summary: "Use after free in openssl."}); err != nil {
		t.Fatal(err)
	}
	if err := x.Index(ctx); err != nil || len(p.embedded) != 1 {
		t.Errorf("after a change, embedded %d chunks (%v), want 1", len(p.embedded), err)
	}
	old := st.Namespace
	p.dimension = 0 // probed again: same model, but say it changed
	x.Provider = &resized{p}
	if err := x.Index(ctx); err != nil {
		t.Fatal(err)
	}
	if counts, _ := s.Vectors().Counts(old); len(counts) != 0 {
		t.Errorf("old namespace still holds %v", counts)
	}
}

// resized is the same model reporting another preprocessing, as a configuration change
// would.
type resized struct{ *words }

func (r *resized) Info() Info {
	i := r.words.Info()
	i.Preprocessing = "changed"
	return i
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestARealModel runs the OpenAI-compatible provider against a real model when
// SAARBAR_EMBED_URL names one (http://127.0.0.1:11437/v1), SAARBAR_EMBED_MODEL naming the
// model, nomic-embed-text unless set: the closest of a few security texts to each query
// has to be the one it is about.
func TestARealModel(t *testing.T) {
	url := os.Getenv("SAARBAR_EMBED_URL")
	if url == "" {
		t.Skip("SAARBAR_EMBED_URL names no embedding server")
	}
	model := cmp.Or(os.Getenv("SAARBAR_EMBED_MODEL"), "nomic-embed-text")
	document, query := Prefixes(model)
	p := &OpenAI{URL: url, Model: model, DocumentPrefix: document, QueryPrefix: query, HTTP: http.DefaultClient}
	ctx := context.Background()
	if err := p.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	docs := []string{
		"Prototype pollution in lodash: _.merge lets an attacker set Object.prototype properties. Fixed in 4.17.21.",
		"OpenSSL: a heap buffer overflow in the TLS handshake lets a remote peer crash or run code.",
		"A malicious version of the npm package event-stream steals cryptocurrency wallets.",
		"Log4Shell: JNDI lookups in log4j-core message patterns allow remote code execution.",
	}
	vs, err := p.EmbedDocuments(ctx, docs)
	if err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{
		"javascript object prototype manipulation": 0,
		"tls memory corruption":                    1,
		"supply chain attack stealing bitcoin":     2,
		"java logging library remote execution":    3,
	} {
		q, err := p.EmbedQuery(ctx, query)
		if err != nil {
			t.Fatal(err)
		}
		best, score := -1, -2.0
		for i, v := range vs {
			if s := cosine(q, v); s > score {
				best, score = i, s
			}
		}
		t.Logf("%-42q → %d (%.3f)", query, best, score)
		if best != want {
			t.Errorf("%q found %q, want %q", query, docs[best], docs[want])
		}
	}
	t.Logf("%s: %d dimensions, namespace %s", model, p.Info().Dimension, Namespace(p.Info()))
}

func cosine(a, b []float32) float64 {
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}

// The database's vector store answers as the indexer asks.
var _ VectorStore = (*store.Vectors)(nil)

// switchable stands in for the model the settings choose, which they may change or unset.
type switchable struct{ current Provider }

func (s *switchable) Ready() bool { return s.current != nil }
func (s *switchable) Info() Info {
	if s.current == nil {
		return Info{}
	}
	return s.current.Info()
}
func (s *switchable) Probe(ctx context.Context) error { return s.current.Probe(ctx) }
func (s *switchable) EmbedDocuments(ctx context.Context, texts []string) ([][]float32, error) {
	return s.current.EmbedDocuments(ctx, texts)
}
func (s *switchable) EmbedQuery(ctx context.Context, text string) ([]float32, error) {
	return s.current.EmbedQuery(ctx, text)
}

// renamed is the same words under another model's name, as a model changed in the settings.
type renamed struct{ *words }

func (r *renamed) Info() Info { i := r.words.Info(); i.Model = "other words"; return i }

func TestTheIndexFollowsTheModelTheSettingsChoose(t *testing.T) {
	s, _ := seeded(t)
	p := &switchable{}
	x := &Indexer{Store: s, Provider: p, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := x.Index(ctx); err != nil {
		t.Fatalf("indexing without a model: %v", err)
	}
	if _, err := x.Search(ctx, "openssl", nil, 5); err != ErrNoModel {
		t.Errorf("search without a model = %v, want ErrNoModel", err)
	}
	if _, err := x.Similar(KindThreat, "CVE-2024-5535", nil, 5); err != ErrNoModel {
		t.Errorf("similar without a model = %v, want ErrNoModel", err)
	}

	p.current = &words{}
	if err := x.Index(ctx); err != nil {
		t.Fatal(err)
	}
	if hits, err := x.Search(ctx, "openssl handshake overflow", nil, 5); err != nil || len(hits) == 0 {
		t.Fatalf("search = %v, %v", hits, err)
	}
	// Another model answers queries in another space: until a pass indexes with it, the
	// search waits rather than comparing across the two.
	p.current = &renamed{&words{}}
	if _, err := x.Search(ctx, "openssl", nil, 5); err != ErrNotReady {
		t.Errorf("search after the model changed = %v, want ErrNotReady", err)
	}
	if err := x.Index(ctx); err != nil {
		t.Fatal(err)
	}
	if hits, err := x.Search(ctx, "openssl handshake overflow", nil, 5); err != nil || len(hits) == 0 {
		t.Errorf("search once indexed again = %v, %v", hits, err)
	}
}
