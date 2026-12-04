package httpapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/store"
)

// meaning answers every search with the hits it holds.
type meaning struct{ hits []store.Hit }

func (m *meaning) Search(context.Context, string, []string, int) ([]store.Hit, error) {
	return m.hits, nil
}
func (m *meaning) Similar(kind, ref string, _ []string, _ int) ([]store.Hit, error) {
	if ref == "missing" {
		return nil, store.ErrNotFound
	}
	return m.hits, nil
}
func (m *meaning) State() embed.State { return embed.State{Namespace: "words/64/x", Model: "words"} }
func (m *meaning) Counts() (map[string]int, error) {
	return map[string]int{"article": len(m.hits)}, nil
}

func TestSearchByMeaning(t *testing.T) {
	ts, s, _ := requestServer(t)
	if res, _ := send(t, "GET", ts.URL+"/v1/search?q=openssl", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("without an embedding model = %d, want 404", res.StatusCode)
	}

	id, err := s.AddArticle(store.Article{Source: "news", GUID: "g", Title: "openssl flaw",
		URL: "https://news.example.org/openssl", State: store.ArticlePending})
	if err != nil {
		t.Fatal(err)
	}
	s.ArticleExtracted(id, "test:model", "p", store.Extraction{Vulnerability: true, Summary: "Heap overflow."})
	ts2 := searchServer(t, s, &meaning{hits: []store.Hit{
		{Kind: "article", Ref: itoa(id), Score: 0.9},
		{Kind: "article", Ref: "999", Score: 0.5}, // gone since indexed: left out
	}})
	res, raw := send(t, "GET", ts2.URL+"/v1/search?q=tls+heap+overflow&kind=article&limit=5", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"title": "openssl flaw"`) ||
		strings.Contains(string(raw), `"999"`) || !strings.Contains(string(raw), `"namespace": "words/64/x"`) {
		t.Errorf("search = %d %s", res.StatusCode, raw)
	}
	for _, c := range []struct {
		query string
		want  int
	}{
		{"", http.StatusBadRequest},
		{"q=a&like=article:1", http.StatusBadRequest},
		{"q=a&kind=advisory", http.StatusBadRequest},
		{"q=a&limit=0", http.StatusBadRequest},
		{"like=package:x", http.StatusBadRequest},
		{"like=article:missing", http.StatusNotFound},
		{"like=article:" + itoa(id), http.StatusOK},
	} {
		if res, raw := send(t, "GET", ts2.URL+"/v1/search?"+c.query, token, ""); res.StatusCode != c.want {
			t.Errorf("%q = %d %s, want %d", c.query, res.StatusCode, raw, c.want)
		}
	}
}

// searchServer serves the store with an embedding model.
func searchServer(t *testing.T, s *store.Store, e Embeddings) *httptest.Server {
	t.Helper()
	srv := &Server{Store: s, Trigger: &trigger{}, Token: token, DefaultPeriod: time.Hour,
		Embeddings: e, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}
