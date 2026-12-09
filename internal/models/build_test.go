package models

import (
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/embed"
	"github.com/canarytech-io/saarbar/internal/store"
)

// A provider of no kind known makes no model for any task, and says so.
func TestAProviderOfNoKnownKindMakesNoModel(t *testing.T) {
	odd := store.ModelProvider{Kind: "other"}
	if _, err := newReader(odd, "", "m", Options{}); err == nil || !strings.Contains(err.Error(), "no kind") {
		t.Errorf("a reader = %v", err)
	}
	if _, err := newAnswerer(odd, "", "m", Options{}); err == nil || !strings.Contains(err.Error(), "no kind") {
		t.Errorf("an answerer = %v", err)
	}
	if _, err := newEmbedder(odd, "", "m", Options{}); err == nil || !strings.Contains(err.Error(), "no embedding") {
		t.Errorf("an embedder = %v", err)
	}
}

// An embedding model reads with the prefixes its task gives, in place of those it is known
// to need.
func TestAnEmbeddingModelTakesItsTasksPrefixes(t *testing.T) {
	document, query := "doc: ", "query: "
	m, err := newEmbedder(store.ModelProvider{Kind: KindOllama, URL: "http://192.0.2.1:11434"}, "", "nomic-embed-text",
		Options{DocumentPrefix: &document, QueryPrefix: &query})
	if err != nil {
		t.Fatal(err)
	}
	if e := m.(*embed.OpenAI); e.DocumentPrefix != document || e.QueryPrefix != query || e.URL != "http://192.0.2.1:11434/v1" {
		t.Errorf("the embedder = %+v", e)
	}
}

// A task whose options cannot be read is left without a model, and says why.
func TestATaskWhoseOptionsCannotBeReadHasNoModel(t *testing.T) {
	db := openStore(t)
	p, err := db.AddModelProvider(store.ModelProvider{Name: "Local", Kind: KindOllama, URL: "http://192.0.2.1:11434", CreatedBy: "ana"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetModelTask(store.ModelTask{Task: TaskRead, Provider: p.ID, Model: "m", Options: "not json", UpdatedBy: "ana"}); err != nil {
		t.Fatal(err)
	}
	r := registry(t, db, testSealer(t), nil)
	if r.Reader().Ready() || r.Problem(TaskRead) == "" {
		t.Errorf("a task whose options cannot be read is ready: %q", r.Problem(TaskRead))
	}
}
