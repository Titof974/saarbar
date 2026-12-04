// Package embed turns what the server holds into vectors, for search by meaning: a
// provider that embeds text, a policy that cuts it into chunks, and an indexer that keeps
// the vectors of the articles and the threats in step with them.
//
// A vector is only compared with vectors of its namespace: the same model, revision,
// dimension and preprocessing.  Changing any of them indexes everything anew under
// another namespace, and the old one is dropped once the new one is complete.
package embed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// Provider embeds text.  Documents and queries are told apart, a model such as
// nomic-embed-text being trained to read each with its own prefix.
type Provider interface {
	// Info says which model embeds, once Probe has learnt its dimension.
	Info() Info
	EmbedDocuments(ctx context.Context, texts []string) ([][]float32, error)
	EmbedQuery(ctx context.Context, text string) ([]float32, error)
	// Probe asks the model for a vector, which tells whether it answers and the
	// dimension it answers in.
	Probe(ctx context.Context) error
}

// Info is what a vector depends on besides its text.
type Info struct {
	Model    string
	Revision string
	// Family names the kind of server, for the metrics.
	Family    string
	Dimension int
	// Preprocessing is what is done to a text before the model reads it.
	Preprocessing string
}

// OpenAI is a model served behind an OpenAI-compatible /v1/embeddings: Ollama, llama.cpp,
// vLLM and others serve one.
type OpenAI struct {
	// URL is the API up to and including /v1.
	URL    string
	Model  string
	APIKey string
	// Revision is the model's revision, where the configuration knows one: the server
	// answers with the model's name only.
	Revision string
	// DocumentPrefix and QueryPrefix are prepended to a document and to a query.
	DocumentPrefix, QueryPrefix string
	HTTP                        *http.Client

	dimension int
}

// Prefixes returns the prefixes a model reads documents and queries with, those of the
// models known to need them; none for another.
func Prefixes(model string) (document, query string) {
	switch name := strings.ToLower(model); {
	case strings.HasPrefix(name, "nomic-embed-text"):
		return "search_document: ", "search_query: "
	case strings.Contains(name, "embeddinggemma"):
		return "title: none | text: ", "task: search result | query: "
	}
	return "", ""
}

func (o *OpenAI) Info() Info {
	return Info{Model: o.Model, Revision: o.Revision, Family: "openai", Dimension: o.dimension,
		Preprocessing: fmt.Sprintf("document %q, query %q", o.DocumentPrefix, o.QueryPrefix)}
}

func (o *OpenAI) Probe(ctx context.Context) error {
	v, err := o.embed(ctx, []string{o.QueryPrefix + "probe"})
	if err != nil {
		return err
	}
	o.dimension = len(v[0])
	return nil
}

func (o *OpenAI) EmbedDocuments(ctx context.Context, texts []string) ([][]float32, error) {
	prefixed := make([]string, len(texts))
	for i, t := range texts {
		prefixed[i] = o.DocumentPrefix + t
	}
	return o.embed(ctx, prefixed)
}

func (o *OpenAI) EmbedQuery(ctx context.Context, text string) ([]float32, error) {
	v, err := o.embed(ctx, []string{o.QueryPrefix + text})
	if err != nil {
		return nil, err
	}
	return v[0], nil
}

func (o *OpenAI) embed(ctx context.Context, texts []string) ([][]float32, error) {
	body, err := json.Marshal(map[string]any{"model": o.Model, "input": texts})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(o.URL, "/")+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if o.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.APIKey)
	}
	res, err := o.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the embedding server answered %s: %s", res.Status, bytes.TrimSpace(raw))
	}
	var answer struct {
		Data []struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, fmt.Errorf("parsing the embedding server's answer: %w", err)
	}
	if len(answer.Data) != len(texts) {
		return nil, fmt.Errorf("the embedding server answered %d vectors for %d texts", len(answer.Data), len(texts))
	}
	out := make([][]float32, len(texts))
	for _, d := range answer.Data {
		if d.Index < 0 || d.Index >= len(out) || len(d.Embedding) == 0 {
			return nil, fmt.Errorf("the embedding server answered a vector out of place")
		}
		out[d.Index] = d.Embedding
	}
	return out, nil
}

// ChunkPolicy is the version of how an object is cut into chunks: a change to what an
// object's text holds, or how it is cut, changes it, and so the namespace.
const ChunkPolicy = "c1"

// maxChunk bounds a chunk, in bytes: about 500 tokens, well within what an embedding model
// reads, and short enough that one claim is not drowned in another.
const maxChunk = 2000

// Chunk cuts a text into chunks at paragraph boundaries, then at line ones, keeping each
// under maxChunk; a paragraph longer than that is cut at a word.
func Chunk(text string) []string {
	var chunks []string
	var cur strings.Builder
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			chunks = append(chunks, s)
		}
		cur.Reset()
	}
	for _, para := range strings.Split(text, "\n\n") {
		for len(para) > maxChunk {
			cut := strings.LastIndexAny(para[:maxChunk], "\n ")
			if cut <= 0 {
				cut = maxChunk
				for cut > 0 && !utf8.RuneStart(para[cut]) {
					cut--
				}
			}
			flush()
			cur.WriteString(para[:cut])
			flush()
			para = strings.TrimSpace(para[cut:])
		}
		if cur.Len() > 0 && cur.Len()+2+len(para) > maxChunk {
			flush()
		}
		if cur.Len() > 0 {
			cur.WriteString("\n\n")
		}
		cur.WriteString(para)
	}
	flush()
	return chunks
}

// Namespace names the vectors a provider makes under the chunk policy: they compare with
// each other, and with no other.
func Namespace(i Info) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{i.Model, i.Revision, fmt.Sprint(i.Dimension),
		i.Preprocessing, ChunkPolicy}, "\x1f")))
	return fmt.Sprintf("%s/%d/%s", i.Model, i.Dimension, hex.EncodeToString(sum[:])[:12])
}

// Hash is the content hash of a chunk's text.
func Hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
