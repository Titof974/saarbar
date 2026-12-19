package models

import (
	"context"
	"errors"
	"testing"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// A provider's address is refused where it could have the server ask for something other
// than models: a cloud's metadata service, or a path of whoever sets it up's choosing.
func TestAProvidersAddressIsAPlainBase(t *testing.T) {
	for _, address := range []string{"http://169.254.169.254/", "http://[fe80::1]/", "https://example.org/v1?",
		"https://example.org/v1?x=y", "https://example.org/v1#x", "https://example.org/v1#", "https://ana@example.org/v1"} {
		for _, kind := range Kinds {
			if _, err := checkProvider(ProviderInput{Name: "x", Kind: kind, URL: address}); err == nil {
				t.Errorf("%s at %s was taken", kind, address)
			}
		}
	}
	for _, address := range []string{"http://localhost:11434", "http://192.168.1.4:1234/v1", "https://openrouter.ai/api/v1"} {
		if _, err := checkProvider(ProviderInput{Name: "x", Kind: KindOpenAI, URL: address}); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
}

// Whatever was kept, or a name resolves to, no connection to a link-local address opens: not
// to list a provider's models, read an article, answer a question or embed.
func TestNoProviderIsReachedAtALinkLocalAddress(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	ctx := context.Background()
	for _, kind := range Kinds {
		p, err := r.Store.AddModelProvider(store.ModelProvider{Name: kind, Kind: kind, URL: "http://169.254.169.254"})
		if err != nil {
			t.Fatal(err)
		}
		refused := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, fetch.ErrInside) {
				t.Errorf("%s: %s = %v", kind, what, err)
			}
		}
		_, err = r.Catalog(ctx, p.ID)
		refused("listing", err)
		reader, err := newReader(p, "key", "m", Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = reader.Extract(ctx, "an article")
		refused("reading", err)
		answerer, err := newAnswerer(p, "key", "m", Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = answerer.Complete(ctx, llm.Request{})
		refused("answering", err)
		if kind == KindAnthropic {
			continue
		}
		embedder, err := newEmbedder(p, "key", "m", Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = embedder.EmbedQuery(ctx, "x")
		refused("embedding", err)
	}
}
