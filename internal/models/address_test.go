package models

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/canarytech-io/saarbar/internal/config"
)

// listener answers a model listing with nothing, and keeps the credentials each request
// carried.
type listener struct {
	mu   sync.Mutex
	seen []string
	*httptest.Server
}

func listen(t *testing.T) *listener {
	t.Helper()
	l := &listener{}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, r.Header.Get("Authorization")+"|"+r.Header.Get("X-Api-Key"))
		l.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data": [], "has_more": false}`))
	}))
	t.Cleanup(l.Close)
	return l
}

// credentials are what the requests carried, by the order they came.
func (l *listener) credentials() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

// A provider whose address moves to another host, its key left unsaid, goes without the
// key: whoever may change the address cannot have the key sent where they choose.  A path
// changed on the same host keeps it, and a key given with the move goes with it.
func TestAProvidersKeyStaysWithItsHost(t *testing.T) {
	const key, another = "test-key-8888-not-a-real-key", "test-key-1212-not-a-real-key"
	before, after := listen(t), listen(t)
	r := registry(t, openStore(t), testSealer(t), nil)
	p, err := r.AddProvider(ProviderInput{Name: "Remote", Kind: KindOpenAI, URL: before.URL + "/v1", APIKey: ptr(key)}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	catalog := func() {
		t.Helper()
		if _, err := r.Catalog(context.Background(), p.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.ChangeProvider(p.ID, ProviderInput{Name: "Remote", URL: before.URL + "/v2"}, "bob"); err != nil {
		t.Fatal(err)
	}
	catalog()
	if got := before.credentials(); len(got) != 1 || got[0] != "Bearer "+key+"|" {
		t.Errorf("the same host, another path, was sent %q, want the key", got)
	}
	moved, err := r.ChangeProvider(p.ID, ProviderInput{Name: "Remote", URL: after.URL + "/v1"}, "bob")
	if err != nil || moved.APIKey != "" || moved.KeyHint != "" {
		t.Fatalf("moved = %+v, %v, want no key", moved, err)
	}
	catalog()
	if got := after.credentials(); len(got) != 1 || got[0] != "|" {
		t.Errorf("the new host was sent %q, want no key", got)
	}
	if _, err := r.ChangeProvider(p.ID, ProviderInput{Name: "Remote", URL: before.URL + "/v1", APIKey: ptr(another)}, "bob"); err != nil {
		t.Fatal(err)
	}
	catalog()
	if got := before.credentials(); len(got) != 2 || got[1] != "Bearer "+another+"|" {
		t.Errorf("a key given with the move was sent as %q", got)
	}
}

// A key read from the configuration stays with the configuration's address too.
func TestAConfiguredKeyStaysWithItsHost(t *testing.T) {
	db := openStore(t)
	cfg := &config.Config{}
	cfg.Articles.Extractor = config.Extractor{Kind: config.ExtractorOpenAI, URL: "http://localhost:8080/v1",
		Model: "local-model", APIKey: "test-key-4545-not-a-real-key"}
	if _, err := Seed(db, cfg, nil); err != nil {
		t.Fatal(err)
	}
	r := registry(t, db, nil, ConfigKeys(cfg))
	providers, err := db.ModelProviders()
	if err != nil || len(providers) != 1 || providers[0].ConfigKey == "" {
		t.Fatalf("seeded = %+v, %v", providers, err)
	}
	moved, err := r.ChangeProvider(providers[0].ID, ProviderInput{Name: "Moved", URL: "https://models.example.org/v1"}, "bob")
	if err != nil || moved.ConfigKey != "" {
		t.Errorf("moved = %+v, %v, want the configuration's key dropped", moved, err)
	}
}

// An Anthropic provider at an address of its own, with no key, sends none: the key in the
// server's environment is for Anthropic's own API, and the settings say the provider has
// no key.
func TestAnAnthropicProviderElsewhereTakesNoKeyFromTheEnvironment(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "test-env-key-9999-not-a-real-key")
	l := listen(t)
	r := registry(t, openStore(t), testSealer(t), nil)
	p, err := r.AddProvider(ProviderInput{Name: "Gateway", Kind: KindAnthropic, URL: l.URL}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Catalog(context.Background(), p.ID); err != nil {
		t.Fatal(err)
	}
	if got := l.credentials(); len(got) != 1 || got[0] != "|" {
		t.Errorf("the provider's address was sent %q, want no key", got)
	}
	s, err := r.Settings()
	if err != nil || len(s.Providers) != 1 || s.Providers[0].Key != "none" {
		t.Errorf("settings = %+v, %v, want the key said to be none", s.Providers, err)
	}
}

// Which changes of address keep a key: the scheme, host and port must stay, whatever their
// case; Anthropic's own API, the empty address, is a host of its own.
func TestWhichAddressesKeepAKey(t *testing.T) {
	for _, c := range []struct {
		from, to string
		same     bool
	}{
		{"", "", true},
		{"https://models.example.org/v1", "https://models.example.org/v1", true},
		{"https://models.example.org/v1", "https://MODELS.example.org/v2", true},
		{"https://models.example.org/v1", "HTTPS://models.example.org/v1", true},
		{"", "https://gateway.example.org", false},
		{"https://gateway.example.org", "", false},
		{"https://models.example.org/v1", "https://models.example.org:8443/v1", false},
		{"https://models.example.org/v1", "http://models.example.org/v1", false},
		{"https://models.example.org/v1", "https://other.example.org/v1", false},
		{"https://models.example.org/v1", "https://models.example.org/%zz", false},
	} {
		if got := sameHost(c.from, c.to); got != c.same {
			t.Errorf("%q to %q keeps the key = %v, want %v", c.from, c.to, got, c.same)
		}
	}
}
