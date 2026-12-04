package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func (p *Public) provider(name string) *Provider {
	for _, pr := range p.Providers {
		if pr.Name == name {
			return pr
		}
	}
	return nil
}

func (p *Public) callback(pr *Provider) string {
	return strings.TrimSuffix(p.URL.String(), "/") + "/auth/" + pr.Name + "/callback"
}

func (p *Provider) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// setup reads the provider's configuration the first time it is needed, and again after a
// failure.
func (p *Provider) setup(ctx context.Context, callback string) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.oauth != nil {
		return p.oauth, p.verifier, nil
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(ctx, p.client()), 15*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, p.Issuer)
	if err != nil {
		return nil, nil, err
	}
	p.oauth = &oauth2.Config{ClientID: p.ClientID, ClientSecret: p.ClientSecret, Endpoint: provider.Endpoint(),
		RedirectURL: callback, Scopes: append([]string{oidc.ScopeOpenID}, p.Scopes...)}
	p.verifier = provider.Verifier(&oidc.Config{ClientID: p.ClientID})
	return p.oauth, p.verifier, nil
}

// flow is a sign-in under way, and the address it was started from.
type flow struct {
	provider, verifier, nonce, next, client string
	expires                                 time.Time
}

type flows struct {
	mu sync.Mutex
	m  map[string]flow
}

// put keeps a flow, unless too many are under way, from its address or in all.  The bound
// per address keeps one client from filling the table and shutting everyone out.
func (f *flows) put(state string, fl flow) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]flow{}
	}
	now, fromClient := time.Now(), 0
	for k, v := range f.m {
		switch {
		case now.After(v.expires):
			delete(f.m, k)
		case v.client == fl.client:
			fromClient++
		}
	}
	if len(f.m) >= maxFlows || fromClient >= maxFlowsPerClient {
		return false
	}
	f.m[state] = fl
	return true
}

// take hands a flow over once.
func (f *flows) take(state string) (flow, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.m[state]
	delete(f.m, state)
	return fl, ok && time.Now().Before(fl.expires)
}

func randomID() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashID(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}
