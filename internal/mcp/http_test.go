package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/store"
)

// bearer sets a token on every request, as a client registered with a header does.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// personal keeps a personal token of a login's, as the server makes one, and answers it.
func personal(t *testing.T, s *store.Store, login, token string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	if _, err := s.CreatePersonalToken(login, "test", hex.EncodeToString(sum[:]), token[:8]); err != nil {
		t.Fatal(err)
	}
	return token
}

// connect connects an MCP client to the server's /mcp with a token, or answers why not.
func connect(ts *httptest.Server, token string) (*sdk.ClientSession, error) {
	client := &http.Client{Transport: bearer{token, http.DefaultTransport}}
	return sdk.NewClient(&sdk.Implementation{Name: "test"}, nil).Connect(context.Background(),
		&sdk.StreamableClientTransport{Endpoint: ts.URL + "/mcp", HTTPClient: client, MaxRetries: -1}, nil)
}

// The server serves the tools itself, over HTTP, to a person by their token: each tool sees
// what the person sees.
func TestTheServerServesTheToolsOverHTTP(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "widgets", "git@github.com:acme/widgets.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	complete(t, s, b, "0123456789abcdef", vulnerable...)
	if _, err := s.AddUser("ana@example.org", "owner@example.org"); err != nil {
		t.Fatal(err)
	}
	api := &httpapi.Server{Store: s, Trigger: noTrigger{}, Token: token, DefaultPeriod: time.Hour,
		Owners: []string{"owner@example.org"}, MCP: Handler,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)

	owner := personal(t, s, "owner@example.org", "sbr_owner-token-for-the-test")
	session, err := connect(ts, owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != len(Tools()) {
		t.Fatalf("tools = %v, %v", tools, err)
	}
	r, failure := call(t, session, "findings", map[string]string{"repository": "widgets", "branch": "main"})
	if failure != "" || len(r.Findings) != 1 {
		t.Fatalf("the owner's findings = %+v %s", r, failure)
	}

	// Ana holds no role on the unassigned repository: the tool sees no branch for her.
	ana, err := connect(ts, personal(t, s, "ana@example.org", "sbr_ana-token-for-the-test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ana.Close() })
	if _, failure := call(t, ana, "findings", map[string]string{"repository": "widgets", "branch": "main"}); failure == "" {
		t.Error("a person with no role read the findings")
	}

	// No token, or one revoked, does not connect.
	if _, err := connect(ts, ""); err == nil {
		t.Error("connected with no token")
	}
	if _, err := connect(ts, "sbr_never-made"); err == nil || !strings.Contains(err.Error(), "Unauthorized") {
		t.Errorf("an unknown token: %v", err)
	}
}

// On the public address, beside a main listener with no token on a loopback one, the tools
// are still their caller's: they were once the owner's, every project and all.
func TestThePublicToolsAreTheirCallersWithNoMainToken(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	id, err := s.EnsureRepository(store.Unassigned, "widgets", "git@github.com:acme/widgets.git")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBranch(id, "main", nil); err != nil {
		t.Fatal(err)
	}
	b, err := s.FindBranch("widgets", "main")
	if err != nil {
		t.Fatal(err)
	}
	complete(t, s, b, "0123456789abcdef", vulnerable...)
	if _, err := s.AddUser("ana@example.org", "owner@example.org"); err != nil {
		t.Fatal(err)
	}
	api := &httpapi.Server{Store: s, Trigger: noTrigger{}, DefaultPeriod: time.Hour,
		Owners: []string{"owner@example.org"}, MCP: Handler, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Public: &httpapi.Public{URL: &url.URL{Scheme: "https", Host: "saarbar.example.org"},
			Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	public := api.PublicHandler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		public.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	for login, sees := range map[string]bool{"owner@example.org": true, "ana@example.org": false} {
		session, err := connect(ts, personal(t, s, login, "sbr_token-for-the-test-of-"+login))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		r, failure := call(t, session, "findings", map[string]string{"repository": "widgets", "branch": "main"})
		if sees != (failure == "" && len(r.Findings) == 1) {
			t.Errorf("%s: the findings = %+v %s", login, r, failure)
		}
	}
}

// An agent connected with a person's token holds that person's roles, tool by tool: it
// reads the projects they read, acts only where they may act, and sees nothing of the rest.
func TestAnAgentHoldsItsPersonsRoles(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const owner = "owner@example.org"
	// Ana may read and check the shop's repository, only read the lab's, and holds nothing
	// on the vault's.
	for _, role := range []struct {
		name        string
		permissions []string
	}{{"checker", []string{store.PermRead, store.PermChecks}}, {"reader", []string{store.PermRead}}} {
		if _, err := s.PutRole(role.name, "", role.permissions, owner); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddUser("ana@example.org", owner); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ project, repository, role string }{
		{"shop", "widgets", "checker"}, {"lab", "gadgets", "reader"}, {"vault", "secrets", ""},
	} {
		p, err := s.AddProject(r.project, "", owner)
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.EnsureRepository(p.ID, r.repository, "git@github.com:acme/"+r.repository+".git")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBranch(id, "main", nil); err != nil {
			t.Fatal(err)
		}
		b, err := s.FindBranch(r.repository, "main")
		if err != nil {
			t.Fatal(err)
		}
		check, err := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CompleteCheck(check, store.Result{Revision: "0123456789abcdef", Findings: vulnerable,
			Packages: []store.Package{{Ecosystem: "Go", Name: "example.org/lib", Version: "1.0.0", SourcePath: "go.mod"}},
		}); err != nil {
			t.Fatal(err)
		}
		if r.role != "" {
			if _, err := s.AddGrant(r.role, "ana@example.org", "", p.ID, owner); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The checks asked for stop at the requester, which notes whose branch reached it.
	var requested []string
	rq := requestFunc(func(_ context.Context, b store.Branch, _, _ string) (int64, bool, error) {
		requested = append(requested, b.Repository)
		return 0, false, errors.New("stopped by the test")
	})
	api := &httpapi.Server{Store: s, Trigger: noTrigger{}, Requester: rq, Token: token,
		DefaultPeriod: time.Hour, RequestWait: time.Minute, Owners: []string{owner}, MCP: Handler,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	ana, err := connect(ts, personal(t, s, "ana@example.org", "sbr_ana-token-for-the-test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ana.Close() })

	// Reading: the shop's and the lab's findings, not the vault's.
	for repository, sees := range map[string]bool{"widgets": true, "gadgets": true, "secrets": false} {
		r, failure := call(t, ana, "findings", map[string]string{"repository": repository, "branch": "main"})
		if sees && (failure != "" || len(r.Findings) != 1) {
			t.Errorf("ana's findings of %s = %+v %s", repository, r, failure)
		}
		if !sees && (failure == "" || strings.Contains(failure, "GO-2026-0001")) {
			t.Errorf("ana read the findings of %s: %+v", repository, r)
		}
	}

	// Searching every branch: the package where she may look, and only there.
	res, err := ana.CallTool(context.Background(), &sdk.CallToolParams{Name: "packages",
		Arguments: map[string]any{"package": "example.org/lib"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*sdk.TextContent).Text
	var inv Inventory
	if res.IsError || json.Unmarshal([]byte(text), &inv) != nil {
		t.Fatalf("ana's packages: %s", text)
	}
	var where []string
	for _, u := range inv.Usages {
		where = append(where, u.Repository)
	}
	slices.Sort(where)
	if !slices.Equal(where, []string{"gadgets", "widgets"}) || strings.Contains(text, "secrets") {
		t.Errorf("ana's packages are in %v: %s", where, text)
	}

	// Acting: a check of the shop's branch reaches the requester; the lab's, which she only
	// reads, and the vault's are refused before it.
	for _, repository := range []string{"widgets", "gadgets", "secrets"} {
		if _, failure := call(t, ana, "check", map[string]string{"repository": repository, "branch": "main",
			"commit": "0123456789abcdef"}); failure == "" {
			t.Errorf("ana's check of %s succeeded", repository)
		}
	}
	if !slices.Equal(requested, []string{"widgets"}) {
		t.Errorf("checks requested for ana: %v, want widgets only", requested)
	}
}
