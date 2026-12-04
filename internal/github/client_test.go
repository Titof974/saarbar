package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// apiServer answers the two listings from the pages given, and records the authorization
// header of the last request.
func apiServer(t *testing.T, pages map[string]string) (*httptest.Server, *string) {
	t.Helper()
	var authorization string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		body, ok := pages[r.URL.Path+"?"+r.URL.RawQuery]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"Not Found"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &authorization
}

// repoPage is one page of the repository listing, each repository named and addressed.
func repoPage(names []string, archived, fork []string) string {
	holds := func(list []string, name string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	var repositories []map[string]any
	for _, name := range names {
		repositories = append(repositories, map[string]any{
			"name":      name,
			"clone_url": "https://github.com/acme/" + name + ".git",
			"archived":  holds(archived, name),
			"fork":      holds(fork, name),
		})
	}
	body, _ := json.Marshal(repositories)
	return string(body)
}

func TestRepositoriesSkipsArchivedAndForks(t *testing.T) {
	page := fmt.Sprintf("/orgs/acme/repos?type=all&sort=full_name&per_page=%d&page=1", pageSize)
	srv, authorization := apiServer(t, map[string]string{
		page: repoPage([]string{"api", "old", "upstream", "web"},
			[]string{"old"}, []string{"upstream"}),
	})
	c := Client{Org: "acme", Token: "s3cret", BaseURL: srv.URL}
	repositories, err := c.Repositories(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Repository{
		{Name: "api", URL: "https://github.com/acme/api.git"},
		{Name: "web", URL: "https://github.com/acme/web.git"},
	}
	if fmt.Sprint(repositories) != fmt.Sprint(want) {
		t.Errorf("repositories = %v, want %v", repositories, want)
	}
	if *authorization != "Bearer s3cret" {
		t.Errorf("authorization = %q", *authorization)
	}
}

// A listing longer than one page is read to its end.
func TestRepositoriesReadsEveryPage(t *testing.T) {
	first := make([]string, pageSize)
	for i := range first {
		first[i] = fmt.Sprintf("r%03d", i)
	}
	srv, _ := apiServer(t, map[string]string{
		fmt.Sprintf("/orgs/acme/repos?type=all&sort=full_name&per_page=%d&page=1", pageSize): repoPage(first, nil, nil),
		fmt.Sprintf("/orgs/acme/repos?type=all&sort=full_name&per_page=%d&page=2", pageSize): repoPage([]string{"last"}, nil, nil),
	})
	repositories, err := Client{Org: "acme", BaseURL: srv.URL}.Repositories(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(repositories) != pageSize+1 {
		t.Fatalf("read %d repositories, want %d", len(repositories), pageSize+1)
	}
	if repositories[pageSize].Name != "last" {
		t.Errorf("last repository = %q", repositories[pageSize].Name)
	}
}

func TestBranches(t *testing.T) {
	srv, authorization := apiServer(t, map[string]string{
		fmt.Sprintf("/repos/acme/api/branches?per_page=%d&page=1", pageSize): `[{"name":"main"},{"name":"release/1.0"}]`,
	})
	branches, err := Client{Org: "acme", BaseURL: srv.URL}.Branches(context.Background(), "api")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(branches) != "[main release/1.0]" {
		t.Errorf("branches = %v", branches)
	}
	// Unset, the token adds no header rather than an empty one.
	if *authorization != "" {
		t.Errorf("authorization = %q, want none", *authorization)
	}
}

// What the API says went wrong is carried out, the status with it.
func TestBranchesReportsWhatTheAPISays(t *testing.T) {
	srv, _ := apiServer(t, nil)
	_, err := Client{Org: "acme", BaseURL: srv.URL}.Branches(context.Background(), "nope")
	if err == nil {
		t.Fatal("a missing repository was accepted")
	}
	if !strings.Contains(err.Error(), "404") || !strings.Contains(err.Error(), "Not Found") {
		t.Errorf("error = %v", err)
	}
}
