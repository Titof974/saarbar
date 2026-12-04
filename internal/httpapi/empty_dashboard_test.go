package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// emptyServer is a server holding no branch, with one project, example-a, on which the
// readers of a project's row hold their roles.
func emptyServer(t *testing.T, withOrganization bool) isolated {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	a, err := s.AddProject("example-a", "Example A", owner)
	if err != nil {
		t.Fatal(err)
	}
	for name, permissions := range map[string][]string{
		"adds both":     {store.PermBranches, store.PermSBOM},
		"adds branches": {store.PermBranches},
		"adds SBOMs":    {store.PermSBOM},
	} {
		if _, err := s.PutRole(name, "", permissions, owner); err != nil {
			t.Fatal(err)
		}
	}
	for login, role := range map[string]string{
		rowBoth: "adds both", rowBranch: "adds branches", rowSBOM: "adds SBOMs", rowViewer: "viewer",
	} {
		if _, err := s.AddGrant(role, login, "", a.ID, owner); err != nil {
			t.Fatal(err)
		}
	}
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC",
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if withOrganization {
		srv.Org = org{}
	}
	return isolated{ts: who.serve(t, srv), who: who, store: s}
}

// A list chosen to hold one kind of branch, and holding none, says only that it is empty,
// whoever reads it and whatever the server is configured with.
func TestAnEmptyChoiceSaysNothingToShow(t *testing.T) {
	for _, withOrganization := range []bool{true, false} {
		w := emptyServer(t, withOrganization)
		for _, login := range []string{owner, rowBoth, rowBranch, rowSBOM, rowViewer} {
			code, page := w.as(t, login, "GET", "/dashboard?source=request", nil)
			if code != http.StatusOK {
				t.Fatalf("as %s = %d", login, code)
			}
			if !strings.Contains(page, `<p class="muted">Nothing to show.</p>`) || strings.Contains(page, "empty-note") {
				t.Errorf("as %s, organization %v: the empty choice does not say only that:\n%s",
					login, withOrganization, page)
			}
		}
	}
}

// What the first steps say to each reader.
const (
	startAdd    = "lists acme's repositories"
	startConfig = "<code>github.organization</code>"
	startSBOM   = "with <b>upload SBOM</b>"
	startOnly   = "with <b>upload SBOM</b>, above"
	startRole   = "Nothing you can see is checked yet."
)

// A server holding no branch says what would list one, by what the reader may do: add a
// branch of the organization, have one configured, upload an SBOM, or wait for a role.
func TestAServerWithNoBranchSaysHowToBegin(t *testing.T) {
	for _, c := range []struct {
		organization bool
		login        string
		want, not    []string
	}{
		{true, owner, []string{startAdd, startSBOM}, []string{startConfig, startRole}},
		{true, rowBoth, []string{startAdd, startSBOM}, []string{startConfig, startRole}},
		{true, rowBranch, []string{startAdd}, []string{startSBOM, startConfig, startRole}},
		{true, rowSBOM, []string{startOnly}, []string{startAdd, startConfig, startRole}},
		{true, rowViewer, []string{startRole}, []string{startAdd, startSBOM, startConfig}},
		{false, owner, []string{startConfig, startSBOM}, []string{startAdd, startRole}},
		{false, rowBranch, []string{startConfig}, []string{startAdd, startSBOM, startRole}},
		{false, rowSBOM, []string{startOnly}, []string{startAdd, startConfig, startRole}},
		{false, rowViewer, []string{startRole}, []string{startAdd, startSBOM, startConfig}},
	} {
		w := emptyServer(t, c.organization)
		// Listed by project or as one list, the page begins the same way.
		for _, path := range []string{"/dashboard", "/dashboard?group=none"} {
			code, page := w.as(t, c.login, "GET", path, nil)
			if code != http.StatusOK {
				t.Fatalf("%s as %s = %d", path, c.login, code)
			}
			start, _, _ := strings.Cut(page[strings.Index(page, `<main id="list">`):], "</main>")
			what := path + " as " + c.login
			if c.organization {
				what += " with an organization"
			}
			if !strings.Contains(start, `class="empty-note start"`) ||
				strings.Contains(start, "Nothing to show.") || strings.Contains(start, "<table") {
				t.Errorf("%s: no first steps in place of the list:\n%s", what, start)
			}
			for _, s := range c.want {
				if !strings.Contains(start, s) {
					t.Errorf("%s: missing %q:\n%s", what, s, start)
				}
			}
			for _, s := range c.not {
				if strings.Contains(start, s) {
					t.Errorf("%s: says %q:\n%s", what, s, start)
				}
			}
		}
	}
}

// A project chosen alone and holding nothing shows its own card saying so, not the first
// steps: the reader chose what to look at.
func TestAnEmptyProjectShownAloneSaysSo(t *testing.T) {
	w := emptyServer(t, true)
	code, page := w.as(t, owner, "GET", "/dashboard?project=example-a", nil)
	if code != http.StatusOK {
		t.Fatalf("= %d", code)
	}
	if !strings.Contains(page, "No branch in this project.") || strings.Contains(page, "empty-note") {
		t.Errorf("the empty project does not say so alone:\n%s", page)
	}
}
