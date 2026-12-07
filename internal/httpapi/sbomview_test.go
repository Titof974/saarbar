package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/sbom"
	"github.com/canarytech-io/saarbar/internal/store"
)

// checkWith completes a check of a branch that installed lodash and found it vulnerable.
func checkWith(t *testing.T, s *store.Store, b store.Branch) int64 {
	t.Helper()
	id, err := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteCheck(id, store.Result{Revision: "0123456789abcdef", ScannerVersion: "2.5.1",
		Packages: []store.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", SourcePath: "package-lock.json"},
			{Ecosystem: "npm", Name: "minimist", Version: "1.2.8", SourcePath: "package-lock.json"}},
		Findings: []store.Finding{{OSVID: "GHSA-35jh-r3h4-6jhm", Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
			Severity: store.SeverityHigh, FixedVersion: "4.17.21", SourcePath: "package-lock.json"}}}); err != nil {
		t.Fatal(err)
	}
	return id
}

func contentsOf(t *testing.T, raw []byte) sbom.Contents {
	t.Helper()
	var c sbom.Contents
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return c
}

func TestTheContentsOfACheckSBOM(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	id := checkWith(t, s, b)
	for _, which := range []string{fmt.Sprint(id), "latest"} {
		res, raw := send(t, "GET", ts.URL+"/v1/vulns/acme-api/main/checks/"+which+"/sbom/contents", token, "")
		if res.StatusCode != http.StatusOK {
			t.Fatalf("check %s = %d: %s", which, res.StatusCode, raw)
		}
		c := contentsOf(t, raw)
		if c.Format != sbom.CycloneDX || c.Root != "acme-api" || len(c.Components) != 3 || len(c.Found) != 1 {
			t.Fatalf("contents = %+v", c)
		}
		lodash := c.Components[1]
		if lodash.Name != "lodash" || lodash.Ecosystem != "npm" || lodash.Worst != store.SeverityHigh ||
			strings.Join(lodash.Found, ",") != "GHSA-35jh-r3h4-6jhm" || c.Found[0].Ref != lodash.Ref {
			t.Errorf("lodash = %+v, found %+v", lodash, c.Found)
		}
	}
	// A check that failed has no SBOM; one of another branch is no check of this one.
	failed, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := s.FailCheck(failed, fmt.Errorf("unreachable")); err != nil {
		t.Fatal(err)
	}
	if res, raw := send(t, "GET", ts.URL+fmt.Sprintf("/v1/vulns/acme-api/main/checks/%d/sbom/contents", failed), token, ""); res.StatusCode != http.StatusConflict {
		t.Errorf("a failed check = %d: %s", res.StatusCode, raw)
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/vulns/acme-api/main/checks/999/sbom/contents", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("a missing check = %d", res.StatusCode)
	}
	// A branch of a repository has no uploaded SBOM.
	if res, _ := send(t, "GET", ts.URL+"/v1/vulns/acme-api/main/sbom/contents", token, ""); res.StatusCode != http.StatusConflict {
		t.Errorf("the uploaded SBOM of a repository = %d", res.StatusCode)
	}
}

func TestTheContentsOfAnUploadedSBOM(t *testing.T) {
	ts, s, _ := requestServer(t)
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx); res.StatusCode != http.StatusOK {
		t.Fatalf("upload = %d: %s", res.StatusCode, raw)
	}
	// Before any check succeeded, the SBOM is shown with nothing found.
	res, raw := send(t, "GET", ts.URL+"/v1/vulns/api-image/production/sbom/contents", token, "")
	if c := contentsOf(t, raw); res.StatusCode != http.StatusOK || c.Name != "api" || c.Version != "4.2" ||
		len(c.Components) != 2 || len(c.Found) != 0 {
		t.Fatalf("contents = %d: %s", res.StatusCode, raw)
	}
	b, _ := s.FindBranch("api-image", "production")
	id, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := s.CompleteCheck(id, store.Result{Revision: "sha", Findings: []store.Finding{{OSVID: "GHSA-p6mc-m468-83gw",
		Ecosystem: "npm", Package: "lodash", Version: "4.17.15", Severity: store.SeverityCritical}}}); err != nil {
		t.Fatal(err)
	}
	_, raw = send(t, "GET", ts.URL+"/v1/vulns/api-image/production/sbom/contents", token, "")
	c := contentsOf(t, raw)
	if len(c.Found) != 1 || c.Found[0].Ref != "pkg:npm/lodash@4.17.15" || c.Components[1].Worst != store.SeverityCritical {
		t.Errorf("contents = %s", raw)
	}
}

func TestTheSBOMPage(t *testing.T) {
	ts, s, _ := requestServer(t)
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx); res.StatusCode != http.StatusOK {
		t.Fatalf("upload = %d: %s", res.StatusCode, raw)
	}
	b, _ := s.FindBranch("api-image", "production")
	id := checkWith(t, s, b)
	for path, want := range map[string][]string{
		"/dashboard/api-image/production/sbom": {`"contents": "/v1/vulns/api-image/production/sbom/contents"`,
			`href="/v1/vulns/api-image/production/sbom" download`, "the SBOM uploaded"},
		fmt.Sprintf("/dashboard/api-image/production/sbom?check=%d", id): {
			fmt.Sprintf(`"contents": "/v1/vulns/api-image/production/checks/%d/sbom/contents"`, id),
			`href="/dashboard/api-image/production/sbom">the SBOM uploaded</a>`},
		// The branch's page leads to it.
		"/dashboard/api-image/production": {`href="/dashboard/api-image/production/sbom">view</a>`,
			`<dt>SBOM</dt><dd><a href="/dashboard/api-image/production/sbom">what it holds</a>`},
	} {
		res, raw := send(t, "GET", ts.URL+path, token, "")
		page := string(raw)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s = %d: %s", path, res.StatusCode, raw)
			continue
		}
		for _, w := range want {
			if !strings.Contains(page, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
		for _, found := range inlineCode(page) {
			t.Errorf("%s holds %s", path, found)
		}
		for _, m := range scriptElement.FindAllStringSubmatch(page, -1) {
			if strings.Contains(m[1], `type="application/json"`) && !json.Valid([]byte(m[2])) {
				t.Errorf("%s holds a data block that is not JSON: %s", path, m[2])
			}
		}
	}
	for path, code := range map[string]int{
		"/dashboard/api-image/production/sbom?check=999": http.StatusNotFound,
		"/dashboard/api-image/production/sbom?check=x":   http.StatusNotFound,
		"/dashboard/nowhere/main/sbom":                   http.StatusNotFound,
	} {
		if res, _ := send(t, "GET", ts.URL+path, token, ""); res.StatusCode != code {
			t.Errorf("%s = %d, want %d", path, res.StatusCode, code)
		}
	}
	// A branch of a repository shows its latest succeeded check's, and one never checked none.
	if res, raw := send(t, "GET", ts.URL+"/dashboard/api-image/production/sbom?check="+fmt.Sprint(id), token, ""); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), fmt.Sprintf("the SBOM of check %d", id)) {
		t.Errorf("a check's SBOM page = %d", res.StatusCode)
	}
}

func TestTheSBOMPageOfARepository(t *testing.T) {
	ts, s, _ := setup(t)
	if res, _ := send(t, "GET", ts.URL+"/dashboard/acme-api/main/sbom", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("a branch never checked = %d", res.StatusCode)
	}
	b, _ := s.FindBranch("acme-api", "main")
	id := checkWith(t, s, b)
	failed, _ := s.QueueCheck(b.ID, store.TriggerManual)
	if err := s.FailCheck(failed, fmt.Errorf("unreachable")); err != nil {
		t.Fatal(err)
	}
	res, raw := send(t, "GET", ts.URL+"/dashboard/acme-api/main/sbom", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), fmt.Sprintf("checks/%d/sbom/contents", id)) {
		t.Errorf("the latest succeeded check's = %d", res.StatusCode)
	}
	if res, _ := send(t, "GET", ts.URL+fmt.Sprintf("/dashboard/acme-api/main/sbom?check=%d", failed), token, ""); res.StatusCode != http.StatusConflict {
		t.Errorf("a failed check's = %d", res.StatusCode)
	}
}

// Someone holding a role on one project sees the SBOMs of its branches, and of no other.
func TestSBOMContentsFollowTheProjects(t *testing.T) {
	w := repositoryServer(t, true)
	mine, err := w.store.EnsureRepository(w.project.ID, "shop-api", "https://git.example.org/shop/api")
	if err != nil {
		t.Fatal(err)
	}
	other, err := w.store.EnsureRepository(store.Unassigned, "secret-api", "https://git.example.org/secret/api")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{mine, other} {
		if _, err := w.store.AddBranch(id, "main", nil); err != nil {
			t.Fatal(err)
		}
	}
	for repository, want := range map[string]int{"shop-api": http.StatusOK, "secret-api": http.StatusNotFound} {
		b, _ := w.store.FindBranch(repository, "main")
		checkWith(t, w.store, b)
		for _, path := range []string{"/v1/vulns/" + repository + "/main/checks/latest/sbom/contents", "/dashboard/" + repository + "/main/sbom"} {
			if res, raw := w.send(t, projectAdder, "GET", path, ""); res.StatusCode != want {
				t.Errorf("%s by someone of shop = %d, want %d: %s", path, res.StatusCode, want, raw)
			}
		}
	}
}
