package httpapi

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6",
  "metadata":{"component":{"name":"api","version":"4.2"}},
  "components":[{"name":"lodash","version":"4.17.15","purl":"pkg:npm/lodash@4.17.15"}]}`

func send(t *testing.T, method, url, bearer, body string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res, raw
}

func TestUploadAnSBOM(t *testing.T) {
	ts, s, rq := requestServer(t)
	// A pipeline uploads with its integration's token, and the answer carries the check.
	res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("= %d %s", res.StatusCode, raw)
	}
	var said struct {
		SBOM  store.SBOM  `json:"sbom"`
		Check store.Check `json:"check"`
	}
	if err := json.Unmarshal(raw, &said); err != nil {
		t.Fatal(err)
	}
	if said.SBOM.Format != "cyclonedx" || said.SBOM.Version != "4.2" || said.SBOM.Identified != 1 ||
		said.SBOM.UploadedBy != "pipeline" || said.Check.ID == 0 {
		t.Errorf("answer = %s", raw)
	}
	if rq.branch.Source != store.SourceSBOM || rq.branch.Repository != "api-image" {
		t.Errorf("checked %+v", rq.branch)
	}

	// It reads back as it was sent, with the main token only.
	res, raw = send(t, "GET", ts.URL+"/v1/vulns/api-image/production/sbom", token, "")
	if res.StatusCode != http.StatusOK || string(raw) != cdx ||
		res.Header.Get("Content-Type") != "application/vnd.cyclonedx+json" {
		t.Errorf("read back = %d %q %s", res.StatusCode, res.Header.Get("Content-Type"), raw)
	}
	// The request token uploads no SBOM: it reaches every project, and could replace any.
	if res, _ := send(t, "PUT", ts.URL+"/v1/vulns/other-image/production/sbom", "ci-token", cdx); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("upload with the request token = %d, want 401", res.StatusCode)
	}
	if _, err := s.FindBranch("other-image", "production"); err == nil {
		t.Error("the request token created a subject")
	}
	if res, _ := send(t, "GET", ts.URL+"/v1/vulns/api-image/production/sbom", "ci-token", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("read with the request token = %d, want 401", res.StatusCode)
	}
	if res, _ := send(t, "DELETE", ts.URL+"/v1/vulns/api-image/production", "ci-token", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("delete with the request token = %d, want 401", res.StatusCode)
	}
	if b, err := s.FindBranch("api-image", "production"); err != nil || b.Source != store.SourceSBOM {
		t.Errorf("subject = %+v, %v", b, err)
	}
	// A branch of a repository has no uploaded SBOM to read.
	if res, _ := send(t, "GET", ts.URL+"/v1/vulns/widgets/main/sbom", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("read of a repository's branch = %d, want 404", res.StatusCode)
	}
}

// fieldsOf names the fields of a JSON answer, in order.
func fieldsOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return slices.Sorted(maps.Keys(fields))
}

// A pipeline reads what an upload answers, so each outcome keeps its status and its fields: a
// check finished, one still running, one that was already under way, a subject whose checks
// are disabled, and a name the upload cannot monitor.
func TestWhatAnUploadAnswers(t *testing.T) {
	ts, s, rq := requestServer(t)
	path := ts.URL + "/v1/vulns/api-image/production/sbom"
	answers := func(what, bearer, path string, status int, fields ...string) map[string]any {
		t.Helper()
		res, raw := send(t, "PUT", path, bearer, cdx)
		if res.StatusCode != status {
			t.Fatalf("%s = %d %s, want %d", what, res.StatusCode, raw, status)
		}
		if got := fieldsOf(t, raw); !slices.Equal(got, fields) {
			t.Errorf("%s answers %v, want %v", what, got, fields)
		}
		var said map[string]any
		if err := json.Unmarshal(raw, &said); err != nil {
			t.Fatal(err)
		}
		return said
	}
	subject := func(what string, said map[string]any) {
		t.Helper()
		if said["repository"] != "api-image" || said["branch"] != "production" {
			t.Errorf("%s names %v/%v", what, said["repository"], said["branch"])
		}
		if stored, _ := said["sbom"].(map[string]any); stored["format"] != "cyclonedx" {
			t.Errorf("%s carries the SBOM %v", what, said["sbom"])
		}
	}

	said := answers("a check that finished", pipelineToken, path, http.StatusOK, "branch", "check", "project", "repository", "sbom")
	subject("a check that finished", said)

	rq.finished, rq.id = false, 99
	said = answers("a check that goes on", pipelineToken, path, http.StatusAccepted,
		"branch", "check_id", "project", "repository", "sbom", "status")
	subject("a check that goes on", said)
	if said["check_id"] != float64(99) || said["status"] != store.StatusRunning {
		t.Errorf("a check that goes on = %v", said)
	}

	rq.err = scheduler.ErrBusy
	said = answers("a check already under way", pipelineToken, path, http.StatusAccepted,
		"branch", "check_id", "note", "project", "repository", "sbom", "status")
	subject("a check already under way", said)
	if said["status"] != store.StatusRunning || !strings.Contains(said["note"].(string), "already under way") {
		t.Errorf("a check already under way = %v", said)
	}

	rq.err = nil
	if err := s.SetBranchDisabled(mustBranch(t, s, "api-image", "production").ID, true); err != nil {
		t.Fatal(err)
	}
	said = answers("a disabled subject", pipelineToken, path, http.StatusConflict, "branch", "error", "project", "repository", "sbom")
	subject("a disabled subject", said)
	if !strings.Contains(said["error"].(string), "stored, but") {
		t.Errorf("a disabled subject = %v", said)
	}

	// Nothing is stored for a name that is a git repository, so there is only the refusal.
	answers("a git repository's name", token, ts.URL+"/v1/vulns/widgets/main/sbom", http.StatusConflict, "error")
}

func TestUploadRefusesWhatItCannotMonitor(t *testing.T) {
	ts, _, _ := requestServer(t)
	for _, c := range []struct {
		name, path, body string
		want             int
	}{
		{"a git repository's branch", "/v1/vulns/widgets/main/sbom", cdx, http.StatusConflict},
		{"no SBOM", "/v1/vulns/api-image/production/sbom", `{"name":"x"}`, http.StatusUnprocessableEntity},
		{"XML", "/v1/vulns/api-image/production/sbom", `<bom/>`, http.StatusUnprocessableEntity},
		{"a name that is not one", "/v1/vulns/-api/production/sbom", cdx, http.StatusBadRequest},
		{"a version that is not one", "/v1/vulns/api/prod%20uction/sbom", cdx, http.StatusBadRequest},
	} {
		if res, raw := send(t, "PUT", ts.URL+c.path, token, c.body); res.StatusCode != c.want {
			t.Errorf("%s: = %d %s, want %d", c.name, res.StatusCode, raw, c.want)
		}
	}
}

const openvex = `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[
  {"vulnerability":{"name":"CVE-2020-28500"},"products":[{"@id":"pkg:npm/lodash@4.17.15"}],
   "status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`

func TestUploadAVEXBesideAnSBOM(t *testing.T) {
	ts, s, rq := requestServer(t)
	path := ts.URL + "/v1/vulns/api-image/production/vex"
	// Before the SBOM, there is no subject to state anything of.
	if res, _ := send(t, "PUT", path, token, openvex); res.StatusCode != http.StatusNotFound {
		t.Errorf("VEX before the SBOM = %d, want 404", res.StatusCode)
	}
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx); res.StatusCode != http.StatusOK {
		t.Fatalf("SBOM = %d %s", res.StatusCode, raw)
	}
	// The request token gives no VEX: a statement suppresses findings, and the token reaches
	// every project.
	if res, raw := send(t, "PUT", path, "ci-token", openvex); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("VEX with the request token = %d %s, want 401", res.StatusCode, raw)
	}
	rq.branch = store.Branch{}
	res, raw := send(t, "PUT", path, token, openvex)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"statements": 1`) || rq.branch.Name != "production" {
		t.Errorf("VEX = %d %s, checked %+v", res.StatusCode, raw, rq.branch)
	}
	if res, raw := send(t, "GET", path, token, ""); res.StatusCode != http.StatusOK || string(raw) != openvex {
		t.Errorf("read back = %d %s", res.StatusCode, raw)
	}
	for _, c := range []struct {
		name, method, path, bearer, body string
		want                             int
	}{
		{"not OpenVEX", "PUT", path, token, cdx, http.StatusUnprocessableEntity},
		{"a repository's branch", "PUT", ts.URL + "/v1/vulns/widgets/main/vex", token, openvex, http.StatusConflict},
		{"removed with the request token", "DELETE", path, "ci-token", "", http.StatusUnauthorized},
		{"removed", "DELETE", path, token, "", http.StatusOK},
		{"removed again", "DELETE", path, token, "", http.StatusNotFound},
	} {
		if res, raw := send(t, c.method, c.path, c.bearer, c.body); res.StatusCode != c.want {
			t.Errorf("%s: = %d %s, want %d", c.name, res.StatusCode, raw, c.want)
		}
	}
	b, _ := s.FindBranch("api-image", "production")
	if doc, _ := s.SBOMOf(b.ID, false); doc.VEX != nil {
		t.Errorf("VEX after its removal = %+v", doc.VEX)
	}
}

func TestWhatChangedBetweenTwoUploads(t *testing.T) {
	ts, s, _ := requestServer(t)
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", token, cdx); res.StatusCode != http.StatusOK ||
		strings.Contains(string(raw), `"changes"`) {
		t.Fatalf("first upload = %d %s, want no changes to tell", res.StatusCode, raw)
	}
	base := ts.URL + "/v1/vulns/api-image/production/checks/"
	if res, _ := send(t, "GET", base+"latest/changes", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("changes of the first revision = %d, want 404", res.StatusCode)
	}
	// A second revision, which installs another lodash.
	b := mustBranch(t, s, "api-image", "production")
	id, _ := s.QueueCheck(b.ID, store.TriggerSchedule)
	if err := s.CompleteCheck(id, store.Result{Revision: "second", Packages: []store.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}}); err != nil {
		t.Fatal(err)
	}
	res, raw := send(t, "GET", base+"latest/changes", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"added": [`) {
		t.Fatalf("changes = %d %s", res.StatusCode, raw)
	}
	var ch store.Changes
	if err := json.Unmarshal(raw, &ch); err != nil {
		t.Fatal(err)
	}
	if ch.To.ID != id || len(ch.Added) != 1 || ch.Added[0].Name != "lodash" {
		t.Errorf("changes = %+v", ch)
	}
	if res, _ := send(t, "GET", base+"latest/changes?since=999", token, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("since an unknown check = %d, want 404", res.StatusCode)
	}
	// An upload answers with what it changed since the revision before.
	if res, raw := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx); res.StatusCode != http.StatusOK ||
		!strings.Contains(string(raw), `"changes"`) {
		t.Errorf("second upload = %d %s, want its changes", res.StatusCode, raw)
	}
}
