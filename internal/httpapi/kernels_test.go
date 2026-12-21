package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Whoever reads the check of a machine is told its kernel was left out: the script's
// answer, the API, and the machines page.  A subject that lists none is told nothing.
func TestAMachinesKernelIsSaidNotToBeScanned(t *testing.T) {
	ts, _, rq := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	machine := ts.URL + "/v1/machines/web-01/production/report"
	result := ts.URL + "/v1/vulns/web-01/production/checks/latest"

	_, text := sendAs(t, "POST", machine, made.Token, report, asText)
	if strings.Contains(text, "kernel") {
		t.Errorf("a machine without a kernel is told of one:\n%s", text)
	}
	if _, raw := send(t, "GET", result, token, ""); strings.Contains(string(raw), "kernels_not_scanned") {
		t.Errorf("a check without a kernel names one: %s", raw)
	}

	rq.packages = []store.Package{{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.128-1", SourcePath: "bom.cdx.json"},
		{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.140-1", SourcePath: "bom.cdx.json"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1", SourcePath: "bom.cdx.json"}}
	_, text = sendAs(t, "POST", machine, made.Token, report, asText)
	if !strings.Contains(text, "saarbar: the kernel is not scanned: linux 6.1.128-1, linux 6.1.140-1.\n") {
		t.Errorf("the answer does not say the kernel was left out:\n%s", text)
	}
	var said struct {
		Kernels []store.Package `json:"kernels_not_scanned"`
	}
	if _, raw := send(t, "GET", result, token, ""); json.Unmarshal(raw, &said) != nil || len(said.Kernels) != 2 ||
		said.Kernels[1].Version != "6.1.140-1" {
		t.Errorf("the check = %s", raw)
	}
	if _, raw := send(t, "GET", ts.URL+"/machines", token, ""); !strings.Contains(string(raw), "kernel not scanned") ||
		!strings.Contains(string(raw), "linux 6.1.128-1, linux 6.1.140-1") {
		t.Error("the machines page does not say the kernel was left out")
	}
}

// Only an SBOM's kernels are left out: a repository's or an image's packages are scanned as
// they are, whatever their names.
func TestOnlyAnSBOMsKernelIsLeftOut(t *testing.T) {
	s := &Server{}
	for _, b := range []store.Branch{{Source: store.SourceImage}, {}} {
		if got, err := s.kernelsOf(b, store.Check{Status: store.StatusSucceeded}); got != nil || err != nil {
			t.Errorf("kernelsOf(%q) = %v, %v", b.Source, got, err)
		}
	}
	if got, err := s.kernelsOf(store.Branch{Source: store.SourceSBOM}, store.Check{Status: store.StatusFailed}); got != nil || err != nil {
		t.Errorf("a failed check = %v, %v", got, err)
	}
}
