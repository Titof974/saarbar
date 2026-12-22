package httpapi

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Whoever reads the check of a machine is told its kernel was left out, and is not read apart
// where the server watches no advisory: the script's answer, the API, and the machines page.  A subject that lists none is told nothing.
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
	rq.kernel = &store.KernelScan{}
	_, text = sendAs(t, "POST", machine, made.Token, report, asText)
	if !strings.Contains(text, "saarbar: the kernel is not scanned: linux 6.1.128-1, linux 6.1.140-1.\n") {
		t.Errorf("the answer does not say the kernel was left out:\n%s", text)
	}
	if strings.Contains(text, "exploited") {
		t.Errorf("no list of exploited flaws is read, and the answer speaks of one:\n%s", text)
	}
	rq.kernel.Exploited = 38
	_, text = sendAs(t, "POST", machine, made.Token, report, asText)
	if !strings.Contains(text, "saarbar: only its 38 flaws known to be exploited are looked up.\n") {
		t.Errorf("the answer does not say what was looked up:\n%s", text)
	}
	var said struct {
		Kernels   []store.Package `json:"kernels_not_scanned"`
		Exploited int             `json:"exploited_kernel_flaws_checked"`
	}
	if _, raw := send(t, "GET", result, token, ""); json.Unmarshal(raw, &said) != nil || len(said.Kernels) != 2 ||
		said.Kernels[1].Version != "6.1.140-1" || said.Exploited != 38 || strings.Contains(string(raw), `"kernel_flaws"`) {
		t.Errorf("the check = %s", raw)
	}
	if _, raw := send(t, "GET", ts.URL+"/v1/machines", token, ""); !strings.Contains(string(raw), `"kernels_not_scanned"`) ||
		!strings.Contains(string(raw), `"exploited_kernel_flaws_checked": 38`) {
		t.Errorf("the machines = %s", raw)
	}
	if _, raw := send(t, "GET", ts.URL+"/machines", token, ""); !strings.Contains(string(raw), "kernel not scanned, exploited flaws only") ||
		!strings.Contains(string(raw), "linux 6.1.128-1, linux 6.1.140-1") {
		t.Error("the machines page does not say the kernel was left out")
	}
}

// A check made before the kernel was left out scanned it: nothing says otherwise of it, though
// its inventory lists a kernel.
func TestACheckThatScannedTheKernelSaysNothing(t *testing.T) {
	ts, _, rq := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	rq.packages = []store.Package{{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.128-1", SourcePath: "bom.cdx.json"}}
	_, text := sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", madeOf(t, string(raw)).Token, report, asText)
	if strings.Contains(text, "not scanned") {
		t.Errorf("the answer:\n%s", text)
	}
	if _, raw := send(t, "GET", ts.URL+"/v1/vulns/web-01/production/checks/latest", token, ""); strings.Contains(string(raw), "not_scanned") {
		t.Errorf("the check = %s", raw)
	}
}

// A machine that runs an older kernel than the last installed is said to be due a reboot: by
// the script's answer, the API, the machines page and its own.  Once rebooted it is not, and
// one whose script says nothing of its kernel is told nothing.
func TestAMachineIsSaidToBeDueAReboot(t *testing.T) {
	ts, _, _ := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	kernels := "ii \tlinux-image-6.1.0-28-amd64\t6.1.119-1\tamd64\tlinux-signed-amd64\t6.1.119+1\n" +
		"ii \tlinux-image-6.1.0-37-amd64\t6.1.140-1\tamd64\tlinux-signed-amd64\t6.1.140+1\n"
	const both = "this machine runs the kernel 6.1.0-28-amd64, and 6.1.0-37-amd64 is installed"
	for _, c := range []struct {
		running string
		due     bool
	}{{"6.1.0-28-amd64", true}, {"6.1.0-37-amd64", false}, {"", false}} {
		body := report + kernels
		if c.running != "" {
			body = strings.Replace(body, "[dpkg]", "[kernel]\n"+c.running+"\n[dpkg]", 1)
		}
		_, text := sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, body, asText)
		if strings.Contains(text, "saarbar: a reboot is due: "+both+".\n") != c.due {
			t.Errorf("running %q, the answer:\n%s", c.running, text)
		}
		var listed struct {
			Machines []store.Machine `json:"machines"`
		}
		_, raw := send(t, "GET", ts.URL+"/v1/machines", token, "")
		if json.Unmarshal(raw, &listed) != nil || len(listed.Machines) != 1 {
			t.Fatalf("machines = %s", raw)
		}
		if k := listed.Machines[0].Kernel; (k != nil) != (c.running != "") ||
			k != nil && (k.Running != c.running || k.Newest != "6.1.0-37-amd64" || k.RebootDue != c.due) {
			t.Errorf("running %q: kernel = %+v", c.running, k)
		}
		_, page := send(t, "GET", ts.URL+"/machines", token, "")
		_, own := send(t, "GET", ts.URL+"/dashboard/web-01/production", token, "")
		if strings.Contains(string(page), "reboot due") != c.due || strings.Contains(string(own), "A reboot is due") != c.due ||
			strings.Contains(string(own), "<dt>kernel</dt>") != (c.running != "") {
			t.Errorf("running %q: the pages do not say whether a reboot is due", c.running)
		}
	}
}

// Every flaw of a machine's kernel is counted, in the script's answer, the API and the machines
// page, apart from the findings; none is where the server watches no advisory.
func TestTheFlawsOfAKernelAreCounted(t *testing.T) {
	ts, db, rq := requestServer(t, func(s *Server) { s.AdvisoryPeriod = time.Hour })
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	k := store.Package{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.128-1", SourcePath: "bom.cdx.json"}
	rq.packages, rq.kernel = []store.Package{k}, &store.KernelScan{}
	reading := store.KernelReading{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version, StartedAt: store.Now()}
	machine := ts.URL + "/v1/machines/web-01/production"
	says := func(when, script, page string, readings int) {
		t.Helper()
		_, text := sendAs(t, "POST", machine+"/report", made.Token, report, asText)
		if !strings.Contains(text, script) {
			t.Errorf("%s, the answer does not say %q:\n%s", when, script, text)
		}
		if _, raw := send(t, "GET", ts.URL+"/machines", token, ""); !strings.Contains(string(raw), page) {
			t.Errorf("%s, the machines page does not say %q", when, page)
		}
		var said struct {
			Findings []store.Finding       `json:"findings"`
			Readings []store.KernelReading `json:"kernel_flaws"`
		}
		_, raw := send(t, "GET", ts.URL+"/v1/vulns/web-01/production/checks/latest", token, "")
		if err := json.Unmarshal(raw, &said); err != nil || len(said.Readings) != readings || len(said.Findings) != 0 {
			t.Errorf("%s, the check = %s", when, raw)
		}
	}
	says("just reported", "the kernel is scanned apart from this check", "linux 6.1.128-1: its flaws are about to be read", 1)
	put := func() {
		t.Helper()
		if err := db.PutKernelReading(reading); err != nil {
			t.Fatal(err)
		}
	}
	reading.Flaws, reading.Read = 2000, 700
	put()
	says("during the reading", "linux 6.1.128-1: reading its flaws, 700 of 2000", "reading its flaws, 700 of 2000", 1)
	reading.Error = "OSV said no"
	put()
	says("once it failed", "its flaws could not be read, and will be tried again", "could not be read", 1)
	reading.Error, reading.ReadAt, reading.Read = "", store.Now(), 2000
	reading.Fixable, reading.Unfixed = store.Counts{High: 300, Critical: 5}, store.Counts{Unknown: 1695}
	put()
	says("once read", "linux 6.1.128-1: 305 flaws fixed since, 1695 with no fix yet", "305 flaws fixed since, 1695 with no fix yet", 1)
	if _, raw := send(t, "GET", ts.URL+"/v1/machines", token, ""); !strings.Contains(string(raw), `"kernel_flaws"`) {
		t.Errorf("the machines = %s", raw)
	}
}

// The first reading of an Ubuntu kernel, several gigabytes, is warned of: before a machine is
// added, and by the script's answer until it is over.  Debian's is small, and a server that
// watches no advisory downloads none.
func TestTheFirstLoadOfAnUbuntuKernelIsWarnedOf(t *testing.T) {
	const warning, dialog = "download several gigabytes", `id="machine-first-load"`
	quiet, _, _ := requestServer(t)
	if _, raw := send(t, "GET", quiet.URL+"/machines", token, ""); strings.Contains(string(raw), dialog) {
		t.Error("a server that watches no advisory warns of a download")
	}
	ts, db, rq := requestServer(t, func(s *Server) { s.AdvisoryPeriod = time.Hour })
	if _, raw := send(t, "GET", ts.URL+"/machines", token, ""); !strings.Contains(string(raw), dialog) {
		t.Error("the dialog that adds a machine does not warn of the download")
	}
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	rq.kernel = &store.KernelScan{}
	for _, c := range []struct {
		ecosystem, read, failed string
		warned                  bool
	}{{"Debian:12", "", "", false}, {"Ubuntu:24.04:LTS", "", "", true}, {"Ubuntu:24.04:LTS", "", "OSV said no", false},
		{"Ubuntu:24.04:LTS", store.Now(), "", false}} {
		rq.packages = []store.Package{{Ecosystem: c.ecosystem, Name: "linux", Version: "6.8.0-124.124", SourcePath: "bom.cdx.json"}}
		if err := db.PutKernelReading(store.KernelReading{Ecosystem: c.ecosystem, Package: "linux", Version: "6.8.0-124.124",
			Flaws: 10, StartedAt: store.Now(), ReadAt: c.read, Error: c.failed}); err != nil {
			t.Fatal(err)
		}
		_, text := sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, report, asText)
		if strings.Contains(text, warning) != c.warned {
			t.Errorf("%+v, the answer:\n%s", c, text)
		}
	}
}

// A flaw known to be exploited is told by the module it is in and how that stands on the
// machine, by what it last reported, whichever check is read.  The modules loaded are on its
// page and in the API, for those who see the machine alone.
func TestTheModulesOfAMachinesKernel(t *testing.T) {
	ts, _, rq := requestServer(t)
	_, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	made := madeOf(t, string(raw))
	k := store.Package{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.128-1", SourcePath: "bom.cdx.json"}
	rq.packages, rq.kernel = []store.Package{k}, &store.KernelScan{Exploited: 38}
	for _, id := range []string{"DEBIAN-CVE-2024-1086", "DEBIAN-CVE-2025-39682", "DEBIAN-CVE-2010-3904", "DEBIAN-CVE-2022-0847"} {
		rq.findings = append(rq.findings, store.Finding{Ecosystem: k.Ecosystem, Package: k.Name, Version: k.Version,
			OSVID: id, Severity: "high", SourcePath: k.SourcePath})
	}
	const modules = "[modules]\nnf_tables\n[modules-dep]\nnf_tables\ntls\nrds\n[modules-blocked]\nrds\n[dpkg]"
	machine := ts.URL + "/v1/machines/web-01/production/report"
	for _, c := range []struct{ body, want string }{
		{strings.Replace(report, "[dpkg]", modules, 1), "DEBIAN-CVE-2010-3904 rds blocked, DEBIAN-CVE-2024-1086 nf_tables loaded, DEBIAN-CVE-2025-39682 tls loadable"},
		// The reporter of an earlier build, installed again: nothing is known any more.
		{report, ""},
	} {
		if res, text := sendAs(t, "POST", machine, made.Token, c.body, asText); res.StatusCode != http.StatusOK {
			t.Fatalf("report = %d %s", res.StatusCode, text)
		}
		var said struct {
			Modules []struct{ Advisory, Module, Status string } `json:"kernel_modules"`
		}
		_, raw := send(t, "GET", ts.URL+"/v1/vulns/web-01/production/checks/latest", token, "")
		if err := json.Unmarshal(raw, &said); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, m := range said.Modules {
			got = append(got, m.Advisory+" "+m.Module+" "+m.Status)
		}
		slices.Sort(got)
		if strings.Join(got, ", ") != c.want {
			t.Errorf("modules = %v, want %s", got, c.want)
		}
		_, listed := send(t, "GET", ts.URL+"/v1/machines", token, "")
		_, page := send(t, "GET", ts.URL+"/dashboard/web-01/production", token, "")
		if strings.Contains(string(listed), `"modules"`) != (c.want != "") ||
			strings.Contains(string(page), "<strong>Kernel modules</strong> 1 loaded, 1 blocked") != (c.want != "") {
			t.Errorf("the machines or the page, with modules %q: %s", c.want, listed)
		}
	}
}

// Modules that cannot be read fail the answers that would tell of them, rather than leave them
// out as if the machine had reported none.
func TestModulesThatCannotBeRead(t *testing.T) {
	ts, db, rq := requestServer(t)
	_, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	made := madeOf(t, string(raw))
	rq.packages = []store.Package{{Ecosystem: "Debian:12", Name: "linux", Version: "6.1.128-1", SourcePath: "bom.cdx.json"}}
	rq.kernel = &store.KernelScan{}
	sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, report, asText)
	if _, err := db.DB().Exec(`DROP TABLE machine_modules`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/machines", "/v1/vulns/web-01/production/checks/latest", "/dashboard/web-01/production"} {
		if res, raw := send(t, "GET", ts.URL+path, token, ""); res.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s = %d %s", path, res.StatusCode, raw)
		}
	}
}
