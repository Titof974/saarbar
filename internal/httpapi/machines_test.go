package httpapi

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/machines"
	"github.com/canarytech-io/saarbar/internal/store"
)

// report is what the script sends from a Debian machine: two binaries of openssl, and bash.
const report = machines.Header + `
hostname: web-01.example.org
[os-release]
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
[dpkg]
ii ` + "\tlibssl3\t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2" + `
ii ` + "\topenssl\t3.0.11-1~deb12u2\tamd64\topenssl\t3.0.11-1~deb12u2" + `
ii ` + "\tbash\t5.2.15-2+b2\tamd64\tbash\t5.2.15-2" + `
`

// sendAs sends a request with a bearer token and the headers given, as a machine's script.
func sendAs(t *testing.T, method, url, bearer, body string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res, string(raw)
}

var asText = map[string]string{"Accept": "text/plain", "Content-Type": "text/plain"}

// madeOf reads the token and the commands an answer made.
func madeOf(t *testing.T, raw string) madeMachine {
	t.Helper()
	var said struct {
		Made madeMachine `json:"made"`
	}
	if err := json.Unmarshal([]byte(raw), &said); err != nil || said.Made.Token == "" {
		t.Fatalf("answer = %s, %v", raw, err)
	}
	return said.Made
}

func TestAMachineReportsAndIsChecked(t *testing.T) {
	ts, s, rq := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	script := ts.URL + "/v1/machines/web-01/production/script"
	if made.Machine != "web-01/production" || !strings.HasPrefix(made.Token, machinePrefix) ||
		made.ScriptURL != script || made.Command != machines.Command(script, made.Token, false) ||
		made.Daily != machines.Command(script, made.Token, true) {
		t.Errorf("made = %+v", made)
	}
	b, err := s.FindBranch("web-01", "production")
	if err != nil || b.Source != store.SourceSBOM || b.ProjectID != store.Unassigned {
		t.Fatalf("branch = %+v, %v", b, err)
	}

	// The script is the machine's token's alone: not the main token's, nor anyone's without it.
	for _, bearer := range []string{"", token, "ci-token", pipelineToken, machinePrefix + "guessed"} {
		if res, _ := send(t, "GET", script, bearer, ""); res.StatusCode != http.StatusUnauthorized {
			t.Errorf("script with %q = %d, want 401", bearer, res.StatusCode)
		}
	}
	res, text := sendAs(t, "GET", script, made.Token, "", nil)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(text, "config="+machines.Quote(machines.Config(ts.URL+"/v1/machines/web-01/production/report", made.Token))) {
		t.Errorf("script = %d %q\n%s", res.StatusCode, res.Header.Get("Cache-Control"), text)
	}

	// The report becomes the SBOM the machine is checked from, and the script is told in
	// words what the check found.
	res, text = sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, report, asText)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("report = %d %s", res.StatusCode, text)
	}
	for _, want := range []string{
		"saarbar: web-01/production reported 3 packages of Debian GNU/Linux 12 (bookworm), built from 2 source packages.",
		"saarbar: the check found 0 critical, 0 high, 0 medium, 0 low and 0 unrated vulnerabilities.",
		"saarbar: " + ts.URL + "/dashboard/web-01/production",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the answer lacks %q:\n%s", want, text)
		}
	}
	if rq.branch.ID != b.ID {
		t.Errorf("checked %+v", rq.branch)
	}
	doc, err := s.SBOMOf(b.ID, true)
	if err != nil || doc.Format != "cyclonedx" || doc.Name != "Debian GNU/Linux" || doc.Components != 2 ||
		doc.UploadedBy != "machine web-01.example.org" ||
		!strings.Contains(string(doc.Body), "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12") {
		t.Errorf("SBOM = %+v, %v", doc, err)
	}

	// Asked without text, it answers as an upload does.
	res, raw = send(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, report)
	var said struct {
		SBOM  store.SBOM  `json:"sbom"`
		Check store.Check `json:"check"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &said) != nil || said.SBOM.Components != 2 || said.Check.ID == 0 {
		t.Errorf("report as JSON = %d %s", res.StatusCode, raw)
	}
	// What is no report, or from a machine the server cannot check, is refused in words.
	res, text = sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, "hello", asText)
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.HasPrefix(text, "saarbar: not a machine report") {
		t.Errorf("no report = %d %s", res.StatusCode, text)
	}
	res, raw = send(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token,
		machines.Header+"\n[os-release]\nID=fedora\n")
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "this server checks the packages of "+machines.Checked) {
		t.Errorf("a Fedora report = %d %s", res.StatusCode, raw)
	}

	// The list says what each machine last reported, and its check.
	res, raw = send(t, "GET", ts.URL+"/v1/machines", token, "")
	var listed struct {
		Machines []struct {
			store.Machine
			Latest *store.Check `json:"latest"`
		} `json:"machines"`
	}
	if res.StatusCode != http.StatusOK || json.Unmarshal(raw, &listed) != nil || len(listed.Machines) != 1 {
		t.Fatalf("list = %d %s", res.StatusCode, raw)
	}
	if m := listed.Machines[0]; m.Report == nil || m.Report.Components != 2 || m.Latest == nil ||
		m.TokenHint != made.Token[:machineHint] || strings.Contains(string(raw), made.Token) {
		t.Errorf("listed = %s", raw)
	}

	// A new token stops the one before at once.
	res, raw = send(t, "POST", ts.URL+"/v1/machines/web-01/production/token", token, "")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("new token = %d %s", res.StatusCode, raw)
	}
	renewed := madeOf(t, string(raw))
	if res, _ := send(t, "GET", script, made.Token, ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the token before = %d, want 401", res.StatusCode)
	}
	if res, _ := send(t, "GET", script, renewed.Token, ""); res.StatusCode != http.StatusOK {
		t.Errorf("the new token = %d", res.StatusCode)
	}

	// One machine's token reports no other.
	res, raw = send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"db-01","environment":"staging"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("second machine = %d %s", res.StatusCode, raw)
	}
	other := madeOf(t, string(raw))
	if res, _ := send(t, "POST", ts.URL+"/v1/machines/web-01/production/report", other.Token, report); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("another machine's token = %d, want 401", res.StatusCode)
	}

	// What exists already is no machine to make, and a name is held to what a subject's is.
	for body, want := range map[string]int{
		`{"name":"web-01"}`:                      http.StatusConflict,
		`{"name":"widgets","environment":"vm"}`:  http.StatusConflict,
		`{"name":"-web"}`:                        http.StatusBadRequest,
		`{"name":"web","environment":"a/b"}`:     http.StatusBadRequest,
		`{"name":"web","unknown":"field"}`:       http.StatusBadRequest,
		`{"name":"api-image","environment":"x"}`: http.StatusCreated,
	} {
		if res, raw := send(t, "POST", ts.URL+"/v1/machines", token, body); res.StatusCode != want {
			t.Errorf("make %s = %d %s, want %d", body, res.StatusCode, raw, want)
		}
	}
	// An uploaded subject is given no token: it is no machine.
	if res, _ := send(t, "PUT", ts.URL+"/v1/vulns/api-image/production/sbom", pipelineToken, cdx); res.StatusCode != http.StatusOK {
		t.Fatalf("upload = %d", res.StatusCode)
	}
	if res, raw := send(t, "POST", ts.URL+"/v1/machines/api-image/production/token", token, ""); res.StatusCode != http.StatusNotFound ||
		!strings.Contains(string(raw), "is no machine") {
		t.Errorf("a token for an uploaded subject = %d %s", res.StatusCode, raw)
	}
	// The request token makes no machine: it reaches every project.
	if res, _ := send(t, "POST", ts.URL+"/v1/machines", "ci-token", `{"name":"ci-made"}`); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the request token = %d, want 401", res.StatusCode)
	}

	// Removed, a machine reports no more.
	if res, _ := send(t, "DELETE", ts.URL+"/v1/vulns/web-01/production", token, ""); res.StatusCode != http.StatusNoContent && res.StatusCode != http.StatusOK {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	if res, text := sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", renewed.Token, report, asText); res.StatusCode != http.StatusUnauthorized ||
		!strings.Contains(text, "saarbar: no machine of that name holds this token") {
		t.Errorf("a removed machine = %d %s", res.StatusCode, text)
	}
}

func TestADisabledMachineKeepsItsReport(t *testing.T) {
	ts, s, _ := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	if res, _ := send(t, "POST", ts.URL+"/v1/vulns/web-01/production/disable", token, ""); res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		t.Fatalf("disable = %d", res.StatusCode)
	}
	res, text := sendAs(t, "POST", ts.URL+"/v1/machines/web-01/production/report", made.Token, report, asText)
	if res.StatusCode != http.StatusConflict || !strings.Contains(text, "the checks of this machine are disabled") {
		t.Errorf("report = %d %s", res.StatusCode, text)
	}
	b, _ := s.FindBranch("web-01", "production")
	if doc, err := s.SBOMOf(b.ID, false); err != nil || doc.Components != 2 {
		t.Errorf("the report was not kept: %+v, %v", doc, err)
	}
}

// A person makes a machine in a project they may upload SBOMs to, and sees no other's.  The
// machine reports through the public listener with its token alone.
func TestMachinesKeepToTheirProjects(t *testing.T) {
	w := isolation(t)
	if code, raw := w.as(t, analyst, "POST", "/v1/machines", map[string]string{"name": "web-01"}); code != http.StatusForbidden {
		t.Errorf("an analyst, who uploads no SBOM = %d %s", code, raw)
	}
	code, raw := w.as(t, secAdmin, "POST", "/v1/machines", map[string]string{"name": "web-01"})
	var landed struct {
		Project landedProject `json:"project"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(raw), &landed) != nil || landed.Project.Slug != "databridge" {
		t.Fatalf("a security admin = %d %s", code, raw)
	}
	made := madeOf(t, raw)
	// The server has a public address, which machines are given whatever the request reached.
	if made.ScriptURL != "https://saarbar.example.org/v1/machines/web-01/production/script" || made.Warning != "" {
		t.Errorf("script URL = %s", made.ScriptURL)
	}
	// Nor may anyone make a machine of another project's repository, which they do not see.
	if code, raw := w.as(t, secAdmin, "POST", "/v1/machines", map[string]string{"name": "secret-app"}); code != http.StatusNotFound {
		t.Errorf("another project's repository = %d %s", code, raw)
	}

	// The machine reports with no session, through the proxy.
	w.who.user = nil
	res, text := sendAs(t, "POST", w.ts.URL+"/v1/machines/web-01/production/report", made.Token, report, asText)
	if res.StatusCode != http.StatusOK || !strings.Contains(text, "saarbar: web-01/production reported 3 packages") {
		t.Errorf("report through the public listener = %d %s", res.StatusCode, text)
	}

	// The project's reader sees it; another project's analyst sees nothing of it.
	if code, raw := w.as(t, reader, "GET", "/v1/machines", nil); code != http.StatusOK || !strings.Contains(raw, `"repository": "web-01"`) {
		t.Errorf("the reader's list = %d %s", code, raw)
	}
	if code, raw := w.as(t, reader, "POST", "/v1/machines/web-01/production/token", nil); code != http.StatusForbidden {
		t.Errorf("the reader making a token = %d %s", code, raw)
	}
	if code, raw := w.as(t, outsider, "GET", "/v1/machines", nil); code != http.StatusOK || strings.Contains(raw, "web-01") ||
		!strings.Contains(raw, `"machines": []`) {
		t.Errorf("the outsider's list = %d %s", code, raw)
	}
	if code, _ := w.as(t, outsider, "POST", "/v1/machines/web-01/production/token", nil); code != http.StatusNotFound {
		t.Errorf("the outsider making a token = %d, want 404", code)
	}
	if code, page := w.as(t, outsider, "GET", "/machines", nil); code != http.StatusOK ||
		strings.Contains(page, "web-01") || strings.Contains(page, `id="machine-open"`) {
		t.Errorf("the outsider's page = %d", code)
	}
	code, page := w.as(t, secAdmin, "GET", "/machines", nil)
	if code != http.StatusOK || !strings.Contains(page, `data-repository="web-01"`) ||
		!strings.Contains(page, `id="machine-open"`) || !strings.Contains(page, `class="btn new-token"`) ||
		!strings.Contains(page, "Debian GNU/Linux 12") {
		t.Errorf("the security admin's page = %d", code)
	}
	if code, page := w.as(t, reader, "GET", "/machines", nil); code != http.StatusOK ||
		!strings.Contains(page, `data-repository="web-01"`) || strings.Contains(page, `class="btn new-token"`) ||
		strings.Contains(page, `class="btn destructive remove-machine"`) {
		t.Errorf("the reader's page = %d", code)
	}
}

// A machine's commands name the server as the request reached it: behind a proxy that says
// it was asked over https, an https address.
func TestAMachinesCommandsFollowTheProxy(t *testing.T) {
	ts, _, _ := requestServer(t)
	res, raw := sendAs(t, "POST", ts.URL+"/v1/machines", token, `{"name":"web-01"}`,
		map[string]string{"X-Forwarded-Proto": "https", "Content-Type": "application/json"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, raw)
	host := strings.TrimPrefix(ts.URL, "http://")
	if want := "https://" + host + "/v1/machines/web-01/production/script"; made.ScriptURL != want ||
		!strings.Contains(made.Command, want) || !strings.Contains(made.Daily, want) {
		t.Errorf("made = %+v, want %s", made, want)
	}
}

// Commands that reach the server over http are still given, with a warning: the token would
// cross the network in clear, every day for the daily job.  Over https or on the machine
// itself, nothing is said.
func TestAMachineOverHTTPIsWarned(t *testing.T) {
	ts, _, _ := requestServer(t)
	machine := func(name, host string, header map[string]string) madeMachine {
		t.Helper()
		req, err := http.NewRequest("POST", ts.URL+"/v1/machines", strings.NewReader(`{"name":"`+name+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("make %s = %d %s", name, res.StatusCode, raw)
		}
		return madeOf(t, string(raw))
	}
	plain := machine("web-01", "saarbar.example.org", nil)
	if !strings.Contains(plain.Warning, "over http") || plain.Command == "" || plain.Daily == "" ||
		!strings.HasPrefix(plain.ScriptURL, "http://saarbar.example.org/") {
		t.Errorf("over http = %+v", plain)
	}
	if secure := machine("web-02", "saarbar.example.org", map[string]string{"X-Forwarded-Proto": "https"}); secure.Warning != "" {
		t.Errorf("over https = %+v", secure)
	}
	if local := machine("web-03", strings.TrimPrefix(ts.URL, "http://"), nil); local.Warning != "" {
		t.Errorf("on loopback = %+v", local)
	}
}

func TestInClear(t *testing.T) {
	for address, warned := range map[string]bool{
		"http://saarbar.example.org/v1":    true,
		"http://192.0.2.1:8080/v1":         true,
		"https://saarbar.example.org/v1":   false,
		"http://localhost:8080/v1":         false,
		"http://127.0.0.1:8080/v1":         false,
		"http://[::1]:8080/v1":             false,
		"http://[::ffff:127.0.0.1]:808/v1": false,
	} {
		if got := inClear(address) != ""; got != warned {
			t.Errorf("inClear(%s) = %v, want %v", address, got, warned)
		}
	}
}

// With a public address, machines are given it: the request may have reached the server
// otherwise, or through a proxy that did not say it was asked over https.
func TestAMachineIsGivenThePublicAddress(t *testing.T) {
	s := &Server{Public: &Public{URL: must(url.Parse("https://saarbar.example.org/"))}}
	r := httptest.NewRequest("POST", "http://10.0.0.5:8080/v1/machines", nil)
	if got := s.machineAddress(r); got != "https://saarbar.example.org" {
		t.Errorf("with a public address = %s", got)
	}
	if got := (&Server{}).machineAddress(r); got != "http://10.0.0.5:8080" {
		t.Errorf("without = %s", got)
	}
}

// An RPM machine sends rpm's database with its packages: the server keeps it with the SBOM
// written from the report, to scan the machine from, and tells a CentOS machine that its
// packages are matched against Red Hat Enterprise Linux's advisories.
func TestAnRPMMachineReportsItsDatabase(t *testing.T) {
	ts, s, _ := requestServer(t)
	res, raw := send(t, "POST", ts.URL+"/v1/machines", token, `{"name":"db-01"}`)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("make = %d %s", res.StatusCode, raw)
	}
	made := madeOf(t, string(raw))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("SQLite format 3\x00"))
	zw.Close()
	centos := machines.Header + "\nhostname: db-01.example.org\n[os-release]\nNAME=\"CentOS Stream\"\nID=\"centos\"\n" +
		"VERSION_ID=\"9\"\nPRETTY_NAME=\"CentOS Stream 9\"\n[rpm]\n" +
		"openssl-libs\t1\t3.0.7-6.el9\tx86_64\topenssl-3.0.7-6.el9.src.rpm\n" +
		"[rpmdb /var/lib/rpm/rpmdb.sqlite]\n" + base64.StdEncoding.EncodeToString(gz.Bytes()) + "\n"
	res, text := sendAs(t, "POST", ts.URL+"/v1/machines/db-01/production/report", made.Token, centos, asText)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("report = %d %s", res.StatusCode, text)
	}
	for _, want := range []string{
		"saarbar: db-01/production reported 1 packages of CentOS Stream 9, built from 1 source packages.",
		"saarbar: OSV keeps no advisories of CentOS Stream 9: its packages are matched against those of Red Hat Enterprise Linux 9.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the answer lacks %q:\n%s", want, text)
		}
	}
	b, err := s.FindBranch("db-01", "production")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := s.SBOMOf(b.ID, true)
	if err != nil || !strings.Contains(string(doc.Body), "pkg:rpm/centos/openssl@3.0.7-6.el9?epoch=1") {
		t.Fatalf("SBOM = %s, %v", doc.Body, err)
	}
	db, err := s.PackageDatabaseOf(b.ID, doc.Digest)
	if err != nil || db.Path != "/var/lib/rpm/rpmdb.sqlite" || !bytes.Equal(db.Body, gz.Bytes()) ||
		!strings.Contains(db.OSRelease, `ID="rhel"`) {
		t.Errorf("database = %+v, %v", db, err)
	}

	// A report holding no database from an RPM distribution is refused, saying why.
	res, text = sendAs(t, "POST", ts.URL+"/v1/machines/db-01/production/report", made.Token,
		strings.Split(centos, "[rpmdb")[0], asText)
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(text, "holds no rpm database") {
		t.Errorf("no database = %d %s", res.StatusCode, text)
	}
}
