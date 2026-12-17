package machines

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":            `'plain'`,
		"it's":             `'it'\''s'`,
		"$(id) `id` \\ \"": `'$(id) ` + "`id`" + ` \ "'`,
		"":                 `''`,
	} {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestTheCommand(t *testing.T) {
	const url = "https://saarbar.example.org/v1/machines/web-01/production/script"
	if got, want := Command(url, "sbrm_abc", false),
		`curl -fsS -H 'Authorization: Bearer sbrm_abc' '`+url+`' | sh`; got != want {
		t.Errorf("command = %s\nwant %s", got, want)
	}
	if got := Command(url, "sbrm_abc", true); !strings.HasSuffix(got, " | sudo sh -s daily") {
		t.Errorf("daily command = %s", got)
	}
	if got := jobName("web-01.example/prod_1"); got != "saarbar-web-01-example-prod_1" {
		t.Errorf("job = %s", got)
	}
}

// reporter is a machine's script, its addresses on the server given.
func reporter(server string) Reporter {
	return Reporter{Machine: "web-01/production", Token: "sbrm_abc",
		ReportURL: server + "/v1/machines/web-01/production/report",
		ScriptURL: server + "/v1/machines/web-01/production/script",
		Page:      server + "/dashboard/web-01/production"}
}

// The script quotes what it is given, and the shell reads it.  A Host header can hold
// anything, and the addresses are made from it.
func TestTheScriptIsShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	r := reporter("https://saarbar.example.org")
	r.ReportURL += "'; touch /tmp/owned; '"
	text := Script(r)
	for _, want := range []string{
		`token='sbrm_abc'`,
		`url='https://saarbar.example.org/v1/machines/web-01/production/report'\''; touch /tmp/owned; '\'''`,
		`job='saarbar-web-01-production'`,
		`daily='curl -fsS -H '\''Authorization: Bearer sbrm_abc'\''`,
		"as the machine web-01/production: https://saarbar.example.org/dashboard/web-01/production",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the script lacks %s", want)
		}
	}
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(sh, "-n", file).CombinedOutput(); err != nil {
		t.Errorf("sh -n: %v: %s", err, out)
	}
}

// The script run on this machine sends what Read reads, and shows the answer.  It runs
// where the tests run in a Debian image: with curl, and dpkg's database or apk's.
func TestTheScriptReportsThisMachine(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "uname", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		if _, err := os.Stat("/lib/apk/db/installed"); err != nil {
			t.Skip("neither dpkg nor apk here")
		}
	}
	var got []byte
	var header http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		header = r.Header
		io.WriteString(w, "saarbar: received\n")
	}))
	defer ts.Close()
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("sh", file).CombinedOutput()
	if err != nil {
		t.Fatalf("the script: %v: %s", err, out)
	}
	if string(out) != "saarbar: received\n" {
		t.Errorf("the script printed %q", out)
	}
	if header.Get("Authorization") != "Bearer sbrm_abc" || header.Get("Accept") != "text/plain" {
		t.Errorf("headers = %v", header)
	}
	r, err := Read(got)
	if err != nil {
		// A machine running what the server does not check still reports in the format.
		if !strings.Contains(err.Error(), "this server checks the packages of") {
			t.Fatalf("reading what the script sent: %v\n%s", err, got[:min(len(got), 2000)])
		}
		t.Skipf("this machine runs what the server does not check: %v", err)
	}
	if len(r.Packages) == 0 || r.Hostname == "" {
		t.Errorf("report = %d packages from %q", len(r.Packages), r.Hostname)
	}
	if _, err := r.SBOM(); err != nil {
		t.Error(err)
	}

	// An answer refusing the report fails the script, as cron then says.
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "saarbar: refused", http.StatusUnauthorized)
	}))
	defer refuse.Close()
	if err := os.WriteFile(file, []byte(Script(reporter(refuse.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = exec.Command("sh", file).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "saarbar: refused") {
		t.Errorf("a refusal: %v, %s", err, out)
	}
}

// "daily" installs a job for cron, which only root may: anyone else is told so, and nothing
// is sent.  id is replaced so that the test says the same as root.
func TestDailyTakesRoot(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\necho 1000\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sent := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent = true }))
	defer ts.Close()
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", file, "daily")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), `"daily" installs a job for cron, which takes root`) || sent {
		t.Errorf("daily, not as root: %v, sent %v: %s", err, sent, out)
	}
}
