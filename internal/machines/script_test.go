package machines

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
		`printf 'header = "Authorization: Bearer %s"\n' 'sbrm_abc' | curl -fsS -K - '`+url+`' | sh`; got != want {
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
		Page:      server + "/dashboard/web-01/production"}
}

// The reporter reaches the script as one quoted word, which no shell reads for parentheses.
// In a here-document inside $( ), the bash 3.2 of macOS ends the substitution at the first
// case pattern of the reporter, and the shells the tests run with elsewhere do not: this
// holds the script to the word wherever the tests run.
func TestTheReporterIsQuoted(t *testing.T) {
	text := Script(reporter("https://saarbar.example.org"))
	if want := "\ncode=" + Quote(strings.TrimSuffix(reporterText, "\n")) + "\n"; !strings.Contains(text, want) {
		t.Errorf("the script does not hold the reporter as one quoted word:\n%s", text)
	}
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
		`config='url = "https://saarbar.example.org/v1/machines/web-01/production/report'\''; touch /tmp/owned; '\''"` +
			"\n" + `header = "Authorization: Bearer sbrm_abc"'`,
		`job='saarbar-web-01-production'`,
		"as the machine web-01/production: https://saarbar.example.org/dashboard/web-01/production",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the script lacks %s", want)
		}
	}
	// The token is in curl's configuration alone, never on a command line.
	if strings.Count(text, "sbrm_abc") != 1 || strings.Contains(text, `-H "Authorization`) {
		t.Errorf("the token is elsewhere than in the configuration:\n%s", text)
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
	var sent atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent.Store(true) }))
	defer ts.Close()
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", file, "daily")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), `"daily" installs a job for cron, which takes root`) || sent.Load() {
		t.Errorf("daily, not as root: %v, sent %v: %s", err, sent.Load(), out)
	}
}

// curl's configuration holds whatever the addresses hold on its own two lines: a line's end
// in one would end the here-document the script hands it to the reporter with.
func TestTheConfiguration(t *testing.T) {
	got := Config("https://saarbar.example.org/r\"\\\nSAARBAR_CONFIG\r", "sbrm_abc")
	want := `url = "https://saarbar.example.org/r\"\\\nSAARBAR_CONFIG\r"` + "\n" + `header = "Authorization: Bearer sbrm_abc"`
	if got != want {
		t.Errorf("config = %s\nwant %s", got, want)
	}
	for _, line := range strings.Split(reporterText, "\n") {
		if line == "SAARBAR_REPORTER" {
			t.Error("the reporter holds the line that ends the here-document it is written in")
		}
	}
}

// tools stand in for id, which says root, and su, which records the user it is asked for
// and runs the command as the test's: the files are written under a directory of the test's.
func tools(t *testing.T) (env []string, root, user string) {
	t.Helper()
	for _, tool := range []string{"sh", "curl", "mktemp", "uname", "grep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	if _, err := exec.LookPath("dpkg-query"); err != nil {
		if _, err := os.Stat("/lib/apk/db/installed"); err != nil {
			t.Skip("neither dpkg nor apk here")
		}
	}
	bin, root := t.TempDir(), t.TempDir()
	user = filepath.Join(bin, "user")
	for name, text := range map[string]string{
		"id": "#!/bin/sh\necho 0\n",
		"su": "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n\tcase $1 in\n\t-s) shift 2 ;;\n\t-c) cmd=$2; shift 2 ;;\n" +
			"\t*) echo \"$1\" >" + Quote(user) + "; shift ;;\n\tesac\ndone\nexec sh -c \"$cmd\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "SAARBAR_ROOT="+root)
	return env, root, user
}

// received is the token each report a receiver took came with.  The reports come from curl,
// another process, which the race detector cannot see ordered before the test's reading.
type received struct {
	mu     sync.Mutex
	tokens []string
}

func (r *received) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.tokens)
}

// receiver is a server that records the reports it receives, and the token each came with.
func receiver(t *testing.T) (*httptest.Server, *received) {
	got := &received{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if _, err := Read(body); err != nil && !strings.Contains(err.Error(), "this server checks the packages of") {
			http.Error(w, "saarbar: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		got.mu.Lock()
		got.tokens = append(got.tokens, r.Header.Get("Authorization"))
		got.mu.Unlock()
		io.WriteString(w, "saarbar: received\n")
	}))
	t.Cleanup(ts.Close)
	return ts, got
}

// "daily" installs the reporter, its configuration, which root alone reads, and a job that
// runs the reporter as nobody, and then runs the job: nothing of it reads the server's
// script again, and the token is in the configuration alone.
func TestDailyInstallsTheReporter(t *testing.T) {
	env, root, user := tools(t)
	if err := os.MkdirAll(filepath.Join(root, "etc", "cron.daily"), 0o755); err != nil {
		t.Fatal(err)
	}
	ts, tokens := receiver(t)
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", file, "daily")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "reports this machine every day, as nobody") ||
		!strings.Contains(string(out), "saarbar: received") {
		t.Fatalf("daily: %v: %s", err, out)
	}
	if got := tokens.all(); len(got) != 1 || got[0] != "Bearer sbrm_abc" {
		t.Errorf("reports = %q", got)
	}
	if who, _ := os.ReadFile(user); strings.TrimSpace(string(who)) != "nobody" {
		t.Errorf("the job ran as %q", who)
	}
	job := filepath.Join(root, "etc", "cron.daily", "saarbar-web-01-production")
	code := filepath.Join(root, "usr", "local", "lib", "saarbar", "saarbar-web-01-production")
	secret := filepath.Join(root, "etc", "saarbar", "saarbar-web-01-production")
	for path, mode := range map[string]os.FileMode{job: 0o755, code: 0o755, secret: 0o600, filepath.Dir(secret): 0o700} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v, want %v", path, info.Mode().Perm(), err, mode)
		}
	}
	for _, path := range []string{job, code} {
		text, _ := os.ReadFile(path)
		if strings.Contains(string(text), "sbrm_abc") || strings.Contains(string(text), "curl -fsS") {
			t.Errorf("%s holds the token, or reads the script:\n%s", path, text)
		}
	}
	if text, _ := os.ReadFile(job); !strings.Contains(string(text), "exec su -s /bin/sh -c '"+code+"' nobody 3<'"+secret+"'") {
		t.Errorf("job:\n%s", text)
	}
	if text, _ := os.ReadFile(secret); string(text) != Config(ts.URL+"/v1/machines/web-01/production/report", "sbrm_abc")+"\n" {
		t.Errorf("configuration:\n%s", text)
	}
	if text, _ := os.ReadFile(code); string(text) != reporterText {
		t.Errorf("reporter:\n%s", text)
	}

	// The job runs again, as cron runs it, with nothing but its files.
	run := exec.Command("sh", job)
	run.Env = env
	if out, err := run.CombinedOutput(); err != nil || len(tokens.all()) != 2 {
		t.Errorf("the job: %v, %d reports: %s", err, len(tokens.all()), out)
	}
}

// A job installed before this script read the server's script every day and ran it as
// root.  The first time it does so, the script installs the reporter in its place.
func TestAnOldJobIsReplaced(t *testing.T) {
	env, root, user := tools(t)
	dir := filepath.Join(root, "etc", "periodic", "daily")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	job := filepath.Join(dir, "saarbar-web-01-production")
	old := "#!/bin/sh\n# Reports this machine to saarbar every day.  Delete this file to stop.\n" +
		"curl -fsS -H 'Authorization: Bearer sbrm_abc' 'https://saarbar.example.org/script' | sh >/dev/null\n"
	if err := os.WriteFile(job, []byte(old), 0o700); err != nil {
		t.Fatal(err)
	}
	ts, tokens := receiver(t)
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", file)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "no longer reads its script from the server") || len(tokens.all()) != 1 {
		t.Fatalf("the old job's run: %v, %d reports: %s", err, len(tokens.all()), out)
	}
	if text, _ := os.ReadFile(job); strings.Contains(string(text), "sbrm_abc") || !strings.Contains(string(text), "nobody") {
		t.Errorf("job:\n%s", text)
	}
	if who, _ := os.ReadFile(user); strings.TrimSpace(string(who)) != "nobody" {
		t.Errorf("the job ran as %q", who)
	}

	// Run again, by a job that is the reporter's, it just reports.
	cmd = exec.Command("sh", file)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "no longer") || len(tokens.all()) != 2 {
		t.Errorf("again: %v, %d reports: %s", err, len(tokens.all()), out)
	}
}

// The reporter run without its configuration says so, rather than reporting nowhere.
func TestTheReporterNeedsItsConfiguration(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh here")
	}
	out, err := exec.Command("sh", "-c", reporterText, "reporter").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "reads where to report, and the token, on its descriptor 3") {
		t.Errorf("no configuration: %v: %s", err, out)
	}
}

// The command, run, reads the script with the token from its standard input, and runs it.
func TestTheCommandRuns(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "printf"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sbrm_abc" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "echo ran\n")
	}))
	defer ts.Close()
	out, err := exec.Command("sh", "-c", Command(ts.URL+"/script", "sbrm_abc", false)).CombinedOutput()
	if err != nil || string(out) != "ran\n" {
		t.Errorf("the command: %v: %q", err, out)
	}
}

// A machine with no user nobody, as some container images are, gets no daily job, and is told
// to report from its own scheduler.
func TestDailyNeedsNobody(t *testing.T) {
	env, root, _ := tools(t)
	if err := os.MkdirAll(filepath.Join(root, "etc", "cron.daily"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "id"), []byte("#!/bin/sh\n[ \"${1:-}\" = nobody ] && exit 1\necho 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, v := range env {
		if strings.HasPrefix(v, "PATH=") {
			env[i] = "PATH=" + bin + string(os.PathListSeparator) + strings.TrimPrefix(v, "PATH=")
		}
	}
	ts, tokens := receiver(t)
	file := filepath.Join(t.TempDir(), "report.sh")
	if err := os.WriteFile(file, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", file, "daily")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "has no user nobody") || len(tokens.all()) != 0 {
		t.Errorf("daily without nobody: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "etc", "cron.daily", "saarbar-web-01-production")); !os.IsNotExist(err) {
		t.Errorf("a job was written: %v", err)
	}
}
