package machines

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const alpineReport = Header + "\n[os-release]\nID=alpine\nVERSION_ID=3.22.1\n[apk]\nP:musl\nV:1.2.5-r10\n"

// The modules are read by name, each once, '-' and '_' being the same to the kernel; what is
// no module's name is left out, and a report that lists none has none.
func TestReadingTheModules(t *testing.T) {
	r, err := Read([]byte(alpineReport))
	if err != nil || r.Modules != nil {
		t.Errorf("a report without modules: %+v, %v", r.Modules, err)
	}
	r, err = Read([]byte(alpineReport + "[modules]\ntls\nnf_tables\ntls\n<b>no</b>\n\n[modules-dep]\nsnd-usb-audio\ntls\n" +
		"[modules-builtin]\nipv6\n[modules-blocked]\nrds\n"))
	want := &Modules{Loaded: []string{"nf_tables", "tls"}, Installed: []string{"snd_usb_audio", "tls"},
		Builtin: []string{"ipv6"}, Blocked: []string{"rds"}}
	if err != nil || !reflect.DeepEqual(r.Modules, want) {
		t.Errorf("modules = %+v, %v, want %+v", r.Modules, err, want)
	}
	var many strings.Builder
	for i := range MaxModules + 1 {
		fmt.Fprintf(&many, "m%d\n", i)
	}
	if _, err := Read([]byte(alpineReport + "[modules]\n" + many.String())); err == nil || !strings.Contains(err.Error(), "modules") {
		t.Errorf("a report of too many modules: %v", err)
	}
}

// The reporter names the modules, and of modprobe's configuration only those it is told never
// to load: another command given in place of a module is the machine's own.
func TestTheReporterSendsTheModules(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "uname", "sed", "cut", "tr", "grep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	if _, err := os.Stat("/etc/os-release"); err != nil {
		t.Skip("no /etc/os-release here")
	}
	release, err := exec.Command("uname", "-r").Output()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	lib := "lib/modules/" + strings.TrimSpace(string(release))
	for file, text := range map[string]string{
		"proc/modules": "nf_tables 389120 12 nft_ct,nft_nat, Live 0x0000000000000000\ntls 155648 0 - Live 0x0000000000000000\n",
		lib + "/modules.dep": "kernel/net/tls/tls.ko.zst:\nkernel/net/rds/rds.ko.zst: kernel/net/core/dep.ko.zst\n" +
			"kernel/sound/usb/snd-usb-audio.ko: kernel/sound/core/snd.ko\n",
		lib + "/modules.builtin": "kernel/net/ipv6/ipv6.ko\n",
		"bin/modprobe": "#!/bin/sh\n[ \"$1\" = --showconfig ] || exit 1\nprintf '%s\\n' 'blacklist floppy' 'install rds /bin/false' " +
			"'install  dccp  /usr/bin/true ' 'install sctp /usr/local/bin/load --token=secret' 'install evil /bin/falsely' 'alias a b'\n",
	} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
	}))
	defer ts.Close()
	script := filepath.Join(root, "report.sh")
	if err := os.WriteFile(script, []byte(Script(reporter(ts.URL))), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script)
	cmd.Env = append(os.Environ(), "SAARBAR_ROOT="+root, "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the script: %v: %s", err, out)
	}
	for _, want := range []string{"[modules]\nnf_tables\ntls\n[modules-dep]\ntls\nrds\nsnd-usb-audio\n[modules-builtin]\nipv6\n" +
		"[modules-blocked]\nrds\ndccp\n["} {
		if !strings.Contains(got, want) {
			t.Errorf("the report lacks %q:\n%.1500s", want, got)
		}
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "sctp") || strings.Contains(got, "floppy") {
		t.Errorf("the report holds more of modprobe's configuration than it is to:\n%.1500s", got)
	}
}
