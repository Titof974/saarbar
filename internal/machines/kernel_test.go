package machines

import (
	"strings"
	"testing"
)

// image is dpkg's line for a kernel, or for a package named as one.
func image(name, version string) string {
	return "ii \t" + name + "\t" + version + "\tamd64\tlinux-signed\t" + version + "\n"
}

func TestTheNewestKernelInstalled(t *testing.T) {
	const ubuntu = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"
	const debian = "ID=debian\nVERSION_ID=\"12\"\n"
	older, newer := image("linux-image-6.8.0-99-generic", "6.8.0-99.99"), image("linux-image-6.8.0-155-generic", "6.8.0-155.155")
	for name, c := range map[string]struct {
		os, running, packages, want string
	}{
		// 155 comes after 99, which a comparison of text would not say.
		"a newer one":             {ubuntu, "6.8.0-99-generic", newer + older, "6.8.0-155-generic"},
		"the newest runs":         {ubuntu, "6.8.0-155-generic", newer + older, "6.8.0-155-generic"},
		"another flavour's":       {ubuntu, "6.8.0-99-generic", older + image("linux-image-unsigned-6.11.0-9-lowlatency", "6.11.0-9.9"), "6.11.0-9-lowlatency"},
		"the same version's":      {ubuntu, "6.8.0-99-generic", older + image("linux-image-6.8.0-99-lowlatency", "6.8.0-99.99"), "6.8.0-99-generic"},
		"Debian's":                {debian, "6.1.0-28-amd64", image("linux-image-6.1.0-28-amd64", "6.1.119-1") + image("linux-image-6.1.0-37-amd64-unsigned", "6.1.140-1"), "6.1.0-37-amd64"},
		"no kernel but its likes": {ubuntu, "6.8.0-99-generic", older + image("linux-image-virtual", "6.8.0-155.155") + image("linux-image-6.8-amd64", "6.8.0-155.155") + image("linux-image-6.8.0-155-generic-dbgsym", "6.8.0-155.155") + image("linux-image-6.8.0-156-generic", "unreadable"), "6.8.0-99-generic"},
		"removed, its files kept": {ubuntu, "6.8.0-99-generic", older + strings.Replace(newer, "ii ", "rc ", 1), "6.8.0-99-generic"},
		// The host's kernel, in a container, or one built by hand: nothing to compare.
		"not a package's": {ubuntu, "6.12.4-custom", newer + older, ""},
		"not said":        {ubuntu, "", newer + older, ""},
		"no release":      {ubuntu, "<b>6.8</b>", newer + older, ""},
	} {
		body := Header + "\n[os-release]\n" + c.os
		if c.running != "" {
			body += "[kernel]\n" + c.running + "\n"
		}
		r, err := Read([]byte(body + "[dpkg]\n" + image("bash", "5.2") + c.packages))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := r.NewestKernel(); got != c.want {
			t.Errorf("%s: newest = %q, want %q", name, got, c.want)
		}
		if c.want != "" && r.Running != c.running {
			t.Errorf("%s: running = %q", name, r.Running)
		}
	}
	// Elsewhere what runs is known, and not what the next boot runs.
	r, err := Read([]byte(Header + "\n[os-release]\nID=alpine\nVERSION_ID=3.22.1\n[kernel]\n6.12.30-0-lts\n[apk]\nP:linux-lts\nV:6.12.40-r0\n"))
	if err != nil || r.Running != "6.12.30-0-lts" || r.NewestKernel() != "" {
		t.Errorf("Alpine: running %q, newest %q, %v", r.Running, r.NewestKernel(), err)
	}
}

func TestTheReporterSendsTheKernelThatRuns(t *testing.T) {
	if !strings.Contains(reporterText, "echo '[kernel]'\n\tuname -r\n") {
		t.Error("the reporter does not send uname -r")
	}
}
