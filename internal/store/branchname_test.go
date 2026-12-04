package store

import (
	"os/exec"
	"strings"
	"testing"
)

// A branch name is one git takes, which git itself is asked of when it is installed: the two
// must agree on every name here.
func TestValidBranchNameAgreesWithGit(t *testing.T) {
	names := map[string]bool{
		"main": true, "feature/x": true, "release-1.2": true, "v2.0_rc": true, "user@host": true,
		"x.locked": true, "ünïcode": true,
		"": false, "@": false, "-x": false, "--upload-pack=touch x": false, "a b": false,
		"a..b": false, "a@{1}": false, "a//b": false, "/a": false, "a/": false, "a.": false,
		".a": false, "a/.b": false, "a.lock": false, "a/b.lock/c": false, "a~1": false, "a^": false,
		"a:b": false, "a?": false, "a*": false, "a[": false, "a\\b": false, "a\tb": false,
		"a\x7fb": false, strings.Repeat("x", 256): false,
	}
	for name, want := range names {
		if got := ValidBranchName(name); got != want {
			t.Errorf("ValidBranchName(%q) = %v, want %v", name, got, want)
		}
	}
	if _, err := exec.LookPath("git"); err != nil {
		return
	}
	for name := range names {
		// git takes a long name, which a URL path would not, and reads "@" as the branch
		// checked out where it runs, which is no name.
		if name == "" || len(name) > 255 || name == "@" {
			continue
		}
		gitTakes := exec.Command("git", "check-ref-format", "--branch", name).Run() == nil
		if ValidBranchName(name) && !gitTakes {
			t.Errorf("%q is taken here but git refuses it", name)
		}
		if !ValidBranchName(name) && gitTakes {
			t.Errorf("%q is refused here but git takes it", name)
		}
	}
}
