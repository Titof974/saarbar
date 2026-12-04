package vex

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A branch's author decides what its checkout holds, links among it.  A link is not
// followed: to /dev/zero it would hold the read until memory ran out, and to a file outside
// the checkout it would read what the server's machine holds.  An oversized document is an
// error naming it.
func TestOnlyRegularFilesOfTheCheckoutAreRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need privileges there")
	}
	root := t.TempDir()
	write(t, root, "openvex.json", early)
	// Outside the checkout, a document the link would bring in were it followed.
	outside := filepath.Join(t.TempDir(), "elsewhere.vex.json")
	if err := os.WriteFile(outside, []byte(strings.ReplaceAll(early, "CVE-2022-1", "CVE-2022-9")), 0o644); err != nil {
		t.Fatal(err)
	}
	// A link to a file outside stands for every link: to /dev/zero, should the guard ever
	// go, the test would exhaust the machine's memory rather than fail.
	if err := os.Symlink(outside, filepath.Join(root, "linked.vex.json")); err != nil {
		t.Fatal(err)
	}
	set, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Lookup("Go", "github.com/acme/frob/v2", "v2.3.0", "CVE-2022-1", nil); !ok {
		t.Error("the regular document was not read")
	}
	if _, ok := set.Lookup("Go", "github.com/acme/frob/v2", "v2.3.0", "CVE-2022-9", nil); ok {
		t.Error("a link to a document outside the checkout was followed")
	}

	big := t.TempDir()
	write(t, big, "openvex.json", early+strings.Repeat(" ", maxDocument))
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "openvex.json") ||
		!strings.Contains(err.Error(), "larger than") {
		t.Errorf("an oversized document: %v", err)
	}
}

// A document the server may not read fails the check, naming it, rather than being passed
// over as if it said nothing.
func TestAnUnreadableDocumentIsAnError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions do not stop this user reading")
	}
	root := t.TempDir()
	write(t, root, "openvex.json", early)
	if err := os.Chmod(filepath.Join(root, "openvex.json"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root); err == nil || !strings.Contains(err.Error(), "openvex.json") {
		t.Errorf("an unreadable document: %v", err)
	}
}
