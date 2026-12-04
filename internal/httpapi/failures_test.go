package httpapi

import (
	"strings"
	"testing"
)

func TestAFailedCheckSaysWhyAndWhatToDo(t *testing.T) {
	for err, want := range map[string]failure{
		"scanning: no dependency manifest or lockfile found in the checkout": {"no lockfile in the repository",
			"Commit a lockfile, or upload an SBOM instead."},
		"git fetch: fatal: could not read Username for 'https://github.com'": {"GitHub refused the clone",
			"Give a GitHub token that reaches the repository, or approve the one given."},
		"git fetch: remote: Repository not found.":  {"the token cannot reach the repository", "Select the repository in the token's access, with Contents read."},
		"git fetch: Permission denied (publickey).": {"no SSH key the host accepts", "Load a key the host accepts into the SSH agent."},
		"git fetch: Host key verification failed.":  {"the host's SSH key is not known", "Add the host's keys to known_hosts."},
		"scanning: context deadline exceeded":       {"the check ran out of time", "Raise check_timeout, or check a smaller branch."},
		"something new\nwith a second line":         {"something new", ""},
		"":                                          {"failed", ""},
	} {
		if got := failureOf(err); got != want {
			t.Errorf("failureOf(%q) = %+v, want %+v", err, got, want)
		}
	}
	long := failureOf(strings.Repeat("y", 120))
	if r := []rune(long.What); len(r) != 90 || r[89] != '…' {
		t.Errorf("a long error = %q; want it cut at 90 characters", long.What)
	}
}
