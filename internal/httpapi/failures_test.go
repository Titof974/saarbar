package httpapi

import (
	"strings"
	"testing"
)

func TestAFailedCheckSaysWhyAndWhatToDo(t *testing.T) {
	for err, want := range map[string]failure{
		"scanning: no dependency manifest or lockfile found in the checkout": {"no lockfile in the repository",
			"Commit a lockfile, or upload an SBOM instead."},
		"git fetch: fatal: could not read Username for 'https://github.com'": {"the host refused the clone",
			"Give a token that reaches the repository: config.yaml's for the organization, the settings page's for one added by hand."},
		"git ls-remote: fatal: Authentication failed for 'https://git.example.org/a/b/'": {"the host refused the credentials",
			"Give the repository a token or a password the host takes, on the settings page."},
		"git fetch: remote: Repository not found.": {"the token cannot reach the repository", "Select the repository in the token's access, with Contents read."},
		"git fetch: Permission denied (publickey).": {"the host refused the server's key",
			"Give the host the repository's public key, on the settings page, as a deploy key."},
		"git fetch: Host key verification failed.": {"the host answered with another key than before",
			"If the host did change its keys, forget them on the settings page: the next contact trusts the new ones."},
		"scanning: context deadline exceeded": {"the check ran out of time", "Raise check_timeout, or check a smaller branch."},
		"something new\nwith a second line":   {"something new", ""},
		"":                                    {"failed", ""},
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
