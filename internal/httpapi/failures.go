package httpapi

import "strings"

// failure is a failed check as the dashboard says it: what went wrong, in a few words, and
// what would set it right, where the error is one the guide knows.  The error itself stays
// in the check's tooltip and on its page.
type failure struct {
	What, Do string
}

// failures are the errors a check commonly fails with, by a part of their text, with what
// sets each right.  Their order matters where two could match.
var failures = []struct {
	match string
	failure
}{
	{"no dependency manifest or lockfile", failure{"no lockfile in the repository",
		"Commit a lockfile, or upload an SBOM instead."}},
	{"could not read Username", failure{"the host refused the clone",
		"Give a token that reaches the repository: config.yaml's for the organization, the settings page's for one added by hand."}},
	{"Authentication failed", failure{"the host refused the credentials",
		"Give the repository a token or a password the host takes, on the settings page."}},
	{"Repository not found", failure{"the token cannot reach the repository",
		"Select the repository in the token's access, with Contents read."}},
	{"Permission denied (publickey)", failure{"the host refused the server's key",
		"Give the host the repository's public key, on the settings page, as a deploy key."}},
	{"Host key verification failed", failure{"the host answered with another key than before",
		"If the host did change its keys, forget them on the settings page: the next contact trusts the new ones."}},
	{"context deadline exceeded", failure{"the check ran out of time",
		"Raise check_timeout, or check a smaller branch."}},
}

// failureOf says why a check failed, from its error: a known failure in plain words, or the
// error's first line.
func failureOf(err string) failure {
	for _, f := range failures {
		if strings.Contains(err, f.match) {
			return f.failure
		}
	}
	first, _, _ := strings.Cut(strings.TrimSpace(err), "\n")
	if first == "" {
		return failure{What: "failed"}
	}
	if r := []rune(first); len(r) > 90 {
		first = string(r[:89]) + "…"
	}
	return failure{What: first}
}
