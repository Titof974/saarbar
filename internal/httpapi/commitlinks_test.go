package httpapi

import "testing"

// A repository of the organization links its commits to GitHub, whatever spelling its
// address takes, and one whose address names no page links nowhere.
func TestCommitLinksOfTheOrganization(t *testing.T) {
	for address, want := range map[string]string{
		"https://github.com/acme/widgets.git":   "https://github.com/acme/widgets/commit/",
		"https://github.com/acme/widgets":       "https://github.com/acme/widgets/commit/",
		"git@github.com:acme/widgets.git":       "https://github.com/acme/widgets/commit/",
		"ssh://git@github.com/acme/widgets.git": "https://github.com/acme/widgets/commit/",
		"https://git.example.org/acme/api":      "https://git.example.org/acme/api/commit/",
		"HTTPS://GitHub.com/acme/widgets.git":   "https://github.com/acme/widgets/commit/",
		"":                                      "",
		"github.com":                            "",
	} {
		if got := commitBase(address); got != want {
			t.Errorf("commitBase(%q) = %q, want %q", address, got, want)
		}
	}
}
