package store

import "testing"

func TestNormaliseRepository(t *testing.T) {
	// Every spelling of one repository has to reduce to the same thing, or a request
	// naming it would miss the repository the configuration declares.
	same := []string{
		"git@github.com:acme/widgets.git",
		"git@github.com:acme/widgets",
		"https://github.com/acme/widgets.git",
		"https://github.com/acme/widgets",
		"https://github.com/acme/widgets/",
		"ssh://git@github.com/acme/widgets.git",
		"https://someone:token@github.com/acme/widgets.git",
		"HTTPS://GitHub.com/acme/widgets.git",
		"  https://github.com/acme/widgets  ",
	}
	want := NormaliseRepository(same[0])
	if want != "github.com/acme/widgets" {
		t.Fatalf("normalised = %q", want)
	}
	for _, s := range same[1:] {
		if got := NormaliseRepository(s); got != want {
			t.Errorf("%q normalised to %q, want %q", s, got, want)
		}
	}

	// Repositories that differ must stay apart, the path being what names them.
	for _, other := range []string{
		"git@github.com:acme/gadgets.git",
		"git@gitlab.com:acme/widgets.git",
		"git@github.com:someone-else/widgets.git",
		"https://github.com/acme/widgets-tools",
	} {
		if got := NormaliseRepository(other); got == want {
			t.Errorf("%q normalised to %q, which is another repository", other, got)
		}
	}

	// A local path, which the tests and a standalone deployment use.
	if got := NormaliseRepository("/tmp/repo"); got == "" {
		t.Error("a local path normalised to nothing")
	}
	if NormaliseRepository("") != "" {
		t.Error("an empty address normalised to something")
	}
}
