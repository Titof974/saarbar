package articles

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// An article is cut at a budget in bytes, and the close of its element is not part of what is
// cut, so the lengths around the budget are the ones to get right.
func TestFitCutsAnArticleToTheContext(t *testing.T) {
	const context, budget = reserved + 100, 100 * charsPerToken
	wrapped := func(n int) string { return strings.Repeat("a", n) + "\n</article>" }
	cut := "\n[the rest of the article is cut]\n</article>"

	for name, article := range map[string]string{
		"well under":             wrapped(10),
		"exactly the budget":     wrapped(budget - len("\n</article>")),
		"one byte over":          wrapped(budget - len("\n</article>") + 1),
		"the close over":         wrapped(budget - 1),
		"the body at the budget": wrapped(budget),
	} {
		if got := fit(context, article); got != article {
			t.Errorf("%s: cut to %d bytes from %d", name, len(got), len(article))
		}
	}

	if got, want := fit(context, wrapped(budget+1)), strings.Repeat("a", budget)+cut; got != want {
		t.Errorf("a body over the budget = %d bytes, want %d", len(got), len(want))
	}
	// A context of zero is not known, and nothing is cut.
	if article := wrapped(budget * 10); fit(0, article) != article {
		t.Error("a context of zero cut the article")
	}
}

// A cut never lands inside a character, and an article with no closing element is cut too.
func TestFitCutsBetweenCharacters(t *testing.T) {
	article := strings.Repeat("é", 1000) + "\n</article>"
	if got := fit(reserved+100, article); !utf8.ValidString(got) {
		t.Error("the cut split a character")
	}
	if got := fit(reserved+100, strings.Repeat("a", 1000)); !strings.HasSuffix(got, "</article>") || len(got) > 400 {
		t.Errorf("an unclosed article = %d bytes", len(got))
	}
}

// A context too small to leave room for the article keeps none of it, and does not panic.
func TestFitWithNoRoomForTheArticle(t *testing.T) {
	for _, context := range []int{1, reserved - 1, reserved} {
		if got, want := fit(context, "some words\n</article>"), "\n[the rest of the article is cut]\n</article>"; got != want {
			t.Errorf("context %d = %q, want %q", context, got, want)
		}
	}
}
