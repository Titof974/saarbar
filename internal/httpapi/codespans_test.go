package httpapi

import "testing"

func TestCodeSpans(t *testing.T) {
	for text, want := range map[string]string{
		"names no `auth.owners`, and": "names no <code>auth.owners</code>, and",
		"no backtick":                 "no backtick",
		"a `pair` and a ` lone one":   "a <code>pair</code> and a ` lone one",
		"`<b>` & <i>":                 "<code>&lt;b&gt;</code> &amp; &lt;i&gt;",
	} {
		if got := string(codeSpans(text)); got != want {
			t.Errorf("codeSpans(%q) = %q, want %q", text, got, want)
		}
	}
}
