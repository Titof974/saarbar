package families

import (
	"strconv"
	"strings"
	"testing"
)

const story = `A heap buffer overflow in the TLS handshake parser of libexample before 2.4.1 lets a
remote attacker crash the server or run code with a crafted ClientHello.  The maintainers
released 2.4.1 on Tuesday; distributions are shipping patched packages.  Users who cannot
upgrade should disable the legacy renegotiation extension, which the vulnerable path needs.`

func TestFingerprintsTellCopiesFromOtherTexts(t *testing.T) {
	copied := "Security News\nHome | Topics | About\n" + story + "\nShare this article. Subscribe to our newsletter."
	other := `Prototype pollution in the merge function of lodash before 4.17.21 lets an attacker who
controls a merged object set properties of Object.prototype, which every object inherits.
Applications that merge request bodies into configuration objects are the most exposed,
and a denial of service follows when a polluted property breaks a later lookup in them.`
	a, b, c := Fingerprint(story), Fingerprint(copied), Fingerprint(other)
	if c == 0 {
		t.Fatal("the other story is too short to fingerprint")
	}
	if d := Distance(a, b); d > NearDuplicate {
		t.Errorf("a copy with a header and a footer differs in %d bits, over %d", d, NearDuplicate)
	}
	if d := Distance(a, c); d <= NearDuplicate*2 {
		t.Errorf("another story differs in %d bits only", d)
	}
	if Fingerprint("") != 0 || Fingerprint("Home | Topics | About\nShare this article.") != 0 {
		t.Error("a text with no prose has a fingerprint")
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.Example.org/news/a/?utm_source=x&id=3#top": "example.org/news/a?id=3",
		"http://example.org/news/a":                             "example.org/news/a",
		"mailto:a@example.org":                                  "",
		"/relative":                                             "",
	} {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolve(t *testing.T) {
	fp := Fingerprint(story)
	members := []Member{
		// The original disclosure, and an outlet linking to it.
		{ID: 1, Source: "oss-security", URL: "seclists.org/oss-sec/1", IDs: []string{"CVE-2026-1"}, Day: 100},
		{ID: 5, Source: "news-a", URL: "news-a.example/x", Links: []string{"seclists.org/oss-sec/1"}, IDs: []string{"CVE-2026-1"}, Day: 101},
		// A syndicated copy of a story, and its original.
		{ID: 2, Source: "news-b", URL: "news-b.example/y", Fingerprint: fp, Day: 100},
		{ID: 7, Source: "news-c", URL: "news-c.example/z", Fingerprint: fp ^ 0b11, Day: 102},
		// An independent analysis of the same CVE: another lineage.
		{ID: 3, Source: "research", URL: "research.example/deep-dive", IDs: []string{"CVE-2026-1"}, Day: 103},
		// The research outlet reports it again.
		{ID: 9, Source: "research", URL: "research.example/update", IDs: []string{"CVE-2026-1"}, Day: 110},
		// Accounts alike, sharing a package, within days; and alike but a month apart.
		{ID: 4, Source: "blog-a", URL: "blog-a.example/p", Packages: []string{"lodash"}, Day: 200},
		{ID: 8, Source: "blog-b", URL: "blog-b.example/q", Packages: []string{"lodash"}, Day: 205},
		{ID: 6, Source: "blog-c", URL: "blog-c.example/r", Packages: []string{"lodash"}, Day: 260},
	}
	similar := func(a, b int64) (float64, bool) {
		if a > b {
			a, b = b, a
		}
		switch [2]int64{a, b} {
		case [2]int64{4, 8}, [2]int64{4, 6}, [2]int64{6, 8}:
			return 0.97, true
		}
		return 0.3, true
	}
	got := Resolve(members, similar)
	families := map[int64][]int64{}
	for _, m := range members {
		families[got[m.ID].Family] = append(families[got[m.ID].Family], m.ID)
	}
	want := map[int64]string{1: "1,5", 2: "2,7", 3: "3,9", 4: "4,8", 6: "6"}
	if len(families) != len(want) {
		t.Errorf("families = %v", families)
	}
	for root, ids := range want {
		var have []string
		for _, id := range families[root] {
			have = append(have, itoa64(id))
		}
		if strings.Join(have, ",") != ids {
			t.Errorf("family %d = %v, want %s", root, families[root], ids)
		}
	}
	if s := got[5].Signals; len(s) != 1 || s[0].Kind != SignalLink || s[0].With != 1 {
		t.Errorf("signals of the outlet = %+v", s)
	}
	if s := got[7].Signals; len(s) != 1 || s[0].Kind != SignalNearDuplicate {
		t.Errorf("signals of the copy = %+v", s)
	}
	if s := got[9].Signals; len(s) != 1 || s[0].Kind != SignalSameSource {
		t.Errorf("signals of the repeat = %+v", s)
	}
	if s := got[8].Signals; len(s) != 1 || s[0].Kind != SignalSameAccount {
		t.Errorf("signals of the alike account = %+v", s)
	}
	// Without embeddings, alike accounts stay apart; the rest holds.
	if Resolve(members, nil)[8].Family != 8 {
		t.Error("accounts joined without a similarity")
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// A copy that adds a headline and a credit, lines the fingerprint counts, is told a copy
// by its sketch; texts sharing only a long footer are not.
func TestACopyWithAddedLinesIsACopy(t *testing.T) {
	body := "The maintainers of the widget parser released version two point three with a fix for a heap overflow.\n" +
		"An attacker who controls a document can corrupt memory while the parser expands nested table definitions.\n" +
		"Every release from two point zero is affected, and older releases do not contain the vulnerable code path.\n" +
		"Users should upgrade, or reject documents with nested tables until they can, which blocks the known exploit.\n" +
		"The researcher who found it reported it privately and the maintainers shipped the fix within two weeks."
	copied := "Widget parser heap overflow lets attackers corrupt memory, maintainers warn users\n" + body +
		"\nThis article was republished from the maintainers' own blog with their kind permission and thanks."
	if Distance(Fingerprint(body), Fingerprint(copied)) <= NearDuplicate {
		t.Skip("the fingerprint alone tells this copy: the case no longer tests the sketch")
	}
	if r := Resemblance(Sketch(body), Sketch(copied)); r < SameText {
		t.Errorf("resemblance of a copy = %.2f", r)
	}
	got := Resolve([]Member{{ID: 1, Source: "a", Sketch: Sketch(body)}, {ID: 2, Source: "b", Sketch: Sketch(copied)}}, nil)
	if got[2].Family != 1 || got[2].Signals[0].Kind != SignalNearDuplicate {
		t.Errorf("copy = %+v", got[2])
	}
	footer := "\nSubscribe to our weekly security newsletter to receive the latest vulnerability news in your inbox.\n" +
		"Our editorial team reviews every report before publication and corrects errors as soon as they are found."
	a := "A path traversal flaw in an archive library lets archives write files outside the extraction directory.\n" +
		"Every release before the latest is affected, and applications extracting untrusted archives are exposed." + footer
	b := "An integer overflow in an image library corrupts memory on images with extreme dimensions provided by users.\n" +
		"Releases up to the last one are affected, and services resizing uploaded images should upgrade quickly." + footer
	if r := Resemblance(Sketch(a), Sketch(b)); r >= SameText {
		t.Errorf("resemblance of two articles sharing a footer = %.2f", r)
	}
	if Sketch("too short to tell") != nil || Resemblance(nil, Sketch(body)) != 0 {
		t.Error("a text too short has a sketch")
	}
}
