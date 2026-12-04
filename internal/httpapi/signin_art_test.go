package httpapi

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var (
	signInArtElement = regexp.MustCompile(`(?s)<svg\b[^>]*\bclass="signin-art"[^>]*>.*?</svg>`)
	signInArtOpening = regexp.MustCompile(`<svg\b[^>]*>`)
	signInArtFirst   = regexp.MustCompile(`<section class="signin-about"[^>]*>\s*<svg\b[^>]*\bclass="signin-art"`)

	wordElement      = regexp.MustCompile(`(?i)<(text|tspan|textPath|title|desc|foreignObject|image)\b`)
	anyTag           = regexp.MustCompile(`<[^>]*>`)
	motionElement    = regexp.MustCompile(`(?i)<(animate|animateMotion|animateTransform|set|script)\b`)
	outsideReference = regexp.MustCompile(`(?i)\b(href|src)=|url\([^#]`)
	elementID        = regexp.MustCompile(`\sid="([^"]*)"`)
)

// signInPage reads /login through the public listener, the only one that serves it.
func signInPage(t *testing.T) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", newPublic(t).server.URL+"/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/login = %d", res.StatusCode)
	}
	return res, string(raw)
}

// signInArt finds the drawing in a page, which holds exactly one.
func signInArt(t *testing.T, page string) string {
	t.Helper()
	found := signInArtElement.FindAllString(page, -1)
	if len(found) != 1 {
		t.Fatalf("the page holds %d drawings, want 1", len(found))
	}
	return found[0]
}

// wordsIn names what a drawing says rather than shows: an element that carries words or a
// picture, or text between its tags.
func wordsIn(drawing string) []string {
	found := wordElement.FindAllString(drawing, -1)
	if text := strings.TrimSpace(anyTag.ReplaceAllString(drawing, "")); text != "" {
		found = append(found, text)
	}
	return found
}

// repeatedIDs names the ids a page uses twice.  A second id would make the drawing's url()
// reference resolve to whichever came first.
func repeatedIDs(page string) []string {
	seen := map[string]int{}
	var repeated []string
	for _, m := range elementID.FindAllStringSubmatch(page, -1) {
		if seen[m[1]]++; seen[m[1]] == 2 {
			repeated = append(repeated, m[1])
		}
	}
	return repeated
}

// The checks below pass on a page that holds nothing wrong, so each is shown here to find what
// it looks for, on the kind of drawing it is there to refuse.
func TestSignInArtChecksFindWhatTheyLookFor(t *testing.T) {
	for drawing, want := range map[string]bool{
		`<svg><text x="1">a word</text></svg>`: true,
		`<svg><title></title></svg>`:           true,
		`<svg><image href="a.png"/></svg>`:     true,
		`<svg><g>loose</g></svg>`:              true,
		"<svg>\n  <path d=\"M0 0\"/>\n</svg>":  false,
	} {
		if got := len(wordsIn(drawing)) > 0; got != want {
			t.Errorf("words in %q = %v, want %v", drawing, got, want)
		}
	}
	for drawing, want := range map[string]bool{
		`<svg><animate attributeName="r"/></svg>`: true,
		`<svg><set attributeName="r"/></svg>`:     true,
		`<svg><path d="M0 0"/></svg>`:             false,
	} {
		if got := motionElement.MatchString(drawing); got != want {
			t.Errorf("motion in %q = %v, want %v", drawing, got, want)
		}
	}
	for drawing, want := range map[string]bool{
		`<image href="https://example.com/a.png"/>`:       true,
		`<path fill="url(https://example.com/a.svg#b)"/>`: true,
		`<path fill="url(#signin-hazard)"/>`:              false,
	} {
		if got := outsideReference.MatchString(drawing); got != want {
			t.Errorf("a reference outside %q = %v, want %v", drawing, got, want)
		}
	}
	for page, want := range map[string]int{
		`<a id="one"></a><b id="two"></b>`:                 0,
		`<a id="one"></a><b id="one"></b><i id="one"></i>`: 1,
	} {
		if got := len(repeatedIDs(page)); got != want {
			t.Errorf("%d repeated ids in %q, want %d", got, page, want)
		}
	}
}

// The drawing comes first in the panel, so that the brand and the pitch paint over it, and it
// keeps the frame that anchors it to the panel's right edge.
func TestSignInArtIsFirstInThePanel(t *testing.T) {
	_, page := signInPage(t)
	if !signInArtFirst.MatchString(page) {
		t.Error("the drawing is not the panel's first child")
	}
	opening := signInArtOpening.FindString(signInArt(t, page))
	for _, want := range []string{`data-testid="signin-art"`, `viewBox="0 0 1200 900"`, `preserveAspectRatio="xMaxYMid slice"`} {
		if !strings.Contains(opening, want) {
			t.Errorf("the drawing is missing %q", want)
		}
	}
}

// A message is rendered on the other side of the page, and the drawing stands as it does
// without one.
func TestSignInArtStaysBesideAMessage(t *testing.T) {
	const message = "A provider cannot be reached."
	var page bytes.Buffer
	if err := templates.ExecuteTemplate(&page, "login.html", loginView{Message: message}); err != nil {
		t.Fatal(err)
	}
	signInArt(t, page.String())
	main := strings.Index(page.String(), `<main class="signin">`)
	if main < 0 || !strings.Contains(page.String()[main:], message) {
		t.Errorf("the message is not in the sign-in column: %s", page.String())
	}
}

func TestSignInArtIsHiddenFromAssistiveTechnology(t *testing.T) {
	_, page := signInPage(t)
	opening := signInArtOpening.FindString(signInArt(t, page))
	for _, want := range []string{`aria-hidden="true"`, `focusable="false"`} {
		if !strings.Contains(opening, want) {
			t.Errorf("the drawing is missing %q", want)
		}
	}
}

// The policy allows no inline style, and the drawing's colours are presentation attributes,
// which it does allow.
func TestSignInArtHoldsNoStyleAttribute(t *testing.T) {
	_, page := signInPage(t)
	drawing := signInArt(t, page)
	for _, found := range inlineCode(drawing) {
		t.Errorf("the drawing holds %s", found)
	}
	if strings.Contains(drawing, "<style") {
		t.Error("the drawing holds a style element")
	}
}

func TestSignInArtHoldsNoText(t *testing.T) {
	_, page := signInPage(t)
	for _, found := range wordsIn(signInArt(t, page)) {
		t.Errorf("the drawing holds %q", found)
	}
}

func TestSignInArtIsStill(t *testing.T) {
	_, page := signInPage(t)
	if found := motionElement.FindString(signInArt(t, page)); found != "" {
		t.Errorf("the drawing holds %s", found)
	}
}

func TestSignInArtPatternIDIsUnique(t *testing.T) {
	_, page := signInPage(t)
	if got := strings.Count(page, `id="signin-hazard"`); got != 1 {
		t.Errorf("the pattern's id appears %d times, want 1", got)
	}
	if !strings.Contains(signInArt(t, page), `fill="url(#signin-hazard)"`) {
		t.Error("nothing in the drawing uses the pattern")
	}
	for _, id := range repeatedIDs(page) {
		t.Errorf("the page uses the id %q twice", id)
	}
}

// The header alone could stay the same while the drawing stopped working, so this also checks
// that the drawing needs nothing the policy would have to be widened for.
func TestSignInArtLeavesThePolicyUnchanged(t *testing.T) {
	res, page := signInPage(t)
	assertSecurityHeaders(t, "the sign-in page", res, true)
	if found := outsideReference.FindString(signInArt(t, page)); found != "" {
		t.Errorf("the drawing refers outside itself: %s", found)
	}
}
