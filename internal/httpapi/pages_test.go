package httpapi

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/canarytech-io/saarbar/internal/store"
)

var (
	scriptElement = regexp.MustCompile(`(?s)<script\b([^>]*)>(.*?)</script>`)
	eventHandler  = regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*["']`)
)

// inlineCode names what a page must not hold for the Content-Security-Policy to leave it
// working: a style attribute, an event handler, or a script with a body that is not data.
func inlineCode(page string) []string {
	var found []string
	if strings.Contains(page, "style=") {
		found = append(found, "a style attribute")
	}
	if m := eventHandler.FindString(page); m != "" {
		found = append(found, "an event handler:"+m)
	}
	for _, m := range scriptElement.FindAllStringSubmatch(page, -1) {
		if strings.TrimSpace(m[2]) != "" && !strings.Contains(m[1], `type="application/json"`) {
			found = append(found, "a script with a body: "+m[2][:min(len(m[2]), 40)])
		}
	}
	return found
}

func TestInlineCodeIsFound(t *testing.T) {
	for page, want := range map[string]bool{
		`<span style="width: 1%"></span>`:                       true,
		`<button onclick="go()">go</button>`:                    true,
		`<script>let a</script>`:                                true,
		`<script type="application/json">{"a": 1}</script>`:     false,
		`<script defer src="/static/layout.js"></script>`:       false,
		`<span data-width="87.3"></span> one = two, stylesheet`: false,
	} {
		if got := len(inlineCode(page)) > 0; got != want {
			t.Errorf("inline code in %q = %v, want %v", page, got, want)
		}
	}
}

// The templates are read as they stand, so that a branch of one no test renders is covered.
func TestTemplatesHoldNoInlineCode(t *testing.T) {
	err := fs.WalkDir(web, "web/templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(web, path)
		if err != nil {
			return err
		}
		for _, found := range inlineCode(string(body)) {
			t.Errorf("%s holds %s", path, found)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestScriptsSetNoStyleAttribute(t *testing.T) {
	err := fs.WalkDir(web, "web/static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") {
			return err
		}
		body, err := fs.ReadFile(web, path)
		if err != nil {
			return err
		}
		if strings.Contains(string(body), `setAttribute('style'`) || strings.Contains(string(body), `setAttribute("style"`) {
			t.Errorf("%s sets a style attribute, which the policy refuses", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A stray brace in a stylesheet makes the browser drop the rule after it without a word, as
// one did to the page header's for a release: every stylesheet's braces balance, outside its
// comments and strings.
func TestStylesheetBracesBalance(t *testing.T) {
	err := fs.WalkDir(web, "web/static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".css") {
			return err
		}
		body, err := fs.ReadFile(web, path)
		if err != nil {
			return err
		}
		if line, ok := bracesBalance(string(body)); !ok {
			t.Errorf("%s: the braces do not balance, from line %d", path, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for css, want := range map[string]bool{"a { b: c; }": true, "@media x { a { b: c; } }\n}": false,
		`a { content: "}"; } /* } */`: true, "a { b: c;": false} {
		if _, got := bracesBalance(css); got != want {
			t.Errorf("bracesBalance(%q) = %t, want %t", css, got, want)
		}
	}
}

// bracesBalance reports whether the braces of a stylesheet close as they open, outside its
// comments and strings, and if not the line where they first do not.
func bracesBalance(css string) (int, bool) {
	depth, line := 0, 1
	for i := 0; i < len(css); i++ {
		switch c := css[i]; {
		case c == '\n':
			line++
		case c == '/' && i+1 < len(css) && css[i+1] == '*':
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				return line, false
			}
			line += strings.Count(css[i:i+2+end], "\n")
			i += end + 3
		case c == '"' || c == '\'':
			end := strings.IndexByte(css[i+1:], c)
			if end < 0 {
				return line, false
			}
			i += end + 1
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth < 0 {
				return line, false
			}
		}
	}
	return line, depth == 0
}

func TestBarsAreSizedInNumbers(t *testing.T) {
	bar := funcs["barWidth"].(func(*int) int)
	value := func(n int) *int { return &n }
	for _, c := range []struct {
		in   *int
		want int
	}{{nil, 0}, {value(0), 0}, {value(42), 42}, {value(100), 100}, {value(150), 100}, {value(-5), 0}} {
		if got := bar(c.in); got != c.want {
			t.Errorf("barWidth(%v) = %d, want %d", c.in, got, c.want)
		}
	}
	epss := funcs["epssWidth"].(func(*store.Exploitation) float64)
	for _, c := range []struct {
		in   *store.Exploitation
		want float64
	}{{nil, 0}, {&store.Exploitation{}, 0}, {&store.Exploitation{EPSS: &store.EPSS{Score: 0.8734}}, 87.3},
		{&store.Exploitation{EPSS: &store.EPSS{Score: 1}}, 100}} {
		if got := epss(c.in); got != c.want {
			t.Errorf("epssWidth(%+v) = %v, want %v", c.in, got, c.want)
		}
	}
}

const favicon = `<link rel="icon" type="image/svg+xml" href="/static/appicon.svg">`

// The icon is served as the image it is, revalidated as every other asset is.
func TestTheIconIsServed(t *testing.T) {
	ts, _, _ := setup(t)
	res, raw := send(t, "GET", ts.URL+"/static/appicon.svg", token, "")
	if res.StatusCode != http.StatusOK || res.Header.Get("ETag") == "" ||
		!strings.HasPrefix(res.Header.Get("Content-Type"), "image/svg+xml") {
		t.Errorf("icon = %d, %q, tag %q", res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("ETag"))
	}
	if !strings.Contains(string(raw), "<svg") {
		t.Error("the icon holds no image")
	}
	// It is the centre of the sign-in drawing, in the drawing's own colours.
	for _, colour := range []string{"#C4B5FF", "#D6FF4F", "#0B0B0F", "#FFB8E0"} {
		if !strings.Contains(string(raw), colour) {
			t.Errorf("the icon lacks the drawing's %s", colour)
		}
	}
}

// The sign-in page is the one page that does not use the layout, and only the public listener
// serves it.  It takes the icon as its favicon, but shows the word alone, the drawing the icon
// comes from being beside it.
func TestTheSignInPageDeclaresTheIcon(t *testing.T) {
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
	page := string(raw)
	for _, want := range []string{favicon, `<span class="signin-brand" data-testid="signin-brand">sårbar</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the sign-in page is missing %q", want)
		}
	}
	if strings.Count(page, "/static/appicon.svg") != 1 {
		t.Error("the sign-in page shows the icon beside the favicon")
	}
	for _, found := range inlineCode(page) {
		t.Errorf("the sign-in page holds %s", found)
	}
}

// Every page the server renders holds no inline code, declares the favicon, shows the brand
// mark, carries its bars as data, and has data blocks a script can parse.
func TestRenderedPagesHoldNoInlineCode(t *testing.T) {
	ts, s, _ := setup(t)
	b, _ := s.FindBranch("acme-api", "main")
	complete(t, s, b, store.Finding{OSVID: "GHSA-1", Aliases: []string{"CVE-2026-1"}, Ecosystem: "npm",
		Package: "lodash", Version: "4.17.20", FixedVersion: "4.17.21", Severity: store.SeverityHigh, Summary: "Prototype pollution"})
	if _, err := s.ReplaceEPSS(func(add func(string, store.EPSS) error) error {
		return add("CVE-2026-1", store.EPSS{Score: 0.8734})
	}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/dashboard":                   `data-grow="1"`,
		"/dashboard/acme-api/main":     `data-grow="1"`,
		"/threats":                     `data-width="87.3"`,
		"/threats/CVE-2026-1":          `data-width="87.3"`,
		"/advisories":                  "",
		"/articles":                    "",
		"/reports/weekly":              "",
		"/inventory":                   "",
		"/machines":                    `id="machine-open"`,
		"/research":                    "",
		"/ask":                         "",
		"/access":                      `id="roles-data"`,
		"/projects":                    "",
		"/glossary":                    "",
		"/api":                         "",
		"/graph?asset=acme-api%2Fmain": "",
	} {
		res, raw := send(t, "GET", ts.URL+path, token, "")
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s = %d", path, res.StatusCode)
			continue
		}
		page := string(raw)
		for _, found := range inlineCode(page) {
			t.Errorf("%s holds %s", path, found)
		}
		for _, want := range []string{want, favicon, `data-testid="sidebar-brand-mark"`, `id="sidebar-collapse"`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s is missing %q", path, want)
			}
		}
		for _, m := range scriptElement.FindAllStringSubmatch(page, -1) {
			if strings.Contains(m[1], `type="application/json"`) && !json.Valid([]byte(m[2])) {
				t.Errorf("%s holds a data block that is not JSON: %s", path, m[2])
			}
		}
	}
	// A threat's detail, fetched into the threats page when its line unfolds, follows the
	// same rule: it is put in the page as it comes.
	res, raw := send(t, "GET", ts.URL+"/threats/CVE-2026-1/detail", token, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `class="triage-form"`) {
		t.Errorf("the detail = %d", res.StatusCode)
	}
	for _, found := range inlineCode(string(raw)) {
		t.Errorf("the detail holds %s", found)
	}
	if strings.Contains(string(raw), "<script") {
		t.Error("the detail holds a script, which the page it is put in would not run")
	}
}
