package httpapi

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The pages hold to one design system: what a theme declares, what the stylesheet may write
// as a literal, and how a dialog, a button and a question before deleting are made.  These
// tests keep a new rule, page or theme from drifting from it unnoticed.

// tokens are the custom properties a stylesheet declares in a block, by name.
var tokenDeclaration = regexp.MustCompile(`(?m)^\s*(--[a-z0-9-]+)\s*:`)

func readAsset(t *testing.T, path string) string {
	t.Helper()
	body, err := fs.ReadFile(embedded, path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// The themes the pages link and offer are the files under static/themes, each once.
func TestEveryThemeFileIsOfferedAndEveryOfferHasAFile(t *testing.T) {
	entries, err := fs.ReadDir(embedded, "static/themes")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		files = append(files, strings.TrimSuffix(e.Name(), ".css"))
	}
	offered := slices.Clone(themeNames)
	slices.Sort(files)
	slices.Sort(offered)
	if !slices.Equal(files, offered) {
		t.Errorf("theme files %v, offered %v", files, offered)
	}
	if themeNames[0] != "light" {
		t.Errorf("the first theme linked is %s: light must come first, its rule holding a root that names none", themeNames[0])
	}
}

// Every theme declares every token the light theme does, in its own block, so that no theme
// takes another's value without meaning to: the light theme's rule also holds a bare root, and
// a token only it declares there reaches every theme.  A theme may declare a token beyond
// them only where the stylesheet reads it with a fallback, for the themes that leave it out.
func TestEveryThemeDeclaresTheSameTokens(t *testing.T) {
	declared := func(name string) []string {
		css := readAsset(t, "static/themes/"+name+".css")
		// The theme's own block is the first; the blocks after it narrow a part of the page.
		block := css[:strings.Index(css, "}")]
		var names []string
		for _, m := range tokenDeclaration.FindAllStringSubmatch(block, -1) {
			names = append(names, m[1])
		}
		slices.Sort(names)
		return slices.Compact(names)
	}
	light := declared("light")
	css := readAsset(t, "static/app.css")
	for _, name := range themeNames[1:] {
		got := declared(name)
		for _, n := range light {
			if !slices.Contains(got, n) {
				t.Errorf("%s leaves %s to the light theme's", name, n)
			}
		}
		for _, n := range got {
			if !slices.Contains(light, n) && !strings.Contains(css, "var("+n+", ") {
				t.Errorf("%s declares %s, which the stylesheet reads with no fallback for the other themes", name, n)
			}
		}
	}
}

// The stylesheet writes colours, radii of a pill and layers through tokens.  A literal colour
// stands only where a token is declared, in a :root block of the values every theme shares.
func TestTheStylesheetWritesThroughTokens(t *testing.T) {
	css := readAsset(t, "static/app.css")
	css = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(css, "")
	// The values a token takes are declarations of a custom property; anything else is a rule.
	rules := regexp.MustCompile(`(?m)--[a-z0-9-]+\s*:[^;]*;`).ReplaceAllString(css, "")
	// A data URL draws an icon in black, which the mask takes only the shape of.
	rules = regexp.MustCompile(`url\("data:[^"]*"\)`).ReplaceAllString(rules, "")
	for _, c := range []struct {
		what string
		re   *regexp.Regexp
	}{
		{"a hex colour", regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)},
		{"a pill's radius", regexp.MustCompile(`999px`)},
		{"a numbered layer", regexp.MustCompile(`z-index:\s*[0-9]`)},
	} {
		for _, m := range c.re.FindAllString(rules, -1) {
			t.Errorf("app.css writes %s, %s, where a token belongs", c.what, m)
		}
	}
}

// A question before an action that cannot be taken back is the page's own dialog,
// confirmAction, in the theme, never the browser's confirm.
func TestNoScriptAsksThroughTheBrowser(t *testing.T) {
	native := regexp.MustCompile(`(^|[^.\w])(window\.)?confirm\(`)
	err := fs.WalkDir(embedded, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") {
			return err
		}
		for i, line := range strings.Split(readAsset(t, path), "\n") {
			if native.MatchString(line) {
				t.Errorf("%s:%d asks through the browser: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Every dialog of every page is a .modal, styled by its class rather than by a list of
// dialogs, and its buttons are .btn.  The finder alone is a palette of its own.
func TestEveryDialogIsAModal(t *testing.T) {
	dialog := regexp.MustCompile(`<dialog\b[^>]*>`)
	button := regexp.MustCompile(`<button\b[^>]*>`)
	err := fs.WalkDir(embedded, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		page := readAsset(t, path)
		for _, m := range dialog.FindAllString(page, -1) {
			if !strings.Contains(m, `id="finder"`) && !regexp.MustCompile(`class="modal\b`).MatchString(m) {
				t.Errorf("%s: %s is no .modal", path, m)
			}
		}
		for _, m := range button.FindAllString(page, -1) {
			if !regexp.MustCompile(`class="[^"]*\b(btn|icon-btn|link|fold|row-add)\b`).MatchString(m) &&
				!regexp.MustCompile(`id="(sidebar-toggle|finder-open|projects-toggle|account-open|sidebar-collapse|older|newer|reload-notice)"|role="(tab|menuitem)"|data-view=|data-kind=|data-method=|data-mode=`).MatchString(m) {
				t.Errorf("%s: %s takes none of the button classes", path, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
