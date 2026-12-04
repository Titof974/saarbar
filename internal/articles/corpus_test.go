package articles

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/logging"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The corpus is a set of real articles, each labeled with what a careful reader takes from
// it under the prompt's own rules: whether it reports a vulnerability in a package of a
// registry, the ids it gives, and the packages it says are affected with their fix.  It
// holds the addresses of the articles and not their text, which is their publishers': the
// text is fetched when the corpus is run, and kept in a cache outside the repository.
const corpusFile = "../../testdata/extraction/corpus.json"

type corpus struct {
	// Version names the labels: a result is quoted with the version it was measured on.
	Version string `json:"version"`
	// Labeled says who labeled the cases and how.
	Labeled string       `json:"labeled"`
	Cases   []corpusCase `json:"cases"`
}

type corpusCase struct {
	Name      string `json:"name"`
	Source    string `json:"source"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	Published string `json:"published,omitempty"`
	// Vulnerability, IDs and Packages are the expected answer.  IDs are those the article
	// gives the vulnerability; an answer missing one has missed it.
	Vulnerability bool              `json:"vulnerability"`
	IDs           []string          `json:"ids,omitempty"`
	Packages      []expectedPackage `json:"packages,omitempty"`
	// Tolerated are packages a careful reader may also report: named affected in passing,
	// or the same project under another registry name.  Reporting one is not counted
	// against the answer, and missing one is not either.
	Tolerated []string `json:"tolerated,omitempty"`
	// Note says why the case is labeled as it is, where that is not obvious.
	Note string `json:"note,omitempty"`
}

type expectedPackage struct {
	// Ecosystem is empty when the article does not make it clear, and then any is right.
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	// Fixed is the first fixed version the article states; empty when it states none, in
	// which case an answer giving one has invented it.  A fix shipped on several branches
	// is written 12.68.0|13.29.0, and any of them is right.
	Fixed string `json:"fixed"`
}

func loadCorpus(t *testing.T) corpus {
	t.Helper()
	raw, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		t.Fatalf("%s: %v", corpusFile, err)
	}
	return c
}

func TestTheCorpusIsWellFormed(t *testing.T) {
	c := loadCorpus(t)
	if c.Version == "" || c.Labeled == "" || len(c.Cases) == 0 {
		t.Fatalf("version %q, labeled %q, %d cases", c.Version, c.Labeled, len(c.Cases))
	}
	names := map[string]bool{}
	for _, k := range c.Cases {
		if k.Name == "" || names[k.Name] {
			t.Errorf("case %q: every case needs a name of its own", k.Name)
		}
		names[k.Name] = true
		if !strings.HasPrefix(k.URL, "https://") || k.Title == "" || k.Source == "" {
			t.Errorf("case %s: needs a source, a title and an https address", k.Name)
		}
		if !k.Vulnerability && len(k.Packages) > 0 {
			t.Errorf("case %s: packages without a vulnerability", k.Name)
		}
		for _, p := range k.Packages {
			if p.Name == "" || !slices.Contains(Ecosystems, p.Ecosystem) {
				t.Errorf("case %s: package %+v is not one the schema allows", k.Name, p)
			}
		}
		if k.Published != "" {
			if _, err := time.Parse(time.DateOnly, k.Published); err != nil {
				t.Errorf("case %s: published %q is not a day", k.Name, k.Published)
			}
		}
	}
}

// grade is how an answer compares with a case's labels.
type grade struct {
	vulnerability bool // the answer says what the label says
	// Packages: found are expected and reported, missed expected and not reported, extra
	// reported and neither expected nor tolerated.
	found, missed, extra []string
	// fixes counts the found packages whose fix the answer gives right, among checked:
	// those whose label states a fix, or states none and the answer invents one.
	fixes, checked int
	// ids found among those the label gives.
	ids, idsExpected int
}

// normalise compares package names without case, and a Perl module's name with its CPAN
// distribution's: IO::Compress::Brotli is IO-Compress-Brotli.
func normalise(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "::", "-")
}

func score(k corpusCase, e store.Extraction) grade {
	g := grade{vulnerability: e.Vulnerability == k.Vulnerability}
	if k.Vulnerability {
		g.idsExpected = len(k.IDs)
	}
	for _, id := range k.IDs[:g.idsExpected] {
		if slices.ContainsFunc(e.IDs, func(got string) bool { return strings.EqualFold(got, id) }) {
			g.ids++
		}
	}
	matched := make([]bool, len(e.Packages))
	for _, want := range k.Packages {
		i := slices.IndexFunc(e.Packages, func(p store.ArticlePackage) bool {
			return normalise(p.Name) == normalise(want.Name) && (want.Ecosystem == "" || p.Ecosystem == want.Ecosystem)
		})
		label := cmp.Or(want.Ecosystem, "?") + ":" + want.Name
		if i < 0 {
			g.missed = append(g.missed, label)
			continue
		}
		matched[i] = true
		g.found = append(g.found, label)
		if got := strings.TrimPrefix(e.Packages[i].Fixed, "v"); want.Fixed != "" || got != "" {
			g.checked++
			if slices.ContainsFunc(strings.Split(want.Fixed, "|"), func(f string) bool { return strings.TrimPrefix(f, "v") == got }) {
				g.fixes++
			}
		}
	}
	for i, p := range e.Packages {
		if matched[i] || slices.ContainsFunc(k.Tolerated, func(n string) bool { return normalise(n) == normalise(p.Name) }) {
			continue
		}
		label := cmp.Or(p.Ecosystem, "?") + ":" + p.Name
		// Several versions of one package are one package reported.
		if !slices.Contains(g.extra, label) && !slices.Contains(g.found, label) {
			g.extra = append(g.extra, label)
		}
	}
	return g
}

func TestScore(t *testing.T) {
	k := corpusCase{Vulnerability: true, IDs: []string{"CVE-2026-1"},
		Packages: []expectedPackage{{Ecosystem: "PyPI", Name: "Brotli", Fixed: "1.1.9|1.2.0"},
			{Ecosystem: "", Name: "IO-Compress-Brotli"}, {Ecosystem: "npm", Name: "cdxgen"}},
		Tolerated: []string{"brotlicffi"}}
	g := score(k, store.Extraction{Vulnerability: true, IDs: []string{"cve-2026-1", "CVE-9"},
		Packages: []store.ArticlePackage{
			{Ecosystem: "PyPI", Name: "brotli", Fixed: "1.2.0"},
			{Ecosystem: "PyPI", Name: "brotlicffi", Fixed: "1.2.0.0"},
			{Ecosystem: "", Name: "IO::Compress::Brotli", Fixed: "0.020"}, // invented
			{Ecosystem: "PyPI", Name: "cdxgen"},                           // the wrong registry
			{Ecosystem: "", Name: "Node.js"},
			{Ecosystem: "", Name: "Node.js", Fixed: "22.1"},
		}})
	if !g.vulnerability || g.ids != 1 || g.idsExpected != 1 {
		t.Errorf("grade = %+v", g)
	}
	if strings.Join(g.found, " ") != "PyPI:Brotli ?:IO-Compress-Brotli" || strings.Join(g.missed, " ") != "npm:cdxgen" ||
		strings.Join(g.extra, " ") != "PyPI:cdxgen ?:Node.js" {
		t.Errorf("found %v, missed %v, extra %v", g.found, g.missed, g.extra)
	}
	if g.fixes != 1 || g.checked != 2 {
		t.Errorf("fixes %d of %d, want the invented one counted wrong", g.fixes, g.checked)
	}
}

// articleText returns the text the watch would give a model for the case, fetched once and
// kept in the cache.
func articleText(ctx context.Context, client *http.Client, cache string, k corpusCase) (string, error) {
	sum := sha256.Sum256([]byte(k.URL))
	path := filepath.Join(cache, hex.EncodeToString(sum[:8])+".txt")
	if b, err := os.ReadFile(path); err == nil {
		return string(b), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "saarbar/"+logging.Version)
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", k.URL, res.Status)
	}
	page, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return "", err
	}
	text := Text(string(page))
	if len(text) > maxText {
		text = strings.ToValidUTF8(text[:maxText], "") + "\n[the rest of the page is left out]"
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	return text, os.WriteFile(path, []byte(text), 0o644)
}

// corpusExtractor is the extractor SAARBAR_CORPUS names, set up as the live tests set
// theirs up.
func corpusExtractor(t *testing.T) Extractor {
	timeout := &http.Client{Timeout: 10 * time.Minute}
	switch kind := os.Getenv("SAARBAR_CORPUS"); kind {
	case "openai":
		return &OpenAI{URL: cmp.Or(os.Getenv("SAARBAR_OPENAI_URL"), "http://localhost:8080/v1"),
			Model: os.Getenv("SAARBAR_OPENAI_MODEL"), APIKey: os.Getenv("SAARBAR_OPENAI_KEY"),
			Effort: cmp.Or(os.Getenv("SAARBAR_OPENAI_EFFORT"), "low"), Context: 32768, HTTP: timeout}
	case "ollama":
		return &Ollama{URL: cmp.Or(os.Getenv("SAARBAR_OLLAMA_URL"), "http://localhost:11434"),
			Model: os.Getenv("SAARBAR_OLLAMA_MODEL"), Context: 32768, HTTP: timeout}
	case "claude":
		return NewClaude(cmp.Or(os.Getenv("SAARBAR_CLAUDE_MODEL"), "claude-opus-5-5"), "", "")
	default:
		t.Fatalf("SAARBAR_CORPUS %q is none of openai, ollama and claude", kind)
		return nil
	}
}

// TestCorpus has a model read every article of the corpus and grades its answers, when
// SAARBAR_CORPUS names the kind of extractor: openai, ollama or claude, set up by the
// variables the live tests read.  SAARBAR_CORPUS=fetch only fetches the articles into the
// cache, SAARBAR_CORPUS_CACHE, by default the user's cache directory.  SAARBAR_CORPUS_PAUSE,
// a duration, waits between articles, so that a GPU shared with others cools between them.
func TestCorpus(t *testing.T) {
	kind := os.Getenv("SAARBAR_CORPUS")
	if kind == "" {
		t.Skip("SAARBAR_CORPUS is not set")
	}
	c := loadCorpus(t)
	cache := os.Getenv("SAARBAR_CORPUS_CACHE")
	if cache == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			t.Fatal(err)
		}
		cache = filepath.Join(dir, "saarbar", "corpus")
	}
	ctx := context.Background()
	client := &http.Client{Timeout: time.Minute}
	var x Extractor
	if kind != "fetch" {
		x = corpusExtractor(t)
	}
	var pause time.Duration
	if p := os.Getenv("SAARBAR_CORPUS_PAUSE"); p != "" {
		var err error
		if pause, err = time.ParseDuration(p); err != nil {
			t.Fatalf("SAARBAR_CORPUS_PAUSE %q: %v", p, err)
		}
	}
	var total grade
	var right, read, failed int
	var elapsed time.Duration
	for _, k := range c.Cases {
		text, err := articleText(ctx, client, cache, k)
		if err != nil {
			t.Logf("%-28s cannot be fetched: %v", k.Name, err)
			failed++
			continue
		}
		if x == nil {
			sum := sha256.Sum256([]byte(k.URL))
			t.Logf("%-28s %6d characters, %s", k.Name, len(text), hex.EncodeToString(sum[:8])+".txt")
			continue
		}
		if read+failed > 0 {
			time.Sleep(pause)
		}
		var published time.Time
		if k.Published != "" {
			published, _ = time.Parse(time.DateOnly, k.Published)
		}
		start := time.Now()
		e, err := x.Extract(ctx, input(k.Source, Item{URL: k.URL, Title: k.Title, Published: published}, fit(32768, text)))
		took := time.Since(start)
		if err != nil {
			t.Logf("%-28s failed after %s: %v", k.Name, took.Round(time.Second), err)
			failed++
			continue
		}
		read++
		elapsed += took
		g := score(k, e)
		if g.vulnerability {
			right++
		}
		total.found = append(total.found, g.found...)
		total.missed = append(total.missed, g.missed...)
		total.extra = append(total.extra, g.extra...)
		total.fixes += g.fixes
		total.checked += g.checked
		total.ids += g.ids
		total.idsExpected += g.idsExpected
		mark := "ok"
		if !g.vulnerability || len(g.missed) > 0 || len(g.extra) > 0 || g.fixes != g.checked || g.ids != g.idsExpected {
			mark = "MISS"
		}
		t.Logf("%-28s %-4s %5s  vulnerability %v (said %v)  found %v  missed %v  extra %v  fixes %d/%d  ids %d/%d",
			k.Name, mark, took.Round(time.Second), k.Vulnerability, e.Vulnerability, g.found, g.missed, g.extra,
			g.fixes, g.checked, g.ids, g.idsExpected)
	}
	if x == nil {
		t.Logf("%d articles in %s, %d could not be fetched", len(c.Cases)-failed, cache, failed)
		return
	}
	ratio := func(n, d int) string {
		if d == 0 {
			return "—"
		}
		return fmt.Sprintf("%d/%d (%.0f%%)", n, d, 100*float64(n)/float64(d))
	}
	reported := len(total.found) + len(total.extra)
	t.Logf("corpus %s, %s, prompt %s: %d articles read, %d failed, %s each on average",
		c.Version, x.Name(), PromptVersion, read, failed, (elapsed / time.Duration(max(read, 1))).Round(time.Second))
	t.Logf("  vulnerability right  %s", ratio(right, read))
	t.Logf("  package recall       %s", ratio(len(total.found), len(total.found)+len(total.missed)))
	t.Logf("  package precision    %s", ratio(len(total.found), reported))
	t.Logf("  fixes right          %s", ratio(total.fixes, total.checked))
	t.Logf("  ids found            %s", ratio(total.ids, total.idsExpected))
}
