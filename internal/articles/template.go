package articles

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Template reads the articles of a source whose format is known: an advisory that names its
// own record, an OSV entry, a CSAF document, a CVE record or a vendor's API, which says what
// the model would read from the prose, and more surely.  No model is asked, so a template
// costs no tokens and is not bounded by the budget.
type Template struct {
	// Name is how a source names its template, and how the extraction records who read it.
	Name string `json:"name"`
	// About says what it reads, for the settings page.
	About string `json:"about"`
	read  func(ctx context.Context, r records, item Item) (store.Extraction, error)
}

// Records are where the templates read the advisories' records.  An empty field is the
// public address; a test gives its own.
type Records struct {
	OSV, CVE, MSRC, RedHat, CISA, Ubuntu, Gentoo string
}

// The public addresses of the records.
const (
	osvAddress    = "https://api.osv.dev"
	cveAddress    = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
	msrcAddress   = "https://api.msrc.microsoft.com"
	redHatAddress = "https://security.access.redhat.com/data/csaf/v2/advisories"
	cisaAddress   = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"
	ubuntuAddress = "https://ubuntu.com/security/notices"
	gentooAddress = "https://security.gentoo.org/glsa"
)

// TemplateVersion names the templates' readings as PromptVersion names the model's, so that
// a reading made by a template is told from one made by a model.
const TemplateVersion = "template-1"

// readTimeout bounds the reading of one article's page or records: past it, the article is
// skipped, the attempt counted, and the reading goes on with the next.  A test shortens it.
var readTimeout = 45 * time.Second

// maxRecord bounds a record read: a CSAF document of a large distribution update runs to a
// few megabytes.
const maxRecord = 16 << 20

// templates are the templates a source may name.
var templates = []Template{
	{Name: "osv", About: "an advisory OSV publishes, named in the title: Debian's DSA and DLA, GitHub's GHSA", read: readOSV},
	{Name: "cve", About: "the CVE records the item names, read from the CVE program's list", read: readCVE},
	{Name: "msrc", About: "Microsoft's security update guide, read from its API", read: readMSRC},
	{Name: "redhat-csaf", About: "a Red Hat security advisory, read from its CSAF document", read: readRedHat},
	{Name: "cisa-csaf", About: "a CISA ICS advisory, read from its CSAF document", read: readCISA},
	{Name: "ubuntu-usn", About: "an Ubuntu security notice, read from its JSON record", read: readUSN},
	{Name: "gentoo-glsa", About: "a Gentoo security advisory, read from its XML record", read: readGLSA},
}

// Templates lists the templates a source may name.
func Templates() []Template { return slices.Clone(templates) }

// TemplateNamed answers the template of the name given.
func TemplateNamed(name string) (Template, bool) {
	i := slices.IndexFunc(templates, func(t Template) bool { return t.Name == name })
	if i < 0 {
		return Template{}, false
	}
	return templates[i], true
}

// records is what a template reads with: the addresses, and a GET bounded in size.
type records struct {
	Records
	get func(ctx context.Context, address string) ([]byte, error)
}

// at is the address given, or the public one where none is.
func at(given, public string) string {
	if given != "" {
		return strings.TrimSuffix(given, "/")
	}
	return public
}

// errNoRecord answers an item that names no record its template reads.
var errNoRecord = errors.New("the item names no record its template reads")

// records are the templates' means of reading, from the watch's client and addresses.
func (w *Watcher) records() records {
	return records{Records: w.Records, get: func(ctx context.Context, address string) ([]byte, error) {
		return fetch.Read(ctx, w.HTTP, address, maxRecord)
	}}
}

// templated has a source's template read an article, then matches what it read.  A failure
// counts against the article's attempts as a model's does, so a record never published ends
// the article failed rather than pending for good.
func (w *Watcher) templated(ctx context.Context, src Source, t Template, item Item, id int64, c *cycle) error {
	reading, cancel := context.WithTimeout(ctx, readTimeout)
	e, err := t.read(reading, w.records(), item)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			err = fmt.Errorf("its records took longer than %s to read: skipped", readTimeout)
		}
		w.Log.Error("reading an article by its template", "source", src.Name, "url", item.URL,
			"template", t.Name, "err", err)
		if err := w.Store.ArticleFailed(id, err, maxAttempts); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w", item.URL, err)
	}
	by := "template:" + t.Name
	if err := w.Store.ArticleExtracted(id, by, TemplateVersion, e); err != nil {
		return err
	}
	c.count(func() { c.templated++ })
	w.Log.Info("article read", "source", src.Name, "url", item.URL, "vulnerability", e.Vulnerability,
		"packages", len(e.Packages), "extractor", by, "prompt", TemplateVersion)
	if !e.Vulnerability {
		return nil
	}
	return w.matcher().MatchArticle(ctx, id, e)
}

// severityOf is a severity as a record words it, in the store's words: Red Hat's
// "Important" is high, a "Moderate" medium.
func severityOf(word string) string {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical":
		return store.SeverityCritical
	case "high", "important":
		return store.SeverityHigh
	case "medium", "moderate":
		return store.SeverityMedium
	case "low":
		return store.SeverityLow
	}
	return store.SeverityUnknown
}

// severityOfScore is the severity a CVSS base score falls in.
func severityOfScore(score float64) string {
	switch {
	case score >= 9:
		return store.SeverityCritical
	case score >= 7:
		return store.SeverityHigh
	case score >= 4:
		return store.SeverityMedium
	case score > 0:
		return store.SeverityLow
	}
	return store.SeverityUnknown
}

// worse is the worse of two severities.
func worse(a, b string) string {
	if rank(b) < rank(a) {
		return b
	}
	return a
}

// rank is a severity's place, the worst first.
func rank(severity string) int {
	if i := slices.Index(store.Severities, severity); i >= 0 {
		return i
	}
	return len(store.Severities)
}

// scoreOf reads a CVSS base score written as text, zero when it is none.
func scoreOf(text string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(text), 64)
	return f
}

// maxSummary bounds a summary taken from a record's description.
const maxSummary = 400

// summaryOf is the first sentence of a description, as plain text, at most maxSummary long.
func summaryOf(description string) string {
	text := strings.Join(strings.Fields(Text(description)), " ")
	if text == "" {
		text = strings.Join(strings.Fields(description), " ")
	}
	if i := strings.Index(text, ". "); i > 0 {
		text = text[:i+1]
	}
	if len(text) > maxSummary {
		text = strings.ToValidUTF8(text[:maxSummary], "") + "…"
	}
	return text
}

// addUnique appends what is not already there and is not empty.
func addUnique(list []string, values ...string) []string {
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

// firstMatch is the first match of a pattern in the texts given, in turn.
func firstMatch(pattern *regexp.Regexp, texts ...string) string {
	for _, t := range texts {
		if m := pattern.FindString(t); m != "" {
			return m
		}
	}
	return ""
}
