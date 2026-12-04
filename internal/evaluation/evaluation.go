// Package evaluation measures the intelligence against a versioned, labeled corpus, in
// testdata/evaluation: whether a branch is affected (the version comparison and the
// maturity rules), which articles tell one story (the source families), and what a
// question retrieves (the evidence /ask gives a model).  Every figure it reports names the
// corpus version and the policies it was measured under, and no figure is claimed without
// one.  The model-dependent measures, the extraction's and the answers' citations, need a
// model and are measured by the live corpus of internal/articles.
package evaluation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Corpus is the labeled corpus, each part with its version.
type Corpus struct {
	Applicability ApplicabilityCorpus
	Families      FamiliesCorpus
	Retrieval     RetrievalCorpus
}

// Load reads the corpus in a directory.
func Load(dir string) (Corpus, error) {
	var c Corpus
	for name, into := range map[string]any{"applicability.json": &c.Applicability, "families.json": &c.Families,
		"retrieval.json": &c.Retrieval} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return c, err
		}
		if err := json.Unmarshal(body, into); err != nil {
			return c, fmt.Errorf("%s: %w", name, err)
		}
	}
	return c, nil
}

// Report is what one run measured.
type Report struct {
	Applicability ApplicabilityReport
	Families      FamiliesReport
	Retrieval     RetrievalReport
}

// Run measures every part of the corpus.
func Run(c Corpus, highQuality int, scratch string) (Report, error) {
	var r Report
	var err error
	r.Applicability = Applicability(c.Applicability, highQuality)
	r.Families = Families(c.Families)
	if r.Retrieval, err = Retrieval(c.Retrieval, highQuality, scratch); err != nil {
		return r, err
	}
	return r, nil
}

// String writes the report for a reader.
func (r Report) String() string {
	var b strings.Builder
	r.Applicability.write(&b)
	b.WriteString("\n")
	r.Families.write(&b)
	b.WriteString("\n")
	r.Retrieval.write(&b)
	return b.String()
}

func ratio(n, d int) float64 {
	if d == 0 {
		return 1
	}
	return float64(n) / float64(d)
}

func pct(v float64) string { return fmt.Sprintf("%.1f%%", 100*v) }
