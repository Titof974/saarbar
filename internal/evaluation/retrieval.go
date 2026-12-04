package evaluation

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// RetrievalCorpus is a fixture of branches, findings and articles, and questions labeled
// with the threats their evidence should hold.
type RetrievalCorpus struct {
	Version   string            `json:"version"`
	Labeled   string            `json:"labeled"`
	Branches  []FixtureBranch   `json:"branches"`
	Articles  []FixtureArticle  `json:"articles"`
	Questions []LabeledQuestion `json:"questions"`
}

// FixtureBranch is a branch and what its check found.
type FixtureBranch struct {
	Repository string           `json:"repository"`
	Branch     string           `json:"branch"`
	Findings   []FixtureFinding `json:"findings"`
}

// FixtureFinding is a vulnerability a check found.
type FixtureFinding struct {
	OSV       string   `json:"osv"`
	Aliases   []string `json:"aliases"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Fixed     string   `json:"fixed"`
	Severity  string   `json:"severity"`
	Summary   string   `json:"summary"`
}

// FixtureArticle is an article a model read, matched to a branch when one is named.
type FixtureArticle struct {
	ID        string   `json:"id"`
	Branch    string   `json:"branch"`
	Source    string   `json:"source"`
	Title     string   `json:"title"`
	URL       string   `json:"url"`
	Summary   string   `json:"summary"`
	IDs       []string `json:"ids"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Fixed     string   `json:"fixed"`
}

// LabeledQuestion is a question and the threats its evidence should hold, none for a
// question about what is not there.
type LabeledQuestion struct {
	Q        string   `json:"q"`
	Relevant []string `json:"relevant"`
	Note     string   `json:"note"`
}

// K is how many of the threats retrieved are judged.
const K = 5

// RetrievalReport is what the questions retrieved.
type RetrievalReport struct {
	Version string
	Results []RetrievalResult
	// RecallAtK, PrecisionAtK and MRR are over the questions that have relevant threats;
	// FalseEvidence counts the questions about what is not there that retrieved some.
	RecallAtK, PrecisionAtK, MRR float64
	FalseEvidence                int
}

// RetrievalResult is one question's threats, as ranked.
type RetrievalResult struct {
	Question  LabeledQuestion
	Retrieved []string
	Found     []string
}

// Retrieval builds the fixture in a store under scratch and asks each question of the
// retrieval, without a model, the graph or the embeddings: identifiers, structure and
// words alone.
func Retrieval(c RetrievalCorpus, highQuality int, scratch string) (RetrievalReport, error) {
	r := RetrievalReport{Version: c.Version}
	s, err := store.Open(filepath.Join(scratch, "retrieval.db"))
	if err != nil {
		return r, err
	}
	defer s.Close()
	checks := map[string]int64{}
	branchIDs := map[string]int64{}
	for _, fb := range c.Branches {
		repo, err := s.EnsureRepository(store.Unassigned, fb.Repository, "https://git.example.org/"+fb.Repository)
		if err != nil {
			return r, err
		}
		if _, err := s.AddBranch(repo, fb.Branch, nil); err != nil {
			return r, err
		}
		b, err := s.FindBranch(fb.Repository, fb.Branch)
		if err != nil {
			return r, err
		}
		check, err := s.QueueCheck(b.ID, store.TriggerSchedule)
		if err != nil {
			return r, err
		}
		var result store.Result
		result.Revision = "evaluation"
		for _, f := range fb.Findings {
			result.Findings = append(result.Findings, store.Finding{OSVID: f.OSV, Aliases: f.Aliases, Ecosystem: f.Ecosystem,
				Package: f.Package, Version: f.Version, FixedVersion: f.Fixed, Severity: f.Severity, Summary: f.Summary})
			result.Packages = append(result.Packages, store.Package{Ecosystem: f.Ecosystem, Name: f.Package, Version: f.Version})
		}
		for _, a := range c.Articles {
			if a.Branch == fb.Repository+"/"+fb.Branch {
				result.Packages = append(result.Packages, store.Package{Ecosystem: a.Ecosystem, Name: a.Package, Version: a.Version})
			}
		}
		if err := s.CompleteCheck(check, result); err != nil {
			return r, err
		}
		key := fb.Repository + "/" + fb.Branch
		checks[key], branchIDs[key] = check, b.ID
	}
	for _, a := range c.Articles {
		id, err := s.AddArticle(store.Article{Source: a.Source, GUID: a.ID, Title: a.Title, URL: a.URL, State: store.ArticlePending})
		if err != nil {
			return r, err
		}
		if err := s.ArticleExtracted(id, "evaluation", "fixture", store.Extraction{Vulnerability: true, Summary: a.Summary,
			IDs: a.IDs, Packages: []store.ArticlePackage{{Ecosystem: a.Ecosystem, Name: a.Package, Fixed: a.Fixed}}}); err != nil {
			return r, err
		}
		if a.Branch != "" {
			if _, _, err := s.RecordArticleMatch(store.ArticleMatch{ArticleID: id, BranchID: branchIDs[a.Branch],
				CheckID: checks[a.Branch], Ecosystem: a.Ecosystem, Package: a.Package, Version: a.Version,
				FixedVersion: a.Fixed}); err != nil {
				return r, err
			}
		}
	}
	return askCorpus(s, c, highQuality, r)
}

// askCorpus asks the corpus's questions of what was loaded, and scores what comes back.
func askCorpus(s *store.Store, c RetrievalCorpus, highQuality int, r RetrievalReport) (RetrievalReport, error) {
	engine := &rag.Engine{Store: s, HighQuality: highQuality, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var recall, precision, rr float64
	var judged int
	for _, q := range c.Questions {
		a, err := engine.Ask(context.Background(), store.Everywhere, q.Q, "")
		if err != nil {
			return r, fmt.Errorf("%q: %w", q.Q, err)
		}
		res := RetrievalResult{Question: q, Retrieved: a.Context.Threats}
		top := res.Retrieved[:min(K, len(res.Retrieved))]
		if len(q.Relevant) == 0 {
			if len(top) > 0 {
				r.FalseEvidence++
			}
			r.Results = append(r.Results, res)
			continue
		}
		judged++
		first := 0
		for i, id := range top {
			if slices.Contains(q.Relevant, id) {
				res.Found = append(res.Found, id)
				if first == 0 {
					first = i + 1
				}
			}
		}
		recall += ratio(len(res.Found), len(q.Relevant))
		if len(top) > 0 {
			precision += float64(len(res.Found)) / float64(len(top))
		}
		if first > 0 {
			rr += 1 / float64(first)
		}
		r.Results = append(r.Results, res)
	}
	if judged > 0 {
		r.RecallAtK, r.PrecisionAtK, r.MRR = recall/float64(judged), precision/float64(judged), rr/float64(judged)
	}
	return r, nil
}

func (r RetrievalReport) write(b *strings.Builder) {
	fmt.Fprintf(b, "Retrieval, corpus version %s, policy %s, without the graph, the embeddings or a model: %d questions\n",
		r.Version, rag.Policy, len(r.Results))
	for _, res := range r.Results {
		mark := "  "
		if len(res.Found) < len(res.Question.Relevant) || (len(res.Question.Relevant) == 0 && len(res.Retrieved) > 0) {
			mark = "✗ "
		}
		fmt.Fprintf(b, "%s%-52q want %v, got %v\n", mark, res.Question.Q, res.Question.Relevant,
			res.Retrieved[:min(K, len(res.Retrieved))])
	}
	fmt.Fprintf(b, "recall@%d %s, precision@%d %s, MRR %.2f; questions about what is not there answered with evidence: %d\n",
		K, pct(r.RecallAtK), K, pct(r.PrecisionAtK), r.MRR, r.FalseEvidence)
}
