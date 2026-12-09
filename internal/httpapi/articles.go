package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
	"github.com/canarytech-io/saarbar/internal/quality"
	"github.com/canarytech-io/saarbar/internal/store"
)

// ArticleWatch describes the article watch: the model that reads the articles, and the
// sources and settings the settings page keeps, which the watch reads at each reading.
type ArticleWatch struct {
	// Extractor is the model that reads the articles, named as it is when asked: the
	// settings may change it while the server runs.
	Extractor interface{ Name() string }
	Kept      ArticleKeeper
	// Reader has the model read one article at once; nil where it cannot be asked.
	Reader interface {
		ReadArticle(ctx context.Context, id int64) error
	}
	// Drift says where config.yaml's articles section differs from the settings, which apply.
	Drift []string
}

// ArticleKeeper keeps the article watch's sources and how it reads them.
type ArticleKeeper interface {
	Load() (articles.Settings, error)
	Overview() (articles.Overview, error)
	SetSettings(in articles.SettingsInput, by string) error
	AddSource(ctx context.Context, in articles.SourceInput, by string) error
	ChangeSource(ctx context.Context, name string, in articles.SourceInput, by string) error
	RemoveSource(name string) error
	AddEngine(ctx context.Context, in articles.EngineInput, by string) error
	ChangeEngine(ctx context.Context, name string, in articles.EngineInput, by string) error
	RemoveEngine(name string) error
}

// ArticlesAnswer is what the article watch read and matched.
type ArticlesAnswer struct {
	Watch    ArticleWatchState    `json:"watch"`
	Matches  []store.ArticleMatch `json:"matches"`
	Articles []ScoredArticle      `json:"articles"`
	// Sources are the quality of each source, by its record over the last year.
	Sources []SourceScore `json:"sources"`
}

// ArticleWatchState says whether the article watch runs, and how.
type ArticleWatchState struct {
	Enabled bool     `json:"enabled"`
	Period  string   `json:"period,omitempty"`
	Sources []string `json:"sources,omitempty"`
	// Engines are the other servers whose articles are taken, a paused one left out.
	Engines   []string `json:"engines,omitempty"`
	Extractor string   `json:"extractor,omitempty"`
	Prefilter bool     `json:"prefilter,omitempty"`
}

// articles reads what a request asks for: the matches of one branch when it names a
// repository, of every branch otherwise, and the articles a model read.  It answers the
// request itself when that fails.
func (s *Server) articles(w http.ResponseWriter, r *http.Request) (ArticlesAnswer, bool) {
	v := r.URL.Query()
	limit, err := limitOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return ArticlesAnswer{}, false
	}
	since := v.Get("since")
	if since != "" {
		if _, err := store.ParseTime(since); err != nil {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("since %q is not an ISO-8601 UTC time", since))
			return ArticlesAnswer{}, false
		}
	}
	q := store.ArticleMatchQuery{Since: since, Limit: limit}
	if repository := v.Get("repository"); repository != "" {
		b, ok := s.branch(w, r, repository, v.Get("branch"))
		if !ok {
			return ArticlesAnswer{}, false
		}
		q.BranchID = b.ID
	}
	matches, err := s.Store.ArticleMatches(callerOf(r).scope(), q)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	read, err := s.Store.Articles(store.ArticleQuery{Read: true, Since: since, Limit: limit})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	if matches == nil {
		matches = []store.ArticleMatch{}
	}
	a, err := quality.Assess(s.Store, callerOf(r).scope(), time.Now())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	scored := make([]ScoredArticle, len(read))
	for i, art := range read {
		scored[i] = ScoredArticle{Article: art, Quality: a.Article(art)}
	}
	answer := ArticlesAnswer{Matches: matches, Articles: scored, Sources: sourceScores(a.Sources)}
	if a := s.ArticleWatch; a != nil {
		kept, err := a.Kept.Load()
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return ArticlesAnswer{}, false
		}
		if len(kept.Sources) > 0 || len(kept.Engines) > 0 {
			answer.Watch = ArticleWatchState{Enabled: true, Period: kept.Period.String(),
				Extractor: a.Extractor.Name(), Prefilter: kept.Prefilter}
			for _, src := range kept.Sources {
				answer.Watch.Sources = append(answer.Watch.Sources, src.Name)
			}
			for _, e := range kept.Engines {
				answer.Watch.Engines = append(answer.Watch.Engines, e.Name)
			}
		}
	}
	return answer, true
}

// handleArticles answers what the article watch read and matched: GET /v1/articles.
func (s *Server) handleArticles(w http.ResponseWriter, r *http.Request) {
	if answer, ok := s.articles(w, r); ok {
		writeJSON(w, http.StatusOK, answer)
	}
}

type articlesView struct {
	ArticlesAnswer
	Repository string
	Branch     string
	// CanRead offers to have the model read a pending or failed article at once: an
	// admin's, where the watch can be asked.
	CanRead bool
	pageHead
}

// handleArticlesDashboard shows what GET /v1/articles answers, in a page.
func (s *Server) handleArticlesDashboard(w http.ResponseWriter, r *http.Request) {
	answer, ok := s.articles(w, r)
	if !ok {
		return
	}
	view := articlesView{ArticlesAnswer: answer, Repository: r.URL.Query().Get("repository"),
		Branch: r.URL.Query().Get("branch"), pageHead: s.pageHead(),
		CanRead: callerOf(r).admin && s.ArticleWatch != nil && s.ArticleWatch.Reader != nil}
	if !answer.Watch.Enabled {
		view.Warning = "The article watch is off: no source is read and no engine taken from.  An admin adds one on the settings page."
	}
	s.render(w, r, "articles.html", view)
}
