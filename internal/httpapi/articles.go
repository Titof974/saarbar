package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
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
	Export() (articles.SourceFile, error)
	Import(f articles.SourceFile, by string) (articles.Imported, error)
	AddEngine(ctx context.Context, in articles.EngineInput, by string) error
	ChangeEngine(ctx context.Context, name string, in articles.EngineInput, by string) error
	RemoveEngine(name string) error
	SetCleanup(in articles.CleanupInput, by string) error
	CleanUp() (int, error)
}

// ArticlesAnswer is what the article watch read and matched.
type ArticlesAnswer struct {
	Watch    ArticleWatchState    `json:"watch"`
	Matches  []store.ArticleMatch `json:"matches"`
	Articles []ScoredArticle      `json:"articles"`
	// Offset is how many articles, most recently seen first, come before these; More
	// says that others come after, at the offset past them.
	Offset int  `json:"offset"`
	More   bool `json:"more,omitempty"`
	// Total is how many articles the model was asked to read in the span asked, on every
	// page.
	Total int `json:"total"`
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
	offset := 0
	if raw := v.Get("offset"); raw != "" {
		if offset, err = strconv.Atoi(raw); err != nil || offset < 0 {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("offset %q is not a whole number", raw))
			return ArticlesAnswer{}, false
		}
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
	// One more than asked says whether others come after.
	read, err := s.Store.Articles(store.ArticleQuery{Read: true, Since: since, Limit: limit + 1, Offset: offset})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	total, err := s.Store.CountArticles(store.ArticleQuery{Read: true, Since: since})
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	more := len(read) > limit
	read = read[:min(len(read), limit)]
	if matches == nil {
		matches = []store.ArticleMatch{}
	}
	a, err := s.assess(callerOf(r).scope(), time.Now())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return ArticlesAnswer{}, false
	}
	scored := make([]ScoredArticle, len(read))
	for i, art := range read {
		scored[i] = ScoredArticle{Article: art, Quality: a.Article(art)}
	}
	answer := ArticlesAnswer{Matches: matches, Articles: scored, Offset: offset, More: more, Total: total,
		Sources: sourceScores(a.Sources)}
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
	// Newer and Older are the addresses of the pages before and after this one, the
	// request's other terms kept; empty where there is none.  First and Last number the
	// articles this one shows, counted from the most recently seen.
	Newer, Older string
	First, Last  int
	pageHead
}

// pageAt is the address of the articles page at an offset, the request's other terms kept.
func pageAt(r *http.Request, offset int) string {
	v := r.URL.Query()
	v.Del("offset")
	if offset > 0 {
		v.Set("offset", strconv.Itoa(offset))
	}
	if len(v) == 0 {
		return "/articles"
	}
	return "/articles?" + v.Encode()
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
	if answer.Offset > 0 {
		limit, _ := limitOf(r)
		view.Newer = pageAt(r, max(answer.Offset-limit, 0))
	}
	if answer.More {
		view.Older = pageAt(r, answer.Offset+len(answer.Articles))
	}
	view.First, view.Last = answer.Offset+1, answer.Offset+len(answer.Articles)
	if !answer.Watch.Enabled {
		view.Warning = "The article watch is off: no source is read and no engine taken from.  An admin adds one on the settings page."
	}
	s.render(w, r, "articles.html", view)
}
