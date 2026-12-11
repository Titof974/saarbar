package store

import (
	"database/sql"
	"errors"
	"strings"
)

// ArticleSource is a feed the article watch reads, as the settings page keeps it.
type ArticleSource struct {
	// Name keys the articles read from the source and their record: it is fixed once added.
	Name string `json:"name"`
	URL  string `json:"url"`
	// Template names the reader of the source's format that reads its articles with no
	// model asked, empty when the model reads them.
	Template string `json:"template,omitempty"`
	// Origin is "config" for a source the first start took from the configuration.
	Origin  string `json:"origin,omitempty"`
	AddedBy string `json:"added_by"`
	AddedAt string `json:"added_at"`
	// PausedAt is when the source was paused, empty while it is read.
	PausedBy string `json:"paused_by,omitempty"`
	PausedAt string `json:"paused_at,omitempty"`
	// ReadAt is the source's last reading; ReadItems what its feed held then, ReadError why
	// it failed, empty when it did not, and ReadOKAt its last reading that did not fail.
	ReadAt    string `json:"read_at,omitempty"`
	ReadItems int    `json:"read_items"`
	ReadError string `json:"read_error,omitempty"`
	ReadOKAt  string `json:"read_ok_at,omitempty"`
	// Articles is how many articles were read from it, and Newest when the latest was
	// published: what a read of the sources fills.
	Articles int    `json:"articles"`
	Newest   string `json:"newest,omitempty"`
}

// ArticleSettings are how the article watch reads its sources.
type ArticleSettings struct {
	// PeriodS is how often the sources are read, in seconds.
	PeriodS   int64 `json:"period_s"`
	Prefilter bool  `json:"prefilter"`
	// BudgetArticles and BudgetTokens bound what the model reads per reading; zero is none.
	BudgetArticles int `json:"budget_articles"`
	BudgetTokens   int `json:"budget_tokens"`
	// RatePerMinute bounds how many requests a minute the model is sent; zero is none.
	RatePerMinute int    `json:"rate_per_minute"`
	UpdatedBy     string `json:"updated_by"`
	UpdatedAt     string `json:"updated_at"`
}

const articleSourceColumns = `s.name, s.url, s.template, s.origin, s.added_by, s.added_at, s.paused_by, s.paused_at,
	s.read_at, s.read_items, s.read_error, s.read_ok_at`

// ArticleSources lists the sources by name, with how many articles each gave and when the
// newest was published.
func (s *Store) ArticleSources() ([]ArticleSource, error) {
	return queryAll(s.db, func(row rowScanner) (ArticleSource, error) {
		var a ArticleSource
		var newest sql.NullString
		err := row.Scan(&a.Name, &a.URL, &a.Template, &a.Origin, &a.AddedBy, &a.AddedAt, &a.PausedBy, &a.PausedAt,
			&a.ReadAt, &a.ReadItems, &a.ReadError, &a.ReadOKAt, &a.Articles, &newest)
		a.Newest = newest.String
		return a, err
	}, `SELECT `+articleSourceColumns+`, count(a.id), max(a.published)
		FROM article_source s LEFT JOIN article a ON a.source = s.name
		GROUP BY s.name ORDER BY s.name`)
}

// AddArticleSource keeps a new source.  ErrExists answers a name already kept.
func (s *Store) AddArticleSource(a ArticleSource) error {
	return addArticleSource(s.db, a)
}

func addArticleSource(db interface {
	Exec(string, ...any) (sql.Result, error)
}, a ArticleSource) error {
	_, err := db.Exec(`INSERT INTO article_source (name, url, template, origin, added_by, added_at)
		VALUES (?, ?, ?, ?, ?, ?)`, a.Name, a.URL, a.Template, a.Origin, a.AddedBy, Now())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrExists
	}
	return err
}

// ChangeArticleSource gives a source another address.
func (s *Store) ChangeArticleSource(name, url string) error {
	return s.oneChange(`UPDATE article_source SET url = ? WHERE name = ?`, url, name)
}

// SetArticleSourceTemplate has a source's articles read by the template named, or by the
// model when it is empty.
func (s *Store) SetArticleSourceTemplate(name, template string) error {
	return s.oneChange(`UPDATE article_source SET template = ? WHERE name = ?`, template, name)
}

// PauseArticleSource stops reading a source, recording by whom.
func (s *Store) PauseArticleSource(name, by string) error {
	return s.oneChange(`UPDATE article_source SET paused_by = ?, paused_at = ? WHERE name = ?`, by, Now(), name)
}

// ResumeArticleSource reads a paused source again.
func (s *Store) ResumeArticleSource(name string) error {
	return s.oneChange(`UPDATE article_source SET paused_by = '', paused_at = '' WHERE name = ?`, name)
}

// RemoveArticleSource stops keeping a source.  The articles read from it stay, with its
// record: a source added again under the name carries on with them.
func (s *Store) RemoveArticleSource(name string) error {
	return s.oneChange(`DELETE FROM article_source WHERE name = ?`, name)
}

// oneChange runs a change of one row, ErrNotFound when it names none.
func (s *Store) oneChange(query string, args ...any) error {
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// RecordSourceReading keeps how a source's reading went: how many items its feed held, or
// why it failed.  A source no longer kept is left alone.
func (s *Store) RecordSourceReading(name string, items int, failure error) error {
	if failure != nil {
		_, err := s.db.Exec(`UPDATE article_source SET read_at = ?, read_error = ? WHERE name = ?`,
			Now(), failure.Error(), name)
		return err
	}
	now := Now()
	_, err := s.db.Exec(`UPDATE article_source SET read_at = ?, read_ok_at = ?, read_items = ?, read_error = ''
		WHERE name = ?`, now, now, items, name)
	return err
}

// ArticleSettingsKept answers how the watch reads its sources, and false when the first
// start has not yet taken them from the configuration.
func (s *Store) ArticleSettingsKept() (ArticleSettings, bool, error) {
	var a ArticleSettings
	err := s.db.QueryRow(`SELECT period_s, prefilter, budget_articles, budget_tokens, rate_per_minute,
		updated_by, updated_at FROM article_settings WHERE id = 1`).Scan(&a.PeriodS, &a.Prefilter,
		&a.BudgetArticles, &a.BudgetTokens, &a.RatePerMinute, &a.UpdatedBy, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return a, false, nil
	}
	return a, err == nil, err
}

// SetArticleSettings changes how the watch reads its sources.
func (s *Store) SetArticleSettings(a ArticleSettings) error {
	return setArticleSettings(s.db, a)
}

func setArticleSettings(db interface {
	Exec(string, ...any) (sql.Result, error)
}, a ArticleSettings) error {
	_, err := db.Exec(`INSERT INTO article_settings (id, period_s, prefilter, budget_articles, budget_tokens,
		rate_per_minute, updated_by, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET period_s = excluded.period_s,
		prefilter = excluded.prefilter, budget_articles = excluded.budget_articles,
		budget_tokens = excluded.budget_tokens, rate_per_minute = excluded.rate_per_minute,
		updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		a.PeriodS, a.Prefilter, a.BudgetArticles, a.BudgetTokens, a.RatePerMinute, a.UpdatedBy, Now())
	return err
}

// SeedArticleSources keeps the settings and sources the configuration names, and answers
// true, the first time only: once settings are kept, it does nothing and answers false,
// the settings page ruling from then on.
func (s *Store) SeedArticleSources(settings ArticleSettings, sources []ArticleSource) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var kept int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM article_settings`).Scan(&kept); err != nil || kept > 0 {
		return false, err
	}
	if err := setArticleSettings(tx, settings); err != nil {
		return false, err
	}
	for _, a := range sources {
		if err := addArticleSource(tx, a); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}
