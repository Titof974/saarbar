package store

import "strings"

// ArticleEngine is another saarbar whose article feed this one takes, as the settings page
// keeps it.
type ArticleEngine struct {
	// Name keys the engine: it is fixed once added.
	Name string `json:"name"`
	URL  string `json:"url"`
	// Token is the integration's token the other server accepts, sealed; never answered.
	// TokenHint is its last characters, for the page.
	Token     string `json:"-"`
	TokenHint string `json:"token_hint,omitempty"`
	// After is the number of the last reading taken.
	After   int64  `json:"after"`
	AddedBy string `json:"added_by"`
	AddedAt string `json:"added_at"`
	// PausedAt is when the engine was paused, empty while it is taken from.
	PausedBy string `json:"paused_by,omitempty"`
	PausedAt string `json:"paused_at,omitempty"`
	// TakenAt is the last taking; TakenItems the articles it took, TakenError why it failed,
	// empty when it did not, and TakenOKAt the last that did not fail.
	TakenAt    string `json:"taken_at,omitempty"`
	TakenItems int    `json:"taken_items"`
	TakenError string `json:"taken_error,omitempty"`
	TakenOKAt  string `json:"taken_ok_at,omitempty"`
}

// ArticleEngines lists the engines by name.
func (s *Store) ArticleEngines() ([]ArticleEngine, error) {
	return queryAll(s.db, func(row rowScanner) (ArticleEngine, error) {
		var e ArticleEngine
		err := row.Scan(&e.Name, &e.URL, &e.Token, &e.TokenHint, &e.After, &e.AddedBy, &e.AddedAt,
			&e.PausedBy, &e.PausedAt, &e.TakenAt, &e.TakenItems, &e.TakenError, &e.TakenOKAt)
		return e, err
	}, `SELECT name, url, token, token_hint, after, added_by, added_at, paused_by, paused_at,
		taken_at, taken_items, taken_error, taken_ok_at FROM article_engine ORDER BY name`)
}

// AddArticleEngine keeps a new engine.  ErrExists answers a name already kept.
func (s *Store) AddArticleEngine(e ArticleEngine) error {
	_, err := s.db.Exec(`INSERT INTO article_engine (name, url, token, token_hint, added_by, added_at)
		VALUES (?, ?, ?, ?, ?, ?)`, e.Name, e.URL, e.Token, e.TokenHint, e.AddedBy, Now())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrExists
	}
	return err
}

// ChangeArticleEngine gives an engine another address, taken from the start since its
// numbers are another server's, or another token: an empty field is left as it is.
func (s *Store) ChangeArticleEngine(name, url, token, hint string) error {
	return s.oneChange(`UPDATE article_engine SET
		after = CASE WHEN ? = '' OR ? = url THEN after ELSE 0 END,
		url = CASE WHEN ? = '' THEN url ELSE ? END,
		token = CASE WHEN ? = '' THEN token ELSE ? END,
		token_hint = CASE WHEN ? = '' THEN token_hint ELSE ? END
		WHERE name = ?`, url, url, url, url, token, token, token, hint, name)
}

// PauseArticleEngine stops taking from an engine, recording by whom.
func (s *Store) PauseArticleEngine(name, by string) error {
	return s.oneChange(`UPDATE article_engine SET paused_by = ?, paused_at = ? WHERE name = ?`, by, Now(), name)
}

// ResumeArticleEngine takes from a paused engine again, from where it stopped.
func (s *Store) ResumeArticleEngine(name string) error {
	return s.oneChange(`UPDATE article_engine SET paused_by = '', paused_at = '' WHERE name = ?`, name)
}

// RemoveArticleEngine stops keeping an engine.  The articles taken from it stay.
func (s *Store) RemoveArticleEngine(name string) error {
	return s.oneChange(`DELETE FROM article_engine WHERE name = ?`, name)
}

// RecordEngineTaking keeps how a taking from an engine went: the number of the last reading
// it took and how many articles, or why it failed.
func (s *Store) RecordEngineTaking(name string, after int64, items int, failure error) error {
	now := Now()
	if failure != nil {
		_, err := s.db.Exec(`UPDATE article_engine SET after = max(after, ?), taken_at = ?, taken_items = ?,
			taken_error = ? WHERE name = ?`, after, now, items, failure.Error(), name)
		return err
	}
	_, err := s.db.Exec(`UPDATE article_engine SET after = max(after, ?), taken_at = ?, taken_ok_at = ?,
		taken_items = ?, taken_error = '' WHERE name = ?`, after, now, now, items, name)
	return err
}

// TakeArticle records an article another server read, pending until what its model read
// in it is recorded, and returns its id.  One already recorded keeps its id and when it
// was seen, and takes the rest: the other server read it again.
func (s *Store) TakeArticle(a Article) (int64, error) {
	var id int64
	err := s.db.QueryRow(`INSERT INTO article (source, guid, url, title, published, seen_at, state)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, guid) DO UPDATE SET url = excluded.url, title = excluded.title,
			published = excluded.published
		RETURNING id`, a.Source, a.GUID, nullable(a.URL), nullable(a.Title), nullable(a.Published),
		a.SeenAt, ArticlePending).Scan(&id)
	return id, err
}
