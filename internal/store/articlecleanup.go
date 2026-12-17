package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ArticleCleanup is how the articles are cleaned up: those seen more than KeepDays ago, the
// oldest past KeepArticles articles, and the oldest past KeepMB megabytes of the articles'
// tables.  Zero is no bound, and all three zero is no cleanup.
type ArticleCleanup struct {
	KeepDays     int    `json:"keep_days"`
	KeepArticles int    `json:"keep_articles"`
	KeepMB       int    `json:"keep_mb"`
	UpdatedBy    string `json:"updated_by,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

// On reports whether any bound is set.
func (c ArticleCleanup) On() bool { return c.KeepDays > 0 || c.KeepArticles > 0 || c.KeepMB > 0 }

// ArticleLibrary is how many articles are kept, and the bytes their tables and indexes take.
type ArticleLibrary struct {
	Articles int   `json:"articles"`
	Bytes    int64 `json:"bytes"`
}

// ArticleCleanupKept answers the cleanup as kept, no bound when none is.
func (s *Store) ArticleCleanupKept() (ArticleCleanup, error) {
	var c ArticleCleanup
	err := s.db.QueryRow(`SELECT keep_days, keep_articles, keep_mb, updated_by, updated_at FROM article_cleanup
		WHERE id = 1`).Scan(&c.KeepDays, &c.KeepArticles, &c.KeepMB, &c.UpdatedBy, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ArticleCleanup{}, nil
	}
	return c, err
}

// SetArticleCleanup changes how the articles are cleaned up, from the next cleanup.
func (s *Store) SetArticleCleanup(c ArticleCleanup) error {
	_, err := s.db.Exec(`INSERT INTO article_cleanup (id, keep_days, keep_articles, keep_mb, updated_by, updated_at)
		VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET keep_days = excluded.keep_days,
		keep_articles = excluded.keep_articles, keep_mb = excluded.keep_mb, updated_by = excluded.updated_by,
		updated_at = excluded.updated_at`, c.KeepDays, c.KeepArticles, c.KeepMB, c.UpdatedBy, Now())
	return err
}

// ArticleLibrarySize counts the articles kept, and measures the pages of every table whose
// name begins with article, and of their indexes.
func (s *Store) ArticleLibrarySize() (ArticleLibrary, error) {
	var l ArticleLibrary
	if err := s.db.QueryRow(`SELECT count(*) FROM article`).Scan(&l.Articles); err != nil {
		return l, err
	}
	err := s.db.QueryRow(`SELECT coalesce(sum(pgsize), 0) FROM dbstat
		WHERE name IN (SELECT name FROM sqlite_schema WHERE tbl_name LIKE 'article%')`).Scan(&l.Bytes)
	return l, err
}

// prunable keeps the articles a cleanup may take away: none still to be read, none seen
// since the time given, none matched to a branch's packages, whose matches the dashboard
// and the notifications stand on, and none a research campaign found.
const prunable = `a.state != '` + ArticlePending + `' AND a.seen_at < ?
	AND NOT EXISTS (SELECT 1 FROM article_match m WHERE m.article_id = a.id)
	AND NOT EXISTS (SELECT 1 FROM research_discovery r WHERE r.article_id = a.id)`

// pruneBatch is how many articles one transaction takes away: a cleanup holds the database
// for short moments, not the whole of it.
const pruneBatch = 500

// CleanUpArticles takes away the articles past the cleanup's bounds, the oldest first, and
// answers how many it took away.  None seen since keepSince is taken away, nor any that the
// cleanup must leave whatever its bounds: so few may be left that a bound is not met.  What
// is left of each is its source and guid, so that its feed, listing it still, does not have
// it recorded and read again.
func (s *Store) CleanUpArticles(c ArticleCleanup, now, keepSince time.Time) (int, error) {
	removed := 0
	if c.KeepDays > 0 {
		before := keepSince
		if t := now.AddDate(0, 0, -c.KeepDays); t.Before(before) {
			before = t
		}
		n, err := s.pruneOldest(before, -1)
		removed += n
		if err != nil {
			return removed, err
		}
	}
	if c.KeepArticles > 0 {
		var count int
		if err := s.db.QueryRow(`SELECT count(*) FROM article`).Scan(&count); err != nil {
			return removed, err
		}
		if count > c.KeepArticles {
			n, err := s.pruneOldest(keepSince, count-c.KeepArticles)
			removed += n
			if err != nil {
				return removed, err
			}
		}
	}
	if c.KeepMB > 0 {
		n, err := s.pruneToSize(int64(c.KeepMB)<<20, keepSince)
		removed += n
		if err != nil {
			return removed, err
		}
	}
	return removed, nil
}

// pruneToSize takes away the oldest articles until their tables fit the bytes given.  An
// article's share is the tables' size over the articles' number, which pages left part
// full make uneven: the size is measured again after each round, for a few rounds.
func (s *Store) pruneToSize(limit int64, keepSince time.Time) (int, error) {
	removed := 0
	for range 10 {
		l, err := s.ArticleLibrarySize()
		if err != nil || l.Bytes <= limit || l.Articles == 0 {
			return removed, err
		}
		each := max(l.Bytes/int64(l.Articles), 1)
		n, err := s.pruneOldest(keepSince, int((l.Bytes-limit+each-1)/each))
		removed += n
		if err != nil || n == 0 {
			return removed, err
		}
	}
	return removed, nil
}

// pruneOldest takes away at most limit of the articles the cleanup may take away seen
// before the time given, the oldest first; a negative limit is no bound.
func (s *Store) pruneOldest(before time.Time, limit int) (int, error) {
	removed := 0
	for limit < 0 || removed < limit {
		batch := pruneBatch
		if limit >= 0 {
			batch = min(batch, limit-removed)
		}
		n, err := s.pruneBatch(before, batch)
		removed += n
		if err != nil || n < batch {
			return removed, err
		}
	}
	return removed, nil
}

// pruneBatch takes away up to n of the oldest articles the cleanup may take away, keeping
// each one's source and guid, in one transaction.
func (s *Store) pruneBatch(before time.Time, n int) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	ids, err := queryAll(tx, func(row rowScanner) (int64, error) {
		var id int64
		return id, row.Scan(&id)
	}, `SELECT a.id FROM article a WHERE `+prunable+` ORDER BY a.seen_at, a.id LIMIT ?`, Stamp(before), n)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	in := "(" + strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",") + ")"
	args := make([]any, 0, len(ids)+1)
	args = append(args, Now())
	for _, id := range ids {
		args = append(args, id)
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO article_pruned (source, guid, pruned_at)
		SELECT source, guid, ? FROM article WHERE id IN `+in, args...); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM article WHERE id IN `+in, args[1:]...); err != nil {
		return 0, err
	}
	return len(ids), tx.Commit()
}

// Vacuum writes the database again without its free pages, so that the room a cleanup
// freed goes back to the disk rather than to the articles read next.
func (s *Store) Vacuum() error {
	_, err := s.db.Exec(`VACUUM`)
	return err
}
