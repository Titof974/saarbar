package store

// ArticleQuery selects articles.
type ArticleQuery struct {
	// Read keeps the articles a model was asked to read: pending, extracted or failed.
	Read bool
	// Since and Until bound when the articles were seen, Until excluded; empty, unbounded.
	Since, Until string
	// Limit bounds how many are answered, past the first Offset.
	Limit, Offset int
	// Lean leaves out what only telling one article derived from another needs, the
	// sketch and the family's signals, and what is known of exploitation: what scoring
	// a year of articles at once has no use for.
	Lean bool
}

// filter is the condition the query puts on the articles, past their limit and offset.
func (q ArticleQuery) filter() (string, []any) {
	where := ` WHERE 1 = 1`
	var args []any
	if q.Read {
		where += ` AND a.state IN (?, ?, ?)`
		args = append(args, ArticlePending, ArticleExtracted, ArticleFailed)
	}
	if q.Since != "" {
		where += ` AND a.seen_at >= ?`
		args = append(args, q.Since)
	}
	if q.Until != "" {
		where += ` AND a.seen_at < ?`
		args = append(args, q.Until)
	}
	return where, args
}

// CountArticles counts the articles a query selects, whatever its limit and offset.
func (s *Store) CountArticles(q ArticleQuery) (int, error) {
	where, args := q.filter()
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM article a`+where, args...).Scan(&n)
	return n, err
}

// Articles returns articles, most recently seen first.
func (s *Store) Articles(q ArticleQuery) ([]Article, error) {
	cols := articleCols
	if q.Lean {
		cols = leanArticleCols
	}
	where, args := q.filter()
	query := `SELECT ` + cols + ` FROM article a` + where + ` ORDER BY a.seen_at DESC, a.id DESC`
	if q.Limit > 0 {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, q.Limit, max(q.Offset, 0))
	}
	out, err := queryAll(s.db, scanArticle, query, args...)
	if err != nil || q.Lean {
		return out, err
	}
	all := make([]*Article, len(out))
	for i := range out {
		all[i] = &out[i]
	}
	return out, s.AnnotateArticles(all...)
}
