package store

// indexArticlePackages replaces the index of the packages an article reports affected.  An
// article that reports no vulnerability is indexed with none: what it names is not affected.
func indexArticlePackages(tx execer, articleID int64, e Extraction) error {
	if _, err := tx.Exec(`DELETE FROM article_package WHERE article_id = ?`, articleID); err != nil {
		return err
	}
	if !e.Vulnerability {
		return nil
	}
	for _, p := range e.Packages {
		if p.Name == "" {
			continue
		}
		versions, err := listToJSON(p.Versions)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO article_package
			(article_id, ecosystem, name, introduced, fixed, last_affected, versions)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, articleID, p.Ecosystem, p.Name, p.Introduced, p.Fixed,
			p.LastAffected, versions); err != nil {
			return err
		}
	}
	return nil
}

// ReindexArticlePackages indexes the packages of the articles read that report a
// vulnerability and hold none in the index: those an older binary read after a rollback.
// It answers how many packages it indexed.
func (s *Store) ReindexArticlePackages() (int64, error) {
	res, err := s.db.Exec(`INSERT INTO article_package
		(article_id, ecosystem, name, introduced, fixed, last_affected, versions)
		SELECT a.id, coalesce(json_extract(p.value, '$.ecosystem'), ''), json_extract(p.value, '$.name'),
			coalesce(json_extract(p.value, '$.introduced'), ''), coalesce(json_extract(p.value, '$.fixed'), ''),
			coalesce(json_extract(p.value, '$.last_affected'), ''),
			CASE WHEN json_array_length(json_extract(p.value, '$.versions')) > 0
				THEN json_extract(p.value, '$.versions') END
		FROM article a, json_each(a.packages) p
		WHERE a.state = ? AND a.vulnerability = 1 AND json_valid(a.packages)
			AND coalesce(json_extract(p.value, '$.name'), '') != ''
			AND NOT EXISTS (SELECT 1 FROM article_package i WHERE i.article_id = a.id)
		ORDER BY a.id, p.key`, ArticleExtracted)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PackageMark is the highest id ever given a package of the index, 0 before the first.  Ids
// only grow, deleted ones not given again, so a branch matched against every package up to
// a mark has yet to be matched against those above it.  The table's sequence is read rather
// than its rows, which deleting the last article would take the mark back with.
func (s *Store) PackageMark() (int64, error) {
	var mark int64
	err := s.db.QueryRow(`SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'article_package'), 0)`).Scan(&mark)
	return mark, err
}

// IndexedPackages counts the packages the index holds.
func (s *Store) IndexedPackages() (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT count(*) FROM article_package`).Scan(&n)
	return n, err
}
