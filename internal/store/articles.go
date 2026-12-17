package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ArticleState returns the state of an article already seen and how many times a model
// was asked to read it.  It reports false for an article never seen.
func (s *Store) ArticleState(source, guid string) (id int64, state string, attempts int, seen bool, err error) {
	err = s.db.QueryRow(`SELECT id, state, attempts FROM article WHERE source = ? AND guid = ?`,
		source, guid).Scan(&id, &state, &attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", 0, false, nil
	}
	return id, state, attempts, err == nil, err
}

// AddArticle records an article seen for the first time, in the state given, and returns
// its id.
func (s *Store) AddArticle(a Article) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO article (source, guid, url, title, published, seen_at, state)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, a.Source, a.GUID, nullable(a.URL), nullable(a.Title),
		nullable(a.Published), Now(), a.State)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ArticleFailed records a failed reading of an article by a model.  It stays pending, to
// be read again, until it has failed maxAttempts times.
func (s *Store) ArticleFailed(id int64, cause error, maxAttempts int) error {
	_, err := s.db.Exec(`UPDATE article SET attempts = attempts + 1, error = ?,
		state = CASE WHEN attempts + 1 >= ? THEN ? ELSE ? END WHERE id = ?`,
		cause.Error(), maxAttempts, ArticleFailed, ArticlePending, id)
	return err
}

// ArticleRefused records why the model server would not read an article for now: it stays
// pending, no attempt counted, to be read later.
func (s *Store) ArticleRefused(id int64, cause error) error {
	_, err := s.db.Exec(`UPDATE article SET error = ? WHERE id = ?`, cause.Error(), id)
	return err
}

// ArticleExtracted records what a model read in an article, and indexes the packages it
// reports affected with it, so that an inventory checked after sees the article whole or
// not at all.
func (s *Store) ArticleExtracted(id int64, extractor, prompt string, e Extraction) error {
	ids, err := toJSON(e.IDs)
	if err != nil {
		return err
	}
	packages, err := toJSON(e.Packages)
	if err != nil {
		return err
	}
	products, err := toJSON(e.Products)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE article SET state = ?, attempts = attempts + 1, error = NULL,
		extractor = ?, prompt = ?, vulnerability = ?, summary = ?, severity = ?, ids = ?, packages = ?,
		affects = ?, vendor = ?, products = ?, exploited = ?,
		model = ?, input_tokens = ?, output_tokens = ?,
		read_seq = (SELECT coalesce(max(read_seq), 0) + 1 FROM article)
		WHERE id = ?`, ArticleExtracted, extractor, nullable(prompt), e.Vulnerability, nullable(e.Summary),
		nullable(e.Severity), ids, packages,
		nullable(e.Affects), nullable(e.Vendor), products, e.Exploited,
		nullable(e.Usage.Model), e.Usage.InputTokens, e.Usage.OutputTokens, id); err != nil {
		return err
	}
	if err := indexArticlePackages(tx, id, e); err != nil {
		return err
	}
	return tx.Commit()
}

const articleCols = `a.id, a.source, a.guid, coalesce(a.url, ''), coalesce(a.title, ''),
	coalesce(a.published, ''), a.seen_at, a.state, a.attempts, coalesce(a.error, ''),
	coalesce(a.extractor, ''), coalesce(a.vulnerability, 0), coalesce(a.summary, ''),
	coalesce(a.severity, ''), a.ids, a.packages, coalesce(a.prompt, ''),
	coalesce(a.model, ''), coalesce(a.input_tokens, 0), coalesce(a.output_tokens, 0),
	coalesce(a.fingerprint, ''), a.sketch, a.links,
	coalesce((SELECT f.family FROM article_family f WHERE f.article_id = a.id), 0),
	(SELECT f.signals FROM article_family f WHERE f.article_id = a.id), coalesce(a.read_seq, 0),
	coalesce(a.affects, ''), coalesce(a.vendor, ''), a.products, coalesce(a.exploited, 0)`

// leanArticleCols are articleCols with the sketch and the family's signals left out.
var leanArticleCols = strings.NewReplacer("a.sketch,", "NULL,",
	"(SELECT f.signals FROM article_family f WHERE f.article_id = a.id)", "NULL").Replace(articleCols)

func scanArticle(sc interface{ Scan(...any) error }) (Article, error) {
	var a Article
	var ids, packages, sketch, links, signals, products sql.NullString
	if err := sc.Scan(&a.ID, &a.Source, &a.GUID, &a.URL, &a.Title, &a.Published, &a.SeenAt,
		&a.State, &a.Attempts, &a.Error, &a.Extractor, &a.Vulnerability, &a.Summary,
		&a.Severity, &ids, &packages, &a.Prompt,
		&a.Model, &a.InputTokens, &a.OutputTokens, &a.Fingerprint, &sketch, &links, &a.Family, &signals, &a.ReadSeq,
		&a.Affects, &a.Vendor, &products, &a.Exploited); err != nil {
		return Article{}, err
	}
	FromJSON(ids.String, &a.IDs)
	FromJSON(packages.String, &a.Packages)
	FromJSON(products.String, &a.Products)
	FromJSON(links.String, &a.Links)
	FromJSON(sketch.String, &a.Sketch)
	FromJSON(signals.String, &a.FamilySignals)
	return a, nil
}

// ArticleEvidence records what tells an article derived from another: the fingerprint and
// the sketch of its text, and the addresses it links to, at most maxLinks of them.
func (s *Store) ArticleEvidence(id int64, fingerprint string, sketch []uint32, links []string) error {
	if len(links) > maxLinks {
		links = links[:maxLinks]
	}
	raw, err := toJSON(links)
	if err != nil {
		return err
	}
	sk, err := listToJSON(sketch)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE article SET fingerprint = ?, sketch = ?, links = ? WHERE id = ?`,
		nullable(fingerprint), sk, raw, id)
	return err
}

const maxLinks = 200

// FamilySignal is what joined an article to another of its source family.
type FamilySignal struct {
	With   int64  `json:"with"`
	Kind   string `json:"kind"`
	Detail string `json:"detail,omitempty"`
}

// FamilyAssignment is the family of an article and the signals that put it there.
type FamilyAssignment struct {
	Family  int64
	Signals []FamilySignal
}

// SetFamilies replaces the source families of the articles, grouped under a policy.
func (s *Store) SetFamilies(policy string, assigned map[int64]FamilyAssignment) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM article_family`); err != nil {
		return err
	}
	now := Now()
	for id, a := range assigned {
		signals := a.Signals
		if signals == nil {
			signals = []FamilySignal{}
		}
		raw, err := toJSON(signals)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO article_family (article_id, family, signals, policy, resolved_at)
			VALUES (?, ?, ?, ?, ?)`, id, a.Family, raw, policy, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Families returns the family of every grouped article, by article.
func (s *Store) Families() (map[int64]int64, error) {
	out := map[int64]int64{}
	for rows, err := range eachRow(s.db, `SELECT article_id, family FROM article_family`) {
		if err != nil {
			return nil, err
		}
		var id, family int64
		if err := rows.Scan(&id, &family); err != nil {
			return nil, err
		}
		out[id] = family
	}
	return out, nil
}

// PendingArticles returns the articles a model has yet to read, seen since a time, oldest
// first: those a spent budget left for later, or whose reading failed short of the last
// attempt, whichever feed still lists them.
func (s *Store) PendingArticles(since time.Time) ([]Article, error) {
	return queryAll(s.db, scanArticle, `SELECT `+articleCols+` FROM article a
		WHERE a.state = ? AND coalesce(a.queued_at, a.seen_at) >= ?
		ORDER BY coalesce(a.queued_at, a.seen_at), a.id`, ArticlePending, Stamp(since))
}

// ArticleRepeats reports whether a source has recorded an article at the address and under
// the title given already: the same article, which its feed gave another guid.  An address or
// a title that is empty matches none.
func (s *Store) ArticleRepeats(source, url, title string) (bool, error) {
	if url == "" || title == "" {
		return false, nil
	}
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM article WHERE source = ? AND url = ? AND title = ?`,
		source, url, title).Scan(&n)
	return n > 0, err
}

// SharedAddress reports whether more than one article of a source links to the address,
// which is then a page listing them rather than any one's own.
func (s *Store) SharedAddress(source, url string) (bool, error) {
	if url == "" {
		return false, nil
	}
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM article WHERE source = ? AND url = ?`, source, url).Scan(&n)
	return n > 1, err
}

// RequeueArticles puts back to be read the articles seen since the time given that the
// library may lack: those a model read as reporting no vulnerability under other
// instructions than the prompt given, which narrower instructions left out, and those the
// prefilter kept from the model.  Only the articles of a source this server reads are put
// back: one taken from an engine was read by the engine's model, and one of a source
// removed has no source to be read from.  Their window in the backlog runs from now.  It
// answers how many it put back.
func (s *Store) RequeueArticles(since time.Time, prompt string) (int64, error) {
	res, err := s.db.Exec(`UPDATE article SET state = ?, attempts = 0, error = NULL, queued_at = ?
		WHERE seen_at >= ? AND source IN (SELECT name FROM article_source) AND (state = ?
			OR (state = ? AND coalesce(vulnerability, 0) = 0 AND coalesce(prompt, '') != ?))`,
		ArticlePending, Now(), Stamp(since), ArticleUnrelated, ArticleExtracted, prompt)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Article returns one article by id.
func (s *Store) Article(id int64) (Article, error) {
	a, err := scanArticle(s.db.QueryRow(`SELECT `+articleCols+` FROM article a WHERE a.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Article{}, ErrNotFound
	}
	if err != nil {
		return Article{}, err
	}
	return a, s.AnnotateArticles(&a)
}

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

// Articles returns articles, most recently seen first.
func (s *Store) Articles(q ArticleQuery) ([]Article, error) {
	cols := articleCols
	if q.Lean {
		cols = leanArticleCols
	}
	query := `SELECT ` + cols + ` FROM article a WHERE 1 = 1`
	var args []any
	if q.Read {
		query += ` AND a.state IN (?, ?, ?)`
		args = append(args, ArticlePending, ArticleExtracted, ArticleFailed)
	}
	if q.Since != "" {
		query += ` AND a.seen_at >= ?`
		args = append(args, q.Since)
	}
	if q.Until != "" {
		query += ` AND a.seen_at < ?`
		args = append(args, q.Until)
	}
	query += ` ORDER BY a.seen_at DESC, a.id DESC`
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

// ReadArticles returns at most limit articles the model read after the reading numbered
// after, in the order it read them: the article feed, which another server follows by the
// last number it took.  An article read again comes again, under its new number.
func (s *Store) ReadArticles(after int64, limit int) ([]Article, error) {
	return queryAll(s.db, scanArticle, `SELECT `+articleCols+` FROM article a
		WHERE a.state = ? AND a.read_seq > ? ORDER BY a.read_seq LIMIT ?`, ArticleExtracted, after, limit)
}

// RecordArticleMatch stores a package an article reports affected on a branch, and reports
// whether it is new.  A match made before keeps how and when it was first made.
func (s *Store) RecordArticleMatch(m ArticleMatch) (int64, bool, error) {
	var check any
	if m.CheckID != 0 {
		check = m.CheckID
	}
	origin := m.Origin
	if origin == "" {
		origin = OriginArticle
	}
	res, err := s.db.Exec(`INSERT INTO article_match (article_id, branch_id, check_run_id,
		ecosystem, package, version, source_path, fixed_version, undetermined, matched_at, origin)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
		m.ArticleID, m.BranchID, check, m.Ecosystem, m.Package, m.Version, m.SourcePath,
		nullable(m.FixedVersion), m.Undetermined, Now(), origin)
	if err != nil {
		return 0, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return 0, false, err
	}
	id, err := res.LastInsertId()
	return id, true, err
}

// ArticleMatchQuery selects article matches.
type ArticleMatchQuery struct {
	BranchID  int64
	ArticleID int64
	// Since and Until bound when the matches were made, Until excluded; empty, unbounded.
	Since, Until string
	Limit        int
}

// ArticleMatches returns the article matches of the scope's branches, most recent first,
// each with its article, and whether the branch's last succeeded check still installs it.
func (s *Store) ArticleMatches(scope Scope, q ArticleMatchQuery) ([]ArticleMatch, error) {
	query := `SELECT m.id, m.article_id, m.branch_id, p.name, b.name, coalesce(m.check_run_id, 0),
		m.ecosystem, m.package, m.version, m.source_path, coalesce(m.fixed_version, ''),
		m.undetermined, m.matched_at, m.origin, coalesce(m.check_run_id = ` + latestSucceeded + `, 0)
		FROM article_match m
		JOIN branch b ON b.id = m.branch_id
		JOIN repository p ON p.id = b.repository_id
		WHERE 1 = 1`
	where, args := scope.filter("p.project_id")
	query += where
	if q.BranchID != 0 {
		query += ` AND m.branch_id = ?`
		args = append(args, q.BranchID)
	}
	if q.ArticleID != 0 {
		query += ` AND m.article_id = ?`
		args = append(args, q.ArticleID)
	}
	if q.Since != "" {
		query += ` AND m.matched_at >= ?`
		args = append(args, q.Since)
	}
	if q.Until != "" {
		query += ` AND m.matched_at < ?`
		args = append(args, q.Until)
	}
	query += ` ORDER BY m.matched_at DESC, m.id DESC`
	if q.Limit > 0 {
		query += ` LIMIT ?`
		args = append(args, q.Limit)
	}
	out, err := queryAll(s.db, func(row rowScanner) (ArticleMatch, error) {
		var m ArticleMatch
		err := row.Scan(&m.ID, &m.ArticleID, &m.BranchID, &m.Repository, &m.Branch,
			&m.CheckID, &m.Ecosystem, &m.Package, &m.Version, &m.SourcePath, &m.FixedVersion,
			&m.Undetermined, &m.MatchedAt, &m.Origin, &m.Current)
		return m, err
	}, query, args...)
	if err != nil {
		return nil, err
	}
	// Read after the rows are closed: one connection serves the store.
	articles := map[int64]*Article{}
	for i := range out {
		a, ok := articles[out[i].ArticleID]
		if !ok {
			read, err := s.Article(out[i].ArticleID)
			if err != nil {
				return nil, err
			}
			a = &read
			articles[out[i].ArticleID] = a
		}
		out[i].Article = a
	}
	return out, nil
}

// ArticleNames returns, per package, every id the articles matched on a branch give,
// leaving out one article.  An article giving one of them reports what an earlier one did.
func (s *Store) ArticleNames(branchID, except int64) (map[PackageKey]map[string]bool, error) {
	matches, err := s.ArticleMatches(Everywhere, ArticleMatchQuery{BranchID: branchID})
	if err != nil {
		return nil, err
	}
	out := map[PackageKey]map[string]bool{}
	for _, m := range matches {
		if m.ArticleID == except {
			continue
		}
		key := PackageKey{Ecosystem: m.Ecosystem, Package: m.Package}
		for _, id := range m.Article.IDs {
			if out[key] == nil {
				out[key] = map[string]bool{}
			}
			out[key][strings.ToUpper(strings.TrimSpace(id))] = true
		}
	}
	return out, nil
}

// ClaimArticleNotification reserves the notification of a target about an article match.
// It reports false when it is already recorded.
func (s *Store) ClaimArticleNotification(matchID, targetID int64) (bool, error) {
	return s.claim(`INSERT INTO article_notification (match_id, target_id)
		VALUES (?, ?) ON CONFLICT DO NOTHING`, matchID, targetID)
}

// FinishArticleNotification records the outcome of a claimed notification.
func (s *Store) FinishArticleNotification(matchID, targetID int64, cause error) error {
	return s.finishSend(`UPDATE article_notification SET sent_at = ?, error = ?
		WHERE match_id = ? AND target_id = ?`, cause, matchID, targetID)
}

// PruneArticles drops the articles seen before keepDays, and their matches.  A source that
// still lists one that old has it read again as new.
func (s *Store) PruneArticles(keepDays int) (int64, error) {
	cutoff := Stamp(time.Now().Add(-time.Duration(keepDays) * 24 * time.Hour))
	res, err := s.db.Exec(`DELETE FROM article WHERE seen_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SourceSeen reports whether any article of a source was seen, which tells its first
// reading from the next ones.
func (s *Store) SourceSeen(source string) (bool, error) {
	var seen bool
	err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM article WHERE source = ?)`, source).Scan(&seen)
	return seen, err
}

// InventoryNames lists the names of the packages the inventories hold: every inventory
// stored for every project, or, for a scope of some projects, what their branches' most
// recent succeeded checks found.
func (s *Store) InventoryNames(scope Scope) ([]string, error) {
	query, args := `SELECT DISTINCT name FROM inventory_package ORDER BY name`, []any(nil)
	if !scope.All() {
		where, scopeArgs := scope.filter("p.project_id")
		query = `SELECT DISTINCT ip.name FROM branch b
			JOIN repository p ON p.id = b.repository_id
			JOIN check_run c ON c.id = ` + latestSucceeded + `
			JOIN inventory_package ip ON ip.inventory_id = c.inventory_id
			WHERE 1 = 1` + where + ` ORDER BY ip.name`
		args = scopeArgs
	}
	return queryAll(s.db, scanColumn[string], query, args...)
}

// ArticleStates counts the articles seen, by state.
func (s *Store) ArticleStates() (map[string]int, error) {
	return s.countBy(`SELECT state, count(*) FROM article GROUP BY state`)
}
