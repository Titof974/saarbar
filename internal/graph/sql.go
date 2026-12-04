package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Dialects of SQL the store speaks.
const (
	SQLite   = "sqlite"
	Postgres = "postgres"
)

// SQL is the graph stored in tables of a SQL database: the server's own SQLite, or a
// PostgreSQL.  Both are queried through parameterised statements only, breadth first,
// so no query language reaches the database.
type SQL struct {
	db      *sql.DB
	dialect string
	// owned is set when the store opened the database and closes it.
	owned bool
}

// TimeFormat is how a revision says when it was built.  It orders as text, and tells two
// revisions of one second apart.
const TimeFormat = "2006-01-02T15:04:05.000000000Z"

func stamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

// encoded is the text of a JSON column.  What cannot be encoded leaves it empty and is
// logged: a revision goes on without that one column, as a read of it does.
func encoded(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		slog.Error("a JSON column cannot be encoded", "from", fmt.Sprintf("%T", v), "err", err)
	}
	return string(raw)
}

// NewSQL keeps the graph in a database, creating its tables when absent.  owned says the
// store closes the database with itself.
func NewSQL(ctx context.Context, db *sql.DB, dialect string, owned bool) (*SQL, error) {
	s := &SQL{db: db, dialect: dialect, owned: owned}
	serial, real := "INTEGER PRIMARY KEY", "REAL"
	if dialect == Postgres {
		serial, real = "BIGSERIAL PRIMARY KEY", "DOUBLE PRECISION"
	}
	for _, stmt := range []string{
		`CREATE TABLE IF NOT EXISTS graph_node (
			id TEXT PRIMARY KEY, type TEXT NOT NULL, label TEXT NOT NULL, attrs TEXT NOT NULL,
			first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, current INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS graph_node_by_type ON graph_node (type, current)`,
		`CREATE TABLE IF NOT EXISTS graph_edge (
			id TEXT PRIMARY KEY, type TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL,
			origin TEXT NOT NULL, evidence TEXT NOT NULL, method TEXT NOT NULL, status TEXT NOT NULL,
			confidence ` + real + ` NOT NULL, reason TEXT NOT NULL, scope TEXT NOT NULL,
			created_at TEXT NOT NULL, validated_at TEXT NOT NULL, superseded_at TEXT)`,
		`CREATE INDEX IF NOT EXISTS graph_edge_by_src ON graph_edge (src)`,
		`CREATE INDEX IF NOT EXISTS graph_edge_by_dst ON graph_edge (dst)`,
		`CREATE TABLE IF NOT EXISTS graph_revision (
			id ` + serial + `, at TEXT NOT NULL, nodes INTEGER NOT NULL, edges INTEGER NOT NULL,
			added INTEGER NOT NULL, superseded INTEGER NOT NULL, orphans INTEGER NOT NULL,
			seconds ` + real + ` NOT NULL)`,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return nil, fmt.Errorf("creating the graph's tables: %w", err)
		}
	}
	return s, nil
}

// q writes a statement in the dialect: PostgreSQL numbers its parameters.
func (s *SQL) q(stmt string) string {
	if s.dialect != Postgres {
		return stmt
	}
	var b strings.Builder
	n := 0
	for _, r := range stmt {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *SQL) Close() error {
	if s.owned {
		return s.db.Close()
	}
	return nil
}

// Apply writes a revision in one transaction.  A relationship whose end is no node of
// the revision is an orphan reference, counted and left out.
func (s *SQL) Apply(ctx context.Context, rev Revision) (Stats, error) {
	began := time.Now()
	at := stamp(rev.At)
	st := Stats{At: at}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return st, err
	}
	defer tx.Rollback()

	current := map[string]bool{}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM graph_edge WHERE superseded_at IS NULL`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return st, err
		}
		current[id] = true
	}
	rows.Close()

	putNode, err := tx.PrepareContext(ctx, s.q(`INSERT INTO graph_node (id, type, label, attrs, first_seen, last_seen, current)
		VALUES (?, ?, ?, ?, ?, ?, 1) ON CONFLICT (id) DO UPDATE SET type = excluded.type, label = excluded.label,
		attrs = excluded.attrs, last_seen = excluded.last_seen, current = 1`))
	if err != nil {
		return st, err
	}
	defer putNode.Close()
	nodes := map[string]bool{}
	for _, n := range rev.Nodes {
		if nodes[n.ID] {
			continue
		}
		nodes[n.ID] = true
		if _, err := putNode.ExecContext(ctx, n.ID, n.Type, n.Label, encoded(n.Attrs), at, at); err != nil {
			return st, err
		}
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE graph_node SET current = 0 WHERE last_seen <> ?`), at); err != nil {
		return st, err
	}

	putEdge, err := tx.PrepareContext(ctx, s.q(`INSERT INTO graph_edge (id, type, src, dst, origin, evidence, method,
		status, confidence, reason, scope, created_at, validated_at, superseded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT (id) DO UPDATE SET origin = excluded.origin,
		evidence = excluded.evidence, method = excluded.method, status = excluded.status,
		confidence = excluded.confidence, reason = excluded.reason, scope = excluded.scope,
		validated_at = excluded.validated_at, superseded_at = NULL`))
	if err != nil {
		return st, err
	}
	defer putEdge.Close()
	seen := map[string]bool{}
	for _, e := range rev.Edges {
		if !nodes[e.From] || !nodes[e.To] {
			st.Orphans++
			continue
		}
		if e.Type == RelatedTo && e.Reason == "" {
			return st, fmt.Errorf("a %s relationship from %s to %s has no reason", RelatedTo, e.From, e.To)
		}
		if e.ID == "" {
			e.ID = EdgeID(e.Type, e.From, e.To)
		}
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		if _, err := putEdge.ExecContext(ctx, e.ID, e.Type, e.From, e.To, e.Origin, encoded(e.Evidence), e.Method,
			e.Status, e.Confidence, e.Reason, e.Scope, at, at); err != nil {
			return st, err
		}
		if !current[e.ID] {
			st.Added++
		}
	}
	res, err := tx.ExecContext(ctx, s.q(`UPDATE graph_edge SET superseded_at = ? WHERE superseded_at IS NULL
		AND validated_at <> ?`), at, at)
	if err != nil {
		return st, err
	}
	n, _ := res.RowsAffected()
	st.Superseded, st.Nodes, st.Edges = int(n), len(nodes), len(seen)
	st.Seconds = time.Since(began).Seconds()
	if err := tx.QueryRowContext(ctx, s.q(`INSERT INTO graph_revision (at, nodes, edges, added, superseded, orphans, seconds)
		VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`), at, st.Nodes, st.Edges, st.Added, st.Superseded, st.Orphans,
		st.Seconds).Scan(&st.Revision); err != nil {
		return st, err
	}
	return st, tx.Commit()
}

// Last returns the last revision applied.
func (s *SQL) Last(ctx context.Context) (Stats, error) {
	var st Stats
	err := s.db.QueryRowContext(ctx, `SELECT id, at, nodes, edges, added, superseded, orphans, seconds
		FROM graph_revision ORDER BY id DESC LIMIT 1`).Scan(&st.Revision, &st.At, &st.Nodes, &st.Edges, &st.Added,
		&st.Superseded, &st.Orphans, &st.Seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return Stats{}, nil
	}
	return st, err
}

// Counts returns the current nodes and relationships by type.
func (s *SQL) Counts(ctx context.Context) (map[string]int, map[string]int, error) {
	count := func(stmt string) (map[string]int, error) {
		rows, err := s.db.QueryContext(ctx, stmt)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]int{}
		for rows.Next() {
			var kind string
			var n int
			if err := rows.Scan(&kind, &n); err != nil {
				return nil, err
			}
			out[kind] = n
		}
		return out, rows.Err()
	}
	nodes, err := count(`SELECT type, count(*) FROM graph_node WHERE current = 1 GROUP BY type`)
	if err != nil {
		return nil, nil, err
	}
	edges, err := count(`SELECT type, count(*) FROM graph_edge WHERE superseded_at IS NULL GROUP BY type`)
	return nodes, edges, err
}

// ErrNoNode is answered for a name no node has.
var ErrNoNode = errors.New("no such node in the graph")

// Resolve finds a node by its id, by a threat's name, or by an identifier a threat has.
func (s *SQL) Resolve(ctx context.Context, name string) (string, error) {
	name = strings.TrimSpace(name)
	for _, id := range []string{name, "threat:" + name, "threat:" + strings.ToUpper(name)} {
		var found string
		err := s.db.QueryRowContext(ctx, s.q(`SELECT id FROM graph_node WHERE id = ?`), id).Scan(&found)
		if err == nil {
			return found, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	var threat string
	err := s.db.QueryRowContext(ctx, s.q(`SELECT src FROM graph_edge WHERE type = ? AND dst = ?
		AND superseded_at IS NULL ORDER BY src LIMIT 1`), HasIdentifier, "id:"+strings.ToUpper(name)).Scan(&threat)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoNode
	}
	return threat, err
}

// Subgraph walks the graph from a node, a level at a time, the relationships of each
// level read in one statement.  Verified relationships, then the most confident, come
// first when the answer has to be cut.
func (s *SQL) Subgraph(ctx context.Context, q Query) (Subgraph, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryLimit)
	defer cancel()
	q.Depth = min(max(q.Depth, 1), MaxDepth)
	limit := q.Limit
	if limit <= 0 || limit > MaxNodes {
		limit = MaxNodes
	}
	center, err := s.Resolve(ctx, q.Center)
	if err != nil {
		return Subgraph{}, err
	}
	if q.Visible != nil && !q.Visible(center) {
		return Subgraph{}, ErrNoNode
	}
	out := Subgraph{Center: center}
	when, whenArgs := versionFilter(q)
	types := ""
	var typeArgs []any
	if len(q.EdgeTypes) > 0 {
		types = ` AND type IN (` + store.Placeholders(len(q.EdgeTypes)) + `)`
		for _, t := range q.EdgeTypes {
			typeArgs = append(typeArgs, t)
		}
	}
	kept := map[string]bool{center: true}
	edges := map[string]Edge{}
	frontier := []string{center}
	for level := 0; level < q.Depth && len(frontier) > 0 && !out.Truncated; level++ {
		ph := store.Placeholders(len(frontier))
		args := []any{}
		for _, f := range frontier {
			args = append(args, f)
		}
		args = append(args, args...)
		args = append(append(args, typeArgs...), whenArgs...)
		found, err := s.edges(ctx, `(src IN (`+ph+`) OR dst IN (`+ph+`))`+types+when, args)
		if err != nil {
			return Subgraph{}, err
		}
		slices.SortStableFunc(found, rank)
		ends := map[string]bool{}
		for _, e := range found {
			for _, end := range []string{e.From, e.To} {
				if !kept[end] {
					ends[end] = true
				}
			}
		}
		kinds, err := s.nodeTypes(ctx, slices.Collect(maps.Keys(ends)))
		if err != nil {
			return Subgraph{}, err
		}
		var next []string
		for _, e := range found {
			if _, ok := edges[e.ID]; ok {
				continue
			}
			admitted := true
			for _, end := range []string{e.From, e.To} {
				if kept[end] {
					continue
				}
				t, ok := kinds[end]
				if !ok || (len(q.NodeTypes) > 0 && !slices.Contains(q.NodeTypes, t)) ||
					(q.Visible != nil && !q.Visible(end)) {
					admitted = false
					break
				}
				if len(kept) >= limit {
					out.Truncated, admitted = true, false
					break
				}
				kept[end] = true
				next = append(next, end)
			}
			if admitted {
				edges[e.ID] = e
			}
		}
		frontier = next
	}
	ids := slices.Collect(maps.Keys(kept))
	slices.Sort(ids)
	if out.Nodes, err = s.nodes(ctx, ids); err != nil {
		return Subgraph{}, err
	}
	for _, e := range edges {
		out.Edges = append(out.Edges, e)
	}
	slices.SortFunc(out.Edges, func(a, b Edge) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// versionFilter is the condition on which versions of a relationship a query reads: those
// current at the time it asks of, every version for its history, or the current ones.
func versionFilter(q Query) (string, []any) {
	switch {
	case !q.AsOf.IsZero():
		return ` AND created_at <= ? AND (superseded_at IS NULL OR superseded_at > ?)`, []any{stamp(q.AsOf), stamp(q.AsOf)}
	case !q.History:
		return ` AND superseded_at IS NULL`, nil
	}
	return "", nil
}

// rank orders relationships: verified first, then proposed, then disputed; the most
// confident first among each.
func rank(a, b Edge) int {
	order := map[string]int{Verified: 0, Proposed: 1, Disputed: 2}
	if d := order[a.Status] - order[b.Status]; d != 0 {
		return d
	}
	switch {
	case a.Confidence > b.Confidence:
		return -1
	case a.Confidence < b.Confidence:
		return 1
	}
	return strings.Compare(a.ID, b.ID)
}

func (s *SQL) edges(ctx context.Context, where string, args []any) ([]Edge, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, type, src, dst, origin, evidence, method, status, confidence,
		reason, scope, created_at, validated_at, coalesce(superseded_at, '') FROM graph_edge WHERE `+where+
		` LIMIT `+strconv.Itoa(MaxNodes*4)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var e Edge
		var evidence string
		if err := rows.Scan(&e.ID, &e.Type, &e.From, &e.To, &e.Origin, &evidence, &e.Method, &e.Status,
			&e.Confidence, &e.Reason, &e.Scope, &e.CreatedAt, &e.ValidatedAt, &e.SupersededAt); err != nil {
			return nil, err
		}
		store.FromJSON(evidence, &e.Evidence)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQL) nodeTypes(ctx context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	for start := 0; start < len(ids); start += 500 {
		part := ids[start:min(start+500, len(ids))]
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, type FROM graph_node WHERE id IN (`+store.Placeholders(len(part))+`)`), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, t string
			if err := rows.Scan(&id, &t); err != nil {
				rows.Close()
				return nil, err
			}
			out[id] = t
		}
		rows.Close()
	}
	return out, nil
}

func (s *SQL) nodes(ctx context.Context, ids []string) ([]Node, error) {
	var out []Node
	for start := 0; start < len(ids); start += 500 {
		part := ids[start:min(start+500, len(ids))]
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, type, label, attrs, first_seen, last_seen FROM graph_node
			WHERE id IN (`+store.Placeholders(len(part))+`) ORDER BY id`), args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var n Node
			var attrs string
			if err := rows.Scan(&n.ID, &n.Type, &n.Label, &attrs, &n.FirstSeen, &n.LastSeen); err != nil {
				rows.Close()
				return nil, err
			}
			store.FromJSON(attrs, &n.Attrs)
			out = append(out, n)
		}
		rows.Close()
	}
	return out, nil
}
