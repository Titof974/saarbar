package store

import (
	"encoding/binary"
	"math"
	"slices"
	"sync"
)

// Embedding is the vector of one chunk of an object, and what it was made from and by.
type Embedding struct {
	Namespace string `json:"namespace"`
	// Kind and Ref name the object: an article by its id, a threat by its name.
	Kind  string `json:"kind"`
	Ref   string `json:"ref"`
	Chunk int    `json:"chunk"`
	// Span says what part of the object the chunk holds; ContentHash is the hash of the
	// text embedded, which tells a changed object from an unchanged one.
	Span        string    `json:"span"`
	ContentHash string    `json:"content_hash"`
	Model       string    `json:"model"`
	Revision    string    `json:"revision,omitempty"`
	Dimension   int       `json:"dimension"`
	Policy      string    `json:"policy"`
	Vector      []float32 `json:"-"`
	CreatedAt   string    `json:"created_at"`
	ValidatedAt string    `json:"validated_at"`
}

// Hit is a chunk a search found, and how close it is to the query: the cosine of the two,
// 1 for the same direction.
type Hit struct {
	Kind  string  `json:"kind"`
	Ref   string  `json:"ref"`
	Chunk int     `json:"chunk"`
	Span  string  `json:"span"`
	Score float64 `json:"score"`
}

// Vectors stores the embeddings in the database, and searches them exactly: every vector
// of the namespace is compared, from a copy kept in memory once read.  At the size the
// server holds, thousands of chunks, that answers in milliseconds, and no index can miss.
type Vectors struct {
	s     *Store
	mu    sync.Mutex
	cache map[string][]cached // by namespace
}

type cached struct {
	kind, ref, span string
	chunk           int
	unit            []float32 // the vector, of length 1
}

// Vectors returns the store's vector store.
func (s *Store) Vectors() *Vectors {
	s.vectorsOnce.Do(func() { s.vectors = &Vectors{s: s, cache: map[string][]cached{}} })
	return s.vectors
}

// Hashes returns the content hash of each chunk a namespace holds of a kind, by ref and
// chunk, which tells what needs embedding again.
func (v *Vectors) Hashes(namespace, kind string) (map[string]map[int]string, error) {
	out := map[string]map[int]string{}
	for rows, err := range eachRow(v.s.db, `SELECT ref, chunk, content_hash FROM embedding WHERE namespace = ? AND kind = ?`,
		namespace, kind) {
		if err != nil {
			return nil, err
		}
		var ref, hash string
		var chunk int
		if err := rows.Scan(&ref, &chunk, &hash); err != nil {
			return nil, err
		}
		if out[ref] == nil {
			out[ref] = map[int]string{}
		}
		out[ref][chunk] = hash
	}
	return out, nil
}

// Put records embeddings, replacing those of the same chunks.
func (v *Vectors) Put(es []Embedding) error {
	tx, err := v.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range es {
		if _, err := tx.Exec(`INSERT INTO embedding (namespace, kind, ref, chunk, span, content_hash, model,
			revision, dimension, policy, vector, created_at, validated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(namespace, kind, ref, chunk) DO UPDATE SET span = excluded.span,
			content_hash = excluded.content_hash, model = excluded.model, revision = excluded.revision,
			dimension = excluded.dimension, policy = excluded.policy, vector = excluded.vector,
			created_at = excluded.created_at, validated_at = excluded.validated_at`,
			e.Namespace, e.Kind, e.Ref, e.Chunk, e.Span, e.ContentHash, e.Model, nullable(e.Revision),
			e.Dimension, e.Policy, encodeVector(e.Vector), e.CreatedAt, e.ValidatedAt); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	v.forget(es)
	return nil
}

// Validated records that unchanged chunks were found unchanged.
func (v *Vectors) Validated(namespace, kind string, refs []string, at string) error {
	tx, err := v.s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ref := range refs {
		if _, err := tx.Exec(`UPDATE embedding SET validated_at = ? WHERE namespace = ? AND kind = ? AND ref = ?`,
			at, namespace, kind, ref); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Drop removes chunks: of an object that is gone, or past the chunks it has now.  Chunk -1
// removes every chunk of the object.
func (v *Vectors) Drop(namespace, kind, ref string, from int) error {
	_, err := v.s.db.Exec(`DELETE FROM embedding WHERE namespace = ? AND kind = ? AND ref = ? AND chunk >= ?`,
		namespace, kind, ref, max(from, 0))
	if err == nil {
		v.forget([]Embedding{{Namespace: namespace}})
	}
	return err
}

// DropNamespaces removes every embedding of the namespaces other than the one kept, once
// it is complete.
func (v *Vectors) DropNamespaces(keep string) (int64, error) {
	res, err := v.s.db.Exec(`DELETE FROM embedding WHERE namespace <> ?`, keep)
	if err != nil {
		return 0, err
	}
	v.mu.Lock()
	for ns := range v.cache {
		if ns != keep {
			delete(v.cache, ns)
		}
	}
	v.mu.Unlock()
	return res.RowsAffected()
}

// Counts returns how many chunks a namespace holds, by kind.
func (v *Vectors) Counts(namespace string) (map[string]int, error) {
	return v.s.countBy(`SELECT kind, count(*) FROM embedding WHERE namespace = ? GROUP BY kind`, namespace)
}

// Search returns the chunks of a namespace closest to a vector, of the kinds given or of
// every kind, the closest first: at most limit, the best chunk of each object only.
func (v *Vectors) Search(namespace string, query []float32, kinds []string, limit int) ([]Hit, error) {
	all, err := v.load(namespace)
	if err != nil {
		return nil, err
	}
	q := unit(query)
	best := map[[2]string]Hit{}
	for _, c := range all {
		if len(kinds) > 0 && !slices.Contains(kinds, c.kind) {
			continue
		}
		if len(c.unit) != len(q) {
			continue
		}
		score := 0.0
		for i := range q {
			score += float64(q[i]) * float64(c.unit[i])
		}
		k := [2]string{c.kind, c.ref}
		if h, ok := best[k]; !ok || score > h.Score {
			best[k] = Hit{Kind: c.kind, Ref: c.ref, Chunk: c.chunk, Span: c.span, Score: score}
		}
	}
	hits := make([]Hit, 0, len(best))
	for _, h := range best {
		hits = append(hits, h)
	}
	slices.SortFunc(hits, func(a, b Hit) int {
		switch {
		case a.Score > b.Score:
			return -1
		case a.Score < b.Score:
			return 1
		}
		return 0
	})
	if limit > 0 && len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

// load returns the vectors of a namespace, read once and kept.
func (v *Vectors) load(namespace string) ([]cached, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if c, ok := v.cache[namespace]; ok {
		return c, nil
	}
	out, err := queryAll(v.s.db, func(row rowScanner) (cached, error) {
		var c cached
		var raw []byte
		if err := row.Scan(&c.kind, &c.ref, &c.chunk, &c.span, &raw); err != nil {
			return c, err
		}
		c.unit = unit(decodeVector(raw))
		return c, nil
	}, `SELECT kind, ref, chunk, span, vector FROM embedding WHERE namespace = ?`, namespace)
	if err != nil {
		return nil, err
	}
	v.cache[namespace] = out
	return out, nil
}

// forget drops the copies of the namespaces written to, read again at the next search.
func (v *Vectors) forget(es []Embedding) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, e := range es {
		delete(v.cache, e.Namespace)
	}
}

func unit(v []float32) []float32 {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	out := make([]float32, len(v))
	if sum == 0 {
		return out
	}
	n := math.Sqrt(sum)
	for i, x := range v {
		out[i] = float32(float64(x) / n)
	}
	return out
}

// A vector is stored as its float32s, little-endian.
func encodeVector(v []float32) []byte {
	b := make([]byte, 4*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[4*i:], math.Float32bits(x))
	}
	return b
}

func decodeVector(b []byte) []float32 {
	v := make([]float32, len(b)/4)
	for i := range v {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return v
}

// Similar returns the objects closest to one already held, by the mean of its chunks'
// vectors, itself left out.
func (v *Vectors) Similar(namespace, kind, ref string, kinds []string, limit int) ([]Hit, error) {
	all, err := v.load(namespace)
	if err != nil {
		return nil, err
	}
	var mean []float32
	for _, c := range all {
		if c.kind != kind || c.ref != ref {
			continue
		}
		if mean == nil {
			mean = make([]float32, len(c.unit))
		}
		for i, x := range c.unit {
			mean[i] += x
		}
	}
	if mean == nil {
		return nil, ErrNotFound
	}
	hits, err := v.Search(namespace, mean, kinds, limit+1)
	if err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(hits, func(h Hit) bool { return h.Kind == kind && h.Ref == ref })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Cosine returns how alike two objects of a kind are, by the mean of each one's chunks:
// false when either is not held.
func (v *Vectors) Cosine(namespace, kind, a, b string) (float64, bool, error) {
	all, err := v.load(namespace)
	if err != nil {
		return 0, false, err
	}
	var va, vb []float32
	for _, c := range all {
		if c.kind != kind || (c.ref != a && c.ref != b) {
			continue
		}
		dst := &va
		if c.ref == b {
			dst = &vb
		}
		if *dst == nil {
			*dst = make([]float32, len(c.unit))
		}
		for i, x := range c.unit {
			(*dst)[i] += x
		}
	}
	if va == nil || vb == nil || len(va) != len(vb) {
		return 0, false, nil
	}
	ua, ub := unit(va), unit(vb)
	s := 0.0
	for i := range ua {
		s += float64(ua[i]) * float64(ub[i])
	}
	return s, true, nil
}
