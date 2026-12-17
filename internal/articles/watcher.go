package articles

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/canarytech-io/saarbar/internal/families"
	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

const (
	// firstWindow is how far back the first reading of a source reads its articles.  An
	// older one is recorded as seen: what a database records by now, the checks report.
	firstWindow = 72 * time.Hour
	// maxAttempts is how many times a model is asked to read an article before giving up.
	maxAttempts = 3
	// shortText is the length below which the content a feed carries is taken for a
	// summary, and the article's own page is read instead.
	shortText = 1500
	// maxText bounds the text a model is given.  A page longer than that is a listing or
	// an archive more than an article.
	maxText = 200_000
	// backlogWindow is how long an article a feed no longer lists is still read from its
	// page when pending.  Older, it is left pending, which the metrics show.
	backlogWindow = 7 * 24 * time.Hour
	// task names the model's work in the metrics.
	task = "extract"
)

// Budget bounds what the model is asked to read in one cycle, a reading of every source:
// a number of articles, and of tokens read and written.  Zero is no bound.  Once spent,
// the cycle asks the model nothing more, and the articles it leaves stay pending for the
// next; a reading under way is finished, so the token bound may be passed by one article.
type Budget struct {
	Articles int
	Tokens   int
}

// Source is a feed of articles.
type Source struct {
	Name string
	URL  string
	// Template names the template that reads its articles with no model asked; empty, or
	// one this binary does not know, the model reads them.
	Template string
}

// Notifier is told about the packages an article reports affected on a branch.
type Notifier interface {
	NotifyArticleMatches(ctx context.Context, branch store.Branch, article store.Article, matches []store.ArticleMatch) error
}

// Watcher reads the sources on a period.  Sources, Period, Prefilter and Budget are what it
// reads, and how, unless Load gives them.
type Watcher struct {
	Store   *store.Store
	Sources []Source
	// Load gives the settings at each reading; nil, the fields are read instead.
	Load      func() (Settings, error)
	Extractor Extractor
	// Prefilter hands the model only the articles that name an installed package.
	Prefilter bool
	Notifier  Notifier
	// Matcher matches what is read with the inventories; nil, one made of the watch's own
	// store, notifier, log and metrics.
	Matcher *Matcher
	HTTP    *http.Client
	Period  time.Duration
	// Budget bounds what each cycle asks of the model.
	Budget Budget
	// Browser reads a page through a real browser when a site refuses a plain request; nil
	// where there is none.
	Browser interface {
		Read(ctx context.Context, address string, limit int64) ([]byte, error)
	}
	// RatePerMinute bounds how many requests a minute the model is sent; zero is none.
	RatePerMinute int
	// Similar tells how alike two articles' accounts are, by their embeddings; nil when
	// none are made, and families are grouped without it.
	Similar func(a, b int64) (float64, bool)
	// EngineHTTP reaches the engines, the other servers whose article feed is taken; nil,
	// the default client.
	EngineHTTP *http.Client
	// Records are where the templates read the advisories' records; empty fields are the
	// public addresses.
	Records Records

	// mu keeps a cycle and an ingestion from running at once, the budget being theirs.
	mu sync.Mutex
	// paceMu keeps asked and backoff, which a reading asked for at once shares with a cycle.
	paceMu sync.Mutex
	// asked is when the model was last sent a request, which the rate is kept from, and
	// backoff how long the next waits after the server refused for now.
	asked   time.Time
	backoff time.Duration
	// answered is when the model last answered a reading, which tells a server that is up
	// from one that is down.
	answered time.Time
	// held is whether the last cycle left articles for the server's sake, which the next
	// cycle comes sooner for.
	held atomic.Bool
	// wait holds a request back for the time given; nil waits on a timer.  A test replaces it.
	wait func(context.Context, time.Duration) error
	// turns lets the requests through pace one at a time, made at the first.
	turns    chan struct{}
	turnOnce sync.Once
	// wake cuts a wait for the next reading short, made at the first Wake or Run.
	wake     chan struct{}
	wakeOnce sync.Once
	Log      *slog.Logger
	Metrics  *metrics.Set // nil counts nothing
}

// Poll reads every source once.  A source that fails is reported; the others are read
// whatever it did.
func (w *Watcher) Poll(ctx context.Context) error {
	names, err := w.Store.InventoryNames(store.Everywhere)
	if err != nil {
		return err
	}
	m := newMentions(names)
	settings := w.settings()
	w.mu.Lock()
	defer w.mu.Unlock()
	c := newCycle(settings.Budget, settings.Prefilter, settings.RatePerMinute, w.parallel())
	// A reading under way is waited for whatever ends the cycle, the watch's lock with it.
	defer c.done()
	var failures []error
	for _, src := range settings.Sources {
		items, unread, err := w.read(ctx, src, m, c)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The source failed only when its feed could not be read.  An article the model
		// failed to read is its own, kept on it with why, and its source is not failing.
		if rerr := w.Store.RecordSourceReading(src.Name, items, err); rerr != nil {
			failures = append(failures, fmt.Errorf("%s: recording its reading: %w", src.Name, rerr))
		}
		if err := errors.Join(err, unread); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", src.Name, err))
		}
	}
	if err := w.backlog(ctx, settings.Sources, c); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failures = append(failures, fmt.Errorf("pending articles: %w", err))
	}
	if err := c.done(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		failures = append(failures, err)
	}
	for _, e := range settings.Engines {
		if err := w.follow(ctx, e); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			failures = append(failures, fmt.Errorf("engine %s: %w", e.Name, err))
		}
	}
	if err := w.cleanUp(); err != nil {
		failures = append(failures, fmt.Errorf("cleaning the articles up: %w", err))
	}
	if err := w.group(); err != nil {
		failures = append(failures, fmt.Errorf("grouping the articles into families: %w", err))
	}
	w.held.Store(c.refused > 0)
	if c.articles > 0 || c.refused > 0 {
		// How many ran at once tells a model server taking one at a time, or a feed giving
		// one article a reading, from a bound not reached.
		w.Log.Info("articles read", "articles", c.articles, "refused", c.refused, "tokens", c.tokens,
			"at_once", c.parallel, "most_at_once", c.most, "by_template", c.templated)
	} else if c.templated > 0 {
		w.Log.Info("articles read", "by_template", c.templated)
	}
	if c.unread > 0 {
		w.Log.Warn("no model is set for reading articles: they wait, pending, until the settings page gives the task one",
			"pending", c.unread)
	}
	if c.deferred > 0 {
		w.Log.Warn("the model's budget for this cycle is spent: articles left for the next",
			"deferred", c.deferred, "articles", c.articles, "tokens", c.tokens,
			"budget_articles", c.budget.Articles, "budget_tokens", c.budget.Tokens)
	}
	return errors.Join(failures...)
}

// read reads one source, and answers how many items its feed held, what failed among its
// articles, and why the source itself could not be read.  Its articles are taken oldest
// first, each once: an article is recorded when first seen, and read by the model again
// only while it is pending.
func (w *Watcher) read(ctx context.Context, src Source, m mentions, c *cycle) (items int, unread, err error) {
	first, err := w.Store.SourceSeen(src.Name)
	if err != nil {
		return 0, nil, err
	}
	feed, err := w.Feed(ctx, src.URL)
	if err != nil {
		return 0, nil, err
	}
	slices.Reverse(feed)
	// The first reading of a source records what is older than a few days as seen.
	var baseline time.Time
	if !first {
		baseline = time.Now().Add(-firstWindow)
	}
	_, unread = w.ingest(ctx, src, feed, m, c, baseline)
	return len(feed), unread, nil
}

// ingest takes a source's items, oldest first: each is recorded when first seen, those
// naming no installed package as unrelated, and the others read by the model while the
// cycle's budget lasts.  An item older than the baseline, or undated, is recorded as
// seen and not read, unless the baseline is zero.  It answers the articles it recorded or
// found pending.
func (w *Watcher) ingest(ctx context.Context, src Source, items []Item, m mentions, c *cycle, baseline time.Time) ([]int64, error) {
	var ids []int64
	items = ownText(items)
	t, templated := TemplateNamed(src.Template)
	for _, item := range items {
		id, state, _, seen, err := w.Store.ArticleState(src.Name, item.GUID)
		if err != nil {
			return ids, err
		}
		if state == store.ArticlePruned {
			// A cleanup took it away: listed still, it is not recorded again.
			continue
		}
		if seen && state != store.ArticlePending {
			ids = append(ids, id)
			continue
		}
		// A feed that gives an article a new guid at each reading, as CrowdStrike's does,
		// would have it recorded and read again each time: the same address and title are
		// the article already recorded.
		if !seen {
			if repeat, err := w.Store.ArticleRepeats(src.Name, item.URL, item.Title); err != nil {
				return ids, err
			} else if repeat {
				continue
			}
		}
		a := store.Article{Source: src.Name, GUID: item.GUID, URL: item.URL, Title: item.Title}
		if !item.Published.IsZero() {
			a.Published = store.Stamp(item.Published)
		}
		if !seen && !baseline.IsZero() && (item.Published.IsZero() || item.Published.Before(baseline)) {
			a.State = store.ArticleBaseline
			if _, err := w.Store.AddArticle(a); err != nil {
				return ids, err
			}
			continue
		}
		if templated {
			// The template reads the advisory's records: no page, no prefilter, no budget.
			if !seen {
				a.State = store.ArticlePending
				if id, err = w.Store.AddArticle(a); err != nil {
					return ids, err
				}
			}
			ids = append(ids, id)
			c.handled[id] = true
			if err := w.templated(ctx, src, t, item, id, c); err != nil {
				if ctx.Err() != nil {
					return ids, ctx.Err()
				}
				c.fail(src.Name, err)
			}
			continue
		}
		text, links, unread := w.text(ctx, item)
		if !seen {
			a.State = store.ArticlePending
			if c.prefilter && !m.in(item.Title+"\n"+text) {
				a.State = store.ArticleUnrelated
			}
			if id, err = w.Store.AddArticle(a); err != nil {
				return ids, err
			}
			if a.State == store.ArticleUnrelated {
				continue
			}
		}
		ids = append(ids, id)
		if unread != nil {
			// Skipped, the attempt counted: the next reading tries it again while its feed
			// lists it.  A page gone ends it at once.
			if err := w.pageFailed(id, unread); err != nil {
				return ids, err
			}
			c.handled[id] = true
			c.fail(src.Name, fmt.Errorf("%s: %w", item.URL, unread))
			continue
		}
		if err := w.evidence(id, text, links); err != nil {
			return ids, err
		}
		if err := c.room(ctx); err != nil {
			return ids, err
		}
		if !w.afford(c, id) {
			c.free()
			continue
		}
		c.read(src.Name, func() error { return w.extract(ctx, src, item, id, text, c) })
		if ctx.Err() != nil {
			return ids, ctx.Err()
		}
	}
	return ids, nil
}

// Ingested is what an ingestion of items did.
type Ingested struct {
	// Articles are those recorded or found pending, none unrelated or older than asked.
	Articles []int64
	// Read is how many the model read, Tokens what it cost, Deferred how many the budget
	// left pending.
	Read, Tokens, Deferred int
}

// Ingest takes items found elsewhere than in a configured feed, as research does, through
// the same pipeline: recorded, prefiltered, read by the model within the budget given,
// matched and notified, then grouped into families.  Items published before since are
// left out.
func (w *Watcher) Ingest(ctx context.Context, src Source, items []Item, budget Budget, since time.Time) (Ingested, error) {
	names, err := w.Store.InventoryNames(store.Everywhere)
	if err != nil {
		return Ingested{}, err
	}
	var kept []Item
	for _, it := range items {
		if it.Published.IsZero() || !it.Published.Before(since) {
			kept = append(kept, it)
		}
	}
	slices.SortStableFunc(kept, func(a, b Item) int { return a.Published.Compare(b.Published) })
	settings := w.settings()
	c := newCycle(budget, settings.Prefilter, settings.RatePerMinute, w.parallel())
	w.mu.Lock()
	defer w.mu.Unlock()
	ids, err := w.ingest(ctx, src, kept, newMentions(names), c, time.Time{})
	err = errors.Join(err, c.done())
	if gerr := w.group(); gerr != nil && err == nil {
		err = gerr
	}
	return Ingested{Articles: ids, Read: c.articles, Tokens: c.tokens, Deferred: c.deferred}, err
}

// familyWindow is how far back the articles are grouped into families: a story is
// reposted within days, and older articles keep the family they were given.
const familyWindow = 180 * 24 * time.Hour

// group regroups the articles read into source families.
func (w *Watcher) group() error {
	read, err := w.Store.Articles(store.ArticleQuery{Read: true, Since: store.Stamp(time.Now().Add(-familyWindow))})
	if err != nil {
		return err
	}
	var members []families.Member
	for _, a := range read {
		if a.State != store.ArticleExtracted {
			continue
		}
		m := families.Member{ID: a.ID, Source: a.Source, URL: families.Canonical(a.URL), Links: a.Links}
		day := a.SeenAt
		if a.Published != "" {
			day = a.Published
		}
		if t, err := store.ParseTime(day); err == nil {
			m.Day = int(t.Unix() / 86400)
		}
		for _, id := range a.IDs {
			m.IDs = append(m.IDs, strings.ToUpper(strings.TrimSpace(id)))
		}
		for _, p := range a.Packages {
			m.Packages = append(m.Packages, strings.ToLower(p.Name))
		}
		if a.Fingerprint != "" {
			m.Fingerprint, _ = strconv.ParseUint(a.Fingerprint, 16, 64)
		}
		m.Sketch = a.Sketch
		members = append(members, m)
	}
	var similar families.Similarity
	if w.Similar != nil {
		similar = families.Similarity(w.Similar)
	}
	resolved := families.Resolve(members, similar)
	assigned := make(map[int64]store.FamilyAssignment, len(resolved))
	grouped := 0
	for id, a := range resolved {
		fa := store.FamilyAssignment{Family: a.Family}
		for _, s := range a.Signals {
			fa.Signals = append(fa.Signals, store.FamilySignal{With: s.With, Kind: s.Kind, Detail: s.Detail})
		}
		if a.Family != id || len(a.Signals) > 0 {
			grouped++
		}
		assigned[id] = fa
	}
	if err := w.Store.SetFamilies(families.Policy, assigned); err != nil {
		return err
	}
	if grouped > 0 {
		w.Log.Debug("articles grouped into source families", "articles", len(members), "in_families", grouped)
	}
	return nil
}

// extract has the model read an article, then matches what it read.  What the reading
// cost counts against the cycle's budget whatever came of it.
func (w *Watcher) extract(ctx context.Context, src Source, item Item, id int64, text string, c *cycle) error {
	unasked, err := w.pace(ctx, c.gap)
	if err != nil {
		return err
	}
	started := time.Now()
	e, err := w.Extractor.Extract(ctx, input(src.Name, item, text))
	if errors.Is(err, ErrNoModel) {
		// Nothing was asked of a model, so nothing is counted against the budget, the
		// article's attempts or the rate: it stays pending until the task is given a model.
		unasked()
		c.count(func() { c.unread++ })
		return nil
	}
	// A refusal for now, or a failure to answer while the model answers nothing else, is the
	// server's: down, or its model unloaded.  Nothing is wrong with the article: it stays
	// pending, no attempt counted, and the next request waits longer.  The others go on, and
	// past a few the cycle asks nothing more.  A server that took the request and did not
	// answer it in time is not down, though: the article is too long for it, and would be as
	// long again, so the attempt is counted even when nothing else was answered meanwhile.
	down := errors.Is(err, llm.ErrUnavailable) && !w.answering(started) && !timedOut(err)
	refused := errors.Is(err, llm.ErrRateLimited) || down
	w.sent(started, refused, err == nil)
	if refused && ctx.Err() == nil {
		c.count(func() { c.refused++ })
		w.Log.Warn("the model server could not read an article for now: it waits", "source", src.Name,
			"url", item.URL, "extractor", w.Extractor.Name(), "err", err)
		return w.Store.ArticleRefused(id, err)
	}
	c.count(func() {
		c.articles++
		c.tokens += e.Usage.Tokens()
	})
	// The model that read it, which is another than the task's own where that one could
	// not answer and the task fell back.
	by := cmp.Or(e.Usage.By, w.Extractor.Name())
	if w.Metrics != nil && ctx.Err() == nil {
		family, _, _ := strings.Cut(by, ":")
		w.Metrics.LLMRequests.Inc(task, family, metrics.Result(err))
		w.Metrics.LLMSeconds.Observe(time.Since(started).Seconds(), task, family)
		w.Metrics.LLMTokens.Add(float64(e.Usage.InputTokens), task, "input")
		w.Metrics.LLMTokens.Add(float64(e.Usage.OutputTokens), task, "output")
	}
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		w.Log.Error("reading an article", "source", src.Name, "url", item.URL,
			"extractor", by, "err", err)
		if err := w.Store.ArticleFailed(id, err, maxAttempts); err != nil {
			return err
		}
		return fmt.Errorf("%s: %w", item.URL, err)
	}
	if err := w.Store.ArticleExtracted(id, by, PromptVersion, e); err != nil {
		return err
	}
	w.Log.Info("article read", "source", src.Name, "url", item.URL, "vulnerability", e.Vulnerability,
		"packages", len(e.Packages), "extractor", by, "prompt", PromptVersion,
		"model", e.Usage.Model, "tokens_in", e.Usage.InputTokens, "tokens_out", e.Usage.OutputTokens)
	if !e.Vulnerability {
		return nil
	}
	return w.matcher().MatchArticle(ctx, id, e)
}
