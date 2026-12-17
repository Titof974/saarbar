package articles

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Kept keeps the watch's settings and sources in the store, as the settings page changes
// them, and gives the watch what to read at each reading.
type Kept struct {
	Store *store.Store
	// Watch checks a source's address before it is kept, and is woken to read a source
	// added or resumed.  Nil checks nothing.
	Watch *Watcher
	// Sealer seals the engines' tokens; nil keeps none.
	Sealer Sealer
	// Prefilter is the configuration's articles.prefilter: the prefilter until the settings
	// are kept.
	Prefilter bool
}

// ErrInvalid is a change the settings refuse as it stands.  What refuses one says why, in
// words for the page, and is ErrInvalid.
var ErrInvalid = errors.New("invalid")

type invalid string

func (e invalid) Error() string        { return string(e) }
func (e invalid) Is(target error) bool { return target == ErrInvalid }

// refuse says why a change is refused.
func refuse(format string, args ...any) error { return invalid(fmt.Sprintf(format, args...)) }

// The period's bounds: often enough to matter, seldom enough to be polite to a feed.
const (
	MinPeriod = time.Minute
	MaxPeriod = 7 * 24 * time.Hour
)

// sourceName is what a new source may be called: it keys the source's record, and is shown
// and typed as it is.
var sourceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$`)

// Overview is the watch's settings and its sources, for the page.
type Overview struct {
	Settings store.ArticleSettings `json:"settings"`
	// Period is the settings' period in words, as the page and the configuration say it.
	Period  string                `json:"period"`
	Sources []store.ArticleSource `json:"sources"`
	// Engines are the other servers whose article feed is taken, their tokens never given.
	Engines []store.ArticleEngine `json:"engines"`
	// Cleanup is how the articles are cleaned up, and Library how many are kept and the
	// room they take.
	Cleanup store.ArticleCleanup `json:"cleanup"`
	Library store.ArticleLibrary `json:"library"`
}

// SettingsInput is a change of how the watch reads: Period as a duration ("30m"),
// Prefilter, the budget per reading and the requests a minute, zero for none.
type SettingsInput struct {
	Period         string `json:"period"`
	Prefilter      bool   `json:"prefilter"`
	BudgetArticles int    `json:"budget_articles"`
	BudgetTokens   int    `json:"budget_tokens"`
	RatePerMinute  int    `json:"rate_per_minute"`
}

// SourceInput is a source added, or a change of one: its address, whether it is paused, or
// the template that reads it, empty for the model.  Name is a new source's only.
type SourceInput struct {
	Name     string  `json:"name"`
	URL      string  `json:"url"`
	Paused   *bool   `json:"paused"`
	Template *string `json:"template"`
}

// template is the template a change names, refused when this server has none of the name.
func (in SourceInput) template() (string, error) {
	if in.Template == nil || *in.Template == "" {
		return "", nil
	}
	if _, ok := TemplateNamed(*in.Template); !ok {
		return "", refuse("there is no template %q: the model reads a source with none", *in.Template)
	}
	return *in.Template, nil
}

// Load is what the watch reads now: the sources not paused, and how.
func (k Kept) Load() (Settings, error) {
	kept, err := k.settings()
	if err != nil {
		return Settings{}, err
	}
	sources, err := k.Store.ArticleSources()
	if err != nil {
		return Settings{}, err
	}
	out := Settings{Period: time.Duration(kept.PeriodS) * time.Second, Prefilter: kept.Prefilter,
		Budget: Budget{Articles: kept.BudgetArticles, Tokens: kept.BudgetTokens}, RatePerMinute: kept.RatePerMinute}
	for _, s := range sources {
		if s.PausedAt == "" {
			out.Sources = append(out.Sources, Source{Name: s.Name, URL: s.URL, Template: s.Template})
		}
	}
	out.Engines, err = k.engines()
	return out, err
}

// Overview answers the settings and every source, paused or not.
func (k Kept) Overview() (Overview, error) {
	settings, err := k.settings()
	if err != nil {
		return Overview{}, err
	}
	sources, err := k.Store.ArticleSources()
	if err != nil {
		return Overview{}, err
	}
	engines, err := k.Store.ArticleEngines()
	if err != nil {
		return Overview{}, err
	}
	if engines == nil {
		engines = []store.ArticleEngine{}
	}
	cleanup, err := k.Store.ArticleCleanupKept()
	if err != nil {
		return Overview{}, err
	}
	library, err := k.Store.ArticleLibrarySize()
	return Overview{Settings: settings, Period: (time.Duration(settings.PeriodS) * time.Second).String(),
		Sources: sources, Engines: engines, Cleanup: cleanup, Library: library}, err
}

// settings are how the watch reads: as kept, or, never kept, the defaults: every half hour,
// prefiltered only as the configuration says, no bound.
func (k Kept) settings() (store.ArticleSettings, error) {
	settings, kept, err := k.Store.ArticleSettingsKept()
	if err == nil && !kept {
		settings = store.ArticleSettings{PeriodS: int64(defaultPeriod / time.Second), Prefilter: k.Prefilter}
	}
	return settings, err
}

// SetSettings changes how the watch reads, from its next reading.
func (k Kept) SetSettings(in SettingsInput, by string) error {
	period, err := time.ParseDuration(in.Period)
	if err != nil || period < MinPeriod || period > MaxPeriod {
		return refuse("the period is a duration from a minute to a week, such as 30m")
	}
	if in.BudgetArticles < 0 || in.BudgetTokens < 0 || in.RatePerMinute < 0 {
		return refuse("a bound is a positive number, or 0 for none")
	}
	if in.RatePerMinute > MaxRatePerMinute {
		return refuse("the requests a minute are at most %d, or 0 for no bound", MaxRatePerMinute)
	}
	return k.Store.SetArticleSettings(store.ArticleSettings{PeriodS: int64(period / time.Second), Prefilter: in.Prefilter,
		BudgetArticles: in.BudgetArticles, BudgetTokens: in.BudgetTokens, RatePerMinute: in.RatePerMinute, UpdatedBy: by})
}

// AddSource keeps a new source once its address answers a feed, and has the watch read it.
// store.ErrExists answers a name already kept.
func (k Kept) AddSource(ctx context.Context, in SourceInput, by string) error {
	if !sourceName.MatchString(in.Name) {
		return refuse("a source's name is up to 60 letters, digits, dots, dashes and underscores")
	}
	template, err := in.template()
	if err != nil {
		return err
	}
	if err := k.check(ctx, in.URL); err != nil {
		return err
	}
	if err := k.Store.AddArticleSource(store.ArticleSource{Name: in.Name, URL: in.URL, Template: template, AddedBy: by}); err != nil {
		return err
	}
	k.wake()
	return nil
}

// ChangeSource gives a source another address, once it answers a feed, another template,
// or pauses or resumes it.  store.ErrNotFound answers a name not kept.
func (k Kept) ChangeSource(ctx context.Context, name string, in SourceInput, by string) error {
	if in.URL == "" && in.Paused == nil && in.Template == nil {
		return refuse("give the source a url or a template, or say whether it is paused")
	}
	template, err := in.template()
	if err != nil {
		return err
	}
	if in.Template != nil {
		if err := k.Store.SetArticleSourceTemplate(name, template); err != nil {
			return err
		}
	}
	if in.URL != "" {
		if err := k.check(ctx, in.URL); err != nil {
			return err
		}
		if err := k.Store.ChangeArticleSource(name, in.URL); err != nil {
			return err
		}
	}
	switch {
	case in.Paused == nil:
	case *in.Paused:
		if err := k.Store.PauseArticleSource(name, by); err != nil {
			return err
		}
	default:
		if err := k.Store.ResumeArticleSource(name); err != nil {
			return err
		}
		k.wake()
	}
	return nil
}

// RemoveSource stops keeping a source.  Its articles and their record stay.
func (k Kept) RemoveSource(name string) error {
	return k.Store.RemoveArticleSource(name)
}

// check refuses an address that is no http address, or whose answer is no feed.
func (k Kept) check(ctx context.Context, address string) error {
	if !httpAddress(address) {
		return refuse("%q is not an http address", address)
	}
	if k.Watch == nil {
		return nil
	}
	switch _, err := k.Watch.Feed(ctx, address); {
	case errors.Is(err, ErrNoFeed):
		return refuse("%s answers no RSS or Atom feed", address)
	case errors.Is(err, fetch.ErrInside):
		return refuse("%s is an address of the server's own network, which a source may not be", address)
	case err != nil:
		return refuse("the feed could not be read: %v", err)
	}
	return nil
}

func (k Kept) wake() {
	if k.Watch != nil {
		k.Watch.Wake()
	}
}
