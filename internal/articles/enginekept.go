package articles

import (
	"context"
	"errors"
	"strings"

	"github.com/canarytech-io/saarbar/internal/fetch"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Sealer seals the engines' tokens under the server's secret key, and opens them.
type Sealer interface {
	Seal(plain string) (string, error)
	Open(sealed string) (string, error)
}

// EngineInput is an engine added, or a change of one: its address, its token, or whether it
// is paused.  Name is a new engine's only; a token left out is kept.
type EngineInput struct {
	Name   string  `json:"name"`
	URL    string  `json:"url"`
	Token  *string `json:"token"`
	Paused *bool   `json:"paused"`
}

// ErrNoKey refuses a token where the server has no secret key to seal it under.
var ErrNoKey = invalid("the server has no secret key, so it keeps no token: set secrets.key_file or " +
	"SAARBAR_SECRET_KEY, then restart it")

// engines are the engines the watch takes from, a paused one left out, their tokens opened.
func (k Kept) engines() ([]Engine, error) {
	kept, err := k.Store.ArticleEngines()
	if err != nil {
		return nil, err
	}
	var out []Engine
	for _, e := range kept {
		if e.PausedAt != "" {
			continue
		}
		engine := Engine{Name: e.Name, URL: e.URL, After: e.After}
		engine.Token, engine.Broken = k.open(e.Token)
		out = append(out, engine)
	}
	return out, nil
}

// open opens a sealed token, none when none was kept.
func (k Kept) open(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if k.Sealer == nil {
		return "", errors.New("the server has no secret key to open it with")
	}
	return k.Sealer.Open(sealed)
}

// seal seals a token given, and says what the page shows of it.
func (k Kept) seal(token string) (sealed, hint string, err error) {
	if token == "" {
		return "", "", nil
	}
	if k.Sealer == nil {
		return "", "", ErrNoKey
	}
	sealed, err = k.Sealer.Seal(token)
	if len(token) >= 16 {
		hint = token[len(token)-4:]
	}
	return sealed, hint, err
}

// AddEngine keeps a new engine once its feed answers to its token, and has the watch take
// from it.  store.ErrExists answers a name already kept.
func (k Kept) AddEngine(ctx context.Context, in EngineInput, by string) error {
	if !sourceName.MatchString(in.Name) {
		return refuse("an engine's name is up to 60 letters, digits, dots, dashes and underscores")
	}
	token := ""
	if in.Token != nil {
		token = strings.TrimSpace(*in.Token)
	}
	if err := k.checkEngine(ctx, in.URL, token); err != nil {
		return err
	}
	sealed, hint, err := k.seal(token)
	if err != nil {
		return err
	}
	if err := k.Store.AddArticleEngine(store.ArticleEngine{Name: in.Name, URL: in.URL, Token: sealed,
		TokenHint: hint, AddedBy: by}); err != nil {
		return err
	}
	k.wake()
	return nil
}

// ChangeEngine gives an engine another address or token, once its feed answers to them, or
// pauses or resumes it.  store.ErrNotFound answers a name not kept.
func (k Kept) ChangeEngine(ctx context.Context, name string, in EngineInput, by string) error {
	if in.URL == "" && in.Token == nil && in.Paused == nil {
		return refuse("give the engine a url or a token, or say whether it is paused")
	}
	if in.URL != "" || in.Token != nil {
		if err := k.changeAddress(ctx, name, in); err != nil {
			return err
		}
	}
	switch {
	case in.Paused == nil:
	case *in.Paused:
		return k.Store.PauseArticleEngine(name, by)
	default:
		if err := k.Store.ResumeArticleEngine(name); err != nil {
			return err
		}
		k.wake()
	}
	return nil
}

// changeAddress checks the engine's feed with what changes and what is kept, then keeps it.
func (k Kept) changeAddress(ctx context.Context, name string, in EngineInput) error {
	all, err := k.Store.ArticleEngines()
	if err != nil {
		return err
	}
	i := indexEngine(all, name)
	if i < 0 {
		return store.ErrNotFound
	}
	address := cmpOr(in.URL, all[i].URL)
	token, err := k.open(all[i].Token)
	if err != nil {
		return refuse("the token kept could not be opened (%v): give it again", err)
	}
	if in.Token != nil {
		token = strings.TrimSpace(*in.Token)
	}
	if err := k.checkEngine(ctx, address, token); err != nil {
		return err
	}
	sealed, hint := "", ""
	if in.Token != nil {
		if sealed, hint, err = k.seal(token); err != nil {
			return err
		}
	}
	return k.Store.ChangeArticleEngine(name, in.URL, sealed, hint)
}

func indexEngine(all []store.ArticleEngine, name string) int {
	for i, e := range all {
		if e.Name == name {
			return i
		}
	}
	return -1
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// RemoveEngine stops keeping an engine.  The articles taken from it stay.
func (k Kept) RemoveEngine(name string) error {
	return k.Store.RemoveArticleEngine(name)
}

// checkEngine refuses an address that is no http address, or whose feed does not answer to
// the token.  An engine is another saarbar the admins name, usually on the same network, as
// a model's provider is, so an address of the server's own network is allowed; a link-local
// one, where a cloud serves its metadata and no saarbar is, is not.
func (k Kept) checkEngine(ctx context.Context, address, token string) error {
	if err := fetch.CheckBase(address); err != nil {
		return refuse("%v", err)
	}
	if k.Watch == nil {
		return nil
	}
	if _, err := feedPage(ctx, k.Watch.EngineHTTP, Engine{URL: address, Token: token}, 0, 1); err != nil {
		return refuse("its article feed could not be read: %v", err)
	}
	return nil
}
