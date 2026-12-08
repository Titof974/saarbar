package articles

import (
	"context"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/canarytech-io/saarbar/internal/llm"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Ollama reads articles with a model an Ollama server runs, so nothing leaves the
// machines it runs on.
type Ollama struct {
	URL   string
	Model string
	// Context is how many tokens the model reads at once.  Zero leaves Ollama's default.
	Context int
	// KeepAlive is how long Ollama keeps the model loaded after a reading; zero leaves
	// Ollama's default.
	KeepAlive time.Duration
	HTTP      *http.Client
}

// reserved is what the context keeps for the instructions and the answer, in tokens.
const reserved = 6000

// charsPerToken undercounts what a token holds of English text, so an article cut to the
// count fits.
const charsPerToken = 3

// fit cuts an article that would not fit in a context of so many tokens.  A model server
// would cut it itself, or refuse it, but from the front of the conversation, which drops
// the instructions first; the start of an article, where it names what it is about, is
// what is kept here.  A context of zero is not known, and nothing is cut.
func fit(context int, article string) string {
	if context == 0 {
		return article
	}
	budget := (context - reserved) * charsPerToken
	body := strings.TrimSuffix(article, "\n</article>")
	// The budget counts the body: the close of the element is too short to matter, and a body
	// that fits has nothing to cut.
	if len(body) <= budget {
		return article
	}
	// A context no larger than what is reserved leaves no room for the article at all.
	cut := max(budget, 0)
	for cut > 0 && !utf8.RuneStart(body[cut]) {
		cut--
	}
	return body[:cut] + "\n[the rest of the article is cut]\n</article>"
}

func (o *Ollama) Name() string { return "ollama:" + o.Model }

// Client is the model, for what else asks it.
func (o *Ollama) Client() llm.Client {
	return &llm.Ollama{URL: o.URL, Model: o.Model, Context: o.Context, KeepAlive: o.KeepAlive, HTTP: o.HTTP}
}

func (o *Ollama) Extract(ctx context.Context, article string) (store.Extraction, error) {
	return read(ctx, o.Client(), fit(o.Context, article))
}
