package articles

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// A model server refusing for now costs an article nothing: it stays pending, no attempt
// counted, with why; the others are read; each request after a refusal waits longer; the
// source is not failing; and past a few refusals the cycle asks nothing more.
func TestARefusalForNowLeavesTheArticlePendingAndTheOthersRead(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	var waits []time.Duration
	w.wait = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	x.refuse = map[string]bool{}
	for i, title := range []string{"lodash one", "lodash two", "lodash three"} {
		f.add(fmt.Sprint(i+1), title, "lodash before 4.17.21 is affected", time.Now())
		x.answers[title] = store.Extraction{}
	}
	x.refuse["lodash one"], x.refuse["lodash two"] = true, true
	// A poll that fails nothing: neither the source nor the articles refused.
	if err := w.Poll(ctx); err != nil {
		t.Fatalf("a refusal for now failed the poll: %v", err)
	}
	for guid, want := range map[string]string{"1": store.ArticlePending, "2": store.ArticlePending, "3": store.ArticleExtracted} {
		id, state, attempts, _, _ := s.ArticleState("oss", guid)
		if state != want || (want == store.ArticlePending && attempts != 0) {
			t.Errorf("article %s = %s after %d attempts, want %s", guid, state, attempts, want)
		}
		if a, _ := s.Article(id); want == store.ArticlePending && !strings.Contains(a.Error, "429") {
			t.Errorf("article %s keeps no reason: %q", guid, a.Error)
		}
	}
	// The second waits the first backoff, the third twice as long.
	if len(waits) != 2 || waits[0] < firstBackoff-time.Second || waits[1] < 2*firstBackoff-time.Second {
		t.Errorf("waited %v", waits)
	}
	if w.backoff != 0 {
		t.Errorf("an answer left a backoff of %v", w.backoff)
	}

	// Refused every time, the cycle stops asking after a few; the rest wait, untried.
	for i := range 8 {
		title := fmt.Sprintf("refused %d", i)
		f.add(fmt.Sprint(10+i), title, "lodash before 4.17.21 is affected", time.Now())
		x.answers[title], x.refuse[title] = store.Extraction{}, true
	}
	x.read = nil
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.read) != maxRefusals {
		t.Errorf("asked %d times, want %d before stopping", len(x.read), maxRefusals)
	}
	if want := min(firstBackoff<<(maxRefusals-1), maxBackoff); w.backoff != want {
		t.Errorf("backoff = %v, want %v after %d refusals", w.backoff, want, maxRefusals)
	}
	// Another cycle refused again doubles it up to the bound, never past it.
	w.Poll(ctx)
	if w.backoff != maxBackoff {
		t.Errorf("backoff = %v, want it capped at %v", w.backoff, maxBackoff)
	}
}

// A reading asked for at once goes on beside a cycle under way, and says when the server
// refused it for now.
func TestAReadingAskedForGoesOnBesideACycle(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx)
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	f.pages = map[string]string{"1": "<p>" + strings.Repeat("lodash before 4.17.21 is affected. ", 60) + "</p>"}
	f.add("1", "lodash one", "lodash is affected", time.Now())
	x.answers["lodash one"] = store.Extraction{}
	x.refuse = map[string]bool{"lodash one": true}
	w.wait = func(context.Context, time.Duration) error { return nil }
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	id, _, _, _, _ := s.ArticleState("oss", "1")

	w.mu.Lock() // a cycle under way
	defer w.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- w.ReadArticle(ctx, id) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRefused) {
			t.Errorf("a refused reading = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reading waited for the cycle")
	}
	x.refuse["lodash one"] = false
	if err := w.ReadArticle(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticleExtracted || attempts != 1 {
		t.Errorf("article = %s after %d attempts, want read with the refusals uncounted", state, attempts)
	}
}
