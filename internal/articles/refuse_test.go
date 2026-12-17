package articles

import (
	"context"
	"errors"
	"fmt"
	"net"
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

// A model server that answers nothing, down or its model unloaded, costs the articles
// nothing either: they stay pending, no attempt counted, the cycle stops asking after a few,
// and the next comes within minutes rather than at the end of the period.  Once the server
// answers again, a failure to answer is the article's own, and counted.
func TestAServerDownLeavesTheArticlesPendingAndComesBackSoon(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	w.wait = func(context.Context, time.Duration) error { return nil }
	x.down = map[string]bool{}
	for i := range 8 {
		title := fmt.Sprintf("lodash %d", i)
		f.add(fmt.Sprint(i+1), title, "lodash before 4.17.21 is affected", time.Now())
		x.answers[title], x.down[title] = store.Extraction{}, true
	}
	if err := w.Poll(ctx); err != nil {
		t.Fatalf("a server down failed the poll: %v", err)
	}
	if len(x.read) != maxRefusals {
		t.Errorf("asked %d times, want %d before stopping", len(x.read), maxRefusals)
	}
	for i := range 8 {
		id, state, attempts, _, _ := s.ArticleState("oss", fmt.Sprint(i+1))
		if state != store.ArticlePending || attempts != 0 {
			t.Errorf("article %d = %s after %d attempts, want pending and uncounted", i+1, state, attempts)
		}
		if a, _ := s.Article(id); i < maxRefusals && !strings.Contains(a.Error, "No models loaded") {
			t.Errorf("article %d keeps no reason: %q", i+1, a.Error)
		}
	}
	if got := w.next(Settings{Period: 6 * time.Hour}); got != retryPeriod {
		t.Errorf("after a cycle the server could not answer, the next comes in %v, want %v", got, retryPeriod)
	}
	if got := w.next(Settings{Period: time.Minute}); got != time.Minute {
		t.Errorf("a period shorter than the retry is kept: %v", got)
	}

	// The server back, it reads the others, and fails one: the server being up, that one is
	// the article's, counted against it.  The next cycle comes at the end of the period.
	for i := range 8 {
		x.down[fmt.Sprintf("lodash %d", i)] = false
	}
	x.down["lodash 7"] = true
	x.read = nil
	if err := w.Poll(ctx); err == nil {
		t.Error("an article the server failed while up failed nothing")
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "8"); state != store.ArticlePending || attempts != 1 {
		t.Errorf("the article the server failed while up = %s after %d attempts, want one counted", state, attempts)
	}
	if _, state, _, _, _ := s.ArticleState("oss", "1"); state != store.ArticleExtracted {
		t.Errorf("an article = %s once the server answered, want read", state)
	}
	if got := w.next(Settings{Period: 6 * time.Hour}); got != 6*time.Hour {
		t.Errorf("after a cycle read whole, the next comes in %v, want the period", got)
	}
}

// An article the model server takes and never answers in time is the article's failure,
// counted against it even when the server answers nothing else meanwhile: read again, it
// would take as long again, and left uncounted it would be tried at each reading for as long
// as the backlog keeps it.
func TestAnArticleThatTimesOutEndsFailed(t *testing.T) {
	w, s, f, x, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	w.wait = func(context.Context, time.Duration) error { return nil }
	f.add("1", "lodash long", "lodash before 4.17.21 is affected", time.Now())
	x.answers["lodash long"] = store.Extraction{}
	x.slow = map[string]bool{"lodash long": true}
	for range maxAttempts {
		w.Poll(ctx)
	}
	if _, state, attempts, _, _ := s.ArticleState("oss", "1"); state != store.ArticleFailed || attempts != maxAttempts {
		t.Errorf("article = %s after %d attempts, want failed after %d", state, attempts, maxAttempts)
	}
}

// A request that reached the server and was not answered in time timed out; one that could
// not reach it in time did not: that server is down.
func TestTimedOutIsARequestTakenAndNotAnswered(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
	read := &net.OpError{Op: "read", Net: "tcp", Err: context.DeadlineExceeded}
	for err, want := range map[error]bool{
		context.DeadlineExceeded:                              true,
		fmt.Errorf("Post: %w", read):                          true,
		fmt.Errorf("Post: %w", dial):                          false,
		errors.New("connection refused"):                      false,
		fmt.Errorf("answered 502: %w", errors.ErrUnsupported): false,
	} {
		if got := timedOut(err); got != want {
			t.Errorf("timedOut(%v) = %v, want %v", err, got, want)
		}
	}
}
