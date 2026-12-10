package articles

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// together reads as many articles at once as it says, holding each until let go, and counts
// how many it held at once.
type together struct {
	n       int
	fail    string
	arrived chan struct{}
	release chan struct{}
	mu      sync.Mutex
	now     int
	most    int
	read    []string
}

func (x *together) Name() string  { return "test:model" }
func (x *together) Parallel() int { return x.n }

func (x *together) Extract(_ context.Context, article string) (store.Extraction, error) {
	_, title, _ := strings.Cut(article, "Title: ")
	title, _, _ = strings.Cut(title, "\n")
	x.mu.Lock()
	x.now++
	x.most = max(x.most, x.now)
	x.read = append(x.read, title)
	x.mu.Unlock()
	x.arrived <- struct{}{}
	<-x.release
	x.mu.Lock()
	x.now--
	x.mu.Unlock()
	if title == x.fail {
		return store.Extraction{}, errors.New("model unreachable")
	}
	return store.Extraction{}, nil
}

func (x *together) reads() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.read)
}

// A model that reads several articles at once is handed as many at once, no more, within
// the budget and at the rate; what one fails is kept on it and named by its source.
func TestAModelReadsAsManyArticlesAtOnceAsItSays(t *testing.T) {
	w, s, f, _, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	x := &together{n: 3, fail: "lodash 2", arrived: make(chan struct{}, 16), release: make(chan struct{})}
	w.Extractor = x
	var logged bytes.Buffer
	w.Log = slog.New(slog.NewTextHandler(&logged, nil))
	for i := range 7 {
		f.add(fmt.Sprint(i+1), fmt.Sprintf("lodash %d", i+1), "lodash before 4.17.21 is affected", time.Now())
	}
	polled := make(chan error, 1)
	go func() { polled <- w.Poll(ctx) }()
	for i := range 3 {
		select {
		case <-x.arrived:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d articles read at once, want 3", i)
		}
	}
	select {
	case <-x.arrived:
		t.Fatal("a fourth article was read beside three")
	case <-time.After(150 * time.Millisecond):
	}
	close(x.release)
	err := <-polled
	if err == nil || !strings.Contains(err.Error(), "oss: ") || !strings.Contains(err.Error(), "model unreachable") {
		t.Errorf("a failed reading gave %v, want it named by its source", err)
	}
	if x.reads() != 7 || x.most != 3 {
		t.Errorf("read %d, at most %d at once; want 7, 3 at once", x.reads(), x.most)
	}
	// The log says how many were read, and how many at most at once of how many allowed.
	if !strings.Contains(logged.String(), `msg="articles read" articles=7 refused=0`) ||
		!strings.Contains(logged.String(), "at_once=3 most_at_once=3") {
		t.Errorf("the log lacks what the reading did:\n%s", logged.String())
	}
	for i := range 7 {
		want := store.ArticleExtracted
		if i == 1 {
			want = store.ArticlePending
		}
		if _, state, attempts, _, _ := s.ArticleState("oss", fmt.Sprint(i+1)); state != want || attempts != 1 {
			t.Errorf("article %d = %s after %d attempts, want %s", i+1, state, attempts, want)
		}
	}

	// The readings under way count against the bound of articles: no more start than it
	// leaves, though the model would take more at once.  The failed one is read again
	// first, then the oldest new one; three are left.
	for i := range 4 {
		f.add(fmt.Sprint(20+i), fmt.Sprintf("lodash %d", 20+i), "lodash before 4.17.21 is affected", time.Now())
	}
	w.Budget = Budget{Articles: 2}
	before := x.reads()
	w.Poll(ctx)
	if got := x.reads() - before; got != 2 {
		t.Errorf("read %d within a bound of 2", got)
	}

	// At a rate, the readings start one gap apart, never two at once.
	var mu sync.Mutex
	var waits []time.Duration
	w.wait = func(_ context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		return nil
	}
	w.Budget = Budget{}
	w.RatePerMinute = 2
	w.asked = time.Time{}
	for i := range 3 {
		f.add(fmt.Sprint(30+i), fmt.Sprintf("lodash %d", 30+i), "lodash before 4.17.21 is affected", time.Now())
	}
	w.Poll(ctx)
	mu.Lock()
	defer mu.Unlock()
	// The one failed again and the three the bound left, which the feed still lists, then
	// the three new: seven requests, the first at once.
	if len(waits) != 6 {
		t.Fatalf("waited %v, want before each request but the first", waits)
	}
	for _, d := range waits {
		if d <= 25*time.Second || d > 30*time.Second {
			t.Errorf("waited %v, want close to the 30 seconds between two requests", d)
		}
	}
}

// Readings at once take the pending articles a feed no longer lists from their pages, once
// the pages answer, and stop when the context ends, the readings under way finished.
func TestReadingsAtOnceReadThePagesAndStopWithTheContext(t *testing.T) {
	w, s, f, _, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	f.base = strings.TrimSuffix(w.Sources[0].URL, "/feed")
	f.pages = map[string]string{}
	x := &together{n: 2, arrived: make(chan struct{}, 16), release: make(chan struct{})}
	close(x.release)
	w.Extractor = x
	for i := range 3 {
		f.add(fmt.Sprint(i+1), fmt.Sprintf("lodash %d", i+1), "lodash before 4.17.21 is affected", time.Now())
	}
	w.Budget = Budget{Articles: 1}
	w.Poll(ctx)
	// The feed moves on, and the pages of the two left say nothing yet: they wait.
	f.items = nil
	w.Budget = Budget{}
	if err := w.Poll(ctx); err != nil || x.reads() != 1 {
		t.Fatalf("pages saying nothing = %v, read %d; want 1 read", err, x.reads())
	}
	for _, guid := range []string{"2", "3"} {
		f.pages[guid] = "<p>" + strings.Repeat("lodash before 4.17.21 is affected. ", 60) + "</p>"
	}
	if err := w.Poll(ctx); err != nil || x.reads() != 3 {
		t.Fatalf("pages answering = %v, read %d; want 3 read", err, x.reads())
	}
	for _, guid := range []string{"2", "3"} {
		if _, state, _, _, _ := s.ArticleState("oss", guid); state != store.ArticleExtracted {
			t.Errorf("article %s = %s, want read from its page", guid, state)
		}
	}

	// The context ends while two are read and a third waits for room.
	y := &together{n: 2, arrived: make(chan struct{}, 16), release: make(chan struct{})}
	w.Extractor = y
	for i := range 3 {
		f.add(fmt.Sprint(10+i), fmt.Sprintf("lodash %d", 10+i), "lodash before 4.17.21 is affected", time.Now())
	}
	stop, cancel := context.WithCancel(ctx)
	polled := make(chan error, 1)
	go func() { polled <- w.Poll(stop) }()
	<-y.arrived
	<-y.arrived
	cancel()
	time.Sleep(50 * time.Millisecond)
	close(y.release)
	if err := <-polled; !errors.Is(err, context.Canceled) {
		t.Errorf("a context ending = %v", err)
	}
	if y.reads() != 2 {
		t.Errorf("read %d once the context ended, want the two under way", y.reads())
	}

	// A request waiting for its turn at the rate gives up with its context.
	w.turn() <- struct{}{}
	if _, err := w.pace(stop, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("a request waiting its turn past its context = %v", err)
	}
	<-w.turn()
}

// quick reads as many articles at once as it says, at once.
type quick struct{ n int }

func (x quick) Name() string  { return "test:model" }
func (x quick) Parallel() int { return x.n }
func (x quick) Extract(context.Context, string) (store.Extraction, error) {
	return store.Extraction{}, nil
}

// The backlog fetches as many pages at once as the model reads articles, each in its
// reading's place: a page slow to answer does not hold up the others.
func TestTheBacklogFetchesAsManyPagesAtOnceAsItReads(t *testing.T) {
	w, s, _, _, _ := setup(t)
	ctx := context.Background()
	w.Poll(ctx) // the first reading of an empty feed
	var mu sync.Mutex
	now, most := 0, 0
	all := make(chan struct{})
	pages := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		now++
		most = max(most, now)
		if now == 3 {
			close(all)
		}
		mu.Unlock()
		select {
		case <-all:
		case <-time.After(5 * time.Second):
		}
		mu.Lock()
		now--
		mu.Unlock()
		io.WriteString(rw, "<html><body><article>"+strings.Repeat("A flaw in lodash. ", 100)+"</article></body></html>")
	}))
	t.Cleanup(pages.Close)
	for i := range 3 {
		if _, err := s.AddArticle(store.Article{Source: "oss", GUID: fmt.Sprint("gone-", i),
			URL: fmt.Sprintf("%s/%d", pages.URL, i), Title: fmt.Sprint("gone ", i), State: store.ArticlePending}); err != nil {
			t.Fatal(err)
		}
	}
	w.Extractor = quick{n: 3}
	if err := w.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if most != 3 {
		t.Errorf("%d pages fetched at once, want 3", most)
	}
	for i := range 3 {
		if _, state, _, _, _ := s.ArticleState("oss", fmt.Sprint("gone-", i)); state != store.ArticleExtracted {
			t.Errorf("article %d is %s, want read", i, state)
		}
	}
}
