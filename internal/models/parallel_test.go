package models

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/llm"
)

// held is a model server that holds every request until let go, and counts how many it held
// at once.
type held struct {
	*httptest.Server
	arrived chan struct{}
	release chan struct{}
	mu      sync.Mutex
	now     int
	most    int
}

func holding(t *testing.T) *held {
	t.Helper()
	h := &held{arrived: make(chan struct{}, 2*MaxParallel), release: make(chan struct{})}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.now++
		h.most = max(h.most, h.now)
		h.mu.Unlock()
		h.arrived <- struct{}{}
		<-h.release
		h.mu.Lock()
		h.now--
		h.mu.Unlock()
		w.Write([]byte(`{"choices":[{"message":{"content":"{}"}}]}`))
	}))
	// Let go before closing, which waits for the requests held.
	t.Cleanup(func() { h.let(); h.Close() })
	return h
}

func (h *held) let() {
	select {
	case <-h.release:
	default:
		close(h.release)
	}
}

// reaches waits for n requests to reach the server, and then sees that no other comes.
func (h *held) reaches(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		select {
		case <-h.arrived:
		case <-time.After(10 * time.Second):
			t.Fatalf("%d requests reached the server, want %d", i, n)
		}
	}
	select {
	case <-h.arrived:
		t.Fatalf("more than %d requests reached the server at once", n)
	case <-time.After(150 * time.Millisecond):
	}
}

// A task's models answer as many calls at once as it says, one unless set, the others
// waiting their turn; a number outside 1 to MaxParallel, or one asked of embeddings, is
// refused.
func TestATaskAnswersAsManyCallsAtOnceAsItSays(t *testing.T) {
	h := holding(t)
	r := registry(t, openStore(t), testSealer(t), nil)
	p, err := r.AddProvider(ProviderInput{Name: "PC", Kind: KindOpenAI, URL: h.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		task string
		n    int
	}{
		"embeddings": {TaskEmbeddings, 2},
		"too many":   {TaskRead, MaxParallel + 1},
		"negative":   {TaskAnswer, -1},
	} {
		in := TaskInput{Provider: p.ID, Model: "m", Options: Options{Parallel: c.n}}
		if err := r.SetTask(c.task, in, "ana"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", name, err)
		}
	}
	if n := r.Reader().Parallel(); n != 1 {
		t.Errorf("without a model, it reads %d at once, want 1", n)
	}

	if err := r.SetTask(TaskRead, TaskInput{Provider: p.ID, Model: "m", Options: Options{Parallel: 2}}, "ana"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskAnswer, TaskInput{Provider: p.ID, Model: "m"}, "ana"); err != nil {
		t.Fatal(err)
	}
	if n := r.Reader().Parallel(); n != 2 {
		t.Errorf("the reader reads %d at once, want 2", n)
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { r.Reader().Extract(ctx, "an article") })
	}
	h.reaches(t, 2)
	// The answerer, unset, answers one at a time, beside the reader's own two.
	for range 2 {
		wg.Go(func() { r.Answerer().Complete(ctx, llm.Request{System: "s", User: "u"}) })
	}
	h.reaches(t, 1)
	h.let()
	wg.Wait()
	if h.most != 3 {
		t.Errorf("%d requests held at once, want the reader's 2 and the answerer's 1", h.most)
	}

	// A call that waits its turn gives up when its context ends.
	g := r.gateFor(TaskAnswer, 0, 1)
	g <- struct{}{}
	stop, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := r.Answerer().Complete(stop, llm.Request{System: "s", User: "u"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a call waiting its turn past its context = %v", err)
	}
	if _, err := r.Reader().Extract(stop, "an article"); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the reader, with room, = %v", err)
	}
	<-g
}

// A task's gate is kept while its number stays the same, so that building the models anew
// lets no call past it, and made anew when the number changes.
func TestATaskKeepsItsGateUntilItsNumberChanges(t *testing.T) {
	r := registry(t, openStore(t), testSealer(t), nil)
	two := r.gateFor(TaskRead, 0, 2)
	if r.gateFor(TaskRead, 0, 2) != two {
		t.Error("the same number made a new gate")
	}
	if three := r.gateFor(TaskRead, 0, 3); three == two || cap(three) != 3 {
		t.Errorf("a new number kept the gate of %d", cap(three))
	}
	if r.gateFor(TaskAnswer, 0, 3) == r.gateFor(TaskRead, 0, 3) {
		t.Error("two tasks share a gate")
	}
}

// Each model of a chain answers its own number at once: a call the task's own model refuses
// gives its place back, and waits its turn at the fallback, which takes as many as it says.
func TestEachModelOfAChainAnswersItsOwnNumberAtOnce(t *testing.T) {
	h := holding(t)
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer refusing.Close()
	r := registry(t, openStore(t), testSealer(t), nil)
	own, err := r.AddProvider(ProviderInput{Name: "PC", Kind: KindOpenAI, URL: refusing.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	cloud, err := r.AddProvider(ProviderInput{Name: "Cloud", Kind: KindOpenAI, URL: h.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	in := TaskInput{Provider: own.ID, Model: "small", Fallbacks: []FallbackInput{
		{Provider: cloud.ID, Model: "big", Options: Options{Parallel: 3}}}}
	if err := r.SetTask(TaskRead, in, "ana"); err != nil {
		t.Fatal(err)
	}
	if n := r.Reader().Parallel(); n != 1 {
		t.Errorf("the reader reads %d at once, want its own model's 1", n)
	}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() { r.Reader().Extract(context.Background(), "an article") })
	}
	h.reaches(t, 3)
	h.let()
	wg.Wait()
	if h.most != 3 {
		t.Errorf("the fallback held %d at once, want its own 3", h.most)
	}
}
