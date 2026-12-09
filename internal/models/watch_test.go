package models

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/articles"
)

// The article watch, reading through the task's model as the server wires it, sends the
// model server as many articles at once as the task says.
func TestTheArticleWatchSendsAsManyAtOnceAsTheTaskSays(t *testing.T) {
	h := holding(t)
	var items []string
	for i := range 6 {
		items = append(items, fmt.Sprintf(`<item><guid>%d</guid><title>flaw %d</title><link>%s/page/%d</link>
			<pubDate>%s</pubDate><description>a flaw in a package</description></item>`,
			i, i, "https://example.org", i, time.Now().Format(time.RFC1123Z)))
	}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/feed" {
			io.WriteString(w, "<html><body></body></html>")
			return
		}
		io.WriteString(w, `<rss version="2.0"><channel>`+strings.Join(items, "")+`</channel></rss>`)
	}))
	defer feed.Close()
	db := openStore(t)
	r := registry(t, db, testSealer(t), nil)
	p, err := r.AddProvider(ProviderInput{Name: "PC", Kind: KindOpenAI, URL: h.URL + "/v1"}, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetTask(TaskRead, TaskInput{Provider: p.ID, Model: "m", Options: Options{Parallel: 3}}, "ana"); err != nil {
		t.Fatal(err)
	}
	w := &articles.Watcher{Store: db, Sources: []articles.Source{{Name: "oss", URL: feed.URL + "/feed"}},
		Extractor: r.Reader(), HTTP: feed.Client(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	polled := make(chan error, 1)
	go func() { polled <- w.Poll(context.Background()) }()
	h.reaches(t, 3)
	h.let()
	<-polled
	if h.most != 3 {
		t.Errorf("the model server held %d requests at once, want 3", h.most)
	}
}
