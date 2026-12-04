package metrics

import (
	"errors"
	"strings"
	"testing"
)

// A query on a connector's synchronisations returned nothing, with no error, because the
// counter was declared and incremented but left out of what a scrape walks.
func TestConnectorSyncsAreExposed(t *testing.T) {
	scrape := func(s *Set) string {
		t.Helper()
		var b strings.Builder
		w := NewWriter(&b)
		s.Write(w)
		if w.Err() != nil {
			t.Fatal(w.Err())
		}
		return b.String()
	}

	s := New()
	s.ConnectorSyncs.Inc("dependency_track", "ok")
	s.ConnectorSyncs.Inc("dependency_track", "ok")
	s.ConnectorSyncs.Inc("dependency_track", "error")
	out := scrape(s)
	for _, want := range []string{
		"# TYPE saarbar_connector_syncs_total counter\n",
		`saarbar_connector_syncs_total{connector="dependency_track",result="error"} 1` + "\n",
		`saarbar_connector_syncs_total{connector="dependency_track",result="ok"} 2` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the exposition lacks %q:\n%s", want, out)
		}
	}

	// With no connector, the family is there with no samples, like every other counter.
	idle := scrape(New())
	if !strings.Contains(idle, "# HELP saarbar_connector_syncs_total ") {
		t.Errorf("an idle set does not declare the family:\n%s", idle)
	}
	if strings.Contains(idle, "saarbar_connector_syncs_total{") {
		t.Errorf("an idle set has a sample:\n%s", idle)
	}

	// A server built without metrics writes nothing, and does not fail.
	if out := scrape(nil); out != "" {
		t.Errorf("a nil set wrote %q", out)
	}
}

func TestTheExpositionFormat(t *testing.T) {
	s := New()
	s.Checks.Inc("succeeded")
	s.Checks.Inc("succeeded")
	s.Checks.Inc("failed")
	s.Notifications.Inc("check", "google_chat", Result(errors.New("timeout")))
	s.Requests.Inc("200")
	s.CheckSeconds.Observe(14, "succeeded")
	s.CheckSeconds.Observe(15, "succeeded") // on a bound: counted in it
	s.CheckSeconds.Observe(5000, "succeeded")
	var b strings.Builder
	w := NewWriter(&b)
	s.Write(w)
	w.Family("feed_up", "Whether a feed's last \\ reading\nsucceeded.", "gauge")
	w.Sample("feed_up", 1, "feed", `osv/"npm"`)
	if w.Err() != nil {
		t.Fatal(w.Err())
	}
	out := b.String()
	for _, want := range []string{
		"# HELP saarbar_checks_total Checks that ended, by status.\n# TYPE saarbar_checks_total counter\n",
		`saarbar_checks_total{status="failed"} 1` + "\n" + `saarbar_checks_total{status="succeeded"} 2` + "\n",
		`saarbar_notifications_total{kind="check",medium="google_chat",result="failed"} 1`,
		`saarbar_http_requests_total{code="200"} 1`,
		`saarbar_check_duration_seconds_bucket{status="succeeded",le="5"} 0`,
		`saarbar_check_duration_seconds_bucket{status="succeeded",le="15"} 2`,
		`saarbar_check_duration_seconds_bucket{status="succeeded",le="1200"} 2`,
		`saarbar_check_duration_seconds_bucket{status="succeeded",le="+Inf"} 3`,
		`saarbar_check_duration_seconds_sum{status="succeeded"} 5029`,
		`saarbar_check_duration_seconds_count{status="succeeded"} 3`,
		"# HELP saarbar_feed_up Whether a feed's last \\\\ reading\\nsucceeded.\n",
		`saarbar_feed_up{feed="osv/\"npm\""} 1`,
		// A family nothing was counted in is announced, with no sample.
		"# TYPE saarbar_vector_searches_total counter\n# HELP saarbar_notifications_total",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q in:\n%s", want, out)
		}
	}
}

func TestANilSetCountsNothing(t *testing.T) {
	var s *Set
	s.Write(NewWriter(&strings.Builder{}))
	var c *Counter
	c.Inc("x")
	var h *Histogram
	h.Observe(1)
}
