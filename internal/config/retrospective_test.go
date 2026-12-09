package config

import (
	"testing"
	"time"
)

func TestRetrospectiveMatching(t *testing.T) {
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	r := c.Articles.Retrospective
	if !r.On() || !r.OnStartup() || !r.Notified() || r.Period() != 24*time.Hour || r.BatchSize != 0 {
		t.Errorf("defaults = %+v", r)
	}
	c, err = Load(write(t, minimal+`articles:
  retrospective: {enabled: false, reconcile_on_startup: false, reconcile_period: 6h, batch_size: 50, notify: false}
`))
	if err != nil {
		t.Fatal(err)
	}
	r = c.Articles.Retrospective
	if r.On() || r.OnStartup() || r.Notified() || r.Period() != 6*time.Hour || r.BatchSize != 50 {
		t.Errorf("set = %+v", r)
	}
	for _, bad := range []string{"{reconcile_period: 10m}", "{reconcile_period: 720h}", "{batch_size: -1}",
		"{batch_size: 20000}"} {
		if _, err := Load(write(t, minimal+"articles:\n  retrospective: "+bad+"\n")); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}
