package articles

import (
	"errors"
	"testing"
	"time"
)

func TestRetrospectiveSettingsAreThePagesOnceSaved(t *testing.T) {
	m, s, _ := fresh(t, "shop")
	configured := Retrospective{Enabled: true, Notify: false, Period: 6 * time.Hour}
	k := RetrospectiveKept{Store: s, Matcher: m, Configured: configured}
	if got := k.Settings(); got != configured {
		t.Errorf("before the page saves = %+v, want the configuration's", got)
	}
	for _, bad := range []string{"10m", "720h", "soon"} {
		if err := k.SetRetrospective(RetrospectiveInput{Period: bad}, "admin"); !errors.Is(err, ErrInvalid) {
			t.Errorf("period %s: %v", bad, err)
		}
	}
	if err := k.SetRetrospective(RetrospectiveInput{Enabled: false, Notify: true, Period: "48h"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := k.Settings(); got != (Retrospective{Notify: true, Period: 48 * time.Hour}) {
		t.Errorf("saved = %+v", got)
	}
	s.RecordReconciliation(nil)
	o, err := k.Overview()
	if err != nil || !o.Kept || o.Enabled || o.Period != "48h0m0s" || o.UpdatedBy != "admin" || o.State.LastSuccessAt == "" {
		t.Errorf("overview = %+v, %v", o, err)
	}
	k.Reconcile()
	select {
	case <-m.wakeup():
	default:
		t.Error("asking for a reconciliation did not wake the matcher")
	}
}
