package articles

import (
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Bounds of how often the inventories are reconciled with the articles already read.
const (
	MinReconcilePeriod = time.Hour
	MaxReconcilePeriod = 7 * 24 * time.Hour
)

// RetrospectiveKept keeps how the inventories are matched against the articles already
// read, as the settings page saves it, and has the matcher reconcile when asked.  Until
// the page saves them, Configured applies.
type RetrospectiveKept struct {
	Store      *store.Store
	Matcher    *Matcher
	Configured Retrospective
}

// RetrospectiveInput is a change the settings page makes.
type RetrospectiveInput struct {
	Enabled bool   `json:"enabled"`
	Notify  bool   `json:"notify"`
	Period  string `json:"period"`
}

// RetrospectiveOverview is the settings that apply, whether the page saved them, how the
// last reconciliation went and how many packages of the articles are indexed.
type RetrospectiveOverview struct {
	Enabled   bool                     `json:"enabled"`
	Notify    bool                     `json:"notify"`
	Period    string                   `json:"period"`
	Kept      bool                     `json:"kept"`
	UpdatedBy string                   `json:"updated_by,omitempty"`
	UpdatedAt string                   `json:"updated_at,omitempty"`
	State     store.RetrospectiveState `json:"state"`
	Indexed   int64                    `json:"indexed_packages"`
}

// Load is the settings that apply now: the page's, or the configuration's before it saved
// any.
func (k RetrospectiveKept) Load() (Retrospective, error) {
	kept, ok, err := k.Store.RetrospectiveSettingsKept()
	if err != nil || !ok {
		return k.Configured, err
	}
	return Retrospective{Enabled: kept.Enabled, Notify: kept.Notify, Period: time.Duration(kept.PeriodS) * time.Second}, nil
}

// Overview answers the settings that apply, and how the reconciliation last went.
func (k RetrospectiveKept) Overview() (RetrospectiveOverview, error) {
	applied, err := k.Load()
	if err != nil {
		return RetrospectiveOverview{}, err
	}
	kept, ok, err := k.Store.RetrospectiveSettingsKept()
	if err != nil {
		return RetrospectiveOverview{}, err
	}
	state, err := k.Store.Retrospective()
	if err != nil {
		return RetrospectiveOverview{}, err
	}
	indexed, err := k.Store.IndexedPackages()
	return RetrospectiveOverview{Enabled: applied.Enabled, Notify: applied.Notify, Period: applied.Period.String(),
		Kept: ok, UpdatedBy: kept.UpdatedBy, UpdatedAt: kept.UpdatedAt, State: state, Indexed: indexed}, err
}

// SetRetrospective keeps what the settings page saves, which applies from the next matching.
func (k RetrospectiveKept) SetRetrospective(in RetrospectiveInput, by string) error {
	period, err := time.ParseDuration(in.Period)
	if err != nil || period < MinReconcilePeriod || period > MaxReconcilePeriod {
		return refuse("the reconciliation's period is a duration from an hour to a week, such as 24h")
	}
	return k.Store.SetRetrospectiveSettings(store.RetrospectiveSettings{Enabled: in.Enabled, Notify: in.Notify,
		PeriodS: int64(period / time.Second), UpdatedBy: by})
}

// Reconcile has the matcher reconcile now rather than at the end of its period.
func (k RetrospectiveKept) Reconcile() {
	if k.Matcher != nil {
		k.Matcher.Wake()
	}
}

// Settings is the matcher's Settings: what Load answers, or the configuration's when the
// store cannot be read, which the log says.
func (k RetrospectiveKept) Settings() Retrospective {
	r, err := k.Load()
	if err != nil {
		if k.Matcher != nil {
			k.Matcher.Log.Error("reading how inventories are matched against the articles", "err", err)
		}
		return k.Configured
	}
	return r
}
