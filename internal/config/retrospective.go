package config

import (
	"fmt"
	"time"
)

// Retrospective configures how the inventories are matched against the articles already
// read, articles.retrospective.  The settings page keeps enabled, notify and the period once
// it is saved; until then, and for the rest always, this applies.
type Retrospective struct {
	// Enabled, set unless false, matches each new inventory against the articles already read.
	Enabled *bool `yaml:"enabled"`
	// ReconcileOnStartup, set unless false, reconciles the inventories with the articles as
	// the server starts, rather than after a first period.
	ReconcileOnStartup *bool `yaml:"reconcile_on_startup"`
	// ReconcilePeriod is how often every inventory is reconciled; 24h unless set.
	ReconcilePeriod time.Duration `yaml:"reconcile_period"`
	// BatchSize bounds how many packages, or branches, are read at once; 500 unless set.
	BatchSize int `yaml:"batch_size"`
	// Notify, set unless false, notifies the matches found in the articles already read.
	Notify *bool `yaml:"notify"`
}

// Bounds of the reconciliation's period, which the settings page holds to as well.
const (
	MinReconcilePeriod = time.Hour
	MaxReconcilePeriod = 7 * 24 * time.Hour
)

// On reports whether new inventories are matched against the articles already read.
func (r Retrospective) On() bool { return r.Enabled == nil || *r.Enabled }

// OnStartup reports whether the server reconciles as it starts.
func (r Retrospective) OnStartup() bool { return r.ReconcileOnStartup == nil || *r.ReconcileOnStartup }

// Notified reports whether a match found in the articles already read is notified.
func (r Retrospective) Notified() bool { return r.Notify == nil || *r.Notify }

// Period is how often every inventory is reconciled.
func (r Retrospective) Period() time.Duration {
	if r.ReconcilePeriod == 0 {
		return 24 * time.Hour
	}
	return r.ReconcilePeriod
}

func (r Retrospective) validate() error {
	if r.ReconcilePeriod != 0 && (r.ReconcilePeriod < MinReconcilePeriod || r.ReconcilePeriod > MaxReconcilePeriod) {
		return fmt.Errorf("articles.retrospective.reconcile_period %s is not between an hour and a week", r.ReconcilePeriod)
	}
	if r.BatchSize < 0 || r.BatchSize > 10000 {
		return fmt.Errorf("articles.retrospective.batch_size %d is not between 1 and 10000, or 0 for 500", r.BatchSize)
	}
	return nil
}
