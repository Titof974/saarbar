package articles

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Reconcile matches every branch whose inventory has yet to be matched against the articles
// already read: the branches a failed or interrupted matching left behind, those checked
// while the index was rebuilt, and on an upgrade all of them.  It rebuilds the index from
// the articles first, where an older binary read some without it.  The first reconciliation
// to complete records its matches without notifying them, so that an upgrade does not send
// at once every match a history of articles holds; an interrupted one goes on quietly when
// started again, from the branches it had yet to match.  Trigger names what started it, in
// the metrics.
func (m *Matcher) Reconcile(ctx context.Context, trigger string) error {
	settings := m.retrospective()
	if !settings.Enabled {
		return nil
	}
	started := time.Now()
	err := m.reconcile(ctx, settings)
	m.ran(trigger, started, err)
	if ctx.Err() != nil {
		// Stopped, not failed: the next start goes on from where this one was.
		return err
	}
	if rerr := m.Store.RecordReconciliation(err); rerr != nil {
		err = errors.Join(err, rerr)
	}
	return err
}

func (m *Matcher) reconcile(ctx context.Context, settings Retrospective) error {
	if n, err := m.Store.ReindexArticlePackages(); err != nil {
		return fmt.Errorf("rebuilding the index of the articles' packages: %w", err)
	} else if n > 0 {
		m.Log.Info("indexed the packages of articles read without them", "packages", n)
	}
	silent, err := m.quiet(settings)
	if err != nil {
		return err
	}
	mark, err := m.Store.PackageMark()
	if err != nil {
		return err
	}
	var failures []error
	branches := 0
	for after := int64(0); ; {
		stale, err := m.Store.StaleBranches(mark, after, m.batch())
		if err != nil {
			return err
		}
		for _, st := range stale {
			if err := ctx.Err(); err != nil {
				return err
			}
			after = st.BranchID
			branches++
			if err := m.matchBranch(ctx, st.BranchID, st.CheckID, store.OriginReconcile, silent); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// The others are matched whatever this one did; it stays stale for the next.
				m.Log.Error("reconciling a branch with the articles read", "branch", st.BranchID,
					"check", st.CheckID, "err", err)
				failures = append(failures, err)
			}
		}
		if len(stale) < m.batch() {
			break
		}
	}
	m.Log.Info("inventories reconciled with the articles read", "branches", branches, "failed", len(failures),
		"quiet", silent)
	return errors.Join(failures...)
}

// quiet reports whether the matches found now go unnotified: the settings say so, or no
// reconciliation has completed yet, the first one recording a history rather than news.
func (m *Matcher) quiet(settings Retrospective) (bool, error) {
	if !settings.Notify {
		return true, nil
	}
	state, err := m.Store.Retrospective()
	return state.BootstrappedAt == "", err
}

// Run reconciles at once when ReconcileOnStart is set, then on the settings' period, until
// the context ends.  Wake cuts a wait short.
func (m *Matcher) Run(ctx context.Context) {
	wake := m.wakeup()
	trigger := ""
	if m.ReconcileOnStart {
		trigger = "start"
	}
	for {
		if trigger != "" {
			if err := m.Reconcile(ctx, trigger); err != nil && ctx.Err() == nil {
				m.Log.Error("reconciling the inventories with the articles read", "err", err)
			}
		}
		period := m.retrospective().Period
		if period <= 0 {
			period = DefaultRetrospective.Period
		}
		timer := time.NewTimer(period)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			trigger = "period"
		case <-wake:
			timer.Stop()
			trigger = "manual"
		}
	}
}

// Wake has the inventories reconciled now rather than at the end of the period.  Several
// wakes before it starts are one.
func (m *Matcher) Wake() {
	select {
	case m.wakeup() <- struct{}{}:
	default:
	}
}

func (m *Matcher) wakeup() chan struct{} {
	m.wakeOnce.Do(func() { m.wake = make(chan struct{}, 1) })
	return m.wake
}
