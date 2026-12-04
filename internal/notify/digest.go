package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

// sendDigests sends, once the day's digest time has come, the digest lines recorded
// before it: one message per target and branch.
func (n *Notifier) sendDigests(ctx context.Context, now time.Time) error {
	loc := n.Policy.Location
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	due := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc).Add(n.Policy.DigestAt)
	if now.Before(due) {
		return nil
	}
	pending, err := n.Store.PendingDigest(store.Stamp(due))
	if err != nil || len(pending) == 0 {
		return err
	}
	if pending, err = n.current(pending); err != nil || len(pending) == 0 {
		return err
	}
	type key struct{ target, branch int64 }
	groups := map[key][]store.ThreatNotice{}
	var order []key
	for _, p := range pending {
		k := key{p.TargetID, p.BranchID}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], p)
	}
	var failures []string
	for _, k := range order {
		targets, err := n.Store.Targets(k.branch)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(targets, func(t store.Target) bool { return t.ID == k.target })
		if i < 0 {
			continue
		}
		t := targets[i]
		transport, ok := n.Transports[t.Medium]
		if !ok {
			continue
		}
		branch, err := n.Store.BranchByID(k.branch)
		if err != nil {
			return err
		}
		lines := groups[k]
		sendErr := transport.Send(ctx, t.Address, n.renderDigest(branch, lines))
		n.sent("digest", t, sendErr)
		ids := make([]int64, len(lines))
		for i, l := range lines {
			ids[i] = l.ID
		}
		if err := n.Store.NoticesSent(ids, store.Stamp(now), sendErr); err != nil {
			return err
		}
		if sendErr != nil {
			n.Log.Error("digest", "to", Label(t), "repository", branch.Repository, "branch", branch.Name, "err", sendErr)
			failures = append(failures, fmt.Sprintf("%s: %v", Label(t), sendErr))
			continue
		}
		n.Log.Info("digest sent", "to", Label(t), "repository", branch.Repository, "branch", branch.Name,
			"threats", len(lines))
	}
	if len(failures) > 0 {
		return fmt.Errorf("digests: %s", strings.Join(failures, "; "))
	}
	return nil
}

// current withdraws the digest lines a later notice of the same threat replaced, such as a
// fix, a dismissal, a suppression or an alert, and returns the others: a digest tells
// what stands.  A line whose replacing alert failed to send stays, so that the target hears
// of the threat one way or the other; one whose replacement says the branch is no longer
// affected goes, sent or not, since the line would say the opposite.
func (n *Notifier) current(pending []store.ThreatNotice) ([]store.ThreatNotice, error) {
	ledgers := map[int64][]store.ThreatNotice{}
	var kept []store.ThreatNotice
	var replaced []int64
	for _, p := range pending {
		past, ok := ledgers[p.TargetID]
		if !ok {
			var err error
			if past, err = n.Store.Notices(p.TargetID); err != nil {
				return nil, err
			}
			ledgers[p.TargetID] = past
		}
		if last, ok := store.LatestNotice(past, p.BranchID, p.Names); ok && last.ID != p.ID &&
			(last.Error == "" || last.Impact == maturity.NotAffected) {
			replaced = append(replaced, p.ID)
			continue
		}
		kept = append(kept, p)
	}
	return kept, n.Store.WithdrawNotices(replaced)
}

// escalate tells the targets of a branch, once, of the HIGH alerts on it no one has
// acknowledged within the policy's time.
func (n *Notifier) escalate(ctx context.Context, now time.Time) error {
	if n.Policy.EscalateAfter <= 0 {
		return nil
	}
	open, err := n.Store.Alerts(store.Everywhere, store.AlertQuery{States: []string{store.AlertOpen}})
	if err != nil {
		return err
	}
	byBranch := map[int64][]store.Alert{}
	var order []int64
	for _, a := range open {
		at, err := store.ParseTime(a.OpenedAt)
		if err != nil || a.Maturity != maturity.High || a.EscalatedAt != "" || now.Sub(at) < n.Policy.EscalateAfter {
			continue
		}
		if _, ok := byBranch[a.BranchID]; !ok {
			order = append(order, a.BranchID)
		}
		byBranch[a.BranchID] = append(byBranch[a.BranchID], a)
	}
	var failures []string
	for _, id := range order {
		targets, err := n.Store.Targets(id)
		if err != nil {
			return err
		}
		branch, err := n.Store.BranchByID(id)
		if err != nil {
			return err
		}
		m := n.renderEscalation(branch, byBranch[id])
		told := false
		for _, t := range targets {
			transport, ok := n.Transports[t.Medium]
			if !ok {
				continue
			}
			sendErr := transport.Send(ctx, t.Address, m)
			n.sent("escalation", t, sendErr)
			if sendErr != nil {
				n.Log.Error("escalation", "to", Label(t), "repository", branch.Repository, "branch", branch.Name, "err", sendErr)
				failures = append(failures, fmt.Sprintf("%s: %v", Label(t), sendErr))
				continue
			}
			told = true
		}
		if !told {
			continue
		}
		for _, a := range byBranch[id] {
			if err := n.Store.Escalated(a.ID, fmt.Sprintf("unacknowledged for %s: told again", n.Policy.EscalateAfter)); err != nil {
				return err
			}
		}
		n.Log.Info("escalation sent", "repository", branch.Repository, "branch", branch.Name, "alerts", len(byBranch[id]))
	}
	if len(failures) > 0 {
		return fmt.Errorf("escalations: %s", strings.Join(failures, "; "))
	}
	return nil
}
