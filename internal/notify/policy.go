package notify

import (
	"fmt"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Routes of a threat: what its maturity on a branch calls for.
const (
	// RouteAlert sends it at once; RouteDigest lists it in the day's digest; RouteFeed leaves
	// it in the threats page, telling no one.
	RouteAlert  = "alert"
	RouteDigest = "digest"
	RouteFeed   = "feed"
)

// Policy says, for each maturity a threat has on a branch, what its notification targets
// are told: at once, in the day's digest, or nothing.  It is independent of the media.
// Exploitation scores do not change a threat's route; CISA's listing has its own message.
type Policy struct {
	// Routes is the route of each maturity level: HIGH, MEDIUM, LOW.
	Routes map[string]string
	// Precautionary alerts at once on a critical threat no database confirms yet, whatever
	// its maturity, labelled as such.
	Precautionary bool
	// DigestAt is the time of day the digests go, in Location.
	DigestAt time.Duration
	Location *time.Location
	// HighQuality is the quality of evidence a HIGH maturity needs.
	HighQuality int
	// EscalateAfter is how long a HIGH alert may stay unacknowledged before it is told
	// again; zero never.
	EscalateAfter time.Duration
}

// DefaultPolicy alerts on HIGH, digests MEDIUM, leaves LOW in the feed, alerts early on an
// unconfirmed critical threat, and sends the digests at nine.
func DefaultPolicy() Policy {
	return Policy{Routes: map[string]string{maturity.High: RouteAlert, maturity.Medium: RouteDigest,
		maturity.Low: RouteFeed}, Precautionary: true, DigestAt: 9 * time.Hour, Location: time.UTC,
		EscalateAfter: 24 * time.Hour}
}

// Route is what a threat's state on a branch calls for, as a notice kind: alert,
// precautionary, digest, or feed.  A threat that does not affect the branch is feed, and so
// is one the checkout's configuration suppresses wherever it still concerns the branch.
func (p Policy) Route(a maturity.Assessed) string {
	if a.Impact == maturity.NotAffected || a.Impact == maturity.ImpactUnknown || suppressed(a.Branch) {
		return store.NoticeFeed
	}
	route := p.Routes[a.Maturity]
	if route == "" {
		route = RouteFeed
	}
	if route != RouteAlert && p.Precautionary && !a.Threat.Confirmed && a.Threat.Severity == store.SeverityCritical {
		return store.NoticePrecautionary
	}
	switch route {
	case RouteAlert:
		return store.NoticeAlert
	case RouteDigest:
		return store.NoticeDigest
	}
	return store.NoticeFeed
}

// suppressed reports whether every package a threat still concerns on a branch is one the
// checkout's configuration suppresses.  Its maturity stands, since a suppression is no
// evidence that the branch is unaffected, but a suppressed finding does not notify.  An
// article or a watch's match of another package still does.
func suppressed(b store.ThreatBranch) bool {
	held := false
	for _, pkg := range b.Packages {
		switch pkg.State {
		case store.ThreatPast:
		case store.ThreatSuppressed:
			held = true
		default:
			return false
		}
	}
	return held
}

// silenced reports whether the checkout's configuration keeps a threat that still affects
// the branch from being told.  A VEX statement saying not affected, or fixed, makes it not
// affected instead, which is told as any other end.
func silenced(a *maturity.Assessed) bool {
	return a.Impact != maturity.NotAffected && a.Impact != maturity.ImpactUnknown && suppressed(a.Branch)
}

// unchanged reports whether a threat's state is the one the ledger last recorded of it: the
// same maturity and impact, and silenced or not alike.
func unchanged(last store.ThreatNotice, a *maturity.Assessed) bool {
	return last.Maturity == a.Maturity && last.Impact == a.Impact && (last.Kind == store.NoticeSuppressed) == silenced(a)
}

// alerts reports whether a notice kind is sent at once.
func alerts(kind string) bool { return kind == store.NoticeAlert || kind == store.NoticePrecautionary }

// routed is the route of one threat a message would tell of, and the state it is in; a
// threat the assessment does not know is alerted, as it was before the policy.
type routed struct {
	kind  string
	state *maturity.Assessed
}

// routes decides, for each threat named, what the policy calls for on the branch now.
// Without a policy everything is alerted.
func (n *Notifier) routes(branchID int64, names [][]string) ([]routed, error) {
	out := make([]routed, len(names))
	for i := range out {
		out[i].kind = store.NoticeAlert
	}
	if n.Policy == nil {
		return out, nil
	}
	assessed, err := maturity.OnBranch(n.Store, n.Policy.HighQuality, branchID, time.Now())
	if err != nil {
		return nil, err
	}
	byName := map[string]*maturity.Assessed{}
	for i := range assessed {
		for _, name := range assessed[i].Threat.Names {
			byName[strings.ToUpper(name)] = &assessed[i]
		}
	}
	for i, ns := range names {
		for _, name := range ns {
			if a, ok := byName[strings.ToUpper(name)]; ok {
				out[i] = routed{kind: n.Policy.Route(*a), state: a}
				break
			}
		}
	}
	return out, nil
}

// notice is the ledger entry of a threat's state told, or held, for a target.
func notice(t store.Target, branchID int64, a *maturity.Assessed, kind string, now time.Time) store.ThreatNotice {
	return store.ThreatNotice{TargetID: t.ID, BranchID: branchID, Threat: a.Threat.ID, Names: a.Threat.Names,
		Severity: a.Threat.Severity, Summary: a.Threat.Summary, Maturity: a.Maturity, Impact: a.Impact,
		Rule: a.Rule, Kind: kind, CreatedAt: store.Stamp(now)}
}

// note records, for a target, the threats a message told of or the policy held back.  A
// held threat whose state the ledger already has is not recorded again, so a digest lists
// it once.
func (n *Notifier) note(t store.Target, branchID int64, rs []routed, told bool, sendErr error) error {
	if n.Policy == nil {
		return nil
	}
	past, err := n.Store.Notices(t.ID)
	if err != nil {
		return err
	}
	now := time.Now()
	var add []store.ThreatNotice
	for _, r := range rs {
		if r.state == nil {
			continue
		}
		last, ok := store.LatestNotice(past, branchID, r.state.Threat.Names)
		if !told && ok && unchanged(last, r.state) {
			continue
		}
		nt := notice(t, branchID, r.state, r.kind, now)
		if !told && silenced(r.state) {
			nt.Kind = store.NoticeSuppressed
		}
		if ok {
			nt.PreviousID = last.ID
		}
		if told {
			nt.SentAt = nt.CreatedAt
			if sendErr != nil {
				nt.Error = sendErr.Error()
			}
		}
		add = append(add, nt)
		past = append(past, nt)
		// A threat told at once opens an alert on the branch, or keeps the open one current.
		if told && sendErr == nil && alerts(r.kind) {
			if _, err := n.Store.OpenAlert(branchID, r.state.Threat.ID, r.state.Threat.Names, r.state.Threat.Severity,
				r.state.Threat.Summary, r.state.Maturity, "told at once: "+r.state.Rule); err != nil {
				return err
			}
		}
	}
	return n.Store.AddNotices(add)
}

// split partitions items by their routes: those alerted now, with their routes, and the
// routes of those held.
func split[T any](items []T, rs []routed) (alerted []T, now, held []routed) {
	for i, it := range items {
		if alerts(rs[i].kind) {
			alerted = append(alerted, it)
			now = append(now, rs[i])
		} else {
			held = append(held, rs[i])
		}
	}
	return alerted, now, held
}

// precautionary reports whether any of the routes alerts ahead of confirmation.
func precautionary(rs []routed) bool {
	for _, r := range rs {
		if r.kind == store.NoticePrecautionary {
			return true
		}
	}
	return false
}

// ParseRoutes reads the policy's routes from the configuration, over the defaults.
func ParseRoutes(p *Policy, routes map[string]string) error {
	for level, route := range routes {
		level = strings.ToUpper(strings.TrimSpace(level))
		if level != maturity.High && level != maturity.Medium && level != maturity.Low {
			return fmt.Errorf("notifications.policy: %q is no maturity level (HIGH, MEDIUM, LOW)", level)
		}
		switch route = strings.ToLower(strings.TrimSpace(route)); route {
		case RouteAlert, RouteDigest, RouteFeed:
			p.Routes[level] = route
		default:
			return fmt.Errorf("notifications.policy.%s: %q is no route (alert, digest, feed)", level, route)
		}
	}
	return nil
}
