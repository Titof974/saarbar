package notify

import (
	"bytes"
	"context"
	"fmt"
	htmltemplate "html/template"
	"net/url"
	"slices"
	"strings"
	texttemplate "text/template"
	"time"

	"github.com/canarytech-io/saarbar/internal/maturity"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Review compares what the evidence establishes of each threat on each branch with what
// each target was last told of it, and tells what changed materially: a maturity risen,
// the branch now affected, or no longer affected after an alert.  The message names the
// notice before.  A change that is not material is recorded and told to no one, and a
// threat a target was never told of is recorded as it stands, the message that tells of
// a new threat being its check's or its watch's.  Then the digests due are sent.
func (n *Notifier) Review(ctx context.Context, now time.Time, assessed []maturity.Assessed) error {
	if n.Policy == nil {
		return nil
	}
	byBranch := map[int64][]maturity.Assessed{}
	var order []int64
	for _, a := range assessed {
		id := a.Branch.BranchID()
		if _, ok := byBranch[id]; !ok {
			order = append(order, id)
		}
		byBranch[id] = append(byBranch[id], a)
	}
	// A branch whose threats are all gone has no assessment left, but what its targets
	// were told of still has to be closed.
	told, err := n.Store.NoticeBranches()
	if err != nil {
		return err
	}
	for _, id := range told {
		if _, ok := byBranch[id]; !ok {
			byBranch[id] = nil
			order = append(order, id)
		}
	}
	var failures []string
	for _, id := range order {
		targets, err := n.Store.Targets(id)
		if err != nil {
			return err
		}
		for _, t := range targets {
			transport, ok := n.Transports[t.Medium]
			if !ok {
				continue
			}
			if err := n.review(ctx, transport, t, id, byBranch[id], now); err != nil {
				failures = append(failures, fmt.Sprintf("%s: %v", Label(t), err))
			}
		}
	}
	if err := n.sendDigests(ctx, now); err != nil {
		failures = append(failures, err.Error())
	}
	if err := n.escalate(ctx, now); err != nil {
		failures = append(failures, err.Error())
	}
	if len(failures) > 0 {
		return fmt.Errorf("reviewing the notifications: %s", strings.Join(failures, "; "))
	}
	return nil
}

// A change is a material change told to a target, with the notice it is measured against.
type change struct {
	Now      store.ThreatNotice
	Before   store.ThreatNotice
	Resolved bool // no longer affected, after a message told it was
}

func (n *Notifier) review(ctx context.Context, transport Transport, t store.Target, branchID int64,
	assessed []maturity.Assessed, now time.Time) error {
	past, err := n.Store.Notices(t.ID)
	if err != nil {
		return err
	}
	var add []store.ThreatNotice
	var changes []change
	for i := range assessed {
		a := &assessed[i]
		last, ok := store.LatestNotice(past, branchID, a.Threat.Names)
		kind := n.Policy.Route(*a)
		nt := notice(t, branchID, a, kind, now)
		if !ok {
			nt.Kind = store.NoticeBaseline
			if silenced(a) {
				nt.Kind = store.NoticeSuppressed
			}
			add = append(add, nt)
			continue
		}
		if unchanged(last, a) {
			continue
		}
		nt.PreviousID = last.ID
		// Suppressed now: nothing is told, the notice replaces what was waiting for the
		// digest, and the open alert closes, so that it is not escalated either.
		if silenced(a) {
			if err := n.Store.ResolveThreatAlert(branchID, a.Threat.Names, "suppressed by the checkout's configuration"); err != nil {
				return err
			}
			nt.Kind = store.NoticeSuppressed
			add = append(add, nt)
			continue
		}
		if a.Impact == maturity.NotAffected {
			if err := n.Store.ResolveThreatAlert(branchID, a.Threat.Names, "no longer affecting the branch: "+a.Rule); err != nil {
				return err
			}
		}
		affected := a.Impact == maturity.Affected || a.Impact == maturity.PotentiallyAffected
		// A suppression that lapsed is told as a threat that rose: nothing was told of it
		// while it held.
		rose := affected && (last.Kind == store.NoticeSuppressed ||
			maturity.Rank(a.Maturity) > maturity.Rank(last.Maturity) || a.Impact != last.Impact)
		resolved := a.Impact == maturity.NotAffected && last.Impact != maturity.NotAffected && told(past, last)
		switch {
		case resolved || (rose && alerts(kind)):
			nt.Kind = store.NoticeChange
			changes = append(changes, change{Now: nt, Before: last, Resolved: resolved})
		case rose && kind == store.NoticeDigest:
			add = append(add, nt)
		default:
			nt.Kind = store.NoticeQuiet
			add = append(add, nt)
		}
	}
	// A threat the branch's last check no longer finds has no assessment: it is no longer
	// affecting the branch.
	covered := map[string]bool{}
	for _, a := range assessed {
		for _, name := range a.Threat.Names {
			covered[strings.ToUpper(name)] = true
		}
	}
	seen := map[string]bool{}
	for i := len(past) - 1; i >= 0; i-- {
		p := past[i]
		if p.BranchID != branchID || slices.ContainsFunc(p.Names, func(x string) bool { return seen[strings.ToUpper(x)] }) {
			continue
		}
		for _, name := range p.Names {
			seen[strings.ToUpper(name)] = true
		}
		if p.Impact == maturity.NotAffected || slices.ContainsFunc(p.Names, func(x string) bool { return covered[strings.ToUpper(x)] }) {
			continue
		}
		nt := p
		nt.ID, nt.PreviousID, nt.CreatedAt, nt.SentAt, nt.Error = 0, p.ID, store.Stamp(now), "", ""
		nt.Impact, nt.Maturity, nt.Rule = maturity.NotAffected, maturity.OK, "the branch's last check no longer finds it"
		if err := n.Store.ResolveThreatAlert(branchID, p.Names, "no longer affecting the branch: "+nt.Rule); err != nil {
			return err
		}
		if told(past, p) {
			nt.Kind = store.NoticeChange
			changes = append(changes, change{Now: nt, Before: p, Resolved: true})
		} else {
			nt.Kind = store.NoticeQuiet
			add = append(add, nt)
		}
	}
	return n.sendChanges(ctx, transport, t, branchID, add, changes, now)
}

// sendChanges records what the review decided, sends the changes to the target, and opens
// the alerts of those that were sent.
func (n *Notifier) sendChanges(ctx context.Context, transport Transport, t store.Target, branchID int64,
	add []store.ThreatNotice, changes []change, now time.Time) error {
	if err := n.Store.AddNotices(add); err != nil {
		return err
	}
	if len(changes) == 0 {
		return nil
	}
	branch, err := n.Store.BranchByID(branchID)
	if err != nil {
		return err
	}
	sendErr := transport.Send(ctx, t.Address, n.renderChanges(branch, changes))
	n.sent("change", t, sendErr)
	told := make([]store.ThreatNotice, len(changes))
	for i, c := range changes {
		told[i] = c.Now
		told[i].SentAt = store.Stamp(now)
		if sendErr != nil {
			told[i].Error = sendErr.Error()
		}
	}
	if err := n.Store.AddNotices(told); err != nil {
		return err
	}
	if sendErr == nil {
		for _, c := range changes {
			if c.Resolved {
				continue
			}
			if _, err := n.Store.OpenAlert(branchID, c.Now.Threat, c.Now.Names, c.Now.Severity, c.Now.Summary,
				c.Now.Maturity, fmt.Sprintf("risen from %s: %s", c.Before.Maturity, c.Now.Rule)); err != nil {
				return err
			}
		}
	}
	if sendErr != nil {
		n.Log.Error("change notification", "to", Label(t), "repository", branch.Repository,
			"branch", branch.Name, "err", sendErr)
		return sendErr
	}
	n.Log.Info("change notification sent", "to", Label(t), "repository", branch.Repository,
		"branch", branch.Name, "changes", len(changes))
	return nil
}

// told reports whether a message ever told the target of the threat the notice is of, in
// this state or an earlier one: a threat no one was told of is not said to be resolved.
func told(past []store.ThreatNotice, last store.ThreatNotice) bool {
	byID := map[int64]store.ThreatNotice{}
	for _, p := range past {
		byID[p.ID] = p
	}
	for nt := last; ; {
		if nt.Told() {
			return true
		}
		before, ok := byID[nt.PreviousID]
		if !ok {
			return false
		}
		nt = before
	}
}

// threatURL is a threat's page on the dashboard, empty without a base URL.
func (n *Notifier) threatURL(id string) string {
	if n.BaseURL == "" {
		return ""
	}
	return strings.TrimRight(n.BaseURL, "/") + "/threats/" + url.PathEscape(id)
}

type changeView struct {
	Branch  store.Branch
	Changes []changeLine
}

type changeLine struct {
	change
	URL         string
	BeforeTold  string // how and when the notice before told it, or that none did
	BeforeLevel string
}

type digestView struct {
	Branch store.Branch
	Lines  []digestLine
	URL    string
}

type digestLine struct {
	store.ThreatNotice
	URL string
}

// how says how a notice told its threat, and when.
func how(nt store.ThreatNotice) string {
	day := store.Day(nt.CreatedAt)
	switch nt.Kind {
	case store.NoticeAlert, store.NoticePrecautionary:
		return "alerted on " + day
	case store.NoticeChange:
		return "last told on " + day
	case store.NoticeDigest:
		if nt.SentAt != "" {
			return "in the digest of " + store.Day(nt.SentAt)
		}
		return "waiting for the digest"
	}
	return "not told before"
}

const changeTextTemplate = `{{len .Changes}} threat{{if gt (len .Changes) 1}}s{{end}} changed on {{.Branch.Repository}} ({{.Branch.Name}}).
{{range .Changes}}
  [{{.Now.Severity}}] {{.Now.Threat}}{{with .Now.Summary}} - {{.}}{{end}}
{{- if .Resolved}}
    No longer affected: {{.Now.Rule}}.
{{- else}}
    {{.BeforeLevel}} -> {{.Now.Maturity}}, {{.Now.Impact}}: {{.Now.Rule}}.
{{- end}}
    Before: {{.BeforeTold}}.{{with .URL}}
    {{.}}{{end}}
{{end}}`

const changeCardTemplate = `{{len .Changes}} threat{{if gt (len .Changes) 1}}s{{end}} changed on {{.Branch.Repository}} ({{.Branch.Name}}).
{{- range .Changes}}<br><br>[{{.Now.Severity}}] <b>{{if .URL}}<a href="{{.URL}}">{{.Now.Threat}}</a>{{else}}{{.Now.Threat}}{{end}}</b>{{with .Now.Summary}} - {{.}}{{end}}
{{- if .Resolved}}<br>&nbsp;&nbsp;No longer affected: {{.Now.Rule}}.
{{- else}}<br>&nbsp;&nbsp;{{.BeforeLevel}} → <b>{{.Now.Maturity}}</b>, {{.Now.Impact}}: {{.Now.Rule}}.{{end}}
{{- "" }}<br>&nbsp;&nbsp;Before: {{.BeforeTold}}.{{end}}`

const digestTextTemplate = `Digest for {{.Branch.Repository}} ({{.Branch.Name}}): {{len .Lines}} threat{{if gt (len .Lines) 1}}s{{end}} of lower maturity since the last one.
These are not confirmed enough to alert on; review them on the threats page.
{{range .Lines}}
  [{{.Severity}}] {{.Threat}}{{with .Summary}} - {{.}}{{end}}
    {{.Maturity}}, {{.Impact}}: {{.Rule}}.{{with .URL}}
    {{.}}{{end}}
{{end}}{{with .URL}}
{{.}}
{{end}}`

const digestCardTemplate = `Digest for {{.Branch.Repository}} ({{.Branch.Name}}): {{len .Lines}} threat{{if gt (len .Lines) 1}}s{{end}} of lower maturity since the last one.
{{- "" }}<br>These are not confirmed enough to alert on; review them on the threats page.
{{- range .Lines}}<br><br>[{{.Severity}}] <b>{{if .URL}}<a href="{{.URL}}">{{.Threat}}</a>{{else}}{{.Threat}}{{end}}</b>{{with .Summary}} - {{.}}{{end}}
{{- "" }}<br>&nbsp;&nbsp;{{.Maturity}}, {{.Impact}}: {{.Rule}}.{{end}}
{{- with .URL}}<br><br><a href="{{.}}">{{.}}</a>{{end}}`

const escalationTextTemplate = `{{len .Alerts}} HIGH alert{{if gt (len .Alerts) 1}}s{{end}} on {{.Branch.Repository}} ({{.Branch.Name}}) {{if gt (len .Alerts) 1}}have{{else}}has{{end}} not been acknowledged for {{.After}}.
Acknowledge {{if gt (len .Alerts) 1}}them{{else}}it{{end}} on the threat's page once someone is on it, or resolve {{if gt (len .Alerts) 1}}them{{else}}it{{end}}.
{{range .Lines}}
  [{{.Severity}}] {{.Threat}}{{with .Summary}} - {{.}}{{end}}
    open since {{.OpenedAt}}{{with .URL}}
    {{.}}{{end}}
{{end}}`

const escalationCardTemplate = `{{len .Alerts}} HIGH alert{{if gt (len .Alerts) 1}}s{{end}} on {{.Branch.Repository}} ({{.Branch.Name}}) {{if gt (len .Alerts) 1}}have{{else}}has{{end}} <b>not been acknowledged for {{.After}}</b>.
{{- "" }}<br>Acknowledge {{if gt (len .Alerts) 1}}them{{else}}it{{end}} on the threat's page once someone is on it, or resolve {{if gt (len .Alerts) 1}}them{{else}}it{{end}}.
{{- range .Lines}}<br><br>[{{.Severity}}] <b>{{if .URL}}<a href="{{.URL}}">{{.Threat}}</a>{{else}}{{.Threat}}{{end}}</b>{{with .Summary}} - {{.}}{{end}}
{{- "" }}<br>&nbsp;&nbsp;open since {{.OpenedAt}}{{end}}`

type escalationView struct {
	Branch store.Branch
	Alerts []store.Alert
	Lines  []escalationLine
	After  string
}

type escalationLine struct {
	store.Alert
	URL string
}

var (
	escalationText = texttemplate.Must(texttemplate.New("escalation").Parse(escalationTextTemplate))
	escalationCard = htmltemplate.Must(htmltemplate.New("escalation").Parse(escalationCardTemplate))
	changeText     = texttemplate.Must(texttemplate.New("change").Parse(changeTextTemplate))
	changeCard     = htmltemplate.Must(htmltemplate.New("change").Parse(changeCardTemplate))
	digestText     = texttemplate.Must(texttemplate.New("digest").Parse(digestTextTemplate))
	digestCard     = htmltemplate.Must(htmltemplate.New("digest").Parse(digestCardTemplate))
)

func (n *Notifier) renderChanges(branch store.Branch, changes []change) Message {
	v := changeView{Branch: branch}
	notices := make([]store.ThreatNotice, len(changes))
	for i, c := range changes {
		v.Changes = append(v.Changes, changeLine{change: c, URL: n.threatURL(c.Now.Threat),
			BeforeTold: how(c.Before), BeforeLevel: c.Before.Maturity})
		notices[i] = c.Now
	}
	risen := 0
	for _, c := range changes {
		if !c.Resolved {
			risen++
		}
	}
	subject := fmt.Sprintf("[saarbar] %s/%s: ", branch.Repository, branch.Name)
	switch {
	case risen == len(changes):
		subject += fmt.Sprintf("%d threat%s more mature", risen, plural(risen))
	case risen == 0:
		subject += fmt.Sprintf("%d threat%s no longer affecting it", len(changes), plural(len(changes)))
	default:
		subject += fmt.Sprintf("%d threat%s more mature, %d no longer affecting it", risen, plural(risen),
			len(changes)-risen)
	}
	m := Message{Subject: subject, Event: Event{Kind: "change", Repository: branch.Repository,
		Branch: branch.Name, Notices: notices}}
	m.Text, m.HTML = execute(changeText, changeCard, v, subject)
	return m
}

func (n *Notifier) renderEscalation(branch store.Branch, alerts []store.Alert) Message {
	v := escalationView{Branch: branch, Alerts: alerts, After: n.Policy.EscalateAfter.String()}
	for _, a := range alerts {
		v.Lines = append(v.Lines, escalationLine{Alert: a, URL: n.threatURL(a.Threat)})
	}
	subject := fmt.Sprintf("[saarbar] %s/%s: %d HIGH alert%s unacknowledged for %s", branch.Repository, branch.Name,
		len(alerts), plural(len(alerts)), n.Policy.EscalateAfter)
	m := Message{Subject: subject, Event: Event{Kind: "escalation", Repository: branch.Repository,
		Branch: branch.Name, Alerts: alerts}}
	m.Text, m.HTML = execute(escalationText, escalationCard, v, subject)
	return m
}

func (n *Notifier) renderDigest(branch store.Branch, lines []store.ThreatNotice) Message {
	v := digestView{Branch: branch}
	slices.SortStableFunc(lines, func(a, b store.ThreatNotice) int {
		return slices.Index(store.Severities, a.Severity) - slices.Index(store.Severities, b.Severity)
	})
	for _, l := range lines {
		v.Lines = append(v.Lines, digestLine{ThreatNotice: l, URL: n.threatURL(l.Threat)})
	}
	if n.BaseURL != "" {
		v.URL = fmt.Sprintf("%s/threats?repository=%s&branch=%s&maturity=MEDIUM", strings.TrimRight(n.BaseURL, "/"),
			url.QueryEscape(branch.Repository), url.QueryEscape(branch.Name))
	}
	subject := fmt.Sprintf("[saarbar] %s/%s: digest, %d threat%s to review", branch.Repository, branch.Name,
		len(lines), plural(len(lines)))
	m := Message{Subject: subject, Event: Event{Kind: "digest", Repository: branch.Repository,
		Branch: branch.Name, URL: v.URL, Notices: lines}}
	m.Text, m.HTML = execute(digestText, digestCard, v, subject)
	return m
}

// execute renders a message's text and card, falling back on its subject: the templates
// are fixed and their input plain, so this cannot fail in practice.
func execute(text *texttemplate.Template, card *htmltemplate.Template, v any, subject string) (string, string) {
	var t, c bytes.Buffer
	if err := text.Execute(&t, v); err != nil {
		t.Reset()
		t.WriteString(subject)
	}
	if err := card.Execute(&c, v); err != nil {
		c.Reset()
		c.WriteString(htmltemplate.HTMLEscapeString(subject))
	}
	return t.String(), c.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
