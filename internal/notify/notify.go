// Package notify tells a branch's targets what concerns them: the vulnerabilities a check
// found new, what the watches matched since, the threats whose maturity changed, the
// digests of those of lower maturity, and the alerts no one acknowledged in time.
package notify

import (
	"context"
	"fmt"
	htmltemplate "html/template"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	texttemplate "text/template"

	"github.com/canarytech-io/saarbar/internal/metrics"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Message is one notification, in the forms the transports send.
type Message struct {
	Subject string
	Text    string // plain text, for e-mail
	HTML    string // the subset of HTML a Google Chat card displays, totals coloured
	// Event is the same notification as data, for a webhook.
	Event Event
}

// Event is a notification as data: what a webhook receives, for another system to act on.
// Kind says which: check (vulnerabilities a check found new), advisory (advisories matched
// since the last check), article (packages an article reports, unconfirmed), exploited
// (vulnerabilities CISA lists that the branch installs), change (threats whose maturity
// rose, or that no longer affect the branch), digest (threats of lower maturity),
// escalation (HIGH alerts no one acknowledged in time) or test (a message asked for to see
// that a target is reached, telling of nothing).
type Event struct {
	Kind       string `json:"kind"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	// URL is the page of the dashboard that shows it, empty without a base URL.
	URL string `json:"url,omitempty"`
	// Check is the check that found the findings, of a check event.
	Check *store.Check `json:"check,omitempty"`
	// Findings are the vulnerabilities, known exploited and most severe first, of a check
	// event and, as installed, of an exploited one.
	Findings []store.Finding `json:"findings,omitempty"`
	// Matches are an advisory event's advisory matches, an article event's packages.
	Matches        []store.AdvisoryMatch `json:"advisories,omitempty"`
	ArticleMatches []store.ArticleMatch  `json:"packages,omitempty"`
	Article        *store.Article        `json:"article,omitempty"`
	// Notices are a change or digest event's threats, as recorded in the ledger: a change
	// names the notice it is measured against.
	Notices []store.ThreatNotice `json:"threats,omitempty"`
	// Alerts are an escalation's alerts, unacknowledged past the policy's time.
	Alerts []store.Alert `json:"alerts,omitempty"`
}

// Transport delivers one message.
type Transport interface {
	Send(ctx context.Context, to string, m Message) error
}

// Notifier renders the message and hands it to the transport of each target's medium,
// recording each delivery so a restart does not send it twice.
type Notifier struct {
	Store      *store.Store
	Transports map[string]Transport // by medium; a target whose medium has none is skipped
	BaseURL    string               // prefix of the dashboard links in the message, may be empty
	Log        *slog.Logger
	Metrics    *metrics.Set // nil counts nothing
	// Policy routes each threat by its maturity on the branch: told at once, in the day's
	// digest, or left in the feed.  Nil tells everything at once.
	Policy *Policy
}

// sent counts a message of a kind sent to a target.
func (n *Notifier) sent(kind string, t store.Target, err error) {
	if n.Metrics != nil {
		n.Metrics.Notifications.Inc(kind, t.Medium, metrics.Result(err))
	}
}

// Notify sends one message per notification target of the branch.
func (n *Notifier) Notify(ctx context.Context, check store.Check, branch store.Branch, appeared []store.Finding) error {
	targets, err := n.Store.Targets(branch.ID)
	if err != nil {
		return err
	}
	decisions, err := n.Store.Triages(branch.ID)
	if err != nil {
		return err
	}
	appeared = slices.DeleteFunc(slices.Clone(appeared), func(f store.Finding) bool {
		return n.dismissed(branch, decisions, f.Names())
	})
	if len(appeared) == 0 {
		return nil
	}
	names := make([][]string, len(appeared))
	for i, f := range appeared {
		names[i] = f.Names()
	}
	rs, err := n.routes(branch.ID, names)
	if err != nil {
		return err
	}
	appeared, now, held := split(appeared, rs)
	articles, err := n.earlierArticles(branch.ID)
	if err != nil {
		return err
	}
	var m Message
	if len(appeared) > 0 {
		m = n.render(check, appeared, articles, len(held))
	}
	return n.deliver(ctx, targets, delivery{
		kind: "check", logged: "notification", about: []any{"check", check.ID},
		claim: func(t store.Target) (*Message, error) {
			if err := n.note(t, branch.ID, held, false, nil); err != nil {
				return nil, err
			}
			if len(appeared) == 0 {
				return nil, nil
			}
			claimed, err := n.Store.ClaimNotification(check.ID, t.ID, len(appeared))
			if !claimed {
				return nil, err
			}
			return &m, err
		},
		finish: func(t store.Target, sendErr error) error {
			if err := n.Store.FinishNotification(check.ID, t.ID, sendErr); err != nil {
				return err
			}
			return n.note(t, branch.ID, now, true, sendErr)
		},
		told: func(t store.Target) ([]any, error) {
			return []any{"new", len(appeared)}, n.toldExploited(branch.ID, t.ID, exploitations(appeared)...)
		},
	})
}

// delivery is what differs between the kinds of message on their way to a branch's targets.
type delivery struct {
	// kind is the message's in the count of those sent, and logged what its log lines say.
	kind, logged string
	// about are the attributes both of its log lines give.
	about []any
	// claim records that a target is being told, and gives the message; nil, and it is
	// told nothing, because it was told all of it already or is not to be told.
	claim func(t store.Target) (*Message, error)
	// finish records how sending to a target went.
	finish func(t store.Target, sendErr error) error
	// told records what a target now knows, and gives what the log line adds.
	told func(t store.Target) ([]any, error)
}

// deliver sends a message to each target whose medium has a transport.  A target that fails
// is logged and reported, and the others are still sent to; a failure of the store ends it,
// since what was told could then not be recorded.
func (n *Notifier) deliver(ctx context.Context, targets []store.Target, d delivery) error {
	var failures []string
	for _, t := range targets {
		transport, ok := n.Transports[t.Medium]
		if !ok {
			continue
		}
		m, err := d.claim(t)
		if err != nil {
			return err
		}
		if m == nil {
			continue
		}
		sendErr := transport.Send(ctx, t.Address, *m)
		n.sent(d.kind, t, sendErr)
		if err := d.finish(t, sendErr); err != nil {
			return err
		}
		attributes := append([]any{"to", Label(t)}, d.about...)
		if sendErr != nil {
			n.Log.Error(d.logged, append(attributes, "err", sendErr)...)
			failures = append(failures, fmt.Sprintf("%s: %v", Label(t), sendErr))
			continue
		}
		more, err := d.told(t)
		if err != nil {
			return err
		}
		n.Log.Info(d.logged+" sent", append(attributes, more...)...)
	}
	if len(failures) > 0 {
		return fmt.Errorf("notifying: %s", strings.Join(failures, "; "))
	}
	return nil
}

// dismissed reports whether a dismissal holds for the threat known by the names on the
// branch: its targets are not told of it again until the dismissal is taken back.
func (n *Notifier) dismissed(branch store.Branch, decisions store.Decisions, names []string) bool {
	d := decisions.Dismissal(names)
	if d != nil {
		n.Log.Info("not notified: dismissed", "repository", branch.Repository, "branch", branch.Name,
			"threat", names[0], "by", d.By)
	}
	return d != nil
}

// exploitations is what is known of the findings' vulnerabilities being exploited.
func exploitations(findings []store.Finding) []*store.Exploitation {
	out := make([]*store.Exploitation, len(findings))
	for i, f := range findings {
		out[i] = f.Exploitation
	}
	return out
}

type view struct {
	Check    store.Check
	Appeared []store.Finding
	Held     int // the new ones the policy keeps for the digest or the feed
	Lapsed   []store.Finding
	Findings []line // the appeared ones, known exploited and most severe first
	Totals   []total
	URL      string // the check on its branch's dashboard, empty without a base URL
}

// line is a finding a message lists.
type line struct {
	store.Finding
	// Reported is the first article that reported the vulnerability for the package,
	// unconfirmed, before a database recorded it.
	Reported *store.Article
}

// total is one severity's count in the check, with the colour the Chat card gives it.
type total struct {
	N     int
	Name  string
	Color string
}

// The light-theme severity colours of the dashboard's stylesheet.
var severityColors = map[string]string{
	"critical": "#dd24e0",
	"high":     "#ff2b3d",
	"medium":   "#ff8c1a",
	"low":      "#d97316",
	"unknown":  "#8f8f89",
}

const textTemplate = `{{len .Appeared}} new vulnerabilit{{if eq (len .Appeared) 1}}y{{else}}ies{{end}} in {{.Check.Repository}} ({{.Check.Branch}}).
{{- if .Held}}
{{.Held}} more, of lower maturity, wait for the daily digest or stay on the threats page.
{{- end}}
{{- if .Lapsed}}
{{len .Lapsed}} of them {{if eq (len .Lapsed) 1}}was{{else}}were{{end}} suppressed by the checkout's scanner configuration until a date that has passed.
{{- end}}

Checked at {{.Check.QueuedAt}}.
Totals for this check: {{range $i, $t := .Totals}}{{if $i}}, {{end}}{{$t.N}} {{$t.Name}}{{end}}.

{{range .Findings}}  [{{.Severity}}]{{if kev .Exploitation}} [known exploited]{{end}}{{if .IsLapsed}} [suppression lapsed]{{end}} {{.Package}} - {{or .Summary .OSVID}}
{{with exploitation .Exploitation}}    {{.}}
{{end}}{{with .Reported}}    First reported, unconfirmed, by {{.Source}} on {{day .SeenAt}}: {{or .Title .URL}}
{{end}}{{end}}{{with .URL}}
{{.}}
{{end}}`

// cardTemplate is the same message for a Google Chat card, whose text takes <br> for a
// line break and <font color> for a colour.
const cardTemplate = `{{len .Appeared}} new vulnerabilit{{if eq (len .Appeared) 1}}y{{else}}ies{{end}} in {{.Check.Repository}} ({{.Check.Branch}}).
{{- if .Held}}<br>{{.Held}} more, of lower maturity, wait for the daily digest or stay on the threats page.{{end}}
{{- if .Lapsed}}<br>{{len .Lapsed}} of them {{if eq (len .Lapsed) 1}}was{{else}}were{{end}} suppressed by the checkout's scanner configuration until a date that has passed.{{end}}
{{- "" }}<br><br>Checked at {{.Check.QueuedAt}}.
{{- "" }}<br>Totals for this check: {{range $i, $t := .Totals}}{{if $i}}, {{end}}
{{- if $t.N}}<font color="{{$t.Color}}"><b>{{$t.N}} {{$t.Name}}</b></font>{{else}}{{$t.N}} {{$t.Name}}{{end}}
{{- end}}.<br>
{{- range .Findings}}<br>[{{.Severity}}]{{if kev .Exploitation}} <font color="{{kevColor}}"><b>[known exploited]</b></font>{{end}}{{if .IsLapsed}} [suppression lapsed]{{end}} {{.Package}} - {{or .Summary .OSVID}}
{{- with exploitation .Exploitation}}<br>&nbsp;&nbsp;{{.}}{{end}}
{{- with .Reported}}<br>&nbsp;&nbsp;First reported, unconfirmed, by {{.Source}} on {{day .SeenAt}}: {{if .URL}}<a href="{{.URL}}">{{or .Title .URL}}</a>{{else}}{{.Title}}{{end}}{{end}}{{end}}
{{- with .URL}}<br><br><a href="{{.}}">{{.}}</a>{{end}}`

var (
	textTmpl = texttemplate.Must(texttemplate.New("text").Funcs(exploitFuncs).Parse(textTemplate))
	cardTmpl = htmltemplate.Must(htmltemplate.New("card").Funcs(exploitFuncs).Parse(cardTemplate))
)

func (n *Notifier) render(check store.Check, appeared []store.Finding, articles earlier, held int) Message {
	v := view{Check: check, Appeared: appeared, Held: held}
	for _, f := range appeared {
		if f.IsLapsed() {
			v.Lapsed = append(v.Lapsed, f)
		}
	}
	sorted := slices.Clone(appeared)
	slices.SortStableFunc(sorted, priority)
	for _, f := range sorted {
		v.Findings = append(v.Findings, line{Finding: f, Reported: articles.reported(f)})
	}
	c := check.Counts
	for _, t := range []total{{N: c.Critical, Name: "critical"}, {N: c.High, Name: "high"},
		{N: c.Medium, Name: "medium"}, {N: c.Low, Name: "low"}, {N: c.Unknown, Name: "unknown"}} {
		t.Color = severityColors[t.Name]
		v.Totals = append(v.Totals, t)
	}
	if n.BaseURL != "" {
		v.URL = fmt.Sprintf("%s/dashboard/%s/%s#check=%d", strings.TrimRight(n.BaseURL, "/"),
			url.PathEscape(check.Repository), url.PathEscape(check.Branch), check.ID)
	}
	m := Message{Subject: subjectOf(check, appeared), Event: Event{Kind: "check",
		Repository: check.Repository, Branch: check.Branch, URL: v.URL, Check: &check, Findings: sorted}}
	bare := fmt.Sprintf("%d new vulnerabilities in %s (%s).", len(appeared), check.Repository, check.Branch)
	m.Text, m.HTML = execute(textTmpl, cardTmpl, v, bare)
	return m
}

func subjectOf(check store.Check, appeared []store.Finding) string {
	var worst store.Counts
	for _, f := range appeared {
		worst.Add(f.Severity)
	}
	return fmt.Sprintf("[saarbar] %s/%s: %s%s", check.Repository, check.Branch,
		exploitedSubject(exploitations(appeared)...), severitySummary(worst))
}

// severitySummary counts findings per severity, the most severe first, leaving out the
// severities that have none.
func severitySummary(worst store.Counts) string {
	parts := []string{}
	for _, s := range []struct {
		name string
		n    int
	}{{"critical", worst.Critical}, {"high", worst.High}, {"medium", worst.Medium},
		{"low", worst.Low}, {"unknown", worst.Unknown}} {
		if s.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", s.n, s.name))
		}
	}
	return strings.Join(parts, ", ")
}
