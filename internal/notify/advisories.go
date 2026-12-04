package notify

import (
	"context"
	"fmt"
	htmltemplate "html/template"
	"net/url"
	"slices"
	"strings"
	texttemplate "text/template"

	"github.com/canarytech-io/saarbar/internal/store"
)

// NotifyMatches sends one message per notification target of the branch about the
// advisories the watch found to affect it.  A match already sent to a target is not sent
// to it again, and a message carries only what that target has not had.
func (n *Notifier) NotifyMatches(ctx context.Context, branch store.Branch, matches []store.AdvisoryMatch) error {
	targets, err := n.Store.Targets(branch.ID)
	if err != nil {
		return err
	}
	decisions, err := n.Store.Triages(branch.ID)
	if err != nil {
		return err
	}
	matches = slices.DeleteFunc(slices.Clone(matches), func(m store.AdvisoryMatch) bool {
		return n.dismissed(branch, decisions, m.Names())
	})
	if len(matches) == 0 {
		return nil
	}
	// The watch builds the matches it reports, so they carry nothing of exploitation yet.
	findings := make([]store.Finding, len(matches))
	for i, m := range matches {
		findings[i] = m.Finding
	}
	if err := n.Store.AnnotateFindings(findings); err != nil {
		return err
	}
	matches = slices.Clone(matches)
	names := make([][]string, len(matches))
	for i := range matches {
		matches[i].Exploitation = findings[i].Exploitation
		names[i] = matches[i].Names()
	}
	rs, err := n.routes(branch.ID, names)
	if err != nil {
		return err
	}
	matches, now, held := split(matches, rs)
	articles, err := n.earlierArticles(branch.ID)
	if err != nil {
		return err
	}
	var claimed []store.AdvisoryMatch
	var told []routed
	return n.deliver(ctx, targets, delivery{
		kind: "advisory", logged: "advisory notification",
		about: []any{"repository", branch.Repository, "branch", branch.Name},
		claim: func(t store.Target) (*Message, error) {
			if err := n.note(t, branch.ID, held, false, nil); err != nil {
				return nil, err
			}
			claimed, told = nil, nil
			for i, m := range matches {
				ok, err := n.Store.ClaimMatchNotification(m.ID, t.ID)
				if err != nil {
					return nil, err
				}
				if ok {
					claimed = append(claimed, m)
					told = append(told, now[i])
				}
			}
			if len(claimed) == 0 {
				return nil, nil
			}
			m := n.renderMatches(branch, claimed, articles)
			return &m, nil
		},
		finish: func(t store.Target, sendErr error) error {
			if err := n.note(t, branch.ID, told, true, sendErr); err != nil {
				return err
			}
			for _, m := range claimed {
				if err := n.Store.FinishMatchNotification(m.ID, t.ID, sendErr); err != nil {
					return err
				}
			}
			return nil
		},
		told: func(t store.Target) ([]any, error) {
			for _, m := range claimed {
				if err := n.toldExploited(branch.ID, t.ID, m.Exploitation); err != nil {
					return nil, err
				}
			}
			return []any{"advisories", len(claimed)}, nil
		},
	})
}

type matchView struct {
	Branch  store.Branch
	Matches []matchLine
	URL     string // the matches on the dashboard, empty without a base URL
}

// matchLine is a match with the page of its advisory, and the first article that reported
// it, unconfirmed, before the advisory was published.
type matchLine struct {
	store.AdvisoryMatch
	Page     string
	Reported *store.Article
}

const matchTextTemplate = `{{len .Matches}} advisor{{if eq (len .Matches) 1}}y{{else}}ies{{end}} published since the last check of {{.Branch.Repository}} ({{.Branch.Name}}) affect{{if eq (len .Matches) 1}}s{{end}} a package it installs.
The next check will report {{if eq (len .Matches) 1}}it{{else}}them{{end}} as well.

{{range .Matches}}  [{{.Severity}}]{{if kev .Exploitation}} [known exploited]{{end}} {{.Ecosystem}} {{.Package}} {{.Version}}{{with .SourcePath}} ({{.}}){{end}} - {{or .Summary .OSVID}}
    {{.OSVID}}{{range .Aliases}}, {{.}}{{end}}{{with .FixedVersion}}; fixed in {{.}}{{end}}
{{- with exploitation .Exploitation}}
    {{.}}
{{- end}}
{{- with .Reported}}
    First reported, unconfirmed, by {{.Source}} on {{day .SeenAt}}: {{or .Title .URL}}
{{- end}}
{{- if .Undetermined}}
    The installed version could not be compared with the advisory's ranges: check it by hand.
{{- end}}
    {{.Page}}
{{end}}{{with .URL}}
{{.}}
{{end}}`

const matchCardTemplate = `{{len .Matches}} advisor{{if eq (len .Matches) 1}}y{{else}}ies{{end}} published since the last check of {{.Branch.Repository}} ({{.Branch.Name}}) affect{{if eq (len .Matches) 1}}s{{end}} a package it installs.
{{- "" }}<br>The next check will report {{if eq (len .Matches) 1}}it{{else}}them{{end}} as well.<br>
{{- range .Matches}}<br><font color="{{severityColor .Severity}}"><b>[{{.Severity}}]</b></font>{{if kev .Exploitation}} <font color="{{kevColor}}"><b>[known exploited]</b></font>{{end}} {{.Ecosystem}} {{.Package}} {{.Version}}{{with .SourcePath}} ({{.}}){{end}} - {{or .Summary .OSVID}}
{{- "" }}<br>&nbsp;&nbsp;<a href="{{.Page}}">{{.OSVID}}</a>{{range .Aliases}}, {{.}}{{end}}{{with .FixedVersion}}; fixed in {{.}}{{end}}
{{- with exploitation .Exploitation}}<br>&nbsp;&nbsp;{{.}}{{end}}
{{- with .Reported}}<br>&nbsp;&nbsp;First reported, unconfirmed, by {{.Source}} on {{day .SeenAt}}: {{if .URL}}<a href="{{.URL}}">{{or .Title .URL}}</a>{{else}}{{.Title}}{{end}}{{end}}
{{- if .Undetermined}}<br>&nbsp;&nbsp;The installed version could not be compared with the advisory's ranges: check it by hand.{{end}}
{{- end}}
{{- with .URL}}<br><br><a href="{{.}}">{{.}}</a>{{end}}`

var (
	matchTextTmpl = texttemplate.Must(texttemplate.New("matchtext").Funcs(exploitFuncs).Parse(matchTextTemplate))
	matchCardTmpl = htmltemplate.Must(htmltemplate.New("matchcard").Funcs(exploitFuncs).Parse(matchCardTemplate))
)

func (n *Notifier) renderMatches(branch store.Branch, matches []store.AdvisoryMatch, articles earlier) Message {
	v := matchView{Branch: branch}
	var worst store.Counts
	matches = slices.Clone(matches)
	slices.SortStableFunc(matches, func(a, b store.AdvisoryMatch) int { return priority(a.Finding, b.Finding) })
	listed := make([]*store.Exploitation, len(matches))
	for i, m := range matches {
		listed[i] = m.Exploitation
	}
	for _, m := range matches {
		v.Matches = append(v.Matches, matchLine{AdvisoryMatch: m,
			Page: "https://osv.dev/vulnerability/" + url.PathEscape(m.OSVID), Reported: articles.reported(m.Finding)})
		worst.Add(m.Severity)
	}
	if n.BaseURL != "" {
		v.URL = strings.TrimRight(n.BaseURL, "/") + "/advisories"
	}
	m := Message{Subject: fmt.Sprintf("[saarbar] %s/%s: new advisories, %s%s",
		branch.Repository, branch.Name, exploitedSubject(listed...), severitySummary(worst)),
		Event: Event{Kind: "advisory", Repository: branch.Repository, Branch: branch.Name, URL: v.URL,
			Matches: matches}}
	bare := fmt.Sprintf("%d advisories affect %s (%s).", len(matches), branch.Repository, branch.Name)
	m.Text, m.HTML = execute(matchTextTmpl, matchCardTmpl, v, bare)
	return m
}
