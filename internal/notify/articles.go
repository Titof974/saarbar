package notify

import (
	"cmp"
	"context"
	"fmt"
	htmltemplate "html/template"
	"strings"
	texttemplate "text/template"

	"github.com/canarytech-io/saarbar/internal/store"
)

// NotifyArticleMatches sends one message per notification target of the branch about the
// packages an article reports affected.  A match is sent to a target once.
func (n *Notifier) NotifyArticleMatches(ctx context.Context, branch store.Branch, article store.Article, matches []store.ArticleMatch) error {
	targets, err := n.Store.Targets(branch.ID)
	if err != nil {
		return err
	}
	if err := n.Store.AnnotateArticles(&article); err != nil {
		return err
	}
	decisions, err := n.Store.Triages(branch.ID)
	if err != nil {
		return err
	}
	if n.dismissed(branch, decisions, store.ArticleNames(&article)) {
		return nil
	}
	// An article tells of one threat: the policy alerts on it, or holds the whole message.
	rs, err := n.routes(branch.ID, [][]string{store.ArticleNames(&article)})
	if err != nil {
		return err
	}
	var claimed []store.ArticleMatch
	return n.deliver(ctx, targets, delivery{
		kind: "article", logged: "article notification",
		about: []any{"repository", branch.Repository, "branch", branch.Name},
		claim: func(t store.Target) (*Message, error) {
			if !alerts(rs[0].kind) {
				return nil, n.note(t, branch.ID, rs, false, nil)
			}
			claimed = nil
			for _, m := range matches {
				ok, err := n.Store.ClaimArticleNotification(m.ID, t.ID)
				if err != nil {
					return nil, err
				}
				if ok {
					claimed = append(claimed, m)
				}
			}
			if len(claimed) == 0 {
				return nil, nil
			}
			m := n.renderArticle(branch, article, claimed)
			if precautionary(rs) {
				m.Subject = strings.Replace(m.Subject, "[saarbar] ", "[saarbar] precautionary: ", 1)
			}
			return &m, nil
		},
		finish: func(t store.Target, sendErr error) error {
			if err := n.note(t, branch.ID, rs, true, sendErr); err != nil {
				return err
			}
			for _, m := range claimed {
				if err := n.Store.FinishArticleNotification(m.ID, t.ID, sendErr); err != nil {
					return err
				}
			}
			return nil
		},
		told: func(t store.Target) ([]any, error) {
			return []any{"article", article.ID}, n.toldExploited(branch.ID, t.ID, article.Exploitation)
		},
	})
}

type articleView struct {
	Branch  store.Branch
	Article store.Article
	Matches []store.ArticleMatch
	URL     string
	// Historical is set when the matches were found in the articles already read: the
	// package was installed, or changed to an affected version, after the article was read.
	Historical bool
	// Detected is when the exposure was found, the day of the first match.
	Detected string
}

const articleTextTemplate = `Unconfirmed: an article from {{.Article.Source}} reports a vulnerability in a package {{.Branch.Repository}} ({{.Branch.Name}}) installs.
No vulnerability database that Saarbar reads records it for this package yet. The packages and versions below were read in the article by {{.Article.Extractor}}: check them against it.

{{with .Article.Title}}{{.}}
{{end}}{{with .Article.URL}}{{.}}
{{end}}{{with .Article.Summary}}{{.}}
{{end}}Severity: {{or .Article.Severity "unknown"}}{{with .Article.IDs}} ({{range $i, $id := .}}{{if $i}}, {{end}}{{$id}}{{end}}){{end}}
{{with exploitation .Article.Exploitation}}{{if kev $.Article.Exploitation}}Known exploited: {{end}}{{.}}
{{end}}{{if .Historical}}Detection: historical intelligence. The package was installed after the article was read.
{{with day .Article.Published}}Published: {{.}}
{{end}}{{with day .Detected}}Detected: {{.}}
{{end}}{{end}}
{{range .Matches}}  {{.Ecosystem}} {{.Package}} {{.Version}}{{with .SourcePath}} ({{.}}){{end}}{{with .FixedVersion}}; fixed in {{.}}{{end}}
{{- if .Undetermined}}
    The article does not say clearly whether this version is affected: check it by hand.
{{- end}}
{{end}}{{with .URL}}
{{.}}
{{end}}`

const articleCardTemplate = `<b>Unconfirmed</b>: an article from {{.Article.Source}} reports a vulnerability in a package {{.Branch.Repository}} ({{.Branch.Name}}) installs.
{{- "" }}<br>No vulnerability database that Saarbar reads records it for this package yet. The packages and versions below were read in the article by {{.Article.Extractor}}: check them against it.<br>
{{- with .Article.URL}}<br><a href="{{.}}">{{or $.Article.Title .}}</a>{{else}}{{with .Article.Title}}<br>{{.}}{{end}}{{end}}
{{- with .Article.Summary}}<br>{{.}}{{end}}
{{- "" }}<br>Severity: <font color="{{severityColor (or .Article.Severity "unknown")}}"><b>{{or .Article.Severity "unknown"}}</b></font>{{with .Article.IDs}} ({{range $i, $id := .}}{{if $i}}, {{end}}{{$id}}{{end}}){{end}}
{{- with exploitation .Article.Exploitation}}<br>{{if kev $.Article.Exploitation}}<font color="{{kevColor}}"><b>Known exploited</b></font>: {{end}}{{.}}{{end}}
{{- if .Historical}}<br><b>Detection</b>: historical intelligence. The package was installed after the article was read.
{{- with day .Article.Published}}<br>Published: {{.}}{{end}}{{with day .Detected}}<br>Detected: {{.}}{{end}}{{end}}<br>
{{- range .Matches}}<br>&nbsp;&nbsp;{{.Ecosystem}} {{.Package}} {{.Version}}{{with .SourcePath}} ({{.}}){{end}}{{with .FixedVersion}}; fixed in {{.}}{{end}}
{{- if .Undetermined}}<br>&nbsp;&nbsp;&nbsp;&nbsp;The article does not say clearly whether this version is affected: check it by hand.{{end}}
{{- end}}
{{- with .URL}}<br><br><a href="{{.}}">{{.}}</a>{{end}}`

var (
	articleTextTmpl = texttemplate.Must(texttemplate.New("articletext").Funcs(exploitFuncs).Parse(articleTextTemplate))
	articleCardTmpl = htmltemplate.Must(htmltemplate.New("articlecard").Funcs(exploitFuncs).Parse(articleCardTemplate))
)

func (n *Notifier) renderArticle(branch store.Branch, article store.Article, matches []store.ArticleMatch) Message {
	v := articleView{Branch: branch, Article: article, Matches: matches}
	for _, m := range matches {
		if m.Historical() {
			v.Historical = true
		}
		if v.Detected == "" || (m.MatchedAt != "" && m.MatchedAt < v.Detected) {
			v.Detected = m.MatchedAt
		}
	}
	if n.BaseURL != "" {
		v.URL = strings.TrimRight(n.BaseURL, "/") + "/articles"
	}
	title := article.Title
	if r := []rune(title); len(r) > 80 {
		title = string(r[:79]) + "…"
	}
	historical := ""
	if v.Historical {
		historical = "historical, "
	}
	m := Message{Subject: fmt.Sprintf("[saarbar] %s/%s: unconfirmed, %s%s%s", branch.Repository, branch.Name,
		historical, exploitedSubject(article.Exploitation), cmp.Or(title, article.Source)),
		Event: Event{Kind: "article", Repository: branch.Repository, Branch: branch.Name, URL: v.URL,
			Article: &article, ArticleMatches: matches}}
	bare := fmt.Sprintf("An article from %s reports a vulnerability in a package %s (%s) installs.",
		article.Source, branch.Repository, branch.Name)
	m.Text, m.HTML = execute(articleTextTmpl, articleCardTmpl, v, bare)
	return m
}
