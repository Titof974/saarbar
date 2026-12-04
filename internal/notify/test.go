package notify

import (
	"context"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"net/url"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// ErrNoTransport is returned for a target whose medium this server does not send by.
var ErrNoTransport = errors.New("this server does not send by that medium")

// SendTest sends a target a message that says no more than that it reaches it, so that
// whoever set the target up sees that it does.  It is not recorded: a test tells of no
// finding, and asking again sends it again.
func (n *Notifier) SendTest(ctx context.Context, branch store.Branch, t store.Target, by string) error {
	tr, ok := n.Transports[t.Medium]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoTransport, t.Medium)
	}
	if by == "" {
		by = "someone"
	}
	link := ""
	if n.BaseURL != "" {
		link = fmt.Sprintf("%s/dashboard/%s/%s", strings.TrimRight(n.BaseURL, "/"),
			url.PathEscape(branch.Repository), url.PathEscape(branch.Name))
	}
	said := fmt.Sprintf("This is a test of saarbar's notifications, sent by %s.  What a check of %s (%s) finds is told here.",
		by, branch.Repository, branch.Name)
	text, html := said, htmltemplate.HTMLEscapeString(said)
	if link != "" {
		text += "\n\n" + link
		html += fmt.Sprintf(` <a href="%s">The branch's dashboard</a>`, htmltemplate.HTMLEscapeString(link))
	}
	m := Message{
		Subject: fmt.Sprintf("saarbar: a test of the notifications of %s (%s)", branch.Repository, branch.Name),
		Text:    text,
		HTML:    html,
		Event:   Event{Kind: "test", Repository: branch.Repository, Branch: branch.Name, URL: link},
	}
	err := tr.Send(ctx, t.Address, m)
	n.sent("test", t, err)
	return err
}
