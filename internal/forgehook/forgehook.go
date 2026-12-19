// Package forgehook reads the webhooks a forge delivers: GitHub's, GitLab's, and Gitea's,
// which Forgejo sends too.  It verifies that a delivery comes from whoever holds the
// secret, and reads from it what the server acts on, a branch pushed to or a pull request
// that brought new commits, in one shape whatever the forge.
package forgehook

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// The forges whose deliveries are read, as the route and the configuration name them.
const (
	GitHub = "github"
	GitLab = "gitlab"
	Gitea  = "gitea"
)

// Forges are the forges read, in the order the documents list them.
var Forges = []string{GitHub, GitLab, Gitea}

// The events a forge may be configured to deliver.  A GitLab merge request is a pull
// request here.
const (
	EventPush        = "push"
	EventPullRequest = "pull_request"
)

// Events are the events there are, every one of them delivered unless the configuration
// names fewer.
var Events = []string{EventPush, EventPullRequest}

// Kind is what a delivery asks of the server.
type Kind int

const (
	// Other asks nothing: an event the server does not act on, such as a tag pushed or
	// a pull request labelled.  Ignored says which.
	Other Kind = iota
	// Ping is the forge seeing that the address answers, which it sends as a webhook is
	// added.
	Ping
	// Push is commits pushed to a branch.
	Push
	// PullRequest is a pull request opened, reopened, or given new commits.
	PullRequest
)

// Event is what a delivery says, as the server needs it.
type Event struct {
	Kind Kind
	// Name is the forge's own name for the event, which the answer echoes.
	Name string
	// Addresses are the repository's, in each form the forge gives: any of them may be
	// the one the server clones from.
	Addresses []string
	// Branch is the branch pushed to, or the one a pull request proposes for merging.
	Branch string
	// Commit is the branch's tip after the push, or the pull request's head.
	Commit string
	// Page is a pull request's own address.
	Page string
	// Ignored says why the server has nothing to do, empty when it has something.
	Ignored string
}

// ErrSignature reports a delivery whose signature, or token, is missing or wrong.
var ErrSignature = errors.New("the delivery is not signed with the configured secret")

// Verify reports whether a delivery was made by whoever holds the secret.  GitHub and
// Gitea sign the body with HMAC-SHA256; GitLab sends the secret itself, as a token, and
// signs nothing.  Every comparison takes the same time whatever it compares.
func Verify(forge, secret string, header http.Header, body []byte) error {
	if secret == "" {
		return ErrSignature
	}
	switch forge {
	case GitHub:
		given, ok := strings.CutPrefix(header.Get("X-Hub-Signature-256"), "sha256=")
		if !ok || !signed(secret, body, given) {
			return ErrSignature
		}
	case GitLab:
		if subtle.ConstantTimeCompare([]byte(header.Get("X-Gitlab-Token")), []byte(secret)) != 1 {
			return ErrSignature
		}
	case Gitea:
		// Forgejo names its header after itself and sends Gitea's beside it; either is
		// the same signature.
		given := header.Get("X-Forgejo-Signature")
		if given == "" {
			given = header.Get("X-Gitea-Signature")
		}
		if !signed(secret, body, given) {
			return ErrSignature
		}
	default:
		return fmt.Errorf("%q is no forge this server reads", forge)
	}
	return nil
}

// Signs reports whether a forge signs its deliveries, so that their body is its own, rather
// than sending the secret beside whatever they say.
func Signs(forge string) bool { return forge == GitHub || forge == Gitea }

// signed reports whether given is the hex HMAC-SHA256 of the body under the secret.
func signed(secret string, body []byte, given string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(given))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

// Parse reads a verified delivery.  An event of a kind the server does not act on is no
// error: it is an Event of kind Other, saying why.
func Parse(forge string, header http.Header, body []byte) (Event, error) {
	switch forge {
	case GitHub:
		return parseGitHub(header.Get("X-GitHub-Event"), body)
	case GitLab:
		return parseGitLab(header.Get("X-Gitlab-Event"), body)
	case Gitea:
		name := header.Get("X-Forgejo-Event")
		if name == "" {
			name = header.Get("X-Gitea-Event")
		}
		return parseGitea(name, body)
	}
	return Event{}, fmt.Errorf("%q is no forge this server reads", forge)
}

// EventOf is the event of the configuration a kind is delivered as, empty for none.
func EventOf(k Kind) string {
	switch k {
	case Push:
		return EventPush
	case PullRequest:
		return EventPullRequest
	}
	return ""
}

// zeroCommit is the object name a forge gives the tip of a branch the push deleted.
func zeroCommit(commit string) bool {
	return commit != "" && strings.Trim(commit, "0") == ""
}

// pushed reads the branch a ref names, and says why a push is ignored when it names none:
// a tag, a note, or a branch the push deleted.
func pushed(e *Event, ref, after string, deleted bool) {
	e.Commit = after
	branch, ok := strings.CutPrefix(ref, "refs/heads/")
	switch {
	case !ok:
		e.Kind, e.Ignored = Other, "the push is to "+ref+", which is no branch"
	case deleted || zeroCommit(after):
		e.Kind, e.Ignored = Other, "the push deleted the branch "+branch
	default:
		e.Branch = branch
	}
}

// addresses keeps the addresses given, the empty ones left out.
func addresses(given ...string) []string {
	var kept []string
	for _, a := range given {
		if a = strings.TrimSpace(a); a != "" {
			kept = append(kept, a)
		}
	}
	return kept
}
