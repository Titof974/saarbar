package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/forgehook"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// hookPrefix is where the forges deliver, a forge's name after it.  Authentication lets
// a request to it through, its signature being what lets it in.
const hookPrefix = "/v1/webhooks/"

// maxHookBody bounds a delivery.  A push lists its commits, a couple of thousand at most,
// and is read whole before anything is known of who sent it.
const maxHookBody = 8 << 20

// isHook reports whether a request is a forge's delivery, which no token lets in: a POST to
// the one route, naming a forge the server reads.  Anything else under the prefix is held to
// authentication like any other request, so that no route added there later is open by
// mistake.
func isHook(r *http.Request) bool {
	forge, ok := strings.CutPrefix(r.URL.Path, hookPrefix)
	return ok && r.Method == http.MethodPost && slices.Contains(forgehook.Forges, forge)
}

// handleForgeHook acts on a forge's delivery: a push to a branch the server monitors queues
// a check of it, and a pull request opened, reopened or given commits has its head
// checked, as POST /v1/checks would.  What the server has nothing to do with is answered
// 200 and why, so that the forge records the delivery as received; only a delivery that is
// not the forge's, or that it cannot read, is refused.
func (s *Server) handleForgeHook(w http.ResponseWriter, r *http.Request) {
	forge := r.PathValue("forge")
	var hook webhooks.Incoming
	ok := false
	if s.Webhooks != nil {
		var err error
		if hook, ok, err = s.Webhooks.Incoming(forge); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	if !ok {
		s.fail(w, http.StatusNotFound, fmt.Errorf("this server reads no webhook of %q", forge))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxHookBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		s.fail(w, http.StatusRequestEntityTooLarge, fmt.Errorf("a delivery is read up to %d bytes", maxHookBody))
		return
	case err != nil:
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	if err := forgehook.Verify(forge, hook.Secret, r.Header, body); err != nil {
		s.fail(w, http.StatusUnauthorized, err)
		return
	}
	event, err := forgehook.Parse(forge, r.Header, body)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	// The secret is the request token's equal: it asks for checks of whatever repository
	// the server holds, and for nothing else.
	r = r.WithContext(context.WithValue(r.Context(), callerKey{}, caller{request: true}))
	r.Body = io.NopCloser(bytes.NewReader(body))

	name := forgehook.EventOf(event.Kind)
	switch {
	case event.Kind == forgehook.Ping:
		writeJSON(w, http.StatusOK, map[string]any{"event": event.Name, "status": "ready"})
	case event.Kind == forgehook.Other:
		ignore(w, event, event.Ignored)
	case !hook.Acts(name):
		ignore(w, event, "the configuration does not act on "+name+" events of "+forge)
	case !forgehook.Signs(forge):
		// Its token lets in any delivery whoever holds it cares to write: there is nothing
		// to gain from telling one repeated.
		s.actOnHook(w, r, forge, hook, event)
	case !s.deliveries.claim(forge, body, time.Now()):
		ignore(w, event, "this delivery was already acted on")
	default:
		if !s.actOnHook(w, r, forge, hook, event) {
			s.deliveries.release(forge, body)
		}
	}
}

// ignore answers a delivery the server has nothing to do with.
func ignore(w http.ResponseWriter, event forgehook.Event, why string) {
	writeJSON(w, http.StatusOK, map[string]any{"event": event.Name, "ignored": why})
}

// actOnHook checks the branch a push or a pull request names, in the repository the server
// holds under one of the addresses the forge gives, on a host the forge's webhook acts for.
// The signature says which forge sent the delivery, not that the repository is that forge's:
// held to its own hosts, one forge's secret has no repository of another host checked.  It
// reports whether a check came of it.
func (s *Server) actOnHook(w http.ResponseWriter, r *http.Request, forge string, hook webhooks.Incoming, event forgehook.Event) bool {
	if !store.ValidBranchName(event.Branch) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a branch name git takes", event.Branch))
		return false
	}
	if event.Commit != "" && !commitRE.MatchString(event.Commit) {
		s.fail(w, http.StatusBadRequest, errors.New("the commit is not a hexadecimal object name"))
		return false
	}
	if len(hook.Hosts) == 0 {
		ignore(w, event, "the webhook of "+forge+" acts for no host: name the hosts of its repositories in the settings")
		return false
	}
	addresses := slices.DeleteFunc(slices.Clone(event.Addresses), func(a string) bool { return !hook.Covers(a) })
	if len(addresses) == 0 && len(event.Addresses) > 0 {
		s.Log.Warn("a delivery names a repository on a host its forge's webhook does not act for",
			"forge", forge, "event", event.Name, "hosts", hook.Hosts)
		ignore(w, event, "the repository is on none of the hosts the webhook of "+forge+" acts for: "+
			strings.Join(hook.Hosts, ", "))
		return false
	}
	repositoryID, name, err := s.repositoryOf(addresses)
	if errors.Is(err, store.ErrNotFound) {
		// An organization's webhook delivers every repository's events, most of them of
		// repositories nobody added.
		ignore(w, event, "no repository the server checks has this address")
		return false
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return false
	}
	if _, ok := s.allowRepository(w, r, name, store.PermChecks); !ok {
		return false
	}
	if event.Kind == forgehook.Push {
		return s.checkPushed(w, event, name)
	}
	return s.checkPullRequest(w, event, repositoryID, name)
}

// repositoryOf is the repository stored under any of the addresses.
func (s *Server) repositoryOf(addresses []string) (int64, string, error) {
	for _, address := range addresses {
		id, name, err := s.Store.RepositoryByAddress(address)
		if !errors.Is(err, store.ErrNotFound) {
			return id, name, err
		}
	}
	return 0, "", store.ErrNotFound
}

// checkPushed queues a check of a branch pushed to, when the server monitors it.  A branch
// a request created is left to its pull request's deliveries, and one nobody added is not
// checked: the dashboard says what is monitored, and a push does not add to it.
func (s *Server) checkPushed(w http.ResponseWriter, event forgehook.Event, repository string) bool {
	b, err := s.Store.FindBranch(repository, event.Branch)
	switch {
	case errors.Is(err, store.ErrNotFound) || (err == nil && b.Source == store.SourceRequest):
		ignore(w, event, fmt.Sprintf("%s/%s is not a branch the server monitors", repository, event.Branch))
		return false
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return false
	case b.Disabled:
		ignore(w, event, fmt.Sprintf("%s/%s: the checks of this branch are disabled", repository, b.Name))
		return false
	}
	// The check reads the branch's latest commit as it starts, so one already queued has
	// nothing to add, and one running is followed by another.
	id, err := s.Trigger.Follow(b, store.TriggerManual, "", "")
	return s.answerHookCheck(w, event, repository, b.Name, id, err)
}

// checkPullRequest checks a pull request's head, creating its branch as a request does.  It
// does not wait for the check: a forge gives up on an answer after a few seconds.
func (s *Server) checkPullRequest(w http.ResponseWriter, event forgehook.Event, repositoryID int64, repository string) bool {
	b, err := s.Store.EnsureBranch(repositoryID, event.Branch)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return false
	}
	if b.Disabled {
		ignore(w, event, fmt.Sprintf("%s/%s: the checks of this branch are disabled", repository, b.Name))
		return false
	}
	// The dashboard makes a link of it, so one that leads elsewhere than the repository is
	// left out rather than kept.
	page := event.Page
	if !belongsTo(page, b.RepoURL) {
		page = ""
	}
	id, err := s.Trigger.Follow(b, store.TriggerRequest, event.Commit, page)
	return s.answerHookCheck(w, event, repository, b.Name, id, err)
}

// answerHookCheck answers with the check queued, the one under way that it is to follow, or
// the one already queued that leaves it nothing to do, and reports whether there is one.
func (s *Server) answerHookCheck(w http.ResponseWriter, event forgehook.Event, repository, branch string, id int64, err error) bool {
	acted := true
	switch {
	case errors.Is(err, scheduler.ErrFollows):
		writeJSON(w, http.StatusAccepted, map[string]any{"event": event.Name, "running_check_id": id,
			"repository": repository, "branch": branch, "status": "following",
			"detail": "a check is queued to follow the one under way, once it ends"})
	case errors.Is(err, scheduler.ErrBusy):
		writeJSON(w, http.StatusOK, map[string]any{"event": event.Name, "check_id": id,
			"repository": repository, "branch": branch,
			"ignored": "a check of this branch is already queued, which reads its latest commit"})
	case err != nil && id == 0:
		s.fail(w, http.StatusInternalServerError, err)
		acted = false
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{"event": event.Name, "check_id": id,
			"repository": repository, "branch": branch, "status": store.StatusQueued})
	}
	return acted
}
