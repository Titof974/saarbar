package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

// Requester performs a check of a branch at a commit and waits for it, recording what
// asked for it.
type Requester interface {
	Request(ctx context.Context, b store.Branch, commit, pullRequest string) (id int64, finished bool, err error)
}

// belongsTo reports whether an address is a page of the repository given.  The dashboard
// makes a link of it, so it is held to more than a scheme a browser will follow: it has to
// be somewhere under the repository the check is of, which is the only place a merge
// request of that branch can live.
func belongsTo(address, repository string) bool {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	// The host of an address and of a repository are written the same way once the
	// scheme and the credentials are gone; the path of a page continues the path of the
	// repository.  The comparison ignores case, a host being insensitive to it and a
	// forge's path in practice too.
	page := strings.ToLower(store.NormaliseRepository(address))
	under := strings.ToLower(store.NormaliseRepository(repository))
	return under != "" && strings.HasPrefix(page, under+"/")
}

// requestBody is what a caller asking for a check sends.  The address says which
// repository it is, so the path does not: a caller knows what it cloned from, not the name
// the server gives it.
type requestBody struct {
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	Commit     string `json:"commit"`
	// PullRequestURL is optional: what asked for the check, shown against it as a link.
	PullRequestURL string `json:"pull_request_url"`
}

// maxRequestBody bounds what the endpoint reads.  The body is three short strings.
const maxRequestBody = 8 << 10

var commitRE = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)

// handleRequest checks a branch at a commit and answers with the result.  The branch is
// created when the repository does not already have it, which is what a merge request needs:
// the branch proposed for merging is not one the dashboard added.
func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request) {
	var body requestBody
	if !s.decode(w, r, &body) {
		return
	}
	body.Repository = strings.TrimSpace(body.Repository)
	body.Branch = strings.TrimSpace(body.Branch)
	body.Commit = strings.TrimSpace(body.Commit)
	body.PullRequestURL = strings.TrimSpace(body.PullRequestURL)

	switch {
	case body.Repository == "":
		s.fail(w, http.StatusBadRequest, errors.New("repository is required"))
		return
	case body.Branch == "":
		s.fail(w, http.StatusBadRequest, errors.New("branch is required"))
		return
	case !store.ValidBranchName(body.Branch):
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a branch name git takes", body.Branch))
		return
	case body.Commit != "" && !commitRE.MatchString(body.Commit):
		s.fail(w, http.StatusBadRequest, errors.New("commit is not a hexadecimal object name"))
		return
	}

	// The dashboard says which repositories the server checks, and the configuration holds
	// the credentials for them; a request names one of those, and does not add one.
	repositoryID, name, err := s.Store.RepositoryByAddress(body.Repository)
	if !s.found(w, err, errors.New("no repository the server checks has the address "+body.Repository)) {
		return
	}
	if _, ok := s.allowRepository(w, r, name, store.PermChecks); !ok {
		return
	}
	b, err := s.Store.EnsureBranch(repositoryID, body.Branch)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	// A disabled branch is not checked, whoever asks, as the dashboard's check refuses too.
	if b.Disabled {
		s.fail(w, http.StatusConflict, fmt.Errorf("%s/%s: the checks of this branch are disabled", name, b.Name))
		return
	}
	// The dashboard turns it into a link, so it has to lead back to the repository the
	// check is of, and not to a scheme a browser would execute.
	if body.PullRequestURL != "" && !belongsTo(body.PullRequestURL, b.RepoURL) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf(
			"pull_request_url %s is not a page of %s", body.PullRequestURL, b.RepoURL))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.RequestWait)
	defer cancel()
	id, finished, err := s.Requester.Request(ctx, b, body.Commit, body.PullRequestURL)
	if errors.Is(err, scheduler.ErrBusy) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "check_id": id, "repository": name, "branch": b.Name})
		return
	}
	if err != nil && id == 0 {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if !finished {
		// The wait ran out; the check has not.  Its id is how the caller reads it.
		writeJSON(w, http.StatusAccepted, map[string]any{
			"check_id": id, "repository": name, "branch": b.Name, "status": store.StatusRunning})
		return
	}
	check, err := s.Store.Check(id)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"check": check})
}

// requestAuthorised reports whether the credential presented may ask for a check.  The token that reads the rest of the API is accepted too, being the more
// privileged.  A server with no token never reaches this, letting every request in on its
// loopback address.
func (s *Server) requestAuthorised(r *http.Request) bool {
	token, _ := tokenOf(r)
	return equal(token, s.Token) || equal(token, s.RequestToken)
}
