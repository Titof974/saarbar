package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/tagwatch"
)

var (
	errNoTagWatches   = errors.New("this server watches no repository's tags")
	errNoSuchTagWatch = errors.New("the tags of no repository of that name are watched")
	errNoSuchGitRepo  = errors.New("no repository of that name")
)

// tagsOnly answers a request to a server that watches no repository's tags, and reports
// whether it may go on.
func (s *Server) tagsOnly(w http.ResponseWriter) bool {
	if s.Tags == nil {
		s.fail(w, http.StatusNotFound, errNoTagWatches)
		return false
	}
	return true
}

// tagWatchInput is a watch as the dashboard sends it: its rules, and the addresses and
// Google Chat webhooks each branch it adds notifies.
type tagWatchInput struct {
	Rules      []store.TagRule `json:"rules"`
	Notify     []string        `json:"notify"`
	GoogleChat []string        `json:"google_chat"`
}

// tagWatchRequest reads a watch sent, answering the request when its rules or its targets
// are refused.
func (s *Server) tagWatchRequest(w http.ResponseWriter, r *http.Request) (store.TagWatch, bool) {
	var in tagWatchInput
	if !s.decode(w, r, &in) {
		return store.TagWatch{}, false
	}
	if err := tagwatch.Check(in.Rules); err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return store.TagWatch{}, false
	}
	targets, err := watchTargets(in.Notify, in.GoogleChat)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return store.TagWatch{}, false
	}
	return store.TagWatch{Repository: r.PathValue("repository"), Rules: in.Rules, Targets: targets}, true
}

// gitRepository is the address of the repository the path names, where the caller holds a
// permission on its project, answering the request otherwise: 404 for a repository not held
// or not seen, 409 for one that is not git's.
func (s *Server) gitRepository(w http.ResponseWriter, r *http.Request, permission string) (string, bool) {
	name := r.PathValue("repository")
	held, ok := s.allowRepository(w, r, name, permission)
	if !held {
		s.fail(w, http.StatusNotFound, errNoSuchGitRepo)
		return "", false
	}
	if !ok {
		return "", false
	}
	address, err := s.Store.RepositoryAddress(name)
	if !s.found(w, err, errNoSuchGitRepo) {
		return "", false
	}
	if address == "" {
		s.fail(w, http.StatusConflict, fmt.Errorf("%s: %w: it is an image watched or an SBOM subject",
			name, store.ErrNotGitRepository))
		return "", false
	}
	return address, true
}

// handleTagWatches answers the repositories whose tags are watched, in the projects the
// caller sees: GET /v1/tag-watches.
func (s *Server) handleTagWatches(w http.ResponseWriter, r *http.Request) {
	if !s.tagsOnly(w) {
		return
	}
	watches, err := s.Store.TagWatches(callerOf(r).scope())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if watches == nil {
		watches = []store.TagWatch{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tag_watches": watches})
}

// tagWatchOf reads the watch of the repository the path names, where the caller holds a
// permission on its project, answering the request when there is none.
func (s *Server) tagWatchOf(w http.ResponseWriter, r *http.Request, permission string) (store.TagWatch, bool) {
	watch, err := s.Store.TagWatchNamed(r.PathValue("repository"))
	if !s.found(w, err, errNoSuchTagWatch) {
		return store.TagWatch{}, false
	}
	return watch, s.allow(w, r, watch.ProjectID, permission, errNoSuchTagWatch)
}

// handleTagWatch answers the watch of one repository's tags: GET /v1/tag-watches/{repository}.
func (s *Server) handleTagWatch(w http.ResponseWriter, r *http.Request) {
	if !s.tagsOnly(w) {
		return
	}
	if watch, ok := s.tagWatchOf(w, r, store.PermRead); ok {
		writeJSON(w, http.StatusOK, watch)
	}
}

// handlePutTagWatch watches the tags of a repository the server holds by rules, or changes
// its rules and targets: PUT /v1/tag-watches/{repository}, for those holding branches on its
// project.  The tags are read at once, the answer saying what they gave, and the branches
// added are checked within the scheduler's next look.  Answers 201 for a watch made.
func (s *Server) handlePutTagWatch(w http.ResponseWriter, r *http.Request) {
	if !s.tagsOnly(w) {
		return
	}
	watch, ok := s.tagWatchRequest(w, r)
	if !ok {
		return
	}
	if _, ok := s.gitRepository(w, r, store.PermBranches); !ok {
		return
	}
	created, err := s.Store.PutTagWatch(watch, s.who(r))
	switch {
	case errors.Is(err, store.ErrNotGitRepository):
		s.fail(w, http.StatusConflict, err)
		return
	case !s.found(w, err, errNoSuchGitRepo):
		return
	}
	verb := "changed"
	if created {
		verb = "watched"
	}
	s.Log.Info("tags "+verb, "repository", watch.Repository, "rules", len(watch.Rules), "by", s.who(r))
	s.audit(store.AuditTags, s.who(r), r, fmt.Sprintf("tags of %s %s: %s", watch.Repository, verb, describeRules(watch.Rules)))

	stored, err := s.Store.TagWatchNamed(watch.Repository)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), listWait)
	defer cancel()
	if _, _, err := s.Tags.List(ctx, stored); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if stored, err = s.Store.TagWatchNamed(watch.Repository); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, stored)
}

// tagRepositories names the git repositories whose tags a caller may watch: those of the
// projects where they may add branches.
func (s *Server) tagRepositories(c caller) ([]string, error) {
	held, err := s.Store.GitRepositories(c.scope())
	if err != nil {
		return nil, err
	}
	var names []string
	for _, r := range held {
		if c.may(r.ProjectID, store.PermBranches) {
			names = append(names, r.Name)
		}
	}
	return names, nil
}

// describeRules says what rules select, for the audit log.
func describeRules(rules []store.TagRule) string {
	var parts []string
	for _, r := range rules {
		var said []string
		if r.Pattern != "" {
			said = append(said, "tags matching "+r.Pattern)
		}
		if r.Range != "" {
			said = append(said, "versions "+r.Range)
		}
		if r.Latest > 0 {
			latest := fmt.Sprintf("the latest %d", r.Latest)
			if r.Per != "" {
				latest += " by " + r.Per + " line"
			}
			said = append(said, latest)
		}
		if r.Prereleases {
			said = append(said, "pre-releases too")
		}
		if len(said) == 0 {
			said = append(said, "every version")
		}
		parts = append(parts, strings.Join(said, ", "))
	}
	return strings.Join(parts, "; ")
}

// handlePreviewTagWatch says which tags rules would select, changing nothing: POST
// /v1/tag-watches/{repository}/preview, for those holding branches on the repository's
// project.  A repository that could not be read is 502, saying why.
func (s *Server) handlePreviewTagWatch(w http.ResponseWriter, r *http.Request) {
	if !s.tagsOnly(w) {
		return
	}
	watch, ok := s.tagWatchRequest(w, r)
	if !ok {
		return
	}
	address, ok := s.gitRepository(w, r, store.PermBranches)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), listWait)
	defer cancel()
	followed, note, held, failure := s.Tags.Preview(ctx, watch.Repository, address, watch.Rules)
	if failure != "" {
		s.fail(w, http.StatusBadGateway, errors.New(failure))
		return
	}
	if followed == nil {
		followed = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"followed": followed, "note": note, "tags": held})
}

// handleDeleteTagWatch stops watching a repository's tags: DELETE
// /v1/tag-watches/{repository}.  The tags' branches go, with everything recorded against
// them; the repository's other branches stay.
func (s *Server) handleDeleteTagWatch(w http.ResponseWriter, r *http.Request) {
	if !s.tagsOnly(w) {
		return
	}
	watch, ok := s.tagWatchOf(w, r, store.PermBranches)
	if !ok {
		return
	}
	branches, repositoryGone, err := s.Store.DeleteTagWatch(watch.Repository)
	if !s.found(w, err, errNoSuchTagWatch) {
		return
	}
	// The checkouts outlive the rows that named them, and one left behind is disk rather
	// than a failed deletion.
	if s.Workdir != "" {
		s.dropCheckouts(watch.Repository, branches, repositoryGone)
	}
	s.Log.Info("tags no longer watched", "repository", watch.Repository, "branches", branches, "by", s.who(r))
	s.audit(store.AuditTags, s.who(r), r, fmt.Sprintf("tags of %s no longer watched, with their %d branches",
		watch.Repository, len(branches)))
	w.WriteHeader(http.StatusNoContent)
}

// dropCheckouts removes the checkouts of a repository's branches deleted, or the
// repository's whole when it went with them.
func (s *Server) dropCheckouts(repository string, branches []string, repositoryGone bool) {
	if repositoryGone {
		if err := git.Remove(s.Workdir, repository); err != nil {
			s.Log.Error("removing the checkouts of a repository removed", "repository", repository, "err", err)
		}
		return
	}
	for _, b := range branches {
		if err := git.RemoveBranch(s.Workdir, repository, b); err != nil {
			s.Log.Error("removing the checkout of a deleted branch", "repository", repository, "branch", b, "err", err)
		}
	}
}
