package httpapi

// Reading what a request names, and answering it: the helpers the handlers share.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/canarytech-io/saarbar/internal/store"
)

// pathID reads the number a path gives as its id.  What one that is no number answers is the
// route's to say, and the routes differ: see the changelog's FollowUps.
func pathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil
}

// resolveCheck reads a check by id, or the branch's most recent one for "latest".
func (s *Server) resolveCheck(b store.Branch, id string) (store.Check, error) {
	if id == "latest" {
		return s.Store.LatestCheck(b.ID)
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return store.Check{}, store.ErrNotFound
	}
	check, err := s.Store.Check(n)
	if err != nil {
		return store.Check{}, err
	}
	// An id names a check of the addressed branch, not of any branch.
	if check.BranchID != b.ID {
		return store.Check{}, store.ErrNotFound
	}
	return check, nil
}

// checkOf resolves the branch and the check a path names, answering the request itself when
// it names neither.
func (s *Server) checkOf(w http.ResponseWriter, r *http.Request) (store.Branch, store.Check, bool) {
	b, ok := s.branch(w, r, r.PathValue("repository"), r.PathValue("branch"))
	if !ok {
		return b, store.Check{}, false
	}
	check, err := s.resolveCheck(b, r.PathValue("id"))
	return b, check, s.found(w, err, err)
}

// branch resolves the repository and branch of the request, answering the request itself
// when it names neither an existing branch nor an unambiguous repository.
func (s *Server) branch(w http.ResponseWriter, r *http.Request, repository, branch string) (store.Branch, bool) {
	return s.branchAs(w, r, repository, branch, store.PermRead)
}

// branchAs resolves a branch the caller has a role in at least, and answers the request
// itself otherwise.  A repository of a project the caller does not see answers as one that
// does not exist, its branches unnamed.
func (s *Server) branchAs(w http.ResponseWriter, r *http.Request, repository, branch, role string) (store.Branch, bool) {
	missing := errors.New("no such repository or branch")
	c := callerOf(r)
	project, err := s.Store.RepositoryProject(repository)
	if err == nil && !c.sees(project) && !c.may(project, role) {
		err = store.ErrNotFound
	}
	var b store.Branch
	if err == nil {
		b, err = s.Store.FindBranch(repository, branch)
	}
	if err == nil {
		return b, s.allow(w, r, b.ProjectID, role, missing)
	}
	var ambiguous *store.ErrAmbiguous
	switch {
	case errors.As(err, &ambiguous):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "repository": repository, "branches": ambiguous.Branches})
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, missing)
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
	return store.Branch{}, false
}

// sourceOf reads which kind of branch a listing is about: the ones added from the
// dashboard, the ones a request created, the SBOM subjects, the tags of the images watched,
// the git tags a tag watch follows, every one but a request's, or all of them.
func sourceOf(r *http.Request) (string, error) {
	switch v := r.URL.Query().Get("source"); v {
	case "", store.SourceDashboard, store.SourceRequest, store.SourceSBOM, store.SourceImage, store.SourceTag,
		store.Monitored:
		return v, nil
	default:
		return "", fmt.Errorf("source %q is none of %q, %q, %q, %q, %q and %q", v, store.SourceDashboard,
			store.SourceRequest, store.SourceSBOM, store.SourceImage, store.SourceTag, store.Monitored)
	}
}

func limitOf(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("limit %q is not a positive integer", raw)
	}
	if n > maxLimit {
		n = maxLimit
	}
	return n, nil
}

// fail answers a request with its error, in the shape of every failure of the API.
func (s *Server) fail(w http.ResponseWriter, code int, err error) {
	noteError(w, err.Error())
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

// found reports whether a lookup succeeded, and answers the request itself when it did not:
// 404 with missing when there is no such thing, 500 for any other failure.
func (s *Server) found(w http.ResponseWriter, err, missing error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, missing)
	default:
		s.fail(w, http.StatusInternalServerError, err)
	}
	return false
}

// equal compares a presented credential with a configured one in constant time.
func equal(presented, configured string) bool {
	if configured == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(configured)) == 1
}

// writeTagged answers a body the caller may already hold with 304, which is what a reader
// moving back and forth along a timeline asks for.  The tag is derived from the body, so a
// check that has since finished, or a comparison the pruning of another check changed,
// carries a different one and is sent whole.
func (s *Server) writeTagged(w http.ResponseWriter, r *http.Request, body any) {
	encoded, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	sum := sha256.Sum256(encoded)
	w.Header().Set("ETag", fmt.Sprintf("%q", hex.EncodeToString(sum[:8])))
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == w.Header().Get("ETag") {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write(append(encoded, '\n'))
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(body)
}
