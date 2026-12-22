package httpapi

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/canarytech-io/saarbar/internal/git"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/scheduler"
	"github.com/canarytech-io/saarbar/internal/store"
)

// branchesOf names a repository's enabled branches, and none when the repository is unknown
// or of a project outside the scope.
func (s *Server) branchesOf(scope store.Scope, repository string) ([]string, error) {
	summaries, err := s.Store.Summaries(scope, "")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, sum := range summaries {
		if sum.Branch.Repository == repository {
			names = append(names, sum.Branch.Name)
		}
	}
	return names, nil
}

func (s *Server) handleSummaries(w http.ResponseWriter, r *http.Request) {
	source, err := sourceOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	summaries, err := s.Store.Summaries(callerOf(r).scope(), source)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if summaries == nil {
		summaries = []store.Summary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"branches": summaries})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermChecks)
	if !ok {
		return
	}
	// A disabled branch is not checked, whoever asks: the scheduler leaves it alone and so
	// does this.
	if b.Disabled {
		s.fail(w, http.StatusConflict, fmt.Errorf(
			"%s/%s: the checks of this branch are disabled", b.Repository, b.Name))
		return
	}
	id, err := s.Trigger.Trigger(b)
	if errors.Is(err, scheduler.ErrBusy) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "check_id": id})
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"check_id": id, "repository": b.Repository, "branch": b.Name})
}

// handleDisable stops the checks of a branch; handleEnable resumes them.  Both keep
// everything recorded against it, and both answer with the state the branch is left in.
func (s *Server) handleDisable(w http.ResponseWriter, r *http.Request) {
	s.setDisabled(w, r, true)
}

func (s *Server) handleEnable(w http.ResponseWriter, r *http.Request) {
	s.setDisabled(w, r, false)
}

func (s *Server) setDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermBranches)
	if !ok {
		return
	}
	if err := s.Store.SetBranchDisabled(b.ID, disabled); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("branch checks", "repository", b.Repository, "branch", b.Name,
		"disabled", disabled)
	writeJSON(w, http.StatusOK, map[string]any{
		"repository": b.Repository, "branch": b.Name, "disabled": disabled})
}

// handleDeleteBranch removes a branch and the whole history recorded against it.
func (s *Server) handleDeleteBranch(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branchAs(w, r, r.PathValue("repository"), r.PathValue("branch"), store.PermBranches)
	if !ok {
		return
	}
	repositoryGone, err := s.Store.DeleteBranch(b.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	// The checkout outlives the rows that named it.  Dropping it is not what the answer
	// reports: the branch is gone either way, and a checkout left behind is disk rather
	// than a failed deletion.
	if s.Workdir != "" {
		remove := func() error { return git.RemoveBranch(s.Workdir, b.Repository, b.Name) }
		if repositoryGone {
			remove = func() error { return git.Remove(s.Workdir, b.Repository) }
		}
		if err := remove(); err != nil {
			s.Log.Error("removing the checkout of a deleted branch",
				"repository", b.Repository, "branch", b.Name, "err", err)
		}
	}
	s.Log.Info("branch deleted", "repository", b.Repository, "branch", b.Name,
		"repository_removed", repositoryGone)
	writeJSON(w, http.StatusOK, map[string]any{
		"repository": b.Repository, "branch": b.Name, "deleted": true})
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	b, ok := s.branch(w, r, r.PathValue("repository"), r.PathValue("branch"))
	if !ok {
		return
	}
	limit, err := limitOf(r)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	checks, err := s.Store.ListChecks(b.ID, r.URL.Query().Get("before"), limit)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if checks == nil {
		checks = []store.Check{}
	}
	body := map[string]any{"repository": b.Repository, "branch": b.Name, "checks": checks}
	// The oldest check of a full page is where the next one starts.
	if len(checks) == limit {
		body["next_before"] = checks[len(checks)-1].QueuedAt
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleCheckResult(w http.ResponseWriter, r *http.Request) {
	_, check, ok := s.checkOf(w, r)
	if !ok {
		return
	}
	ecosystem := r.URL.Query().Get("ecosystem")
	findings, err := s.Store.Findings(check.ID, ecosystem)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	ecosystems, err := s.Store.Ecosystems(check.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if findings == nil {
		findings = []store.Finding{}
	}
	if ecosystems == nil {
		ecosystems = []string{}
	}
	body := map[string]any{"check": check, "ecosystems": ecosystems, "findings": findings}
	left, err := s.kernelsOf(check)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if len(left.Kernels) > 0 {
		body["kernels_not_scanned"] = left.Kernels
		body["exploited_kernel_flaws_checked"] = left.Exploited
		if len(left.Readings) > 0 {
			body["kernel_flaws"] = left.Readings
		}
		reported, err := s.Store.MachineModulesOf(check.BranchID)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if modules := kernel.ModulesOf(findings, reported); len(modules) > 0 {
			body["kernel_modules"] = modules
		}
	}
	s.writeTagged(w, r, body)
}
