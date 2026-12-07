package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/notify"
	"github.com/canarytech-io/saarbar/internal/store"
)

// errNoOrganization is the answer when the configuration names no organization: there is
// nothing to list, and the dashboard offers no control that would ask.
var errNoOrganization = errors.New("no organization is configured")

// errNoBranchesPermission answers someone who may add branches nowhere.  The organization's
// listing names its private repositories, which the server's token reads, and each listing
// spends that token's quota: it is for those who choose from it.
var errNoBranchesPermission = errors.New("listing the organization needs the branches permission on a project")

// handleOrgRepositories lists what the organization holds, which the dashboard filters as
// the reader types.
func (s *Server) handleOrgRepositories(w http.ResponseWriter, r *http.Request) {
	if s.Org == nil {
		s.fail(w, http.StatusNotFound, errNoOrganization)
		return
	}
	if !callerOf(r).mayAnywhere(store.PermBranches) {
		s.fail(w, http.StatusForbidden, errNoBranchesPermission)
		return
	}
	repositories, err := s.Org.Repositories(r.Context())
	if err != nil {
		s.fail(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": s.Org.Name(), "repositories": repositories})
}

// handleOrgBranches lists the branches of one repository of the organization.
func (s *Server) handleOrgBranches(w http.ResponseWriter, r *http.Request) {
	if s.Org == nil {
		s.fail(w, http.StatusNotFound, errNoOrganization)
		return
	}
	if !callerOf(r).mayAnywhere(store.PermBranches) {
		s.fail(w, http.StatusForbidden, errNoBranchesPermission)
		return
	}
	name := r.PathValue("repository")
	repository, err := s.organizationRepository(r, name)
	if err != nil {
		s.failLookup(w, err)
		return
	}
	held, err := s.Org.Branches(r.Context(), name)
	if err != nil {
		s.fail(w, http.StatusBadGateway, err)
		return
	}
	// A branch already monitored is not offered: adding it again changes nothing.
	monitored, err := s.monitoredBranches(repository.URL)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	branches := []string{}
	for _, b := range held {
		if !slices.Contains(monitored, b) {
			branches = append(branches, b)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"repository": name, "branches": branches})
}

// monitoredBranches names the branches already stored for the repository at the address,
// and none where the server does not hold that repository.  The address decides which one
// it is, the name it is stored under being no part of the question.  Every project's count:
// the organization's branches are no secret of one project, and adding one twice changes
// nothing whoever asks.
func (s *Server) monitoredBranches(address string) ([]string, error) {
	_, name, err := s.Store.RepositoryByAddress(address)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.branchesOf(store.Everywhere, name)
}

// handleAddBranches records the branches chosen from the dashboard.  The repository is
// created when the server does not already hold it, and both it and the branches must be
// ones the organization names: the caller says which repository, and the address to clone
// comes from the organization.  A repository an admin added by hand is the exception: it
// is held already, and its branches are read from its own host.
func (s *Server) handleAddBranches(w http.ResponseWriter, r *http.Request) {
	var body struct {
		// Project is the project a repository the server does not hold yet goes in, which
		// can go unsaid where the caller may add branches to one project only.
		Project    string   `json:"project"`
		Repository string   `json:"repository"`
		Branches   []string `json:"branches"`
		Notify     []string `json:"notify"`
		GoogleChat []string `json:"google_chat"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	body.Repository = normalise(body.Repository)
	if body.Repository == "" {
		s.fail(w, http.StatusBadRequest, errors.New("repository is required"))
		return
	}
	body.Branches = distinct(body.Branches, normalise)
	if len(body.Branches) == 0 {
		s.fail(w, http.StatusBadRequest, errors.New("name at least one branch"))
		return
	}
	for _, name := range body.Branches {
		if !store.ValidBranchName(name) {
			s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a branch name git takes", name))
			return
		}
	}
	addresses, err := emailAddresses(body.Notify)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	webhooks, err := chatWebhooks(body.GoogleChat)
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	var targets []store.Target
	for _, a := range addresses {
		targets = append(targets, store.Target{Medium: store.MediumEmail, Address: a})
	}
	for _, u := range webhooks {
		targets = append(targets, store.Target{Medium: store.MediumGoogleChat, Address: u})
	}
	manual, err := s.Store.RepositoryAccessNamed(body.Repository)
	switch {
	case err == nil:
		// Held in its project, which the caller has to see and add branches to.
		if _, ok := s.allowRepository(w, r, manual.Repository, store.PermBranches); !ok {
			return
		}
		if !s.manualBranches(w, r, manual, body.Branches) {
			return
		}
		s.addBranches(w, r, manual.ProjectID, manual.Repository, manual.Address, body.Branches, targets)
		return
	case !errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if s.Org == nil {
		s.fail(w, http.StatusNotFound, errNoOrganization)
		return
	}
	repository, err := s.organizationRepository(r, body.Repository)
	if err != nil {
		s.failLookup(w, err)
		return
	}
	held, err := s.Org.Branches(r.Context(), repository.Name)
	if err != nil {
		s.fail(w, http.StatusBadGateway, err)
		return
	}
	for _, name := range body.Branches {
		if !slices.Contains(held, name) {
			s.fail(w, http.StatusNotFound, fmt.Errorf(
				"%s has no branch %q", repository.Name, name))
			return
		}
	}
	// A repository held is added to by its project's security admins, whichever project
	// the request names.  The organization lists its repositories to whoever may add
	// branches, as this caller may, so saying one is another project's tells nothing of what
	// that project holds.
	var project int64
	_, stored, err := s.Store.RepositoryByAddress(repository.URL)
	switch {
	case err == nil:
		heldIn, err := s.Store.RepositoryProject(stored)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if !callerOf(r).sees(heldIn) && !callerOf(r).may(heldIn, store.PermBranches) {
			s.fail(w, http.StatusConflict, fmt.Errorf(
				"%s is monitored in another project: an admin can move it", repository.Name))
			return
		}
		if _, ok := s.allowRepository(w, r, stored, store.PermBranches); !ok {
			return
		}
	case errors.Is(err, store.ErrNotFound):
		var ok bool
		if project, ok = s.projectToCreate(w, r, body.Project, store.PermBranches); !ok {
			return
		}
	default:
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.addBranches(w, r, project, repository.Name, repository.URL, body.Branches, targets)
}

// addBranches records the branches, and the repository in the project if it is new.
func (s *Server) addBranches(w http.ResponseWriter, r *http.Request, project int64, repository, address string, branches []string, targets []store.Target) {
	repositoryID, err := s.Store.EnsureRepository(project, repository, address)
	if err != nil {
		s.fail(w, http.StatusConflict, err)
		return
	}
	added := []string{}
	for _, name := range branches {
		created, err := s.Store.AddBranch(repositoryID, name, targets)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if created {
			added = append(added, name)
		}
	}
	s.Log.Info("branches added", "repository", repository, "added", added,
		"notify", labels(targets))
	answer := map[string]any{"repository": repository, "added": added}
	// Read after the write rather than taken from the request: a repository held stays in
	// its project, and of two adds racing to create one, the second holds it elsewhere.
	_, stored, err := s.Store.RepositoryByAddress(address)
	if err == nil {
		project, err = s.Store.RepositoryProject(stored)
	}
	if err != nil {
		s.Log.Error("reading where branches landed", "repository", repository, "err", err)
	} else {
		s.landed(r, answer, project)
	}
	writeJSON(w, http.StatusCreated, answer)
}

// landedProject names the project holding what a request added.
type landedProject struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// landed says in an answer which project holds what the request added, given that project,
// so that a caller who asked for another learns where it is.  Null says no project holds it.
// A caller who does not see the project gets no field at all, for which null would be a
// claim about what it may not read.  The write is done by now, so a read that fails costs the answer this
// field and nothing else.
func (s *Server) landed(r *http.Request, answer map[string]any, project int64) {
	if !callerOf(r).sees(project) {
		return
	}
	if project == store.Unassigned {
		answer["project"] = nil
		return
	}
	p, err := s.Store.ProjectByID(project)
	if err != nil {
		s.Log.Error("reading the project something landed in", "project", project, "err", err)
		return
	}
	answer["project"] = landedProject{Slug: p.Slug, Name: p.Name}
}

// normalise removes the leading and trailing blanks and replaces each run of inner blanks
// with one space.
func normalise(s string) string { return strings.Join(strings.Fields(s), " ") }

// distinct returns the values passed through norm, without the empty ones and without
// repetitions, in the order given.
func distinct(values []string, norm func(string) string) []string {
	out := []string{}
	for _, v := range values {
		v = norm(v)
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// emailAddresses normalises and lowercases the addresses, and drops the empty ones and
// the repetitions.  An entry that is not a bare address, or carries a display name, is
// refused.
func emailAddresses(in []string) ([]string, error) {
	out := distinct(in, func(s string) string { return strings.ToLower(normalise(s)) })
	for _, a := range out {
		parsed, err := mail.ParseAddress(a)
		if err != nil || parsed.Name != "" || parsed.Address != a {
			return nil, fmt.Errorf("%q is not an e-mail address", a)
		}
	}
	return out, nil
}

// chatWebhooks returns the canonical form of each Google Chat webhook URL, without the
// empty entries and the repetitions.  A refused entry is reported by its position in the
// list, its content being able to hold the webhook's token.
func chatWebhooks(in []string) ([]string, error) {
	out := []string{}
	for i, raw := range in {
		if normalise(raw) == "" {
			continue
		}
		u, err := notify.ParseChatWebhook(raw)
		if err != nil {
			return nil, fmt.Errorf("webhook %d: %w", i+1, err)
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out, nil
}

// labels gives the targets as they are shown and logged, webhooks without their token.
func labels(targets []store.Target) []string {
	out := make([]string, len(targets))
	for i, t := range targets {
		out[i] = notify.Label(t)
	}
	return out
}

// organizationRepository finds one repository the organization holds.  A name it does not
// hold is not found: the server clones what the organization names and nothing else.
func (s *Server) organizationRepository(r *http.Request, name string) (repository, error) {
	repositories, err := s.Org.Repositories(r.Context())
	if err != nil {
		return repository{}, fmt.Errorf("%w: %w", errUpstream, err)
	}
	for _, p := range repositories {
		if p.Name == name {
			return repository{Name: p.Name, URL: p.URL}, nil
		}
	}
	return repository{}, fmt.Errorf("%w: %s holds no repository %q",
		store.ErrNotFound, s.Org.Name(), name)
}

// repository is one repository of the organization, named and addressed.
type repository struct {
	Name string
	URL  string
}

// errUpstream marks a failure to read the organization, which is not the caller's.
var errUpstream = errors.New("reading the organization")

func (s *Server) failLookup(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUpstream):
		s.fail(w, http.StatusBadGateway, err)
	default:
		s.fail(w, http.StatusNotFound, err)
	}
}
