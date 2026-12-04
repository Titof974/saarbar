package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// ProjectAnswer is a project as those who see it see it: the roles granted on it, and the
// repositories it holds.
type ProjectAnswer struct {
	store.Project
	iconFields
	// Permissions are the caller's on it, every one for an admin.
	Permissions []string `json:"permissions"`
	// Grants are the roles granted on it, and those granted on every project.
	Grants       []store.Grant       `json:"grants"`
	Repositories []ProjectRepository `json:"repositories"`
	// Access is set where the caller may grant roles on it.
	Access bool `json:"access"`
}

// ProjectRepository is a repository of a project and the branches it monitors.
type ProjectRepository struct {
	Name     string   `json:"name"`
	Branches []string `json:"branches"`
}

// permissionsOn lists the caller's permissions on a project, in the order store.Permissions
// gives.
func (c caller) permissionsOn(project int64) []string {
	out := []string{}
	if c.request {
		return out
	}
	for _, p := range store.Permissions {
		if c.may(project, p.Name) {
			out = append(out, p.Name)
		}
	}
	return out
}

// permissionsAnywhere lists the permissions the caller holds on some project.
func (c caller) permissionsAnywhere() []string {
	var out []string
	for _, held := range c.projects {
		for p := range held {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// ProjectPermissions is a project the caller sees and what it may do there.
type ProjectPermissions struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
	// Icon names its image, left out when it has none.
	Icon string `json:"icon,omitempty"`
}

// visibleProjects lists the projects the caller sees, with its permissions on each.
func (s *Server) visibleProjects(c caller) ([]ProjectPermissions, error) {
	projects, err := s.Store.Projects()
	if err != nil {
		return nil, err
	}
	icons := s.iconInfos()
	out := []ProjectPermissions{}
	for _, p := range projects {
		if c.sees(p.ID) {
			out = append(out, ProjectPermissions{Slug: p.Slug, Name: p.Name, Permissions: c.permissionsOn(p.ID),
				Icon: icons[p.ID].Version})
		}
	}
	return out, nil
}

// handleProjects lists the projects the caller sees, with its permissions on each: GET
// /v1/projects.
func (s *Server) handleProjects(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	projects, err := s.visibleProjects(c)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": projects, "admin": c.admin, "owner": c.owner})
}

// handleAddProject creates a project: POST /v1/projects with {"slug": "…", "name": "…"},
// which an admin does.  It answers 201 with the project.
func (s *Server) handleAddProject(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	var body struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	p, err := s.Store.AddProject(strings.TrimSpace(body.Slug), body.Name, s.who(r))
	switch {
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, fmt.Errorf("a project is already called %s", body.Slug))
		return
	case err != nil:
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("project created", "project", p.Slug, "by", p.CreatedBy)
	s.audit(store.AuditProject, s.who(r), r, "created "+p.Slug)
	writeJSON(w, http.StatusCreated, p)
}

// projectOf reads the project a path names, where the caller holds a permission.  A
// project the caller does not see answers as if it did not exist.
func (s *Server) projectOf(w http.ResponseWriter, r *http.Request, permission string) (store.Project, bool) {
	slug := r.PathValue("slug")
	p, ok := s.seenProject(w, r, slug)
	if !ok {
		return p, false
	}
	return p, s.allow(w, r, p.ID, permission, noProject(slug))
}

// handleProject answers a project, the roles granted on it and its repositories: GET
// /v1/projects/{slug}, which whoever sees it reads.
func (s *Server) handleProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectOf(w, r, store.PermRead)
	if !ok {
		return
	}
	answer, err := s.project(r, p, s.iconInfos())
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

func (s *Server) project(r *http.Request, p store.Project, icons map[int64]store.IconInfo) (ProjectAnswer, error) {
	c := callerOf(r)
	answer := ProjectAnswer{Project: p, Permissions: c.permissionsOn(p.ID), Access: c.may(p.ID, store.PermAccess),
		Repositories: []ProjectRepository{}}
	answer.iconFields = iconFieldsOf(icons[p.ID], answer.Access)
	var err error
	if answer.Grants, err = s.Store.Grants(p.ID, false); err != nil {
		return answer, err
	}
	answer.Repositories, err = s.repositoriesIn(store.Within(p.ID), p.ID)
	return answer, err
}

// repositoriesIn lists the repositories of a project, Unassigned included, with their
// branches.
func (s *Server) repositoriesIn(scope store.Scope, project int64) ([]ProjectRepository, error) {
	summaries, err := s.Store.Summaries(scope, "")
	if err != nil {
		return nil, err
	}
	out := []ProjectRepository{}
	for _, sum := range summaries {
		if sum.Branch.ProjectID != project {
			continue
		}
		n := len(out)
		if n == 0 || out[n-1].Name != sum.Branch.Repository {
			out = append(out, ProjectRepository{Name: sum.Branch.Repository})
			n++
		}
		out[n-1].Branches = append(out[n-1].Branches, sum.Branch.Name)
	}
	return out, nil
}

// handleChangeProject changes a project's name or description: PATCH /v1/projects/{slug}
// with {"name": "…"}, which an admin does, or {"description": "…"}, which whoever grants
// roles on the project does too.
func (s *Server) handleChangeProject(w http.ResponseWriter, r *http.Request) {
	p, ok := s.projectOf(w, r, store.PermAccess)
	if !ok {
		return
	}
	var body struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	if body.Name != nil && !s.adminOnly(w, r) {
		return
	}
	if body.Name != nil {
		if err := s.Store.RenameProject(p.ID, *body.Name); err != nil {
			s.fail(w, http.StatusBadRequest, err)
			return
		}
	}
	if body.Description != nil {
		if err := s.Store.DescribeProject(p.ID, *body.Description); err != nil {
			s.fail(w, http.StatusBadRequest, err)
			return
		}
	}
	p, err := s.Store.ProjectByID(p.ID)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// handleDeleteProject deletes a project that holds no repository, with the roles granted on
// it, its notes and its research: DELETE /v1/projects/{slug}, which an admin does.
func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	p, ok := s.projectOf(w, r, store.PermRead)
	if !ok {
		return
	}
	switch err := s.Store.DeleteProject(p.ID); {
	case errors.Is(err, store.ErrInUse):
		s.fail(w, http.StatusConflict, fmt.Errorf("%s still holds repositories: move them first", p.Slug))
		return
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("project deleted", "project", p.Slug, "by", s.who(r))
	s.audit(store.AuditProject, s.who(r), r, "deleted "+p.Slug)
	w.WriteHeader(http.StatusNoContent)
}

// handleMoveRepository puts a repository, every branch of it with what was found and decided
// of them, in a project: PUT /v1/projects/{slug}/repositories/{repository}; or takes it out,
// unassigned again: DELETE.  An admin does it.  The notes stay with the project they were
// written in.
func (s *Server) handleMoveRepository(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	p, ok := s.projectOf(w, r, store.PermRead)
	if !ok {
		return
	}
	to := p
	if r.Method == http.MethodDelete {
		to = store.Project{ID: store.Unassigned, Slug: "unassigned"}
	}
	name := r.PathValue("repository")
	id, from, err := s.Store.RepositoryNamed(name)
	if err == nil && r.Method == http.MethodDelete && from != p.ID {
		err = store.ErrNotFound
	}
	if !s.found(w, err, fmt.Errorf("no repository %s in %s", name, p.Slug)) {
		return
	}
	if err := s.Store.MoveRepository(id, to.ID); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	before := s.slugOf(from)
	s.Log.Info("repository moved", "repository", name, "from", before, "to", to.Slug, "by", s.who(r))
	s.audit(store.AuditProject, s.who(r), r, fmt.Sprintf("moved %s from %s to %s", name, before, to.Slug))
	writeJSON(w, http.StatusOK, map[string]any{"repository": name, "project": to.Slug, "from": before})
}

// handleGrants lists the roles granted: GET /v1/grants, every grant for an admin, and
// those on the projects where the caller grants roles otherwise.
func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	all, err := s.Store.Grants(0, true)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	grants := slices.DeleteFunc(all, func(g store.Grant) bool {
		return !c.admin && (g.ProjectID == store.Unassigned || !c.may(g.ProjectID, store.PermAccess))
	})
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

// mayGrantOn answers a request to grant on a project, or on every project, that the caller
// may not make, and reports whether it may go on: every project is an admin's to grant on, a
// project its access holders'.
func (s *Server) mayGrantOn(w http.ResponseWriter, r *http.Request, project int64) bool {
	if project == store.Unassigned {
		return s.adminOnly(w, r)
	}
	return s.allow(w, r, project, store.PermAccess, errors.New("no such project"))
}

// handleAddGrant gives a role: POST /v1/grants with {"role": "…", "login": "…" or "group":
// "…", "project": "…"}, the project left out for every project.  Whoever holds the access
// permission on the project may, and an admin on every project.  It answers 201 with the
// grant.
func (s *Server) handleAddGrant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Role    string `json:"role"`
		Login   string `json:"login"`
		Group   string `json:"group"`
		Project string `json:"project"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	body.Login, body.Group, body.Project = strings.TrimSpace(body.Login), strings.TrimSpace(body.Group), strings.TrimSpace(body.Project)
	project := store.Unassigned
	if body.Project != "" {
		p, ok := s.seenProject(w, r, body.Project)
		if !ok {
			return
		}
		project = p.ID
	}
	if !s.mayGrantOn(w, r, project) {
		return
	}
	if body.Login != "" && !store.ValidLogin(body.Login) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a login: give the address the person signs in with", body.Login))
		return
	}
	g, err := s.Store.AddGrant(body.Role, body.Login, body.Group, project, s.who(r))
	switch {
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, errors.New("that role is granted already"))
		return
	case err != nil:
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("role granted", "grant", g.ID, "role", g.Role, "login", g.Login, "group", g.Group,
		"project", g.Project, "by", s.who(r))
	s.audit(store.AuditRole, s.who(r), r, "granted "+describeGrant(g))
	writeJSON(w, http.StatusCreated, g)
}

// handleRemoveGrant takes a role back: DELETE /v1/grants/{id}, which whoever may give it
// may.
func (s *Server) handleRemoveGrant(w http.ResponseWriter, r *http.Request) {
	missing := errors.New("no such grant")
	// Scanning and not pathID, because a scan stops at what is no digit, so that /12abc names
	// grant 12, and refusing that would change what this route answers: see the changelog's
	// FollowUps.
	var id int64
	if _, err := fmt.Sscan(r.PathValue("id"), &id); err != nil {
		s.fail(w, http.StatusNotFound, missing)
		return
	}
	g, err := s.Store.GrantByID(id)
	if !s.found(w, err, missing) {
		return
	}
	if !s.mayGrantOn(w, r, g.ProjectID) {
		return
	}
	if err := s.Store.RemoveGrant(g.ID); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("role revoked", "grant", g.ID, "by", s.who(r))
	s.audit(store.AuditRole, s.who(r), r, "revoked "+describeGrant(g))
	w.WriteHeader(http.StatusNoContent)
}

func describeGrant(g store.Grant) string {
	who := g.Login
	if who == "" {
		who = "group " + g.Group
	}
	on := "every project"
	if g.Project != "" {
		on = g.Project
	}
	return fmt.Sprintf("%s to %s on %s", g.Role, who, on)
}

type projectsView struct {
	Projects []ProjectAnswer
	// Unassigned are the repositories in no project, which an admin puts in one.
	Unassigned []ProjectRepository
	// All are the projects a repository can be moved to, for an admin.
	All         []store.Project
	Admin       bool
	Roles       []store.Role
	Groups      []store.Group
	Permissions []store.PermissionInfo
	// SetsIcons says the reader may set the icon of a project shown, so the page needs its dialog.
	SetsIcons bool
	pageHead
}

// handleProjectsDashboard is the projects page: the projects the reader sees, their
// repositories and the roles granted on them, and what the reader may change.
func (s *Server) handleProjectsDashboard(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	view := projectsView{Admin: c.admin, Permissions: store.Permissions, pageHead: s.pageHead()}
	projects, err := s.Store.Projects()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	icons := s.iconInfos()
	for _, p := range projects {
		if !c.sees(p.ID) {
			continue
		}
		answer, err := s.project(r, p, icons)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		view.Projects = append(view.Projects, answer)
		view.SetsIcons = view.SetsIcons || answer.Access
	}
	if view.Roles, err = s.Store.Roles(); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if c.admin {
		view.All = projects
		if view.Unassigned, err = s.repositoriesIn(store.Everywhere, store.Unassigned); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	if c.admin || slices.Contains(c.permissionsAnywhere(), store.PermAccess) {
		if view.Groups, err = s.Store.Groups(); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	if len(view.Projects) == 0 && !c.admin && view.Warning == "" {
		view.Warning = "You have a role on no project yet: an admin, or whoever grants roles on a project, gives you one."
	}
	s.render(w, r, "projects.html", view)
}

type accessView struct {
	UsersAnswer
	Owner       bool
	Roles       []store.Role
	Groups      []store.Group
	Grants      []store.Grant
	Permissions []store.PermissionInfo
	pageHead
}

// handleAccessDashboard is the access page, an admin's: the users and admins, the roles and
// their permissions, the groups, and the roles granted on every project.
func (s *Server) handleAccessDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	view := accessView{Owner: callerOf(r).owner, Permissions: store.Permissions, pageHead: s.pageHead()}
	var err error
	if view.UsersAnswer, err = s.users(r); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	switch {
	case len(view.Owners) > 0:
	case s.Token == "":
		view.Warning = "No one signs in: whoever reaches this server's loopback address is let in as its owner.  " +
			"Name auth.owners to let people in by login."
	default:
		view.Warning = "Callers are not identified by login: the configuration names no auth.owners, " +
			"and the token is what lets one in."
	}
	if view.Roles, err = s.Store.Roles(); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if view.Groups, err = s.Store.Groups(); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	all, err := s.Store.Grants(0, true)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	view.Grants = slices.DeleteFunc(all, func(g store.Grant) bool { return g.ProjectID != store.Unassigned })
	s.render(w, r, "access.html", view)
}
