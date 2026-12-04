package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// caller is who a request comes from, as far as what it may see and do goes: an owner or an
// admin, who sees and manages everything; a person, with the permissions their grants give
// on each project; a pipeline holding the request token, which may ask for checks and read
// nothing; or an integration, which sees and acts on every project, or
// on those its configuration names, on the routes its token is accepted on and no other.
type caller struct {
	login string
	// owner is an owner the configuration names, the main token, or anyone where the
	// server authenticates no one: an admin who also makes admins.
	owner bool
	// admin sees every project and what is unassigned, and manages them, the roles, the
	// groups and the users.
	admin bool
	// request is the request token.
	request bool
	// integration is an integration's token; login is then its name.
	integration bool
	// bounded is an integration the configuration holds to some projects: it acts on those
	// alone, holding every permission there, as projects says.
	bounded bool
	// projects are the permissions held on each project.
	projects map[int64]map[string]bool
}

type callerKey struct{}

// admittedKey records what let a request in other than a person: the main token, the
// request token, or a server that authenticates no one.
type admittedKey struct{}

type admission int

const (
	admittedOwner admission = iota + 1
	admittedRequest
)

// admit records on a request what let it in, for withCaller to read.
func admit(r *http.Request, how admission) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), admittedKey{}, how))
}

// withCaller works out once, after authentication let a request in, who it comes from.
func (s *Server) withCaller(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := s.callerFrom(r)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

func (s *Server) callerFrom(r *http.Request) (caller, error) {
	if name, ok := r.Context().Value(integrationKey{}).(string); ok {
		return s.integrationCaller(name)
	}
	if id, ok := viewer(r); ok {
		if s.isOwner(id.Login) {
			return caller{login: id.Login, owner: true, admin: true}, nil
		}
		access, err := s.Store.AccessOf(id.Login)
		return caller{login: id.Login, admin: access.Admin, projects: access.Projects}, err
	}
	switch how, _ := r.Context().Value(admittedKey{}).(admission); how {
	case admittedOwner:
		return caller{owner: true, admin: true}, nil
	case admittedRequest:
		return caller{request: true}, nil
	}
	return caller{}, nil
}

// integrationCaller is who an integration is: on every project, or on those its
// configuration names, holding every permission there.  A project named that does not exist
// gives it nothing, rather than every project.
func (s *Server) integrationCaller(name string) (caller, error) {
	c := caller{login: name, integration: true}
	for _, in := range s.Integrations {
		if in.Name != name || len(in.Projects) == 0 {
			continue
		}
		c.bounded = true
		c.projects = map[int64]map[string]bool{}
		for _, slug := range in.Projects {
			p, err := s.Store.ProjectBySlug(slug)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return caller{}, err
			}
			c.projects[p.ID] = everyPermission()
		}
	}
	return c, nil
}

// everyPermission is a project's permissions, every one held.
func everyPermission() map[string]bool {
	held := make(map[string]bool, len(store.Permissions))
	for _, p := range store.Permissions {
		held[p.Name] = true
	}
	return held
}

// everywhere reports whether the caller sees and acts on every project: an admin, and an
// integration the configuration holds to none.
func (c caller) everywhere() bool {
	return c.admin || (c.integration && !c.bounded)
}

// callerOf is who the request comes from: no one, who sees nothing, where it got in
// without saying, as the liveness probe and the sign-in pages do.
func callerOf(r *http.Request) caller {
	c, _ := r.Context().Value(callerKey{}).(caller)
	return c
}

// scope is the projects whose data the caller sees: every one and what is unassigned for an
// admin and an integration held to no project, those where it holds a permission otherwise.
func (c caller) scope() store.Scope {
	if c.everywhere() {
		return store.Everywhere
	}
	projects := make([]int64, 0, len(c.projects))
	for p, held := range c.projects {
		if len(held) > 0 {
			projects = append(projects, p)
		}
	}
	return store.Within(projects...)
}

// mayAnywhere reports whether the caller holds a permission on some project, every one for
// an admin and an integration.
func (c caller) mayAnywhere(permission string) bool {
	if c.everywhere() {
		return true
	}
	for _, held := range c.projects {
		if held[permission] {
			return true
		}
	}
	return false
}

// readsAny reports whether the caller reads any project: an admin, an integration, or a
// person holding a permission somewhere.
func (c caller) readsAny() bool {
	if c.everywhere() {
		return true
	}
	for _, held := range c.projects {
		if len(held) > 0 {
			return true
		}
	}
	return false
}

// sees reports whether the caller sees a project's data: any permission there reads it.
// What is unassigned only an admin and an integration see.
func (c caller) sees(project int64) bool {
	return c.everywhere() || (project != store.Unassigned && len(c.projects[project]) > 0)
}

// may reports whether the caller holds a permission on a project.  The request token and an
// integration held to no project may act on any project: authentication lets them reach
// only the routes they are accepted on.
func (c caller) may(project int64, permission string) bool {
	if c.everywhere() || c.request {
		return true
	}
	if project == store.Unassigned {
		return false
	}
	held := c.projects[project]
	return held[permission] || (permission == store.PermRead && len(held) > 0)
}

// projectsWith lists the projects where the caller holds a permission, every project for an
// admin.
func (s *Server) projectsWith(c caller, permission string) ([]store.Project, error) {
	projects, err := s.Store.Projects()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(projects, func(p store.Project) bool { return !c.may(p.ID, permission) }), nil
}

// slugOf names a project for a message, Unassigned included.
func (s *Server) slugOf(project int64) string {
	if project == store.Unassigned {
		return "unassigned"
	}
	if p, err := s.Store.ProjectByID(project); err == nil {
		return p.Slug
	}
	return fmt.Sprint(project)
}

// errNotAllowed answers an action the caller's roles in a project do not allow.  What the
// caller cannot see at all answers 404 instead, so that it learns nothing of what exists.
func errNotAllowed(project, permission string) error {
	return fmt.Errorf("your roles in project %s do not allow this: it needs the %s permission", project, permission)
}

// errAdminOnly answers what only an admin may do, and errOwnerOnly what only an owner may.
var (
	errAdminOnly = errors.New("only an admin may do this")
	errOwnerOnly = errors.New("only an owner, whom the configuration names, may do this")
)

// allow answers a request whose caller does not hold a permission on a project, and reports
// whether it may go on.  A project the caller does not see answers as if what was asked for
// did not exist.
func (s *Server) allow(w http.ResponseWriter, r *http.Request, project int64, permission string, missing error) bool {
	c := callerOf(r)
	switch {
	case c.may(project, permission):
		return true
	case !c.sees(project):
		s.fail(w, http.StatusNotFound, missing)
	default:
		s.fail(w, http.StatusForbidden, errNotAllowed(s.slugOf(project), permission))
	}
	return false
}

// adminOnly answers a request whose caller is no admin, and reports whether it may go on.
func (s *Server) adminOnly(w http.ResponseWriter, r *http.Request) bool {
	if callerOf(r).admin {
		return true
	}
	s.fail(w, http.StatusForbidden, errAdminOnly)
	return false
}

// ownerOnly answers a request whose caller is no owner, and reports whether it may go on.
func (s *Server) ownerOnly(w http.ResponseWriter, r *http.Request) bool {
	if callerOf(r).owner {
		return true
	}
	s.fail(w, http.StatusForbidden, errOwnerOnly)
	return false
}

// noProject answers a project that does not exist, or that the caller does not see.
func noProject(slug string) error { return fmt.Errorf("no such project: %s", slug) }

// seenProject reads a project by its slug, and answers the request itself when there is none
// the caller sees: one it does not see answers as if it did not exist.
func (s *Server) seenProject(w http.ResponseWriter, r *http.Request, slug string) (store.Project, bool) {
	p, err := s.Store.ProjectBySlug(slug)
	if err == nil && !callerOf(r).sees(p.ID) {
		err = store.ErrNotFound
	}
	return p, s.found(w, err, noProject(slug))
}

// projectFor reads the project a request names to act in, where the caller holds a
// permission.  Naming none is enough where only one project allows it.
func (s *Server) projectFor(w http.ResponseWriter, r *http.Request, slug, permission string) (store.Project, bool) {
	c := callerOf(r)
	if slug == "" {
		projects, err := s.projectsWith(c, permission)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return store.Project{}, false
		}
		switch len(projects) {
		case 1:
			return projects[0], true
		case 0:
			s.fail(w, http.StatusForbidden, fmt.Errorf("you hold the %s permission on no project", permission))
		default:
			slugs := make([]string, len(projects))
			for i, p := range projects {
				slugs[i] = p.Slug
			}
			s.fail(w, http.StatusBadRequest, fmt.Errorf("name the project: one of %s", strings.Join(slugs, ", ")))
		}
		return store.Project{}, false
	}
	p, ok := s.seenProject(w, r, slug)
	if !ok {
		return p, false
	}
	return p, s.allow(w, r, p.ID, permission, noProject(slug))
}

// shownProject is the part of the caller's scope a page or an answer shows: all of it, or
// the one project the request names by ?project=, "unassigned" for what is in none.  It
// returns the project too, its zero value when the request names none.
func (s *Server) shownProject(w http.ResponseWriter, r *http.Request) (store.Scope, store.Project, bool) {
	c := callerOf(r)
	slug := r.URL.Query().Get("project")
	if slug == "" {
		return c.scope(), store.Project{}, true
	}
	p := store.Project{ID: store.Unassigned, Slug: "unassigned", Name: "Unassigned"}
	if slug == p.Slug && !c.sees(p.ID) {
		s.fail(w, http.StatusNotFound, noProject(slug))
		return store.Scope{}, store.Project{}, false
	}
	if slug != p.Slug {
		var ok bool
		if p, ok = s.seenProject(w, r, slug); !ok {
			return store.Scope{}, store.Project{}, false
		}
	}
	return store.Within(p.ID), p, true
}

// allowRepository answers a request on the repository stored under a name, where the
// caller does not hold a permission on its project, and reports whether it may go on.  It
// reports false, answering nothing, when the server holds no such repository.
func (s *Server) allowRepository(w http.ResponseWriter, r *http.Request, name, permission string) (held, ok bool) {
	project, err := s.Store.RepositoryProject(name)
	if errors.Is(err, store.ErrNotFound) {
		return false, false
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return true, false
	}
	return true, s.allow(w, r, project, permission, errors.New("no such repository or branch"))
}

// projectToCreate is the project a repository the server does not hold yet goes in: the one
// the request names, where the caller holds a permission, or the only such project.  An
// admin or an integration held to no project, naming none, leaves it unassigned, for an
// admin to put in a project.
func (s *Server) projectToCreate(w http.ResponseWriter, r *http.Request, slug, permission string) (int64, bool) {
	c := callerOf(r)
	if slug == "" && c.everywhere() {
		return store.Unassigned, true
	}
	p, ok := s.projectFor(w, r, slug, permission)
	return p.ID, ok
}
