package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

// handleRoles lists the roles and the permissions there are: GET /v1/roles, which anyone
// let in reads, a role being granted by name.
func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := s.Store.Roles()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles, "permissions": store.Permissions})
}

// handlePutRole creates a role or changes one: PUT /v1/roles/{name} with {"description":
// "…", "permissions": […]}, which an admin does.  Every grant of the role changes with it.
func (s *Server) handlePutRole(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	var body struct {
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	created, err := s.Store.PutRole(r.PathValue("name"), body.Description, body.Permissions, s.who(r))
	if err != nil {
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	role, err := s.Store.RoleNamed(strings.Join(strings.Fields(r.PathValue("name")), " "))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("role set", "role", role.Name, "permissions", role.Permissions, "by", s.who(r))
	s.audit(store.AuditRole, s.who(r), r, fmt.Sprintf("role %s allows %s", role.Name, strings.Join(role.Permissions, ", ")))
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, role)
}

// handleDeleteRole deletes a role no one is granted: DELETE /v1/roles/{name}, which an
// admin does.
func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	switch err := s.Store.DeleteRole(name); {
	case errors.Is(err, store.ErrNotFound):
		s.fail(w, http.StatusNotFound, fmt.Errorf("no role is called %q", name))
		return
	case errors.Is(err, store.ErrInUse):
		s.fail(w, http.StatusConflict, fmt.Errorf("%s is granted: take its grants back first", name))
		return
	case err != nil:
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.audit(store.AuditRole, s.who(r), r, "deleted role "+name)
	w.WriteHeader(http.StatusNoContent)
}

// handleGroups lists the groups and their members: GET /v1/groups, which an admin reads,
// and whoever grants roles on a project, roles being granted to groups by name.
func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	if !c.admin && !slices.Contains(c.permissionsAnywhere(), store.PermAccess) {
		s.fail(w, http.StatusForbidden, errAdminOnly)
		return
	}
	groups, err := s.Store.Groups()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

// handleAddGroup creates a group: POST /v1/groups with {"name": "…", "description": "…"},
// which an admin does.
func (s *Server) handleAddGroup(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	g, err := s.Store.AddGroup(body.Name, body.Description, s.who(r))
	switch {
	case errors.Is(err, store.ErrExists):
		s.fail(w, http.StatusConflict, fmt.Errorf("a group is already called %s", body.Name))
		return
	case err != nil:
		s.fail(w, http.StatusBadRequest, err)
		return
	}
	s.audit(store.AuditRole, s.who(r), r, "created group "+g.Name)
	writeJSON(w, http.StatusCreated, g)
}

// handleDeleteGroup deletes a group, with the roles granted to it: DELETE
// /v1/groups/{name}, which an admin does.
func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	name := r.PathValue("name")
	if !s.found(w, s.Store.DeleteGroup(name), fmt.Errorf("no group is called %q", name)) {
		return
	}
	s.audit(store.AuditRole, s.who(r), r, "deleted group "+name)
	w.WriteHeader(http.StatusNoContent)
}

// handleGroupMember puts a person in a group, PUT /v1/groups/{name}/members/{login}, or
// takes them out, DELETE; an admin does.  A person put in a group becomes a user.
func (s *Server) handleGroupMember(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	name, login := r.PathValue("name"), strings.TrimSpace(r.PathValue("login"))
	g, err := s.Store.GroupNamed(name)
	if !s.found(w, err, fmt.Errorf("no group is called %q", name)) {
		return
	}
	if !store.ValidLogin(login) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a login: give the address the person signs in with", login))
		return
	}
	remove := r.Method == http.MethodDelete
	var did bool
	if remove {
		did, err = s.Store.RemoveFromGroup(g.ID, login)
	} else {
		did, err = s.Store.AddToGroup(g.ID, login, s.who(r))
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if remove && !did {
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s is not in %s", login, g.Name))
		return
	}
	verb := "added to"
	if remove {
		verb = "removed from"
	}
	s.audit(store.AuditRole, s.who(r), r, fmt.Sprintf("%s %s group %s", login, verb, g.Name))
	if g, err = s.Store.GroupNamed(name); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusOK
	if did && !remove {
		status = http.StatusCreated
	}
	writeJSON(w, status, g)
}

// handleAdmin makes someone an admin, PUT /v1/admins/{login}, or no longer one, DELETE;
// an owner does.  An owner is one already, by the configuration.
func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if !s.ownerOnly(w, r) {
		return
	}
	login := strings.TrimSpace(r.PathValue("login"))
	if !store.ValidLogin(login) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a login: give the address the person signs in with", login))
		return
	}
	if s.isOwner(login) {
		s.fail(w, http.StatusConflict, fmt.Errorf("%s is an owner, which the configuration names: change it there", login))
		return
	}
	grant := r.Method == http.MethodPut
	changed, err := s.Store.SetAdmin(login, grant, s.who(r))
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if !grant && !changed {
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s is no admin", login))
		return
	}
	verb := "made an admin"
	if !grant {
		verb = "no longer an admin"
	}
	s.Log.Info(login+" "+verb, "by", s.who(r))
	s.audit(store.AuditRole, s.who(r), r, login+" "+verb)
	answer, err := s.users(r)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusOK
	if grant && changed {
		status = http.StatusCreated
	}
	writeJSON(w, status, answer)
}
