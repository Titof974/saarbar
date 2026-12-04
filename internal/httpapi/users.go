package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/canarytech-io/saarbar/internal/store"
)

type viewerKey struct{}

// person is who a signed-in request comes from.
type person struct {
	Login string `json:"login"`
	Name  string `json:"name"`
}

// viewer is the person a request comes from, when it was let in by signing in.
func viewer(r *http.Request) (person, bool) {
	id, ok := r.Context().Value(viewerKey{}).(person)
	return id, ok
}

func (s *Server) isOwner(login string) bool {
	return slices.ContainsFunc(s.Owners, func(o string) bool { return strings.EqualFold(o, login) })
}

// allows reports whether a login may use the server.
func (s *Server) allows(login string) (bool, error) {
	if s.isOwner(login) {
		return true, nil
	}
	return s.Store.UserAllowed(login)
}

// UsersAnswer is who may use the server.
type UsersAnswer struct {
	// You is who asks, when they signed in.  The lists are empty where the configuration
	// names no owner, and no one is let in by login.
	You    *person  `json:"you,omitempty"`
	Owners []string `json:"owners"`
	// Admins are those the owners made admins.
	Admins []store.User `json:"admins"`
	Users  []store.User `json:"users"`
}

// accessPerson is a row of the access page's users: a login once, whichever lists name it.
type accessPerson struct {
	Login, AddedBy, AddedAt string
	Owner, Admin            bool
	// AdminBy is who made them an admin.
	AdminBy string
}

// People lists each login once for the access page: the owners, then the admins, then the
// other users, each in the order of its list.  Making someone an admin also lets them in, so
// an admin is in both lists of the answer; the page shows them once, with when they were let
// in, and an owner the configuration names keeps the owner's row.
func (a UsersAnswer) People() []accessPerson {
	users := make(map[string]store.User, len(a.Users))
	for _, u := range a.Users {
		users[u.Login] = u
	}
	seen := map[string]bool{}
	var out []accessPerson
	add := func(p accessPerson) {
		if !seen[p.Login] {
			seen[p.Login] = true
			out = append(out, p)
		}
	}
	for _, o := range a.Owners {
		add(accessPerson{Login: o, Owner: true})
	}
	for _, ad := range a.Admins {
		p := accessPerson{Login: ad.Login, Admin: true, AdminBy: ad.AddedBy, AddedBy: ad.AddedBy, AddedAt: ad.AddedAt}
		if u, ok := users[ad.Login]; ok {
			p.AddedBy, p.AddedAt = u.AddedBy, u.AddedAt
		}
		add(p)
	}
	for _, u := range a.Users {
		add(accessPerson{Login: u.Login, AddedBy: u.AddedBy, AddedAt: u.AddedAt})
	}
	return out
}

func (s *Server) users(r *http.Request) (UsersAnswer, error) {
	answer := UsersAnswer{Owners: []string{}, Admins: []store.User{}, Users: []store.User{}}
	if len(s.Owners) == 0 {
		return answer, nil
	}
	answer.Owners = s.Owners
	if id, ok := viewer(r); ok {
		answer.You = &id
	}
	var err error
	if answer.Admins, err = s.Store.Admins(); err != nil {
		return answer, err
	}
	answer.Users, err = s.Store.Users()
	return answer, err
}

// handleUsers answers who may use the server, which only an admin reads: the list spans
// every project.
func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	if !s.adminOnly(w, r) {
		return
	}
	answer, err := s.users(r)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// userOf reads the login a request names and refuses one it may not change.  Who may use
// the server at all is the admins' to say; whoever grants roles on a project lets in those
// it gives one to.
func (s *Server) userOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !s.adminOnly(w, r) {
		return "", false
	}
	if len(s.Owners) == 0 {
		s.fail(w, http.StatusNotFound, errors.New(
			"callers are not identified by login: the configuration names no auth.owners"))
		return "", false
	}
	login := strings.TrimSpace(r.PathValue("login"))
	if !store.ValidLogin(login) {
		s.fail(w, http.StatusBadRequest, fmt.Errorf(
			"%q is not a login: give the address the person signs in with", login))
		return "", false
	}
	if s.isOwner(login) {
		s.fail(w, http.StatusConflict, fmt.Errorf(
			"%s is an owner, which the configuration names: change it there", login))
		return "", false
	}
	return login, true
}

func (s *Server) handleAddUser(w http.ResponseWriter, r *http.Request) {
	login, ok := s.userOf(w, r)
	if !ok {
		return
	}
	by := s.who(r)
	created, err := s.Store.AddUser(login, by)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if created {
		s.Log.Info("user added", "login", login, "by", by)
	}
	answer, err := s.users(r)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, answer)
}

func (s *Server) handleRemoveUser(w http.ResponseWriter, r *http.Request) {
	login, ok := s.userOf(w, r)
	if !ok {
		return
	}
	removed, err := s.Store.RemoveUser(login)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if !removed {
		s.fail(w, http.StatusNotFound, fmt.Errorf("%s is not among the users", login))
		return
	}
	s.Log.Info("user removed", "login", login, "by", s.who(r))
	answer, err := s.users(r)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// handleUsersDashboard sends to the access page, where the users are now managed with the
// roles and groups.
func (s *Server) handleUsersDashboard(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/access", http.StatusMovedPermanently)
}
