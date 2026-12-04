package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/canarytech-io/saarbar/internal/store"
)

// personalPrefix starts every personal token, so that one is told from the other tokens
// before it is looked up, and a scanner of leaked secrets can know it.
const personalPrefix = "sbr_"

// hintLength is how much of a token the page shows to tell it apart: the prefix and four
// characters, too few to guess the rest from.
const hintLength = len(personalPrefix) + 4

// viaKey says how a person got in: by a session, or by a personal token.
type viaKey struct{}

const (
	viaSession = "session"
	viaToken   = "personal token"
)

func via(r *http.Request) string {
	v, _ := r.Context().Value(viaKey{}).(string)
	return v
}

// asPerson has a request carry who it comes from, and how they got in.
func asPerson(r *http.Request, p person, how string) *http.Request {
	ctx := context.WithValue(r.Context(), viewerKey{}, p)
	return r.WithContext(context.WithValue(ctx, viaKey{}, how))
}

// bearerOf reads a token from the Authorization header alone.  A personal token is never
// read from a link or a cookie: it is for programs, which can set the header.
func bearerOf(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.TrimSpace(token), ok
}

// identified is what a request's personal token says of it.
type identified int

const (
	// anonymous is a request with no personal token, which the other credentials decide.
	anonymous identified = iota
	allowed
	// refused is a request already answered.
	refused
)

// personalToken lets in the person whose token a request presents, as that person, with
// what their roles allow.  A token unknown, revoked, or of someone no longer let in is
// refused, and not passed on to the other credentials.
func (s *Server) personalToken(w http.ResponseWriter, r *http.Request) (*http.Request, identified) {
	token, ok := bearerOf(r)
	if !ok || !strings.HasPrefix(token, personalPrefix) {
		return r, anonymous
	}
	t, err := s.Store.PersonalTokenByHash(hashID(token))
	if err == nil {
		var ok bool
		if ok, err = s.allows(t.Login); err == nil && !ok {
			err = store.ErrNotFound
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.fail(w, http.StatusUnauthorized, errors.New("this personal token is unknown or revoked"))
		return r, refused
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return r, refused
	}
	// Its use is recorded at most every touchEvery, as a session's is.
	if last, err := time.Parse(store.TimeFormat, t.LastUsedAt); err != nil || time.Since(last) >= touchEvery {
		if err := s.Store.TouchPersonalToken(t.ID, time.Now()); err != nil {
			s.Log.Warn("recording a personal token's use", "err", err)
		}
	}
	noteUser(w, t.Login)
	return asPerson(r, person{Login: t.Login}, viaToken), allowed
}

// tokenOwner is the person managing their tokens: someone signed in.  Making a token takes
// a session, so that a token cannot make another and outlive its revocation.
func (s *Server) tokenOwner(w http.ResponseWriter, r *http.Request, making bool) (string, bool) {
	p, ok := viewer(r)
	switch {
	case !ok:
		s.fail(w, http.StatusForbidden, errors.New("personal tokens are a signed-in person's: sign in on the public address"))
		return "", false
	case making && via(r) != viaSession:
		s.fail(w, http.StatusForbidden, errors.New("a personal token is made by someone signed in, not by another token"))
		return "", false
	}
	return p.Login, true
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	login, ok := s.tokenOwner(w, r, false)
	if !ok {
		return
	}
	tokens, err := s.Store.PersonalTokens(login)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

// madeToken is a token as it is made: the only time the token itself is shown.
type madeToken struct {
	Token         string              `json:"token"`
	PersonalToken store.PersonalToken `json:"personal_token"`
}

func (s *Server) handleMakeToken(w http.ResponseWriter, r *http.Request) {
	login, ok := s.tokenOwner(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if !s.decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Claude Code"
	}
	if utf8.RuneCountInString(name) > 60 {
		s.fail(w, http.StatusBadRequest, errors.New("name a token in 60 characters at most"))
		return
	}
	token := personalPrefix + randomID()
	t, err := s.Store.CreatePersonalToken(login, name, hashID(token), token[:hintLength])
	if errors.Is(err, store.ErrTooManyTokens) {
		s.fail(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	s.Log.Info("personal token made", "login", login, "name", name)
	s.audit(store.AuditPersonalToken, login, r, "made "+strconv.Quote(name))
	writeJSON(w, http.StatusCreated, madeToken{Token: token, PersonalToken: t})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	login, ok := s.tokenOwner(w, r, false)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.fail(w, http.StatusBadRequest, fmt.Errorf("%q is not a token's number", r.PathValue("id")))
		return
	}
	if !s.found(w, s.Store.DeletePersonalToken(login, id), fmt.Errorf("you have no token %d", id)) {
		return
	}
	s.Log.Info("personal token revoked", "login", login, "id", id)
	s.audit(store.AuditPersonalToken, login, r, fmt.Sprintf("revoked %d", id))
	w.WriteHeader(http.StatusNoContent)
}
