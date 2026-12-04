package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Integration is a program let in by a token of its own: on the routes it names and no
// other, and recorded by its name wherever the server records who did something.
type Integration struct {
	Name  string
	Token string
	// Routes are patterns as the router registers them, "GET /v1/threats/{id}".
	Routes []string
	// Projects, by slug, are the projects it acts on, holding every permission there; none
	// is every project.
	Projects []string
}

// integrationKey carries the name of the integration a request was let in as.
type integrationKey struct{}

// integrationOf is the integration whose token a request carries in its Authorization
// header.  Only the header counts: an integration is no browser, and its token is neither
// put in a link nor moved into a cookie.  Every token is compared, so how long this takes
// does not say which one matched.
func (s *Server) integrationOf(r *http.Request) (Integration, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Integration{}, false
	}
	var found Integration
	for _, in := range s.Integrations {
		if equal(token, in.Token) {
			found = in
		}
	}
	return found, found.Name != ""
}

// admitIntegrations lets an integration in, on either listener, before the listener's own
// authentication.  Its token decides alone, whatever else is configured: it lets in on the
// routes the integration names, matched as the router matches them, so that a route more
// specific than one named (/v1/threats/history beside /v1/threats/{id}) is not let in by it.
// Elsewhere it is answered as no token would be.  A request carrying no integration's token
// goes on to the listener's authentication.
func (s *Server) admitIntegrations(mux *http.ServeMux, admitted, others http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		in, ok := s.integrationOf(r)
		if !ok || r.URL.Path == "/healthz" {
			others.ServeHTTP(w, r)
			return
		}
		if _, pattern := mux.Handler(r); !slices.Contains(in.Routes, pattern) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			s.fail(w, http.StatusUnauthorized, errors.New("invalid or missing bearer token"))
			return
		}
		noteUser(w, in.Name)
		admitted.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), integrationKey{}, in.Name)))
	})
}

// CheckIntegrations reports an integration route that is no route of the server, which
// would let the integration in nowhere it was meant to be.
func (s *Server) CheckIntegrations() error {
	patterns := s.routes().patterns
	for _, in := range s.Integrations {
		for _, route := range in.Routes {
			if !slices.Contains(patterns, route) {
				return fmt.Errorf("auth.integrations.%s.routes: %q is no route of the server", in.Name, route)
			}
		}
	}
	return nil
}
