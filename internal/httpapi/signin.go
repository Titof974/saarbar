package httpapi

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/canarytech-io/saarbar/internal/store"
)

// Public is the listener a reverse proxy forwards the server's public address to.  A person
// gets in there by signing in with one of the providers, and is then who the provider says,
// held to the server's owners and users.
type Public struct {
	// URL is the address people open; the callbacks are under it.
	URL *url.URL
	// Proxies are where the proxy connects from.  Any other caller is refused.
	Proxies   []netip.Prefix
	Providers []*Provider

	flows flows
}

// Provider is an OpenID Connect identity provider.  What it serves is read the first time
// someone signs in with it, so a provider that does not answer does not stop the server.
type Provider struct {
	Name, Label, Issuer    string
	ClientID, ClientSecret string
	Scopes                 []string
	// Domains are those an e-mail address may be of.
	Domains []string
	// HostedDomain holds the account to the organization of one of the domains, by Google's
	// hd claim, rather than the address alone: a personal Google account can be made with
	// any address.
	HostedDomain bool
	// HTTP is what the provider is called with; nil, a client with a timeout.
	HTTP *http.Client

	mu       sync.Mutex
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// The cookies of the public address.  The __Host- prefix makes a browser refuse them unless
// they are secure, for the whole host and for no other.
const (
	sessionCookie = "__Host-saarbar_session"
	signinCookie  = "__Host-saarbar_signin"
)

// A session lasts sessionIdle unused and sessionMax in all.  Its use is recorded at most
// every touchEvery, which is precise enough for the first and spares a write per request.
const (
	sessionIdle  = 12 * time.Hour
	sessionMax   = 7 * 24 * time.Hour
	touchEvery   = time.Minute
	flowLifetime = 10 * time.Minute
	// maxFlows bounds the sign-ins under way, each a few strings held in memory, and
	// maxFlowsPerClient those started from one address.
	maxFlows          = 10000
	maxFlowsPerClient = 20
)

// PublicHandler returns the router of the public listener: the routes of the main one,
// the sign-in pages, and its own authentication.
func (s *Server) PublicHandler() http.Handler {
	mux := s.routes()
	mux.HandleFunc("GET /login", s.handleLogin)
	mux.HandleFunc("GET /auth/{provider}", s.handleSignInStart)
	mux.HandleFunc("GET /auth/{provider}/callback", s.handleSignInCallback)
	mux.HandleFunc("POST /logout", s.handleLogout)
	return securityHeaders(s.Public.fromProxy(s, s.wrap(mux.ServeMux, s.authenticatePublic)), true)
}

// fromProxy answers only the proxy, and has the request carry the client's address in
// place of the proxy's, from the last X-Forwarded-For entry: the one the proxy appended.  The
// entries before it are whatever the client sent.
func (p *Public) fromProxy(s *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !slices.ContainsFunc(p.Proxies, func(pr netip.Prefix) bool { return pr.Contains(remote.Addr().Unmap()) }) {
			s.Log.Warn("refused a request that did not come through the proxy", "remote", r.RemoteAddr, "path", r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		client, ok := lastForwarded(r.Header.Values("X-Forwarded-For"))
		if !ok {
			s.Log.Warn("the proxy sent no client address", "path", r.URL.Path)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		r = r.Clone(r.Context())
		r.RemoteAddr = netip.AddrPortFrom(client, 0).String()
		next.ServeHTTP(w, r)
	})
}

func lastForwarded(values []string) (netip.Addr, bool) {
	entries := strings.Split(strings.Join(values, ","), ",")
	addr, err := netip.ParseAddr(strings.TrimSpace(entries[len(entries)-1]))
	return addr.Unmap(), err == nil
}

// authenticatePublic lets in a signed-in person, and a client presenting a token in the
// Authorization header.  A token is never read from the query or a cookie here: the only
// cookie of the public address is a session's.  The metrics stay on the main listener.
func (s *Server) authenticatePublic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == "/metrics":
			s.fail(w, http.StatusNotFound, errors.New("no such endpoint"))
			return
		case path == "/healthz", path == "/login", isHook(r), isMachineCall(r), strings.HasPrefix(path, "/auth/"), strings.HasPrefix(path, "/static/"):
			next.ServeHTTP(w, r)
			return
		}
		session, ok, err := s.sessionOf(w, r)
		if err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
		if ok {
			noteUser(w, session.Login)
			next.ServeHTTP(w, asPerson(r, person{Login: session.Login, Name: session.Name}, viaSession))
			return
		}
		switch r, outcome := s.personalToken(w, r); outcome {
		case allowed:
			next.ServeHTTP(w, r)
			return
		case refused:
			return
		}
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			token := strings.TrimPrefix(h, "Bearer ")
			switch {
			case path == "/v1/checks" && equal(token, s.RequestToken):
				next.ServeHTTP(w, admit(r, admittedRequest))
				return
			case equal(token, s.Token):
				// The main token opens everything: from the internet it is a break-glass
				// credential, and each use is on record.
				s.Log.Warn("the main token was used on the public address", "path", path, "client", clientIP(r))
				s.audit(store.AuditToken, "", r, r.Method+" "+path)
				next.ServeHTTP(w, admit(r, admittedOwner))
				return
			}
			w.Header().Set("WWW-Authenticate", "Bearer")
			s.fail(w, http.StatusUnauthorized, errors.New("invalid bearer token"))
			return
		}
		if s.openToAnyone(r) {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet && !strings.HasPrefix(path, "/v1/") && path != "/mcp" {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		s.fail(w, http.StatusUnauthorized, fmt.Errorf("sign in at %s/login, or send a bearer token", s.Public.URL))
	})
}

// sessionOf reads the request's session, and ends it when its time is up or its person is
// no longer let in: removed from the users, or no longer an owner.
func (s *Server) sessionOf(w http.ResponseWriter, r *http.Request) (store.Session, bool, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return store.Session{}, false, nil
	}
	hash := hashID(c.Value)
	session, err := s.Store.SessionByHash(hash)
	if errors.Is(err, store.ErrNotFound) {
		clearSession(w)
		return store.Session{}, false, nil
	}
	if err != nil {
		return store.Session{}, false, err
	}
	now := time.Now()
	allowed, err := s.allows(session.Login)
	if err != nil {
		return store.Session{}, false, err
	}
	if !now.Before(session.ExpiresAt) || now.Sub(session.SeenAt) >= sessionIdle || !allowed {
		clearSession(w)
		return store.Session{}, false, s.Store.DeleteSession(hash)
	}
	if now.Sub(session.SeenAt) >= touchEvery {
		if err := s.Store.TouchSession(hash, now); err != nil {
			return store.Session{}, false, err
		}
	}
	return session, true, nil
}

// handleLogin offers the providers, or goes on to where it was asked to when the person is
// already signed in.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if _, ok, err := s.sessionOf(w, r); err == nil && ok {
		http.Redirect(w, r, next, http.StatusFound)
		return
	}
	s.renderLogin(w, r, http.StatusOK, next, "")
}

type loginView struct {
	Providers []*Provider
	Next      string
	Message   string
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, next, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if message != "" {
		noteError(w, message)
	}
	if err := templates.ExecuteTemplate(w, "login.html", loginView{
		Providers: s.Public.Providers, Next: next, Message: message}); err != nil {
		s.Log.Error("rendering the sign-in page", "err", err)
	}
}

// handleSignInStart sends the browser to the provider.  What the callback needs to finish
// is kept here, under a random state that the browser carries in a cookie as well as in the
// callback's query: a callback this browser did not start is refused, and each is used once.
func (s *Server) handleSignInStart(w http.ResponseWriter, r *http.Request) {
	p := s.Public.provider(r.PathValue("provider"))
	if p == nil {
		s.fail(w, http.StatusNotFound, errors.New("no such provider"))
		return
	}
	conf, _, err := p.setup(r.Context(), s.Public.callback(p))
	if err != nil {
		s.Log.Error("reading the identity provider's configuration", "provider", p.Name, "err", err)
		s.renderLogin(w, r, http.StatusBadGateway, "", p.Label+" cannot be reached at the moment: try again shortly.")
		return
	}
	state, nonce, verifier := randomID(), randomID(), oauth2.GenerateVerifier()
	if !s.Public.flows.put(state, flow{provider: p.Name, verifier: verifier, nonce: nonce,
		next: safeNext(r.URL.Query().Get("next")), client: clientIP(r), expires: time.Now().Add(flowLifetime)}) {
		s.renderLogin(w, r, http.StatusServiceUnavailable, "", "Too many sign-ins are under way: try again shortly.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: signinCookie, Value: state, Path: "/", MaxAge: int(flowLifetime.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if p.HostedDomain {
		options = append(options, oauth2.SetAuthURLParam("prompt", "select_account"))
		if len(p.Domains) == 1 {
			// A hint to Google's account chooser only; the token is what is checked.
			options = append(options, oauth2.SetAuthURLParam("hd", p.Domains[0]))
		}
	}
	http.Redirect(w, r, conf.AuthCodeURL(state, options...), http.StatusFound)
}

// handleSignInCallback finishes a sign-in: it exchanges the code for the provider's ID
// token, checks it, and opens a session for the address it vouches for when that is an
// owner's or a user's.
func (s *Server) handleSignInCallback(w http.ResponseWriter, r *http.Request) {
	p := s.Public.provider(r.PathValue("provider"))
	if p == nil {
		s.fail(w, http.StatusNotFound, errors.New("no such provider"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: signinCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	// A callback that answers no sign-in this server started is anyone's to send, so it is
	// logged but not audited: the audit table keeps what happened to sign-ins, and would
	// otherwise grow by a row for each request a stranger makes.
	turnAway := func(reason, message string) {
		s.Log.Warn("sign-in refused", "provider", p.Name, "reason", reason, "client", clientIP(r))
		s.renderLogin(w, r, http.StatusBadRequest, "", message)
	}
	refuse := func(status int, login, reason, message string) {
		s.Log.Warn("sign-in refused", "provider", p.Name, "login", login, "reason", reason, "client", clientIP(r))
		s.audit(store.AuditSignInRefused, login, r, p.Name+": "+reason)
		s.renderLogin(w, r, status, "", message)
	}
	state := q.Get("state")
	c, err := r.Cookie(signinCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) != 1 {
		turnAway("the state does not match this browser's",
			"This sign-in was not started from this browser, or took too long: sign in again.")
		return
	}
	f, ok := s.Public.flows.take(state)
	if !ok || f.provider != p.Name {
		turnAway("no sign-in under way has this state",
			"This sign-in has expired, or was already used: sign in again.")
		return
	}
	if e := q.Get("error"); e != "" {
		refuse(http.StatusForbidden, "", "the provider answered "+e,
			p.Label+" did not sign you in ("+e+").")
		return
	}
	conf, verifier, err := p.setup(r.Context(), s.Public.callback(p))
	if err != nil {
		s.Log.Error("reading the identity provider's configuration", "provider", p.Name, "err", err)
		s.renderLogin(w, r, http.StatusBadGateway, "", p.Label+" cannot be reached at the moment: try again shortly.")
		return
	}
	ctx := oidc.ClientContext(r.Context(), p.client())
	token, err := conf.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.verifier))
	if err != nil {
		refuse(http.StatusBadGateway, "", "exchanging the code: "+err.Error(),
			p.Label+" did not confirm the sign-in: sign in again.")
		return
	}
	raw, _ := token.Extra("id_token").(string)
	idToken, err := verifier.Verify(ctx, raw)
	if err != nil {
		refuse(http.StatusForbidden, "", "the ID token: "+err.Error(), "The answer of "+p.Label+" could not be verified.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(f.nonce)) != 1 {
		refuse(http.StatusForbidden, "", "the ID token's nonce is not this sign-in's", "The answer of "+p.Label+" could not be verified.")
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
		HostedDomain  string `json:"hd"`
	}
	if err := idToken.Claims(&claims); err != nil {
		refuse(http.StatusForbidden, "", "the ID token's claims: "+err.Error(), "The answer of "+p.Label+" could not be read.")
		return
	}
	login := strings.ToLower(strings.TrimSpace(claims.Email))
	if reason := p.refuses(login, claims.EmailVerified, claims.HostedDomain); reason != "" {
		refuse(http.StatusForbidden, login, reason,
			"Sign in with your account of "+strings.Join(p.Domains, " or ")+".")
		return
	}
	allowed, err := s.allows(login)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	if !allowed {
		// The owners are not named: whoever reads this is not let in, and an owner's address
		// is the one an attacker would phish next.
		refuse(http.StatusForbidden, login, "not among the users",
			login+" is not among the users of this server: ask whoever runs it to add you on its access page.")
		return
	}
	id, now := randomID(), time.Now()
	if err := s.Store.CreateSession(hashID(id), store.Session{Login: login, Name: claims.Name, Provider: p.Name,
		CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(sessionMax)}); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", MaxAge: int(sessionMax.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	noteUser(w, login)
	s.Log.Info("signed in", "provider", p.Name, "login", login, "client", clientIP(r))
	s.audit(store.AuditSignIn, login, r, p.Name)
	http.Redirect(w, r, f.next, http.StatusFound)
}

// refuses says why an address the provider vouches for may not sign in, empty when it may.
func (p *Provider) refuses(login string, verified bool, hostedDomain string) string {
	_, domain, found := strings.Cut(login, "@")
	switch {
	case !found || domain == "":
		return "the token names no e-mail address"
	case !verified:
		return "the address is not verified"
	case !slices.Contains(p.Domains, domain):
		return "the address is of " + domain
	case p.HostedDomain && !slices.Contains(p.Domains, strings.ToLower(hostedDomain)):
		return "the account belongs to no organization of the allowed domains"
	}
	return ""
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if err := s.Store.DeleteSession(hashID(c.Value)); err != nil {
			s.fail(w, http.StatusInternalServerError, err)
			return
		}
	}
	clearSession(w)
	if id, ok := viewer(r); ok {
		s.audit(store.AuditSignOut, id.Login, r, "")
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// meAnswer says who a request is.
type meAnswer struct {
	Login string `json:"login,omitempty"`
	Name  string `json:"name,omitempty"`
	// Via is how the request got in: session, personal token, token or integration.
	Via string `json:"via"`
	// Owner and Admin are set for an owner and an admin, who see every project.
	Owner bool `json:"owner"`
	Admin bool `json:"admin"`
	// Projects are the projects the caller sees, with its permissions on each.
	Projects []ProjectPermissions `json:"projects"`
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c := callerOf(r)
	answer := meAnswer{Via: "token", Owner: c.owner, Admin: c.admin}
	if c.integration {
		answer.Login, answer.Via = c.login, "integration"
	}
	if id, ok := viewer(r); ok {
		answer.Login, answer.Name, answer.Via = id.Login, id.Name, via(r)
	}
	var err error
	if answer.Projects, err = s.visibleProjects(c); err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, answer)
}

// audit records an event, and logs the failure to: an event lost is no reason to refuse
// the request it was about.
func (s *Server) audit(kind, login string, r *http.Request, detail string) {
	if err := s.Store.Audit(kind, login, clientIP(r), detail); err != nil {
		s.Log.Error("recording an audit event", "kind", kind, "err", err)
	}
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// safeNext keeps a path of this server, so a sign-in never sends a browser to another site.
// A browser drops tabs and line breaks from an address and reads a backslash as a slash, so
// "/\t/evil.example" would reach evil.example: any control character is refused with them.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.ContainsFunc(next, func(r rune) bool { return r == '\\' || r < 0x20 || r == 0x7f }) {
		return "/dashboard"
	}
	return next
}
