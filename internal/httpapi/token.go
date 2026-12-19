package httpapi

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// loopbackOnly refuses a request addressed to any name but a loopback one.  It guards a
// server with no token, which lets in whoever reaches its loopback address as its owner:
// a web page can point a name of its own at 127.0.0.1 (DNS rebinding), and the browser then
// sends that page's requests here as if they were its own site's, past the cross-site check.
// Such a request still names the page's site in its Host header, which a browser does not let
// a page change.
func (s *Server) loopbackOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackName(r.Host) {
			s.Log.Warn("refused a request to another name than the loopback address",
				"host", r.Host, "path", r.URL.Path)
			s.fail(w, http.StatusMisdirectedRequest, errors.New("this server has no auth.token, and so answers "+
				"only at its loopback address, such as http://127.0.0.1 or http://localhost"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackName reports whether a Host header names this machine's loopback: localhost, a
// name under .localhost, which browsers resolve to it themselves, or a loopback address.
func loopbackName(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

// cookiePrefix names the cookie carrying the bearer token for browser requests, so the
// dashboard's own fetch calls reach the token-protected API without the token appearing in
// the page.
const cookiePrefix = "saarbar_token"

// cookieLifetime bounds how long a browser stays authenticated.  Without it the cookie
// lasts only until the browser exits, and every restart needs the token again.
const cookieLifetime = 30 * 24 * time.Hour

// cookieName appends the port the browser addressed.  Cookies are scoped to the host and
// ignore the port, so two servers on one host would otherwise overwrite each other's and
// each would reject the token the browser last stored.
func cookieName(r *http.Request) string {
	_, port, err := net.SplitHostPort(r.Host)
	if err != nil || port == "" {
		return cookiePrefix
	}
	return cookiePrefix + "_" + strings.Map(func(c rune) rune {
		if c >= '0' && c <= '9' {
			return c
		}
		return -1
	}, port)
}

// tokenOf reads the bearer token from the Authorization header, a query parameter, or the
// cookie the dashboard sets.  A browser sends neither header nor cookie on the first
// visit, so a dashboard link may carry the token once.
//
// A token in the query outranks the cookie: cookies are scoped to the host and ignore the
// port, so a stale one from another server on the same host would otherwise be sent
// instead, and no link could authenticate past it.
func tokenOf(r *http.Request) (token string, fromQuery bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer "), false
	}
	if q := r.URL.Query().Get("token"); q != "" {
		return q, true
	}
	if c, err := r.Cookie(cookieName(r)); err == nil {
		return c.Value, false
	}
	return "", false
}

// clearToken expires a rejected cookie, so a token that is no longer valid is not sent
// again on every later request.
func clearToken(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(cookieName(r)); err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(r), Value: "", Path: "/", HttpOnly: true, MaxAge: -1,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
}

// storeToken moves a token given in the query string into a cookie and redirects to the
// same URL without it, so it is not kept in the address bar or in a shared link.
func storeToken(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName(r), Value: token, Path: "/", HttpOnly: true,
		MaxAge:   int(cookieLifetime.Seconds()),
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
	})
	clean := *r.URL
	q := clean.Query()
	q.Del("token")
	clean.RawQuery = q.Encode()
	http.Redirect(w, r, safeNext(clean.RequestURI()), http.StatusFound)
}
