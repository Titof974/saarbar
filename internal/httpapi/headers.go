package httpapi

import "net/http"

// contentSecurityPolicy lets a page run and style itself only from this server's files, and
// load nothing from anywhere else.  A page's server values reach its scripts as data: a JSON
// block is no script to the policy, and a script setting a style property is no style
// attribute.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// securityHeaders sets the headers every response carries.  It wraps everything else on a
// listener, so that a refusal the proxy check answers carries them as a page does.  What
// net/http itself answers to a request it cannot parse never reaches a handler, so it goes
// without.  The public listener is the one served over TLS, so it alone tells a browser to
// keep to it.
func securityHeaders(next http.Handler, public bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if public {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}
