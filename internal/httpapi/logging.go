package httpapi

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/canarytech-io/saarbar/internal/metrics"
)

// recorder captures the status a handler wrote.  The body is never read: only its status
// is logged.
type recorder struct {
	http.ResponseWriter
	status int
	err    string
	user   string
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap exposes the underlying writer to http.ResponseController.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// logRequests logs every request as it arrives and its status once answered.  Neither the
// request body nor the response body is logged.
//
// The liveness probe runs on a timer and says nothing about what is being asked of the
// server, so it is logged at debug: on an idle server it was most of the log.
func logRequests(log *slog.Logger, requests *metrics.Counter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		level := slog.LevelInfo
		if r.URL.Path == "/healthz" {
			level = slog.LevelDebug
		}
		ctx := r.Context()
		log.Log(ctx, level, "request", "ip", clientIP(r), "method", r.Method,
			"url", loggableURL(r.URL))
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		requests.Inc(strconv.Itoa(rec.status))
		attrs := []any{"status", rec.status}
		if rec.user != "" {
			attrs = append(attrs, "user", rec.user)
		}
		if rec.err != "" {
			attrs = append(attrs, "error", rec.err)
		}
		log.Log(ctx, level, "response", attrs...)
	})
}

// loggableURL is the request target with its credentials redacted, since the log outlives
// the request: the token a dashboard link may carry, and the code and state an identity
// provider sends back to the sign-in callback.
func loggableURL(u *url.URL) string {
	q := u.Query()
	found := false
	for _, secret := range []string{"token", "code", "state"} {
		if q.Has(secret) {
			q.Set(secret, "redacted")
			found = true
		}
	}
	if !found {
		return u.RequestURI()
	}
	redacted := *u
	redacted.RawQuery = q.Encode()
	return redacted.RequestURI()
}

// clientIP is the address the request came from, taken from the connection rather than
// from a header a client can set.  Behind the proxy, fromProxy has already put the client's
// own there.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// noteUser records the user a request came from, for its response's log line.
func noteUser(w http.ResponseWriter, login string) {
	if rec, ok := w.(*recorder); ok {
		rec.user = login
	}
}

// noteError records the message sent with an error response so it is logged with the
// status.
func noteError(w http.ResponseWriter, message string) {
	if rec, ok := w.(*recorder); ok {
		rec.err = message
	}
}
