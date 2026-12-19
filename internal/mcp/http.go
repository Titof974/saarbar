package mcp

import (
	"net/http"
	"net/http/httptest"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/canarytech-io/saarbar/internal/httpapi"
)

// Handler serves the tools over streamable HTTP, as the server's own /mcp.  Each request
// gets a server whose tools call api in-process, as whoever the listener let the request in
// as, so a tool answers what its caller may see and records what it does as theirs.  No
// session is kept between requests: the tools hold no state of their own.
func Handler(api http.Handler) http.Handler {
	return sdk.NewStreamableHTTPHandler(func(r *http.Request) *sdk.Server {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return NewServer(&Client{URL: "http://saarbar", Token: strings.TrimSpace(token),
			HTTP: &http.Client{Transport: inProcess{api: api, of: r}}})
	}, &sdk.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// inProcess answers a request with the handler itself, rather than over the network: the
// API is the server's own.  Of is the request to /mcp the calls are made for.
type inProcess struct {
	api http.Handler
	of  *http.Request
}

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.api.ServeHTTP(w, httpapi.OnBehalfOf(r, t.of))
	return w.Result(), nil
}
