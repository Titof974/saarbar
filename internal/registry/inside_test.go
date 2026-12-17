package registry

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// listener is a server that counts the requests that reach it.
func listener(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if handler != nil {
			handler(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

// A registry named at an address of the server's own network is not reached, and its error
// is the same whatever listens there: a watch's image is named by whoever holds `branches`.
func TestTheZeroClientReadsNoRegistryInside(t *testing.T) {
	srv, asked := listener(t, nil)
	ref, err := Parse(strings.TrimPrefix(srv.URL, "https://") + "/team/app:1.0")
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	ctx := context.Background()
	if _, _, err := c.Tags(ctx, ref); !errors.Is(err, fetch.ErrInside) {
		t.Errorf("Tags = %v", err)
	}
	if _, err := c.Digest(ctx, ref); !errors.Is(err, fetch.ErrInside) {
		t.Errorf("Digest = %v", err)
	}
	if err := c.Check(ctx, ref.Host, Credentials{Username: "bot", Secret: "secret"}); !errors.Is(err, fetch.ErrInside) {
		t.Errorf("Check = %v", err)
	}
	for _, closed := range []string{"127.0.0.1:1", "10.0.0.1", "169.254.169.254", "localhost:5000"} {
		ref, err := Parse(closed + "/team/app:1.0")
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.Tags(ctx, ref)
		if !errors.Is(err, fetch.ErrInside) || !strings.Contains(err.Error(), "the registry, or where it led,") {
			t.Errorf("Tags(%s) = %v", closed, err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the registry inside was asked %d times", n)
	}
}

// outsideOnly is a client that treats the one server given as outside and refuses every other
// address inside, as the zero client's transport does, so that where a registry outside
// sends the server next can be tried.
func outsideOnly(outside *httptest.Server) *http.Client {
	allowed := outside.Listener.Addr().String()
	dialer := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
		if address == allowed {
			return nil
		}
		return fetch.RefuseInside(network, address, c)
	}}
	transport := outside.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext
	return &http.Client{Transport: transport}
}

// A registry outside cannot lead the server inside: neither the token service its challenge
// names nor a redirect of one of its answers is reached there.
func TestARegistryOutsideLeadsNowhereInside(t *testing.T) {
	inside, asked := listener(t, nil)
	for _, tc := range []struct {
		name string
		lead func(w http.ResponseWriter, r *http.Request)
		said string
	}{
		{"token service", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+inside.URL+`/token",service="fake"`)
			w.WriteHeader(http.StatusUnauthorized)
		}, "the registry's token service"},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, inside.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}, "the registry,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outside, _ := listener(t, tc.lead)
			ref, err := Parse(strings.TrimPrefix(outside.URL, "https://") + "/team/app:1.0")
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = (&Client{HTTP: outsideOnly(outside)}).Tags(context.Background(), ref)
			if !errors.Is(err, fetch.ErrInside) || !strings.Contains(err.Error(), tc.said) {
				t.Errorf("Tags = %v", err)
			}
		})
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the address inside was asked %d times", n)
	}
}

// accepting is a listener that counts the connections it is opened and closes each at once.
func accepting(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var opened atomic.Int32
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			opened.Add(1)
			conn.Close()
		}
	}()
	return l.Addr().String(), &opened
}

// A registry the configuration names as inside is reached there, and another beside it is
// not: the one named does not open the rest of the network.
func TestARegistryNamedInsideIsReached(t *testing.T) {
	named, namedOpened := accepting(t)
	other, otherOpened := accepting(t)
	c := &Client{Inside: []string{named}}
	ctx := context.Background()
	for _, host := range []string{named, other} {
		ref, err := Parse(host + "/team/app:1.0")
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.Tags(ctx, ref)
		if inside := errors.Is(err, fetch.ErrInside); inside != (host == other) || err == nil {
			t.Errorf("Tags(%s) = %v", host, err)
		}
	}
	if namedOpened.Load() == 0 {
		t.Error("the registry named inside was not reached")
	}
	if n := otherOpened.Load(); n != 0 {
		t.Errorf("the registry not named was reached %d times", n)
	}
}
