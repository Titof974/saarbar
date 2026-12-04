package gravatar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// address is what the tests fetch.  Its hash is what must never reach an error.
const (
	hash    = "0000deadbeef"
	address = "https://www.gravatar.com/avatar/" + hash
)

// stub answers from a function, and counts what it was asked.
type stub struct {
	calls  atomic.Int64
	answer func(*http.Request) (*http.Response, error)
}

func (s *stub) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls.Add(1)
	return s.answer(req)
}

func answer(req *http.Request, status int, body []byte, header ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: req}
}

func redirectTo(location string) func(*http.Request) (*http.Response, error) {
	return func(req *http.Request) (*http.Response, error) {
		return answer(req, http.StatusFound, nil, "Location", location), nil
	}
}

func TestCheckAcceptsTheThreeHosts(t *testing.T) {
	for _, ok := range []string{
		"https://www.gravatar.com/avatar/0000",
		"https://gravatar.com/avatar/0000?s=64&d=identicon",
		"https://secure.gravatar.com/avatar/0000",
		"https://www.gravatar.com:443/avatar/0000",
		"HTTPS://www.gravatar.com/avatar/0000",
	} {
		if err := Check(ok); err != nil {
			t.Errorf("Check(%q) = %v", ok, err)
		}
	}
}

func TestCheckRefusesEveryOtherAddress(t *testing.T) {
	for _, c := range []struct {
		name, address string
		want          error
	}{
		{"empty", "", errNotHTTPS},
		{"not an address", "://nothing", errNoAddress},
		{"a control character", "https://www.gravatar.com/avatar/00\x7f", errNoAddress},
		{"http", "http://www.gravatar.com/avatar/0000", errNotHTTPS},
		{"another scheme", "ftp://www.gravatar.com/avatar/0000", errNotHTTPS},
		{"no scheme", "www.gravatar.com/avatar/0000", errNotHTTPS},
		{"a user", "https://me@www.gravatar.com/avatar/0000", errHasUser},
		{"a user that looks like the host", "https://www.gravatar.com@example.com/avatar/0000", errHasUser},
		{"a port", "https://www.gravatar.com:8443/avatar/0000", errHasPort},
		{"another host", "https://example.com/avatar/0000", errNotGravatar},
		{"a host that ends like one", "https://evilgravatar.com/avatar/0000", errNotGravatar},
		{"a host that starts like one", "https://www.gravatar.com.example.com/avatar/0000", errNotGravatar},
		{"a host of the wrong case", "https://WWW.gravatar.com/avatar/0000", errNotGravatar},
		{"a host with a dot after it", "https://www.gravatar.com./avatar/0000", errNotGravatar},
		{"an address for a host", "https://192.0.2.1/avatar/0000", errNotGravatar},
		{"loopback", "https://127.0.0.1/avatar/0000", errNotGravatar},
		{"no host", "https:///avatar/0000", errNotGravatar},
		{"a path elsewhere", "https://www.gravatar.com/userimage/0000", errNotAvatar},
		{"no path", "https://www.gravatar.com", errNotAvatar},
		{"nothing under it", "https://www.gravatar.com/avatar/", errNotAvatar},
		{"going up", "https://www.gravatar.com/avatar/../userimage", errNotAvatar},
		{"going up, escaped", "https://www.gravatar.com/avatar/%2e%2e/userimage", errNotAvatar},
		{"a doubled slash", "https://www.gravatar.com/avatar//0000", errNotAvatar},
		{"too long", "https://www.gravatar.com/avatar/" + strings.Repeat("0", maxAddress), errTooLong},
	} {
		if err := Check(c.address); !errors.Is(err, c.want) {
			t.Errorf("%s: Check(%q) = %v, want %v", c.name, c.address, err, c.want)
		}
	}
}

func TestAnAddressOfTheLimitIsAccepted(t *testing.T) {
	prefix := "https://www.gravatar.com/avatar/"
	if err := Check(prefix + strings.Repeat("0", maxAddress-len(prefix))); err != nil {
		t.Errorf("an address of %d characters: %v", maxAddress, err)
	}
}

func TestAFetchAnswersWhatTheAddressHolds(t *testing.T) {
	s := &stub{answer: func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != address {
			t.Errorf("asked for %s", req.URL)
		}
		if !strings.HasPrefix(req.Header.Get("User-Agent"), "saarbar/") {
			t.Errorf("no name of the server in %q", req.Header.Get("User-Agent"))
		}
		return answer(req, http.StatusOK, []byte("an image")), nil
	}}
	body, err := New(s).Fetch(context.Background(), address)
	if err != nil || string(body) != "an image" {
		t.Errorf("Fetch = %q, %v", body, err)
	}
	if s.calls.Load() != 1 {
		t.Errorf("%d requests, want one", s.calls.Load())
	}
}

// A refused address costs no request, whoever calls.
func TestARefusedAddressMakesNoRequest(t *testing.T) {
	s := &stub{answer: func(*http.Request) (*http.Response, error) {
		t.Error("a request was made")
		return nil, errors.New("no request should be made")
	}}
	if _, err := New(s).Fetch(context.Background(), "https://example.com/avatar/0000"); !errors.Is(err, errNotGravatar) {
		t.Errorf("Fetch = %v", err)
	}
}

func TestRedirectsAreFollowedAmongTheHosts(t *testing.T) {
	hops := []string{"https://gravatar.com/avatar/1", "https://secure.gravatar.com/avatar/2", "https://www.gravatar.com/avatar/3"}
	s := &stub{}
	s.answer = func(req *http.Request) (*http.Response, error) {
		if n := int(s.calls.Load()); n <= len(hops) {
			return answer(req, http.StatusFound, nil, "Location", hops[n-1]), nil
		}
		return answer(req, http.StatusOK, []byte("an image")), nil
	}
	if body, err := New(s).Fetch(context.Background(), address); err != nil || string(body) != "an image" {
		t.Errorf("after 3 redirects: %q, %v", body, err)
	}
}

func TestAFourthRedirectIsRefused(t *testing.T) {
	s := &stub{answer: redirectTo("https://www.gravatar.com/avatar/again")}
	if _, err := New(s).Fetch(context.Background(), address); !errors.Is(err, errTooManyHops) {
		t.Errorf("Fetch = %v", err)
	}
	if s.calls.Load() != 4 {
		t.Errorf("%d requests, want the first and 3 redirects", s.calls.Load())
	}
}

func TestARedirectOffTheHostsStops(t *testing.T) {
	for _, location := range []string{
		"https://example.com/avatar/0000", "http://www.gravatar.com/avatar/0000", "https://www.gravatar.com/userimage/1",
		"https://www.gravatar.com:8443/avatar/0000", "https://169.254.169.254/avatar/0000", "/userimage/1",
	} {
		s := &stub{answer: redirectTo(location)}
		_, err := New(s).Fetch(context.Background(), address)
		if !errors.Is(err, errRedirected) {
			t.Errorf("a redirect to %s: %v", location, err)
		}
		if s.calls.Load() != 1 {
			t.Errorf("a redirect to %s was followed: %d requests", location, s.calls.Load())
		}
	}
}

func TestABodyOverTheLimitFails(t *testing.T) {
	over := &stub{answer: func(req *http.Request) (*http.Response, error) {
		return answer(req, http.StatusOK, make([]byte, store.MaxProjectIcon+1)), nil
	}}
	if _, err := New(over).Fetch(context.Background(), address); !errors.Is(err, errTooLarge) {
		t.Errorf("one byte over: %v", err)
	}
	at := &stub{answer: func(req *http.Request) (*http.Response, error) {
		return answer(req, http.StatusOK, make([]byte, store.MaxProjectIcon)), nil
	}}
	if body, err := New(at).Fetch(context.Background(), address); err != nil || len(body) != store.MaxProjectIcon {
		t.Errorf("at the limit: %d bytes, %v", len(body), err)
	}
}

func TestAStatusOtherThan200Fails(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotFound, http.StatusInternalServerError} {
		s := &stub{answer: func(req *http.Request) (*http.Response, error) {
			return answer(req, status, []byte("not an image")), nil
		}}
		_, err := New(s).Fetch(context.Background(), address)
		if err == nil || !strings.Contains(err.Error(), strconv.Itoa(status)) {
			t.Errorf("status %d: %v", status, err)
		}
	}
}

func TestAFetchThatTakesTooLongStops(t *testing.T) {
	s := &stub{answer: func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}}
	f := New(s)
	f.timeout = 10 * time.Millisecond
	if _, err := f.Fetch(context.Background(), address); !errors.Is(err, errTooSlow) {
		t.Errorf("Fetch = %v", err)
	}
}

// slowBody reads as nothing until its request is given up on.
type slowBody struct{ ctx context.Context }

func (b slowBody) Read([]byte) (int, error) { <-b.ctx.Done(); return 0, b.ctx.Err() }
func (slowBody) Close() error               { return nil }

// The timeout holds for the body as well as for the first answer.
func TestABodyThatTakesTooLongStops(t *testing.T) {
	s := &stub{answer: func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: slowBody{req.Context()}, Request: req}, nil
	}}
	f := New(s)
	f.timeout = 10 * time.Millisecond
	if _, err := f.Fetch(context.Background(), address); !errors.Is(err, errTooSlow) {
		t.Errorf("Fetch = %v", err)
	}
}

func TestNoMoreThanFourFetchesRunAtOnce(t *testing.T) {
	arrived, release := make(chan struct{}, maxFetches), make(chan struct{})
	s := &stub{answer: func(req *http.Request) (*http.Response, error) {
		arrived <- struct{}{}
		<-release
		return answer(req, http.StatusOK, []byte("an image")), nil
	}}
	f := New(s)
	done := make(chan error, maxFetches)
	for range maxFetches {
		go func() {
			_, err := f.Fetch(context.Background(), address)
			done <- err
		}()
	}
	for range maxFetches {
		<-arrived
	}
	if _, err := f.Fetch(context.Background(), address); !errors.Is(err, ErrBusy) {
		t.Errorf("a fifth fetch: %v", err)
	}
	if s.calls.Load() != maxFetches {
		t.Errorf("%d requests, want %d", s.calls.Load(), maxFetches)
	}
	close(release)
	for range maxFetches {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	// What was taken is given back, on success as on failure.
	if _, err := f.Fetch(context.Background(), address); err != nil {
		t.Errorf("after the others finished: %v", err)
	}
}

func TestTheConnectionRefusesWhatIsInside(t *testing.T) {
	for _, inside := range []string{
		"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "172.16.0.1:443", "192.168.1.1:443", "[fc00::1]:443",
		"169.254.169.254:443", "[fe80::1]:443", "0.0.0.0:443", "[::]:443", "[::ffff:127.0.0.1]:443",
		"[::ffff:10.0.0.1]:443", "100.64.0.1:443", "100.127.255.254:443", "224.0.0.1:443", "not an address",
	} {
		if err := refuseInside("tcp", inside, nil); !errors.Is(err, errInside) {
			t.Errorf("refuseInside(%s) = %v", inside, err)
		}
	}
	for _, outside := range []string{"192.0.2.1:443", "[2001:db8::1]:443", "100.128.0.1:443"} {
		if err := refuseInside("tcp", outside, nil); err != nil {
			t.Errorf("refuseInside(%s) = %v", outside, err)
		}
	}
}

// A server that listens is not reached: the check stands on the connection itself, however the
// address got there.
func TestTheTransportReachesNothingInside(t *testing.T) {
	asked := false
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer ts.Close()
	res, err := (&http.Client{Transport: direct()}).Get(ts.URL)
	if err == nil {
		res.Body.Close()
	}
	if !errors.Is(err, errInside) {
		t.Errorf("Get = %v", err)
	}
	if asked {
		t.Error("the server was reached")
	}
}

func TestTheTransportTakesNoProxy(t *testing.T) {
	if direct().Proxy != nil {
		t.Error("the transport takes a proxy")
	}
}

// Each way a fetch can fail, with the address and a Location holding the hash: the words carry
// neither, however the standard library put them.
func TestNoErrorHoldsTheAddress(t *testing.T) {
	expired := func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	for name, how := range map[string]func(*http.Request) (*http.Response, error){
		"a transport failure": func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial " + address + ": connection refused")
		},
		"a status": func(req *http.Request) (*http.Response, error) {
			return answer(req, http.StatusNotFound, []byte(address)), nil
		},
		"a redirect off the hosts":  redirectTo("https://example.com/avatar/" + hash),
		"a redirect that is no URL": redirectTo("https://www.gravatar.com/avatar/" + hash + "%zz"),
		"a Location that is no URL": redirectTo("http://[::1/avatar/" + hash),
		"too many redirects":        redirectTo(address),
		"too long":                  expired,
		"a body over the limit": func(req *http.Request) (*http.Response, error) {
			return answer(req, http.StatusOK, make([]byte, store.MaxProjectIcon+1)), nil
		},
	} {
		f := New(&stub{answer: how})
		f.timeout = 10 * time.Millisecond
		_, err := f.Fetch(context.Background(), address)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, part := range []string{hash, "gravatar.com", "/avatar", "example.com"} {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%s: %q holds %q", name, err, part)
			}
		}
	}
	// A refused address is reasoned about, not repeated.
	for _, refused := range []string{"http://www.gravatar.com/avatar/" + hash, "https://example.com/avatar/" + hash,
		"https://www.gravatar.com/userimage/" + hash, "https://me@www.gravatar.com/avatar/" + hash,
		"https://www.gravatar.com:1/avatar/" + hash, "::" + hash, "https://www.gravatar.com/avatar/" + strings.Repeat(hash, 300)} {
		if err := Check(refused); err == nil || strings.Contains(err.Error(), hash) {
			t.Errorf("Check(%q) = %v", refused, err)
		}
	}
}
