package fetch

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTheConnectionRefusesWhatIsInside(t *testing.T) {
	for _, inside := range []string{
		"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "172.16.0.1:443", "192.168.1.1:443", "[fc00::1]:443",
		"169.254.169.254:443", "[fe80::1]:443", "0.0.0.0:443", "[::]:443", "[::ffff:127.0.0.1]:443",
		"[::ffff:10.0.0.1]:443", "100.64.0.1:443", "100.127.255.254:443", "224.0.0.1:443", "not an address",
	} {
		if err := RefuseInside("tcp", inside, nil); !errors.Is(err, ErrInside) {
			t.Errorf("RefuseInside(%s) = %v", inside, err)
		}
	}
	for _, outside := range []string{"192.0.2.1:443", "[2001:db8::1]:443", "100.128.0.1:443"} {
		if err := RefuseInside("tcp", outside, nil); err != nil {
			t.Errorf("RefuseInside(%s) = %v", outside, err)
		}
	}
}

// A server that listens is not reached: the check stands on the connection itself, however the
// address got there.
func TestOutwardReachesNothingInside(t *testing.T) {
	asked := false
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer ts.Close()
	res, err := (&http.Client{Transport: Outward()}).Get(ts.URL)
	if err == nil {
		res.Body.Close()
	}
	if !errors.Is(err, ErrInside) {
		t.Errorf("Get = %v", err)
	}
	if asked {
		t.Error("the server inside was reached")
	}
}

// OutwardBut reaches the addresses inside it was given, by the name a request dials, and no
// other: a second server on the same machine stays out of reach.
func TestOutwardButReachesOnlyTheAddressesGiven(t *testing.T) {
	named := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer named.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the server not named was reached")
	}))
	defer other.Close()
	client := &http.Client{Transport: OutwardBut(strings.ToUpper(named.Listener.Addr().String()))}
	res, err := client.Get(named.URL)
	if err != nil {
		t.Fatalf("Get named = %v", err)
	}
	res.Body.Close()
	if res, err := client.Get(other.URL); !errors.Is(err, ErrInside) {
		if err == nil {
			res.Body.Close()
		}
		t.Errorf("Get other = %v", err)
	}
	if res, err := (&http.Client{Transport: OutwardBut()}).Get(named.URL); !errors.Is(err, ErrInside) {
		if err == nil {
			res.Body.Close()
		}
		t.Errorf("OutwardBut() reached %s: %v", named.URL, err)
	}
}
