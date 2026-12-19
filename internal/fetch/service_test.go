package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A service may be on this machine or its network, where a model server or another saarbar
// is, but not at the addresses where a cloud answers its machines with their credentials.
func TestAServiceIsNeverLinkLocal(t *testing.T) {
	for _, refused := range []string{
		"169.254.169.254:80", "[fe80::1]:80", "[fe80::1%eth0]:80", "[::ffff:169.254.169.254]:80",
		"224.0.0.1:80", "[ff02::1]:80", "[fd00:ec2::254]:80", "[fd20:ce::254]:80", "100.100.100.200:80", "not an address",
	} {
		if err := RefuseLinkLocal("tcp", refused, nil); !errors.Is(err, ErrInside) {
			t.Errorf("RefuseLinkLocal(%s) = %v", refused, err)
		}
	}
	for _, reached := range []string{"127.0.0.1:11434", "[::1]:11434", "10.0.0.1:80", "192.168.1.1:80", "100.64.0.1:80",
		"[fd00::1]:80", "192.0.2.1:443", "0.0.0.0:11434"} {
		if err := RefuseLinkLocal("tcp", reached, nil); err != nil {
			t.Errorf("RefuseLinkLocal(%s) = %v", reached, err)
		}
	}
}

// A service's address is one that a path is added to: a query or a fragment would swallow
// the path, and have the server ask for any other.
func TestTheBaseOfAService(t *testing.T) {
	for _, good := range []string{"http://localhost:11434", "http://127.0.0.1:1234/v1", "https://models.example.org/v1/",
		"http://10.0.0.1", "http://[fd00::1]:8080"} {
		if err := CheckBase(good); err != nil {
			t.Errorf("CheckBase(%s) = %v", good, err)
		}
	}
	for _, bad := range []string{"", "models.example.org", "ftp://example.org", "http://", "http://[", "file:///etc/passwd",
		"http://example.org/x?", "http://example.org/x?a=b", "http://example.org/#", "http://example.org/#x",
		"http://169.254.169.254/latest", "http://[fe80::1]/", "http://[fe80::1%25eth0]/", "http://100.100.100.200"} {
		if err := CheckBase(bad); err == nil {
			t.Errorf("CheckBase(%s) passed", bad)
		}
	}
}

// The client reaches a service on this machine, goes through no proxy, which would reach what
// it may not, and checks where a redirect leads too.
func TestTheServiceClientChecksEachConnection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
		}
	}))
	defer ts.Close()
	c := ServiceClient(5 * time.Second)
	if c.Timeout != 5*time.Second || c.Transport == nil || c.Transport.(*http.Transport).Proxy != nil {
		t.Errorf("the client = %+v", c)
	}
	res, err := Get(context.Background(), c, ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res, err := Get(context.Background(), c, ts.URL+"/away", nil); !errors.Is(err, ErrInside) {
		if err == nil {
			res.Body.Close()
		}
		t.Errorf("a redirect to a metadata service = %v", err)
	}
}
