package registry

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A registry is not trusted to answer as the API says: sizes that overflow, a listing that
// goes round or never ends, a listing that names no tags at all.  Each ends in an error, not
// in a wrong answer or a loop.

// anonymousRegistry serves team/app at 1.0 with the handler, to anyone.
func anonymousRegistry(t *testing.T, handler http.HandlerFunc) (*Client, Reference) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return &Client{HTTP: srv.Client()}, Reference{Host: strings.TrimPrefix(srv.URL, "https://"), Repository: "team/app", Tag: "1.0"}
}

// servingManifest is a registry whose 1.0 is an image of the layers given, holding no blob.
func servingManifest(t *testing.T, layers ...Descriptor) (*Client, Reference) {
	t.Helper()
	config := []byte(`{"os":"linux"}`)
	body, err := json.Marshal(manifest{MediaType: mediaOCIManifest,
		Config: Descriptor{Digest: digestOf(config), Size: int64(len(config))}, Layers: layers})
	if err != nil {
		t.Fatal(err)
	}
	return anonymousRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/team/app/manifests/1.0" {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	})
}

var amd64 = Platform{OS: "linux", Architecture: "amd64"}

// Layers whose sizes add up past the largest int64 weigh that much, not less than nothing,
// and the image is refused before a byte of it is read.
func TestAnImageWhoseSizesOverflowIsTooLarge(t *testing.T) {
	huge := Descriptor{Digest: digestOf([]byte("layer")), Size: math.MaxInt64/2 + 1}
	c, ref := servingManifest(t, huge, huge)
	ctx := context.Background()
	im, err := c.Resolve(ctx, ref, amd64)
	if err != nil {
		t.Fatal(err)
	}
	if im.Size() != math.MaxInt64 {
		t.Errorf("size = %d, want the largest there is", im.Size())
	}
	if err := c.Pull(ctx, im, filepath.Join(t.TempDir(), "image.tar"), 1<<30); !errors.Is(err, ErrTooLarge) {
		t.Errorf("pulling it: %v", err)
	}
}

// A layer of negative size, which would make the others look lighter than they are, is no
// image the server reads.
func TestALayerOfNegativeSizeIsRefused(t *testing.T) {
	c, ref := servingManifest(t, Descriptor{Digest: digestOf([]byte("a")), Size: 1 << 40},
		Descriptor{Digest: digestOf([]byte("b")), Size: -(1 << 40)})
	if _, err := c.Resolve(context.Background(), ref, amd64); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Errorf("resolving it: %v", err)
	}
}

// A next page that is one already read, or pages that never end, stop the listing with an
// error long before the context would.
func TestAListingThatNeverEndsIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	round, ref := anonymousRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<`+r.URL.RequestURI()+`>; rel="next"`)
		json.NewEncoder(w).Encode(map[string]any{"tags": []string{"1.0"}})
	})
	if _, _, err := round.Tags(ctx, ref); err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "again") {
		t.Errorf("a page leading to itself: %v", err)
	}

	var pages atomic.Int64
	endless, ref := anonymousRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		n := pages.Add(1)
		w.Header().Set("Link", `</v2/team/app/tags/list?last=`+strconv.FormatInt(n, 10)+`>; rel="next"`)
		json.NewEncoder(w).Encode(map[string]any{"tags": []string{}})
	})
	if _, _, err := endless.Tags(ctx, ref); err == nil || ctx.Err() != nil || !strings.Contains(err.Error(), "pages") {
		t.Errorf("pages without end: %v", err)
	}
	if n := pages.Load(); n > maxPages {
		t.Errorf("%d pages read, more than %d", n, maxPages)
	}
}

// A listing that names no tags, rather than an empty list of them, says nothing of the image:
// it is an error, which changes no branch, where an empty list is an image with no tags.
func TestAListingWithoutTagsIsAnError(t *testing.T) {
	for name, body := range map[string]string{"null": `{"name":"team/app","tags":null}`, "missing": `{"name":"team/app"}`} {
		c, ref := anonymousRegistry(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })
		if tags, _, err := c.Tags(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "no list of tags") {
			t.Errorf("%s: %v, %v", name, tags, err)
		}
	}
	c, ref := anonymousRegistry(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"name":"team/app","tags":[]}`)
	})
	if tags, more, err := c.Tags(context.Background(), ref); err != nil || more || len(tags) != 0 {
		t.Errorf("an empty list: %v, %v, %v", tags, more, err)
	}
}

// A login removed or changed is forgotten with the authorization it gave, so that the next
// request is made as the settings now say rather than as they said before.
func TestALoginForgottenIsNoLongerUsed(t *testing.T) {
	f := newFakeRegistry(t, "1.0")
	var kept atomic.Bool
	kept.Store(true)
	c := &Client{HTTP: f.server.Client(), Login: func(host string, _ int64) (Credentials, bool, error) {
		return Credentials{Username: "bot", Secret: "secret"}, kept.Load() && host == f.host, nil
	}}
	ctx := context.Background()
	if _, _, err := c.Tags(ctx, f.ref(t, "")); err != nil {
		t.Fatal(err)
	}
	kept.Store(false)
	// Forgetting another registry's login keeps this one's authorization.
	c.Forget("other.example.org")
	if _, _, err := c.Tags(ctx, f.ref(t, "")); err != nil {
		t.Errorf("after another registry's login was removed: %v", err)
	}
	c.Forget(f.host)
	if _, _, err := c.Tags(ctx, f.ref(t, "")); !errors.Is(err, ErrRefused) {
		t.Errorf("after the login was removed: %v", err)
	}
}
