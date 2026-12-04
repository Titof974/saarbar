package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/gravatar"
	"github.com/canarytech-io/saarbar/internal/store"
)

// The people of the icon's tests: who may change payments' icon, who only reads it, and a
// member of another project.  payments' slug and name start differently, which is what shows
// where a mark's letter comes from.
const (
	iconAdmin    = "priya@example.org"
	iconViewer   = "mo@example.org"
	iconOutsider = "lee@example.org"
	iconAddress  = "https://www.gravatar.com/avatar/0000feedface"
)

var (
	pngFile  = []byte("\x89PNG\r\n\x1a\n not really an image")
	jpegFile = []byte("\xff\xd8\xff\xe0 not really an image")
	webpFile = []byte("RIFF\x00\x00\x00\x00WEBPVP8 not really an image")
)

// iconFetcher answers a fetch as it is told, and counts them.
type iconFetcher struct {
	calls atomic.Int64
	body  []byte
	err   error
}

func (f *iconFetcher) Fetch(context.Context, string) ([]byte, error) {
	f.calls.Add(1)
	return f.body, f.err
}

// lockedLog is a log the server writes from its handlers while a test reads it.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type iconWorld struct {
	isolated
	payments, other store.Project
	fetcher         *iconFetcher
	log             *lockedLog
	srv             *Server
}

// iconServer is a server with two projects, each holding a branch, a repository in none, and
// someone in each of the roles above.
func iconServer(t *testing.T) iconWorld {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	payments, err := s.AddProject("bma", "Payments", owner)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.AddProject("other", "Other", owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []store.Project{payments, other} {
		id, err := s.EnsureRepository(p.ID, p.Slug+"-app", "https://git.example.org/"+p.Slug)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddBranch(id, "main", nil); err != nil {
			t.Fatal(err)
		}
		b, err := s.FindBranch(p.Slug+"-app", "main")
		if err != nil {
			t.Fatal(err)
		}
		complete(t, s, b, store.Finding{OSVID: "CVE-2026-1", Ecosystem: "npm", Package: "lodash", Version: "4.17.20",
			Severity: store.SeverityHigh, Summary: "Prototype pollution"})
	}
	seed(t, s, "loose", "https://git.example.org/loose", "main")
	for login, given := range map[string]struct {
		project int64
		role    string
	}{iconAdmin: {payments.ID, "project admin"}, iconViewer: {payments.ID, "viewer"}, iconOutsider: {other.ID, "viewer"}} {
		if _, err := s.AddGrant(given.role, login, "", given.project, owner); err != nil {
			t.Fatal(err)
		}
	}
	who := &signer{store: s}
	fetcher, log := &iconFetcher{body: pngFile}, &lockedLog{}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Gravatar: fetcher,
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(log, nil))}
	ts := who.serve(t, srv)
	return iconWorld{isolated: isolated{ts: ts, who: who, store: s}, payments: payments, other: other,
		fetcher: fetcher, log: log, srv: srv}
}

// send makes a request as a person, with the type and the headers given.
func (w iconWorld) send(t *testing.T, login, method, path, kind string, body []byte, header ...string) (*http.Response, []byte) {
	t.Helper()
	w.who.user = as(login)
	req, err := http.NewRequest(method, w.ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, raw
}

// upload saves a file as payments' icon, and answers what the server said of it.
func (w iconWorld) upload(t *testing.T, file []byte) map[string]any {
	t.Helper()
	res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "image/png", file)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("saving an icon = %d: %s", res.StatusCode, raw)
	}
	var saved map[string]any
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	return saved
}

func (w iconWorld) gravatar(t *testing.T, address string) (*http.Response, []byte) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"gravatar": address})
	if err != nil {
		t.Fatal(err)
	}
	return w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "application/json", body)
}

// held reads payments' icon from the store, nil for none.
func (w iconWorld) held(t *testing.T) []byte {
	t.Helper()
	icon, err := w.store.ProjectIcon(w.payments.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return icon.Body
}

func TestAnIconIsSavedAndServedAsTheTypeItIs(t *testing.T) {
	w := iconServer(t)
	for kind, file := range map[string][]byte{"image/png": pngFile, "image/jpeg": jpegFile, "image/webp": webpFile} {
		saved := w.upload(t, file)
		version := store.Digest(file)[:16]
		if saved["version"] != version || saved["type"] != kind || saved["source"] != "upload" {
			t.Errorf("saved %v", saved)
		}
		res, raw := w.send(t, iconViewer, "GET", "/v1/projects/bma/icon?v="+version, "", nil)
		if res.StatusCode != http.StatusOK || !bytes.Equal(raw, file) {
			t.Fatalf("GET = %d, %q", res.StatusCode, raw)
		}
		for header, want := range map[string]string{
			"Content-Type": kind, "X-Content-Type-Options": "nosniff",
			"Cache-Control": "private, max-age=31536000, immutable",
			// The policy holds for an image as for a page, unchanged.
			"Content-Security-Policy": contentSecurityPolicy,
		} {
			if got := res.Header.Get(header); got != want {
				t.Errorf("%s: %s = %q, want %q", kind, header, got, want)
			}
		}
	}
}

// What the header and the name say is not read: a file is what it holds.
func TestAFileIsToldByWhatItHolds(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for name, file := range map[string][]byte{
		"an SVG":                      []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`),
		"an SVG with its xml":         []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>`),
		"a text file":                 []byte("nothing but words, in a file named logo.png"),
		"a page":                      []byte("<!doctype html><title>x</title>"),
		"a GIF, not one of the three": []byte("GIF89a not really an image"),
		"nothing":                     nil,
	} {
		res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "image/png", file)
		if res.StatusCode != http.StatusUnsupportedMediaType || !strings.Contains(string(raw), "PNG, JPEG or WebP") {
			t.Errorf("%s = %d: %s", name, res.StatusCode, raw)
		}
		if !bytes.Equal(w.held(t), pngFile) {
			t.Errorf("%s changed the icon", name)
		}
	}
	// A true image under a wrong type is what it holds.
	res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "image/svg+xml", jpegFile)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"image/jpeg"`) {
		t.Errorf("a JPEG sent as an SVG = %d: %s", res.StatusCode, raw)
	}
}

func TestAnIconOverTheLimitIsRefused(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	over := append(bytes.Clone(pngFile), make([]byte, store.MaxProjectIcon+1-len(pngFile))...)
	res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "image/png", over)
	if res.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(raw), "256 KiB") {
		t.Errorf("one byte over = %d: %s", res.StatusCode, raw)
	}
	if !bytes.Equal(w.held(t), pngFile) {
		t.Error("the refusal changed the icon")
	}
	w.upload(t, over[:store.MaxProjectIcon])
	if len(w.held(t)) != store.MaxProjectIcon {
		t.Errorf("at the limit, %d bytes are held", len(w.held(t)))
	}
}

// A change is refused as a change of description is, before any of the body is read: an image
// too large is not told so.
func TestOnlyAccessChangesAnIcon(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	tooLarge := make([]byte, store.MaxProjectIcon+1)
	for _, method := range []string{"PUT", "DELETE"} {
		res, raw := w.send(t, iconViewer, method, "/v1/projects/bma/icon", "image/png", tooLarge)
		code, same := w.as(t, iconViewer, "PATCH", "/v1/projects/bma", map[string]string{"description": "changed"})
		if res.StatusCode != http.StatusForbidden || res.StatusCode != code || string(raw) != same {
			t.Errorf("%s as a viewer = %d: %s, a description = %d: %s", method, res.StatusCode, raw, code, same)
		}
		res, raw = w.send(t, iconOutsider, method, "/v1/projects/bma/icon", "image/png", tooLarge)
		if res.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), "no such project") {
			t.Errorf("%s as an outsider = %d: %s", method, res.StatusCode, raw)
		}
	}
	if !bytes.Equal(w.held(t), pngFile) {
		t.Error("a refused caller changed the icon")
	}
	if res, _ := w.send(t, owner, "PUT", "/v1/projects/bma/icon", "image/png", jpegFile); res.StatusCode != http.StatusOK {
		t.Errorf("an owner = %d", res.StatusCode)
	}
}

func TestAnIconGoesOnlyToThoseWhoSeeTheProject(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	seen, _ := w.send(t, iconOutsider, "GET", "/v1/projects/other/icon", "", nil)
	if seen.StatusCode != http.StatusNotFound {
		t.Errorf("a project with no icon = %d", seen.StatusCode)
	}
	// The answer of a project that exists and is not seen, and of one that does not exist, are
	// the same but for the name each was asked by.
	unseen, hidden := w.send(t, iconOutsider, "GET", "/v1/projects/bma/icon", "", nil)
	missing, none := w.send(t, iconOutsider, "GET", "/v1/projects/nowhere/icon", "", nil)
	if unseen.StatusCode != http.StatusNotFound || missing.StatusCode != http.StatusNotFound ||
		string(hidden) != strings.ReplaceAll(string(none), "nowhere", "bma") {
		t.Errorf("unseen = %d: %s, missing = %d: %s", unseen.StatusCode, hidden, missing.StatusCode, none)
	}
}

func TestDeletingAProjectTakesItsIcon(t *testing.T) {
	w := iconServer(t)
	p, err := w.store.AddProject("gone", "Gone", owner)
	if err != nil {
		t.Fatal(err)
	}
	if res, raw := w.send(t, owner, "PUT", "/v1/projects/gone/icon", "image/png", pngFile); res.StatusCode != http.StatusOK {
		t.Fatalf("saving = %d: %s", res.StatusCode, raw)
	}
	if code, raw := w.as(t, owner, "DELETE", "/v1/projects/gone", nil); code != http.StatusNoContent {
		t.Fatalf("deleting = %d: %s", code, raw)
	}
	if res, _ := w.send(t, owner, "GET", "/v1/projects/gone/icon", "", nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("the icon of a deleted project = %d", res.StatusCode)
	}
	if _, err := w.store.ProjectIcon(p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the database still holds it: %v", err)
	}
}

// A version asked for can be kept for good, and nothing else can.
func TestOnlyTheCurrentVersionIsCached(t *testing.T) {
	w := iconServer(t)
	first := w.upload(t, pngFile)["version"].(string)
	w.upload(t, jpegFile)
	for path, want := range map[string]string{
		"/v1/projects/bma/icon":             "private, no-cache",
		"/v1/projects/bma/icon?v=" + first:  "private, no-cache",
		"/v1/projects/bma/icon?v=something": "private, no-cache",
	} {
		res, raw := w.send(t, iconViewer, "GET", path, "", nil)
		if got := res.Header.Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control = %q, want %q", path, got, want)
		}
		if !bytes.Equal(raw, jpegFile) {
			t.Errorf("%s does not serve the current image", path)
		}
	}
}

func TestATagThatMatchesAnswersNothing(t *testing.T) {
	w := iconServer(t)
	version := w.upload(t, pngFile)["version"].(string)
	res, _ := w.send(t, iconViewer, "GET", "/v1/projects/bma/icon?v="+version, "", nil)
	tag := res.Header.Get("ETag")
	if tag != fmt.Sprintf("%q", store.Digest(pngFile)) {
		t.Errorf("ETag = %s", tag)
	}
	res, raw := w.send(t, iconViewer, "GET", "/v1/projects/bma/icon?v="+version, "", nil, "If-None-Match", tag)
	if res.StatusCode != http.StatusNotModified || len(raw) != 0 ||
		res.Header.Get("Cache-Control") != "private, max-age=31536000, immutable" {
		t.Errorf("a matching tag = %d, %d bytes, %q", res.StatusCode, len(raw), res.Header.Get("Cache-Control"))
	}
	w.upload(t, jpegFile)
	if res, raw := w.send(t, iconViewer, "GET", "/v1/projects/bma/icon", "", nil, "If-None-Match", tag); res.StatusCode != http.StatusOK ||
		!bytes.Equal(raw, jpegFile) {
		t.Errorf("an old tag = %d", res.StatusCode)
	}
}

func TestRemovingAnIconAlwaysSucceeds(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for i := range 2 {
		if res, raw := w.send(t, iconAdmin, "DELETE", "/v1/projects/bma/icon", "", nil); res.StatusCode != http.StatusNoContent {
			t.Errorf("removal %d = %d: %s", i, res.StatusCode, raw)
		}
	}
	if w.held(t) != nil {
		t.Error("the icon stayed")
	}
}

// A saved address is fetched once, for the saving, and is a copy from then on.
func TestAGravatarIsACopyFetchedOnce(t *testing.T) {
	w := iconServer(t)
	res, raw := w.gravatar(t, "  "+iconAddress+" ")
	if res.StatusCode != http.StatusOK {
		t.Fatalf("saving = %d: %s", res.StatusCode, raw)
	}
	var saved map[string]string
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["source"] != "gravatar" || saved["type"] != "image/png" || saved["version"] != store.Digest(pngFile)[:16] {
		t.Errorf("saved %v", saved)
	}
	if icon, err := w.store.ProjectIcon(w.payments.ID); err != nil || icon.Address != iconAddress || icon.Source != store.IconGravatar {
		t.Errorf("held %+v, %v", icon, err)
	}
	for range 3 {
		if res, raw := w.send(t, iconViewer, "GET", "/v1/projects/bma/icon", "", nil); res.StatusCode != http.StatusOK || !bytes.Equal(raw, pngFile) {
			t.Errorf("reading it = %d", res.StatusCode)
		}
		w.as(t, iconViewer, "GET", "/dashboard", nil)
	}
	if w.fetcher.calls.Load() != 1 {
		t.Errorf("%d fetches for one save", w.fetcher.calls.Load())
	}
	if strings.Contains(w.log.String(), "feedface") {
		t.Errorf("the log holds the address:\n%s", w.log)
	}
	// A save of the same address is what refreshes it, and an upload takes its place whole.
	w.gravatar(t, iconAddress)
	if w.fetcher.calls.Load() != 2 {
		t.Errorf("%d fetches for two saves", w.fetcher.calls.Load())
	}
	w.upload(t, jpegFile)
	if icon, err := w.store.ProjectIcon(w.payments.ID); err != nil || icon.Address != "" || icon.Source != store.IconUpload {
		t.Errorf("after an upload: %+v, %v", icon, err)
	}
}

func TestARefusedAddressFetchesNothing(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for _, address := range []string{"", "http://www.gravatar.com/avatar/0000feedface", "https://example.com/avatar/0000feedface",
		"https://www.gravatar.com/userimage/0000feedface", "https://www.gravatar.com:8443/avatar/0000feedface",
		"https://me@www.gravatar.com/avatar/0000feedface", "::0000feedface"} {
		res, raw := w.gravatar(t, address)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%q = %d: %s", address, res.StatusCode, raw)
		}
		if strings.Contains(string(raw), "feedface") {
			t.Errorf("the refusal of %q holds the address: %s", address, raw)
		}
	}
	if w.fetcher.calls.Load() != 0 {
		t.Errorf("%d fetches", w.fetcher.calls.Load())
	}
	if !bytes.Equal(w.held(t), pngFile) {
		t.Error("a refusal changed the icon")
	}
	if strings.Contains(w.log.String(), "feedface") {
		t.Errorf("the log holds an address:\n%s", w.log)
	}
}

// A failed fetch leaves the project as it was, says why, and logs why, with no address.
func TestAFailedFetchLeavesTheIcon(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for name, c := range map[string]struct {
		body []byte
		err  error
		want string
	}{
		"a failure":   {err: errors.New("Gravatar did not answer within 10 seconds"), want: "within 10 seconds"},
		"a text file": {body: []byte("nothing but words"), want: "PNG, JPEG or WebP"},
		"an SVG":      {body: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), want: "PNG, JPEG or WebP"},
		"nothing":     {want: "PNG, JPEG or WebP"},
		"too much":    {body: append(bytes.Clone(jpegFile), make([]byte, store.MaxProjectIcon)...), want: "256 KiB"},
	} {
		w.fetcher.body, w.fetcher.err = c.body, c.err
		res, raw := w.gravatar(t, iconAddress)
		if res.StatusCode != http.StatusBadGateway || !strings.Contains(string(raw), c.want) {
			t.Errorf("%s = %d: %s", name, res.StatusCode, raw)
		}
		if !bytes.Equal(w.held(t), pngFile) {
			t.Errorf("%s changed the icon", name)
		}
		if !strings.Contains(w.log.String(), c.want) || !strings.Contains(w.log.String(), "project=bma") {
			t.Errorf("%s: the log does not say why:\n%s", name, w.log)
		}
	}
	if strings.Contains(w.log.String(), "feedface") {
		t.Errorf("the log holds the address:\n%s", w.log)
	}
}

func TestAFetchThatCannotRunAnswers503(t *testing.T) {
	w := iconServer(t)
	w.fetcher.err = gravatar.ErrBusy
	if res, raw := w.gravatar(t, iconAddress); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("too many fetches = %d: %s", res.StatusCode, raw)
	}
	w.srv.Gravatar = nil
	if res, raw := w.gravatar(t, iconAddress); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("no fetcher = %d: %s", res.StatusCode, raw)
	}
	if w.held(t) != nil {
		t.Error("an icon was saved")
	}
}

// The Content-Type chooses the form of the request.  Only application/json names an address,
// however it is written, and anything else, a type that does not parse among it, is a file.
func TestTheTypeOfARequestChoosesItsForm(t *testing.T) {
	w := iconServer(t)
	address := []byte(`{"gravatar":"` + iconAddress + `"}`)
	for _, kind := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON"} {
		before := w.fetcher.calls.Load()
		if res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", kind, address); res.StatusCode != http.StatusOK ||
			w.fetcher.calls.Load() != before+1 {
			t.Errorf("%q = %d: %s", kind, res.StatusCode, raw)
		}
	}
	for _, kind := range []string{"", "text/plain", "application/json;;", "not a type at all"} {
		before := w.fetcher.calls.Load()
		if res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", kind, address); res.StatusCode != http.StatusUnsupportedMediaType ||
			w.fetcher.calls.Load() != before {
			t.Errorf("%q = %d: %s", kind, res.StatusCode, raw)
		}
	}
	if res, raw := w.send(t, iconAdmin, "PUT", "/v1/projects/bma/icon", "application/json", []byte(`{"address": "x"}`)); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a body that names no gravatar = %d: %s", res.StatusCode, raw)
	}
}

func TestAProjectSaysWhetherItHasAnIcon(t *testing.T) {
	w := iconServer(t)
	for _, path := range []string{"/v1/projects", "/v1/me", "/v1/projects/bma"} {
		if _, raw := w.as(t, iconAdmin, "GET", path, nil); strings.Contains(raw, `"icon`) {
			t.Errorf("%s says something of an icon with none: %s", path, raw)
		}
	}
	w.gravatar(t, iconAddress)
	version := fmt.Sprintf(`"icon": %q`, store.Digest(pngFile)[:16])
	for _, reader := range []string{iconAdmin, iconViewer} {
		for _, path := range []string{"/v1/projects", "/v1/me", "/v1/projects/bma"} {
			if _, raw := w.as(t, reader, "GET", path, nil); !strings.Contains(raw, version) {
				t.Errorf("%s as %s has no version: %s", path, reader, raw)
			}
		}
	}
	// Where it came from, and the address, are for those who may change it.
	if _, raw := w.as(t, iconAdmin, "GET", "/v1/projects/bma", nil); !strings.Contains(raw, `"icon_source": "gravatar"`) ||
		!strings.Contains(raw, fmt.Sprintf(`"icon_address": %q`, iconAddress)) {
		t.Errorf("as who holds access: %s", raw)
	}
	for _, path := range []string{"/v1/projects", "/v1/me", "/v1/projects/bma"} {
		if _, raw := w.as(t, iconViewer, "GET", path, nil); strings.Contains(raw, "icon_source") || strings.Contains(raw, "feedface") {
			t.Errorf("%s as a viewer holds where it came from: %s", path, raw)
		}
	}
	if _, raw := w.as(t, iconAdmin, "GET", "/v1/projects", nil); strings.Contains(raw, "feedface") {
		t.Errorf("the list holds the address: %s", raw)
	}
}

// Wherever a mark appears it holds the picture, over the letter of the project's name, and the
// mark of the project that has none is as it was.
func TestEveryMarkShowsTheIcon(t *testing.T) {
	w := iconServer(t)
	version := w.upload(t, pngFile)["version"].(string)
	picture := func(alt string) string {
		return fmt.Sprintf(`P<img src="/v1/projects/bma/icon?v=%s" alt="%s" loading="lazy"></span>`, version, alt)
	}
	small := fmt.Sprintf(`<span class="swatch p%d" title="bma" aria-hidden="true">`, projectColour("bma")) + picture("")
	big := `<span class="swatch big" aria-hidden="true">` + picture("")
	named := fmt.Sprintf(`<span class="swatch p%d" title="Payments">`, projectColour("bma")) + picture("Payments") + ` <a href="/dashboard/bma-app/main"><span class="repository">bma-app</span>`
	for path, wants := range map[string][]string{
		"/dashboard":                 {big},
		"/dashboard?group=none":      {named},
		"/projects":                  {big},
		"/dashboard/bma-app/main":    {small + `<h1 class="repo-name">bma-app</h1>`},
		"/threats/CVE-2026-1/detail": {small + `<a href="/dashboard/bma-app/main`},
		"/threats/CVE-2026-1":        {small + `<a href="/dashboard/bma-app/main`},
	} {
		code, page := w.as(t, owner, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d", path, code)
		}
		for _, want := range wants {
			if !strings.Contains(page, want) {
				t.Errorf("GET %s holds no %s", path, want)
			}
		}
		// What has no picture on the same page keeps its letter.
		if strings.Contains(page, "/v1/projects/other/icon") {
			t.Errorf("GET %s draws a picture for what has none", path)
		}
		for _, found := range inlineCode(page) {
			t.Errorf("GET %s holds %s", path, found)
		}
		if strings.Contains(page, `src="http`) {
			t.Errorf("GET %s has a browser load an image from elsewhere", path)
		}
	}
	// Removing it brings the letter back everywhere.
	w.send(t, iconAdmin, "DELETE", "/v1/projects/bma/icon", "", nil)
	if _, page := w.as(t, owner, "GET", "/dashboard", nil); strings.Contains(page, "<img src=\"/v1/projects") ||
		!strings.Contains(page, `<span class="swatch big" aria-hidden="true">P</span>`) {
		t.Errorf("no letter after removing the icon:\n%s", page)
	}
}

// The letter is the name's on every page, not the slug's as four pages had it.
func TestAMarksLetterComesFromTheName(t *testing.T) {
	w := iconServer(t)
	letter := fmt.Sprintf(`<span class="swatch p%d" title="bma" aria-hidden="true">P</span>`, projectColour("bma"))
	for _, path := range []string{"/dashboard/bma-app/main", "/threats/CVE-2026-1/detail", "/threats/CVE-2026-1"} {
		if _, page := w.as(t, owner, "GET", path, nil); !strings.Contains(page, letter) {
			t.Errorf("GET %s holds no %s", path, letter)
		}
	}
}

// An icon changes the mark and not the card, and what is in no project has no picture to show.
func TestAnIconLeavesTheCardAlone(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for path, want := range map[string]string{
		"/dashboard": fmt.Sprintf(`project-card p%d" data-project="bma"`, projectColour("bma")),
		"/projects":  fmt.Sprintf(`class="project wrap project-card p%d" data-slug="bma"`, projectColour("bma")),
	} {
		if _, page := w.as(t, owner, "GET", path, nil); !strings.Contains(page, want) {
			t.Errorf("GET %s holds no %s", path, want)
		}
	}
	if _, page := w.as(t, owner, "GET", "/dashboard?group=none", nil); !strings.Contains(page, `<span class="swatch none" title="Unassigned">?</span> <a href="/dashboard/loose/main"><span class="repository">loose</span>`) {
		t.Error("what is in no project has lost its square")
	}
}

// Those who cannot change an icon see no control, and nothing of where it came from.
func TestTheIconControlIsForThoseWhoHoldAccess(t *testing.T) {
	w := iconServer(t)
	w.gravatar(t, iconAddress)
	_, page := w.as(t, iconAdmin, "GET", "/projects", nil)
	for _, want := range []string{`class="link set-icon"`, `aria-label="change icon of Payments"`, `data-name="Payments"`,
		fmt.Sprintf(`data-icon=%q`, store.Digest(pngFile)[:16]), `data-source="gravatar"`, fmt.Sprintf(`data-address=%q`, iconAddress),
		`id="icon-setter"`, `role="alert"`} {
		if !strings.Contains(page, want) {
			t.Errorf("who holds access has no %s", want)
		}
	}
	_, page = w.as(t, iconViewer, "GET", "/projects", nil)
	for _, gone := range []string{"set-icon", "icon-setter", "data-address", "data-source", "feedface", "gravatar"} {
		if strings.Contains(page, gone) {
			t.Errorf("a viewer's page holds %s", gone)
		}
	}
}

// A page learns of an icon from what leaves the image out.  What could read one is named here,
// which is the store's one function and the route that serves it, so that a list calling it
// fails this.
func TestAPageReadsNoImage(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	for _, path := range []string{"/dashboard", "/projects", "/threats", "/dashboard/bma-app/main", "/v1/me"} {
		if _, page := w.as(t, owner, "GET", path, nil); strings.Contains(page, "not really an image") || strings.Contains(page, "base64") {
			t.Errorf("GET %s holds the image", path)
		}
	}
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if source == "projecticon.go" {
			want = 1
		}
		if got := strings.Count(string(raw), "Store.ProjectIcon("); got != want {
			t.Errorf("%s reads an image %d times, want %d", source, got, want)
		}
	}
}

// A failed read of the icons costs the picture and not the page.
func TestAPageOutlivesItsIcons(t *testing.T) {
	w := iconServer(t)
	w.upload(t, pngFile)
	if _, err := w.store.DB().Exec(`DROP TABLE project_icon`); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/dashboard":                 `<span class="swatch big" aria-hidden="true">P</span>`,
		"/projects":                  `<span class="swatch big" aria-hidden="true">P</span>`,
		"/threats/CVE-2026-1/detail": `aria-hidden="true">P</span>`,
		"/dashboard/bma-app/main":    `aria-hidden="true">P</span>`,
		"/v1/me":                     `"slug": "bma"`,
		"/v1/projects/bma":           `"slug": "bma"`,
	} {
		if code, page := w.as(t, owner, "GET", path, nil); code != http.StatusOK || !strings.Contains(page, want) {
			t.Errorf("GET %s = %d, without %s", path, code, want)
		}
	}
	if !strings.Contains(w.log.String(), "reading the projects' icons") {
		t.Errorf("the failure is not logged:\n%s", w.log)
	}
}

// Should the marks not be read at all, a page still draws a tile from what it knows.
func TestAMarkWithNoRecordStillDrawsItsLetter(t *testing.T) {
	if m := markIn(nil, "acme"); m.Slug != "acme" || m.Name != "acme" || m.Icon != "" {
		t.Errorf("markIn(nil, acme) = %+v", m)
	}
	if m := markIn(nil, ""); m.Slug != "" {
		t.Errorf("what is in no project = %+v", m)
	}
}
