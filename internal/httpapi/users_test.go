package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// signer signs in, for each request, the person it is set to, on the public listener where
// people sign in, or no one while unset.  The session is the store's own, so the server
// holds it to the owners and the users as it holds a real one.
type signer struct {
	store *store.Store
	user  *person
}

func as(login string) *person { return &person{Login: login, Name: "Someone"} }

// serve answers as srv's public listener, its proxy being the test, each request carrying
// the session of whoever the signer is set to.
func (sg *signer) serve(t *testing.T, srv *Server) *httptest.Server {
	t.Helper()
	srv.Public = &Public{URL: must(url.Parse("https://saarbar.example.org")),
		Proxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	public := srv.PublicHandler()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		if sg.user != nil {
			id, now := randomID(), time.Now()
			if err := sg.store.CreateSession(hashID(id), store.Session{Login: sg.user.Login, Name: sg.user.Name,
				Provider: "example", CreatedAt: now, SeenAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Error(err)
			}
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: id})
		}
		public.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

const owner = "owner@example.org"

func peopleSetup(t *testing.T) (*httptest.Server, *signer) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	who := &signer{store: s}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Token: token,
		Owners: []string{owner}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return who.serve(t, srv), who
}

// visit sends a request with no credential but the session the server's signer gives it.
func visit(t *testing.T, ts *httptest.Server, method, path string, header map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestAnOwnerIsLetIn(t *testing.T) {
	ts, who := peopleSetup(t)
	who.user = as("Owner@Example.org") // a login compares without regard to case
	if code, body := visit(t, ts, "GET", "/v1/vulns", nil); code != 200 {
		t.Fatalf("GET /v1/vulns = %d: %s", code, body)
	}
	code, body := visit(t, ts, "GET", "/v1/users", nil)
	var answer UsersAnswer
	if err := json.Unmarshal([]byte(body), &answer); err != nil || code != 200 {
		t.Fatalf("GET /v1/users = %d %s: %v", code, body, err)
	}
	if answer.You == nil || answer.You.Login != "Owner@Example.org" || len(answer.Owners) != 1 || len(answer.Users) != 0 {
		t.Errorf("users = %+v", answer)
	}
	if code, body := visit(t, ts, "GET", "/users", nil); code != 200 || !strings.Contains(body, owner) {
		t.Errorf("GET /users = %d", code)
	}
}

func TestAUserIsLetInOnceAdded(t *testing.T) {
	ts, who := peopleSetup(t)
	who.user = as("guest@example.org")
	if code, body := visit(t, ts, "GET", "/v1/vulns", nil); code != http.StatusUnauthorized {
		t.Fatalf("an unknown person = %d: %s", code, body)
	}

	who.user = as(owner)
	if code, body := visit(t, ts, "PUT", "/v1/users/guest@example.org", nil); code != http.StatusCreated {
		t.Fatalf("adding = %d: %s", code, body)
	}
	if code, _ := visit(t, ts, "PUT", "/v1/users/GUEST@example.org", nil); code != http.StatusOK {
		t.Errorf("adding again = %d, want 200", code)
	}
	_, body := visit(t, ts, "GET", "/v1/users", nil)
	if !strings.Contains(body, `"added_by": "`+owner+`"`) {
		t.Errorf("the record does not say who added the user: %s", body)
	}

	who.user = as("guest@example.org")
	if code, body := visit(t, ts, "GET", "/dashboard", nil); code != 200 {
		t.Fatalf("an added user = %d: %s", code, body)
	}
	// Who may use the server is the platform admins' to say, the owners: a user may not
	// manage the others, nor itself.
	if code, body := visit(t, ts, "DELETE", "/v1/users/guest@example.org", nil); code != http.StatusForbidden {
		t.Fatalf("a user removing itself = %d: %s", code, body)
	}
	if code, _ := visit(t, ts, "GET", "/v1/users", nil); code != http.StatusForbidden {
		t.Errorf("a user listing the users = %d, want 403", code)
	}
	who.user = as(owner)
	if code, body := visit(t, ts, "DELETE", "/v1/users/guest@example.org", nil); code != 200 {
		t.Fatalf("removing = %d: %s", code, body)
	}
	who.user = as("guest@example.org")
	if code, _ := visit(t, ts, "GET", "/v1/vulns", nil); code != http.StatusUnauthorized {
		t.Errorf("a removed user = %d, want 401", code)
	}
}

func TestOwnersAndBadLoginsAreNotChangedHere(t *testing.T) {
	ts, who := peopleSetup(t)
	who.user = as(owner)
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"DELETE", "/v1/users/" + owner, http.StatusConflict},
		{"PUT", "/v1/users/" + owner, http.StatusConflict},
		{"PUT", "/v1/users/nobody", http.StatusBadRequest},
		{"PUT", "/v1/users/a%20b@example.org", http.StatusBadRequest},
		{"DELETE", "/v1/users/absent@example.org", http.StatusNotFound},
	} {
		if code, body := visit(t, ts, c.method, c.path, nil); code != c.want {
			t.Errorf("%s %s = %d, want %d: %s", c.method, c.path, code, c.want, body)
		}
	}
}

func TestAnotherSiteCannotWriteAsTheUser(t *testing.T) {
	ts, who := peopleSetup(t)
	who.user = as(owner)
	code, body := visit(t, ts, "PUT", "/v1/users/eve@example.org",
		map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://attacker.example"})
	if code != http.StatusForbidden || !strings.Contains(body, "another site") {
		t.Errorf("a cross-site write = %d: %s", code, body)
	}
	code, _ = visit(t, ts, "PUT", "/v1/users/eve@example.org", map[string]string{"Sec-Fetch-Site": "same-origin"})
	if code != http.StatusCreated {
		t.Errorf("a same-origin write = %d", code)
	}
}

// A server with no credential configured, which only listens on a loopback address, lets
// every request in, a check's included.
func TestNoCredentialAtAllLetsARequestIn(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	if code, body := visit(t, ts, "POST", "/v1/checks", nil); code != http.StatusBadRequest {
		t.Errorf("POST /v1/checks = %d %s, want 400 for the missing body", code, body)
	}
}

// Making someone an admin also lets them in, so the API lists an admin both among the admins
// and among the users.  The access page shows each login once: the owner, then an admin with
// when they were let in and the buttons that unmake and remove them, then the other users.
func TestTheAccessPageListsEachLoginOnce(t *testing.T) {
	w := isolation(t)
	for _, step := range []struct{ method, path string }{
		{"PUT", "/v1/users/dana@example.com"},
		{"PUT", "/v1/admins/dana@example.com"},
		{"PUT", "/v1/admins/remy@example.com"},
		{"PUT", "/v1/users/eli@example.com"},
	} {
		if code, body := w.as(t, owner, step.method, step.path, nil); code >= 300 {
			t.Fatalf("%s %s = %d %s", step.method, step.path, code, body)
		}
	}
	code, body := w.as(t, owner, "GET", "/v1/users", nil)
	var answer UsersAnswer
	if code != http.StatusOK || json.Unmarshal([]byte(body), &answer) != nil {
		t.Fatalf("GET /v1/users = %d %s", code, body)
	}
	if len(answer.Admins) != 2 || len(answer.Users) < 3 {
		t.Errorf("the API no longer lists the admins among the users: %+v", answer)
	}

	code, page := w.as(t, owner, "GET", "/access", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /access = %d", code)
	}
	rows := []string{owner, "dana@example.com", "remy@example.com", "eli@example.com"}
	at := -1
	for _, login := range rows {
		row := "<tr><td>" + login + "</td>"
		if n := strings.Count(page, row); n != 1 {
			t.Errorf("%s has %d rows, want 1", login, n)
		}
		i := strings.Index(page, row)
		if i < at {
			t.Errorf("%s is listed out of order: owners, then admins, then users", login)
		}
		at = i
	}
	for _, want := range []string{
		`<span class="kind admin" title="made an admin by ` + owner + `">admin</span>`,
		`class="unadmin btn destructive" data-login="dana@example.com"`,
		`class="remove-user btn destructive" data-login="dana@example.com"`,
		`class="admin btn" data-login="eli@example.com"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the access page lacks %s", want)
		}
	}
	if strings.Contains(page, `class="admin trigger" data-login="dana@example.com"`) {
		t.Error("an admin is offered to be made an admin")
	}
	if strings.Contains(page, `data-login="`+owner+`"`) {
		t.Error("the owner the configuration names is offered a change")
	}
}

// The access page says how people get in where no one is let in by login: on a server that
// authenticates no one, whoever reaches its loopback address, and on one with a token alone,
// whoever holds it.
func TestTheAccessPageSaysHowPeopleGetInWithoutLogins(t *testing.T) {
	for _, c := range []struct {
		token, want string
	}{{"", "No one signs in: whoever reaches this server"}, {token, "the token is what lets one in"}} {
		s, err := store.Open(filepath.Join(t.TempDir(), "db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		srv := &Server{Store: s, Trigger: &trigger{}, Token: c.token, DefaultPeriod: time.Hour,
			Timezone: "UTC", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		res, raw := send(t, "GET", ts.URL+"/access", token, "")
		if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), c.want) {
			t.Errorf("token %q: the access page = %d, missing %q", c.token, res.StatusCode, c.want)
		}
	}
}
