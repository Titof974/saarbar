package httpapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
)

// identityProvider is an OpenID Connect provider that signs in whoever the test says, and
// checks what a real one does: the client's secret and the PKCE verifier.
type identityProvider struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu sync.Mutex
	// claims are those of the next ID token; nonce is filled from the authorization request
	// unless the test set its own.
	claims map[string]any
	// asked are the authorization requests, by code.
	asked map[string]url.Values
}

func newIdentityProvider(t *testing.T) *identityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &identityProvider{key: key, asked: map[string]url.Values{}}
	mux := http.NewServeMux()
	idp.Server = httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize",
			"token_endpoint": idp.URL + "/token", "jwks_uri": idp.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, ok := r.BasicAuth()
		if !ok {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		idp.mu.Lock()
		asked, known := idp.asked[r.Form.Get("code")]
		delete(idp.asked, r.Form.Get("code"))
		claims := map[string]any{}
		for k, v := range idp.claims {
			claims[k] = v
		}
		idp.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !known || id != "client" || secret != "secret" || asked.Get("code_challenge") != b64(sum[:]) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		now := time.Now()
		base := map[string]any{"iss": idp.URL, "aud": "client", "sub": "1",
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": asked.Get("nonce")}
		for k, v := range base {
			if _, set := claims[k]; !set {
				claims[k] = v
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "a", "token_type": "Bearer",
			"expires_in": 3600, "id_token": idp.sign(t, claims)})
	})
	return idp
}

func (idp *identityProvider) sign(t *testing.T, claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test", "typ": "JWT"})
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}

// signs sets who the next sign-in is.
func (idp *identityProvider) signs(claims map[string]any) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.claims = claims
}

// authorize is the browser at the provider: it records the request and sends back a code.
func (idp *identityProvider) authorize(t *testing.T, location string) (code, state string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, idp.URL+"/authorize") {
		t.Fatalf("sent to %q, not to the provider", location)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("redirect_uri") != "https://saarbar.example.org/auth/google/callback" {
		t.Fatalf("authorization request %v", q)
	}
	code = randomID()
	idp.mu.Lock()
	idp.asked[code] = q
	idp.mu.Unlock()
	return code, q.Get("state")
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// googleAccount is a member of example.org's organization, the claims Google sends.
func googleAccount(email string) map[string]any {
	return map[string]any{"email": email, "email_verified": true, "name": "Someone", "hd": "example.org"}
}

// browser is a browser behind the proxy: it keeps the cookies itself, the test server being
// plain HTTP where a cookie jar would hold back the secure ones.
type browser struct {
	t       *testing.T
	server  *httptest.Server
	cookies map[string]string
}

func (b *browser) do(method, path string, header map[string]string) *http.Response {
	b.t.Helper()
	req, err := http.NewRequest(method, b.server.URL+path, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	for _, c := range res.Cookies() {
		if !c.Secure || !c.HttpOnly || c.Path != "/" {
			b.t.Errorf("cookie %s is not secure, HttpOnly and for the whole host", c.Name)
		}
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return res
}

// signIn goes through the sign-in as the provider's current account, and answers the
// callback's response.
func (b *browser) signIn(idp *identityProvider, next string) *http.Response {
	b.t.Helper()
	start := b.do("GET", "/auth/google?next="+url.QueryEscape(next), nil)
	if start.StatusCode != http.StatusFound {
		b.t.Fatalf("start = %d", start.StatusCode)
	}
	code, state := idp.authorize(b.t, start.Header.Get("Location"))
	return b.do("GET", "/auth/google/callback?code="+code+"&state="+url.QueryEscape(state), nil)
}

type publicSetup struct {
	server *httptest.Server
	store  *store.Store
	idp    *identityProvider
}

func (p publicSetup) browser(t *testing.T) *browser {
	return &browser{t: t, server: p.server, cookies: map[string]string{}}
}

// newPublic serves the public listener, its proxy being the test's own address.
func newPublic(t *testing.T, proxies ...netip.Prefix) publicSetup {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	idp := newIdentityProvider(t)
	if len(proxies) == 0 {
		proxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	}
	srv := &Server{Store: s, Trigger: &trigger{}, DefaultPeriod: time.Hour, Timezone: "UTC", Token: token,
		Owners: []string{owner},
		Public: &Public{URL: must(url.Parse("https://saarbar.example.org")), Proxies: proxies,
			Providers: []*Provider{{Name: "google", Label: "Google", Issuer: idp.URL, ClientID: "client",
				ClientSecret: "secret", Scopes: []string{"email", "profile"}, Domains: []string{"example.org"},
				HostedDomain: true}}},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	server := httptest.NewServer(srv.PublicHandler())
	t.Cleanup(server.Close)
	return publicSetup{server: server, store: s, idp: idp}
}

func me(t *testing.T, b *browser) (int, meAnswer) {
	t.Helper()
	req, _ := http.NewRequest("GET", b.server.URL+"/v1/me", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	for name, value := range b.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var answer meAnswer
	json.NewDecoder(res.Body).Decode(&answer)
	return res.StatusCode, answer
}

func TestSigningInWithGoogleOpensASessionAndSigningOutEndsIt(t *testing.T) {
	p := newPublic(t)
	b := p.browser(t)
	p.idp.signs(googleAccount(owner))
	res := b.signIn(p.idp, "/threats?q=log4j")
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/threats?q=log4j" {
		t.Fatalf("callback = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if b.cookies[sessionCookie] == "" || b.cookies[signinCookie] != "" {
		t.Fatalf("cookies after signing in: %v", b.cookies)
	}
	if code, who := me(t, b); code != http.StatusOK || who.Login != owner || who.Via != "session" {
		t.Fatalf("me = %d %+v", code, who)
	}
	if res := b.do("GET", "/dashboard", nil); res.StatusCode != http.StatusOK {
		t.Errorf("dashboard = %d", res.StatusCode)
	}
	if res := b.do("POST", "/logout", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("logout = %d", res.StatusCode)
	}
	if code, _ := me(t, b); code != http.StatusUnauthorized {
		t.Errorf("me after signing out = %d", code)
	}
	events, _ := p.store.AuditEvents(10)
	if len(events) != 2 || events[0].Kind != store.AuditSignOut || events[1].Kind != store.AuditSignIn ||
		events[1].Address != "198.51.100.7" {
		t.Errorf("audit = %+v", events)
	}
}

// The owners the configuration names sign in, add the others on the access page, and those
// sign in too.
func TestAnOwnerSignsInAndLetsAnotherIn(t *testing.T) {
	p := newPublic(t)
	first := p.browser(t)
	p.idp.signs(googleAccount(owner))
	if res := first.signIn(p.idp, "/access"); res.StatusCode != http.StatusFound {
		t.Fatalf("the owner's sign-in = %d", res.StatusCode)
	}
	if status, answer := me(t, first); status != http.StatusOK || answer.Via != "session" || !answer.Owner {
		t.Fatalf("the owner = %d, %+v", status, answer)
	}
	someone := p.browser(t)
	p.idp.signs(googleAccount("bea@example.org"))
	if res := someone.signIn(p.idp, "/"); res.StatusCode != http.StatusForbidden {
		t.Errorf("someone not yet let in = %d", res.StatusCode)
	}
	if res := first.do("PUT", "/v1/users/bea@example.org", nil); res.StatusCode != http.StatusCreated {
		t.Fatalf("adding a user = %d", res.StatusCode)
	}
	if res := someone.signIn(p.idp, "/"); res.StatusCode != http.StatusFound {
		t.Fatalf("the user's sign-in = %d", res.StatusCode)
	}
	if status, answer := me(t, someone); status != http.StatusOK || answer.Login != "bea@example.org" || answer.Owner {
		t.Errorf("the user = %d, %+v", status, answer)
	}
	req, _ := http.NewRequest("GET", p.server.URL+"/v1/users", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: first.cookies[sessionCookie]})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var users UsersAnswer
	if err := json.NewDecoder(res.Body).Decode(&users); err != nil {
		t.Fatal(err)
	}
	if len(users.Owners) != 1 || users.Owners[0] != owner ||
		len(users.Users) != 1 || users.Users[0].Login != "bea@example.org" {
		t.Errorf("the users = %+v", users)
	}
}

func TestSigningInRefusesWhatGoogleDoesNotVouchFor(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"another domain":    googleAccount("ana@example.com"),
		"an unverified one": {"email": owner, "email_verified": false, "hd": "example.org"},
		// A personal Google account can be made with any address: no hd.
		"a personal account":  {"email": owner, "email_verified": true},
		"another nonce":       {"email": owner, "email_verified": true, "hd": "example.org", "nonce": "forged"},
		"not among the users": googleAccount("bob@example.org"),
	} {
		t.Run(name, func(t *testing.T) {
			p := newPublic(t)
			b := p.browser(t)
			p.idp.signs(claims)
			res := b.signIn(p.idp, "/dashboard")
			if res.StatusCode < 400 || b.cookies[sessionCookie] != "" {
				t.Fatalf("callback = %d, cookies %v", res.StatusCode, b.cookies)
			}
			// Someone turned away learns nothing of who runs the server.
			if body, _ := io.ReadAll(res.Body); strings.Contains(string(body), owner) {
				t.Errorf("the refusal names the owner: %s", body)
			}
			events, _ := p.store.AuditEvents(10)
			if len(events) != 1 || events[0].Kind != store.AuditSignInRefused {
				t.Errorf("audit = %+v", events)
			}
		})
	}
}

func TestACallbackCountsOnceAndOnlyInTheBrowserThatStartedIt(t *testing.T) {
	p := newPublic(t)
	p.idp.signs(googleAccount(owner))
	b := p.browser(t)
	start := b.do("GET", "/auth/google", nil)
	code, state := p.idp.authorize(t, start.Header.Get("Location"))
	callback := "/auth/google/callback?code=" + code + "&state=" + url.QueryEscape(state)

	// Another browser, holding the link but not the cookie, is refused.
	other := p.browser(t)
	if res := other.do("GET", callback, nil); res.StatusCode != http.StatusBadRequest || other.cookies[sessionCookie] != "" {
		t.Fatalf("callback in another browser = %d", res.StatusCode)
	}
	if res := b.do("GET", callback, nil); res.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d", res.StatusCode)
	}
	// Replayed, with the cookie put back, it is no sign-in under way any more.
	replay := p.browser(t)
	replay.cookies[signinCookie] = state
	if res := replay.do("GET", callback, nil); res.StatusCode != http.StatusBadRequest || replay.cookies[sessionCookie] != "" {
		t.Errorf("replayed callback = %d", res.StatusCode)
	}
}

func TestThePublicListenerBelievesNoCookieToken(t *testing.T) {
	p := newPublic(t)
	b := p.browser(t)
	if code, _ := me(t, b); code != http.StatusUnauthorized {
		t.Errorf("me without a session = %d", code)
	}
	res := b.do("GET", "/threats", nil)
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/login?next=%2Fthreats" {
		t.Errorf("a page without a session = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res := b.do("GET", "/dashboard?token="+token, nil); res.StatusCode != http.StatusFound ||
		!strings.HasPrefix(res.Header.Get("Location"), "/login?") {
		t.Errorf("a token in the query = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	for name := range b.cookies {
		if strings.HasPrefix(name, cookiePrefix) {
			t.Errorf("the public listener set the token cookie %s", name)
		}
	}
	if res := b.do("GET", "/metrics", map[string]string{"Authorization": "Bearer " + token}); res.StatusCode != http.StatusNotFound {
		t.Errorf("metrics = %d", res.StatusCode)
	}
	if res := b.do("GET", "/login", nil); res.StatusCode != http.StatusOK {
		t.Errorf("login page = %d", res.StatusCode)
	}
	// The main token in the header still opens the API, and is on record.
	if res := b.do("GET", "/v1/vulns", map[string]string{"Authorization": "Bearer " + token}); res.StatusCode != http.StatusOK {
		t.Errorf("the API with the token = %d", res.StatusCode)
	}
	if events, _ := p.store.AuditEvents(10); len(events) != 1 || events[0].Kind != store.AuditToken {
		t.Errorf("audit = %+v", events)
	}
	if res := b.do("GET", "/v1/vulns", map[string]string{"Authorization": "Bearer wrong"}); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the API with a wrong token = %d", res.StatusCode)
	}
}

func TestThePublicListenerAnswersOnlyTheProxy(t *testing.T) {
	p := newPublic(t, netip.MustParsePrefix("10.0.0.0/8"))
	if res := p.browser(t).do("GET", "/healthz", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("a request from elsewhere = %d", res.StatusCode)
	}
	p = newPublic(t)
	res, err := http.Get(p.server.URL + "/healthz") // no X-Forwarded-For
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("a request with no client address = %d", res.StatusCode)
	}
}

func TestASessionEndsWithItsUserAndWithTime(t *testing.T) {
	p := newPublic(t)
	if _, err := p.store.AddUser("ana@example.org", owner); err != nil {
		t.Fatal(err)
	}
	b := p.browser(t)
	p.idp.signs(googleAccount("ana@example.org"))
	if res := b.signIn(p.idp, "/dashboard"); res.StatusCode != http.StatusFound {
		t.Fatalf("callback = %d", res.StatusCode)
	}
	if _, err := p.store.RemoveUser("ana@example.org"); err != nil {
		t.Fatal(err)
	}
	if code, _ := me(t, b); code != http.StatusUnauthorized {
		t.Errorf("me after being removed = %d", code)
	}

	// A session left unused for longer than its idle time is over.
	old := time.Now().Add(-sessionIdle - time.Minute)
	if err := p.store.CreateSession(hashID("idle"), store.Session{Login: owner, Provider: "google",
		CreatedAt: old, SeenAt: old, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	idle := p.browser(t)
	idle.cookies[sessionCookie] = "idle"
	if code, _ := me(t, idle); code != http.StatusUnauthorized {
		t.Errorf("me with an idle session = %d", code)
	}
}

func TestSafeNextKeepsABrowserOnTheServer(t *testing.T) {
	for next, want := range map[string]string{
		"/threats?q=x": "/threats?q=x", "//evil.example/": "/dashboard", "https://evil.example/": "/dashboard",
		"/\\evil.example": "/dashboard", "": "/dashboard",
		// A browser drops these from an address, leaving //evil.example.
		"/\t/evil.example": "/dashboard", "/\r\n/evil.example": "/dashboard", "/\x00/evil.example": "/dashboard",
		"/\x7f/evil.example": "/dashboard", "/threats\t": "/dashboard",
	} {
		if got := safeNext(next); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", next, got, want)
		}
	}
}

// One address cannot fill the sign-ins under way and shut everyone else out, and an expired
// sign-in no longer counts against it.
func TestOneAddressStartsABoundedNumberOfSignIns(t *testing.T) {
	var f flows
	later := time.Now().Add(flowLifetime)
	for i := range maxFlowsPerClient {
		if !f.put("a"+itoa(int64(i)), flow{client: "198.51.100.7", expires: later}) {
			t.Fatalf("sign-in %d from one address refused", i)
		}
	}
	if f.put("a-more", flow{client: "198.51.100.7", expires: later}) {
		t.Error("one address started more sign-ins than its bound")
	}
	if !f.put("b", flow{client: "198.51.100.8", expires: later}) {
		t.Error("another address was shut out")
	}
	f.mu.Lock()
	for k, v := range f.m {
		if v.client == "198.51.100.7" {
			v.expires = time.Now().Add(-time.Second)
			f.m[k] = v
		}
	}
	f.mu.Unlock()
	if !f.put("a-again", flow{client: "198.51.100.7", expires: later}) {
		t.Error("expired sign-ins still counted against the address")
	}
}

// A callback answering no sign-in this server started is anyone's to send: it is refused
// without a row in the audit table, which would otherwise grow with every such request.
func TestAStrangersCallbackIsNotAudited(t *testing.T) {
	p := newPublic(t)
	b := p.browser(t)
	for _, path := range []string{"/auth/google/callback?state=forged&code=x", "/auth/google/callback"} {
		if res := b.do("GET", path, nil); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d", path, res.StatusCode)
		}
	}
	if events, _ := p.store.AuditEvents(10); len(events) != 0 {
		t.Errorf("audit = %+v", events)
	}
}
