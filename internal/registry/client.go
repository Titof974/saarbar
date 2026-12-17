package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// Credentials are a login to a registry: a user and a password or an access token.
type Credentials struct{ Username, Secret string }

// ErrRefused is a registry that answered and would not let the server read: the login was
// refused, or no login lets it read the image.
var ErrRefused = errors.New("the registry refused")

// ErrNotFound is an image, a tag or a digest the registry does not hold.
var ErrNotFound = errors.New("the registry holds no such image")

// Client reads images from registries.  Its zero value reaches every registry anonymously,
// and only outside the server's own network and machine.
type Client struct {
	// HTTP makes the requests; nil is a client with a timeout of its own that reaches only
	// addresses outside the server's network and machine, but for the Inside registries.  A
	// redirect to another host, a blob on a CDN, is followed without the registry's
	// authorization.
	HTTP *http.Client
	// Inside are the registries, as ParseHost reads them, that may be on the server's own
	// network or machine, as whoever runs the server names them; nil is none.  Each is
	// reached there at its API's host and port, 443 unless it names one, and nowhere else
	// inside, so a token service on another port is named too.
	Inside []string
	// Login is the login kept for a registry's host and given to a project, false where
	// none is; nil keeps none.
	Login func(host string, project int64) (Credentials, bool, error)

	once   sync.Once
	inside *http.Client

	mu sync.Mutex
	// authorization is what each repository was last let in with, so that a token is
	// asked for once rather than at each request.
	authorization map[string]string
	// forgotten counts the calls to Forget, so that an authorization obtained with a login
	// since changed is not remembered.
	forgotten int
}

// defaultHTTP reaches only the outside: whoever holds `branches` names a watch's registry, and
// should not thereby have the server read what it alone reaches, such as a cloud's metadata
// service, and see part of the answer in the error.  The check is on each connection, so the
// registry's redirects and its token service, which it names itself, are held to it too.
var defaultHTTP = &http.Client{Timeout: 10 * time.Minute, Transport: fetch.Outward()}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	if len(c.Inside) == 0 {
		return defaultHTTP
	}
	c.once.Do(func() {
		addresses := make([]string, 0, len(c.Inside))
		for _, host := range c.Inside {
			address := apiHost(host)
			if _, _, err := net.SplitHostPort(address); err != nil {
				address = net.JoinHostPort(address, "443")
			}
			addresses = append(addresses, address)
		}
		c.inside = &http.Client{Timeout: defaultHTTP.Timeout, Transport: fetch.OutwardBut(addresses...)}
	})
	return c.inside
}

func (c *Client) login(ref Reference) (Credentials, bool, error) {
	if c.Login == nil {
		return Credentials{}, false, nil
	}
	return c.Login(ref.Host, ref.Project)
}

// remembered is what a repository was last let in with, and the count of Forget it was
// read under, which remember is given back.
func (c *Client) remembered(key string) (string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authorization[key], c.forgotten
}

// remember keeps what a repository was let in with, unless a login was forgotten since the
// request began: the authorization may then be the old login's.
func (c *Client) remember(key, value string, forgotten int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if forgotten != c.forgotten {
		return
	}
	if c.authorization == nil {
		c.authorization = map[string]string{}
	}
	c.authorization[key] = value
}

// Forget drops what the repositories of a registry's host were let in with, once its login
// is changed or removed, so that the next request is made with the login kept now.
func (c *Client) Forget(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgotten++
	for key := range c.authorization {
		if strings.HasPrefix(key, host+"/") {
			delete(c.authorization, key)
		}
	}
}

// get asks the registry of an image for a path of its API, with the authorization the
// registry asks for: anonymous first, then with the token its challenge names, obtained
// with the registry's login when one is kept.  The caller closes the body of a response
// answered 2xx; any other is turned into an error here.
func (c *Client) get(ctx context.Context, ref Reference, method, path string, accept ...string) (*http.Response, error) {
	address := "https://" + apiHost(ref.Host) + path
	// Each project is let in apart, as each may be given another login, or none.
	key := ref.Host + "/" + ref.Repository + "#" + strconv.FormatInt(ref.Project, 10)
	remembered, forgotten := c.remembered(key)
	res, err := c.send(ctx, method, address, remembered, accept)
	if err != nil {
		return nil, err
	}
	if res.StatusCode == http.StatusUnauthorized {
		challenge := res.Header.Get("WWW-Authenticate")
		drain(res)
		authorization, err := c.authorize(ctx, ref, challenge)
		if err != nil {
			return nil, err
		}
		c.remember(key, authorization, forgotten)
		if res, err = c.send(ctx, method, address, authorization, accept); err != nil {
			return nil, err
		}
	}
	if res.StatusCode/100 == 2 {
		return res, nil
	}
	defer drain(res)
	return nil, answerError(ref, res)
}

func (c *Client) send(ctx context.Context, method, address, authorization string, accept []string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, err
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	for _, a := range accept {
		req.Header.Add("Accept", a)
	}
	res, err := c.http().Do(req)
	if err != nil {
		return nil, unreached("the registry", err)
	}
	return res, nil
}

// unreached says why a request did not reach what it was for.  An address inside is named
// alike whatever it was, so that the error tells nothing of what listens there.
func unreached(what string, err error) error {
	if errors.Is(err, fetch.ErrInside) {
		return fmt.Errorf("%s, or where it led, is an address of the server's own network or machine, "+
			"which no image is read from unless the configuration's images.inside_registries names it: %w",
			what, fetch.ErrInside)
	}
	return fmt.Errorf("reaching %s: %w", what, err)
}

// answerError says what a registry's refusal means, with what it said.
func answerError(ref Reference, res *http.Response) error {
	said := registryMessage(res)
	switch res.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w to let the server read %s%s: keep a login for %s in the settings' registries, "+
			"given to the image's project", ErrRefused, ref.Name(), said, ref.Host)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s%s", ErrNotFound, ref.String(), said)
	case http.StatusTooManyRequests:
		return fmt.Errorf("the registry limits the server's requests (429)%s: a login for %s raises the limit", said, ref.Host)
	}
	return fmt.Errorf("the registry answered %s%s", res.Status, said)
}

// registryMessage is the first error a registry's body gives, as the API words it.
func registryMessage(res *http.Response) string {
	var body struct {
		Errors []struct{ Code, Message string } `json:"errors"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body) != nil || len(body.Errors) == 0 {
		return ""
	}
	e := body.Errors[0]
	return ": " + strings.TrimSpace(e.Code+" "+e.Message)
}

func drain(res *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
}

// authorize answers a challenge: Basic with the login, or Bearer with a token the realm
// gives for pulling the repository, asked for with the login when one is kept.
func (c *Client) authorize(ctx context.Context, ref Reference, challenge string) (string, error) {
	scheme, params := parseChallenge(challenge)
	creds, kept, err := c.login(ref)
	if err != nil {
		return "", err
	}
	switch scheme {
	case "basic":
		if !kept {
			return "", fmt.Errorf("%w to let the server read %s without a login: keep one for %s in the settings' registries, "+
				"given to the image's project", ErrRefused, ref.Name(), ref.Host)
		}
		return basic(creds), nil
	case "bearer":
		scope := "repository:" + ref.Repository + ":pull"
		token, err := c.token(ctx, params, scope, creds, kept)
		if err != nil {
			return "", err
		}
		return "Bearer " + token, nil
	}
	return "", fmt.Errorf("the registry asks for an authorization the server does not know: %q", challenge)
}

// token asks a realm for a token, with the login when one is kept.
func (c *Client) token(ctx context.Context, params map[string]string, scope string, creds Credentials, kept bool) (string, error) {
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" {
		return "", fmt.Errorf("the registry's token service %q is not an https address", params["realm"])
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	if kept {
		req.Header.Set("Authorization", basic(creds))
	}
	res, err := c.http().Do(req)
	if err != nil {
		return "", unreached("the registry's token service", err)
	}
	defer drain(res)
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("%w the login for %s (%s)", ErrRefused, realm.Host, res.Status)
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the registry's token service answered %s", res.Status)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("reading the registry's token: %w", err)
	}
	if body.Token == "" {
		body.Token = body.AccessToken
	}
	if body.Token == "" {
		return "", errors.New("the registry's token service gave no token")
	}
	return body.Token, nil
}

func basic(creds Credentials) string {
	req := http.Request{Header: http.Header{}}
	req.SetBasicAuth(creds.Username, creds.Secret)
	return req.Header.Get("Authorization")
}

// parseChallenge reads a WWW-Authenticate header: its scheme, lowercase, and its
// parameters, as Bearer realm="https://auth.example.org/token",service="registry".
func parseChallenge(header string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(header), " ")
	params := map[string]string{}
	for rest = strings.TrimSpace(rest); rest != ""; {
		name, after, ok := strings.Cut(rest, "=")
		if !ok {
			break
		}
		name = strings.ToLower(strings.TrimSpace(name))
		var value string
		if strings.HasPrefix(after, `"`) {
			end := strings.Index(after[1:], `"`)
			if end < 0 {
				value, after = after[1:], ""
			} else {
				value, after = after[1:end+1], after[end+2:]
			}
		} else {
			value, after, _ = strings.Cut(after, ",")
			after = "," + after
		}
		params[name] = value
		rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(after), ","))
	}
	return strings.ToLower(scheme), params
}

// Check logs in to a registry with the credentials given, before they are kept: a registry
// that asks for a token is asked for one with them, which it refuses for a wrong login.
func (c *Client) Check(ctx context.Context, host string, creds Credentials) error {
	ref := Reference{Host: host}
	res, err := c.send(ctx, http.MethodGet, "https://"+apiHost(host)+"/v2/", "", nil)
	if err != nil {
		return err
	}
	challenge := res.Header.Get("WWW-Authenticate")
	drain(res)
	scheme, params := parseChallenge(challenge)
	switch {
	case res.StatusCode == http.StatusOK:
		// A registry that lets everyone in has nothing to check the login against.
		return nil
	case res.StatusCode != http.StatusUnauthorized:
		return fmt.Errorf("%s does not answer as a registry: %s", host, res.Status)
	case scheme == "bearer":
		_, err := c.token(ctx, params, "", creds, true)
		return err
	case scheme == "basic":
		res, err := c.send(ctx, http.MethodGet, "https://"+apiHost(host)+"/v2/", basic(creds), nil)
		if err != nil {
			return err
		}
		defer drain(res)
		if res.StatusCode != http.StatusOK {
			return answerError(ref, res)
		}
		return nil
	}
	return fmt.Errorf("%s asks for an authorization the server does not know: %q", host, challenge)
}
