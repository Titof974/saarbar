package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/canarytech-io/saarbar/internal/store"
	"github.com/canarytech-io/saarbar/internal/webhooks"
)

// put replaces the addresses a branch notifies, with the body given.
func put(t *testing.T, ts *httptest.Server, path, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest("PUT", ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var decoded map[string]any
	if err := json.NewDecoder(res.Body).Decode(&decoded); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	return res, decoded
}

func addressesOf(body map[string]any) []string {
	out := []string{}
	for _, a := range body["notify"].([]any) {
		out = append(out, a.(string))
	}
	return out
}

func TestSetTheAddressesABranchNotifies(t *testing.T) {
	ts, _, _ := setup(t)
	const path = "/v1/vulns/multi/dev/notify"

	_, body := do(t, ts, "GET", path)
	if got := addressesOf(body); len(got) != 0 {
		t.Errorf("addresses of a new branch = %v, want none", got)
	}

	// The addresses are normalised, and given twice they count once.
	res, body := put(t, ts, path, `{"notify":["  Sec@Acme.Example.org ","oncall@acme.example.org","","sec@acme.example.org"]}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("setting = %d: %v", res.StatusCode, body)
	}
	if got, want := addressesOf(body), []string{"oncall@acme.example.org", "sec@acme.example.org"}; !slices.Equal(got, want) {
		t.Errorf("addresses = %v, want %v", got, want)
	}

	// An address left out is removed.
	_, body = put(t, ts, path, `{"notify":["sec@acme.example.org"]}`)
	if got, want := addressesOf(body), []string{"sec@acme.example.org"}; !slices.Equal(got, want) {
		t.Errorf("addresses after removing = %v, want %v", got, want)
	}
	_, body = do(t, ts, "GET", path)
	if got, want := addressesOf(body), []string{"sec@acme.example.org"}; !slices.Equal(got, want) {
		t.Errorf("addresses read back = %v, want %v", got, want)
	}

	// An entry that is not a bare address refuses the whole request.
	for _, a := range []string{`"not an address"`, `"Sec <sec@acme.example.org>"`} {
		if res, _ := put(t, ts, path, `{"notify":["oncall@acme.example.org",`+a+`]}`); res.StatusCode != http.StatusBadRequest {
			t.Errorf("notify %s = %d, want 400", a, res.StatusCode)
		}
	}
	_, body = do(t, ts, "GET", path)
	if got, want := addressesOf(body), []string{"sec@acme.example.org"}; !slices.Equal(got, want) {
		t.Errorf("addresses after a refused request = %v, want %v", got, want)
	}

	if res, _ := do(t, ts, "GET", "/v1/vulns/multi/nope/notify"); res.StatusCode != http.StatusNotFound {
		t.Errorf("addresses of an unknown branch = %d, want 404", res.StatusCode)
	}
}

const (
	chatKey   = "test-key-not-a-real-chat-key"
	chatToken = "Xy9z_Ab-cD0eF1gH2iJ3kL4mN5oP6qR7sT8uV9wX0yZ%3D"
	webhookA  = "https://chat.googleapis.com/v1/spaces/AAAA/messages?key=" + chatKey + "&token=" + chatToken
)

// call sends a request with a JSON body and returns the decoded answer and its raw text.
func call(t *testing.T, ts *httptest.Server, method, path, body string) (*http.Response, map[string]any, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("%s %s: %s", method, path, raw)
	}
	return res, decoded, string(raw)
}

func webhooksOf(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	for _, w := range body["google_chat"].([]any) {
		out = append(out, w.(map[string]any))
	}
	return out
}

func TestTheWebhooksOfABranch(t *testing.T) {
	ts, s, _ := setup(t)
	const path = "/v1/vulns/multi/dev/notify"
	tokenGiven := func(raw string) bool {
		return strings.Contains(raw, chatKey) || strings.Contains(raw, "Xy9z")
	}

	_, body, _ := call(t, ts, "GET", path, "")
	if got := webhooksOf(t, body); len(got) != 0 {
		t.Errorf("webhooks of a new branch = %v", got)
	}

	// The URL is normalised, the answer gives its label and never its key or token, and
	// the same webhook entered again counts once.
	entered := ` HTTPS://Chat.GoogleApis.com/v1/spaces/AAAA/messages?token=` + chatToken + `&key=` + chatKey + ` `
	for range 2 {
		res, body, raw := call(t, ts, "POST", path+"/google_chat", `{"url":"`+entered+`"}`)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("adding = %d: %s", res.StatusCode, raw)
		}
		if tokenGiven(raw) {
			t.Errorf("the answer gives the webhook: %s", raw)
		}
		if got := webhooksOf(t, body); len(got) != 1 || got[0]["label"] != "space AAAA · …0yZ=" {
			t.Errorf("webhooks = %v", got)
		}
	}
	dev := mustBranch(t, s, "multi", "dev")
	targets, _ := s.Targets(dev.ID)
	if len(targets) != 1 || targets[0].Address != webhookA {
		t.Fatalf("stored = %v, want the canonical URL", targets)
	}

	// A URL that is not a webhook is refused without being quoted.
	res, _, raw := call(t, ts, "POST", path+"/google_chat",
		`{"url":"https://chat.googleapis.com.evil.example/v1/spaces/AAAA/messages?key=`+chatKey+`&token=t"}`)
	if res.StatusCode != http.StatusBadRequest || tokenGiven(raw) || strings.Contains(raw, "evil") {
		t.Errorf("another host = %d: %s", res.StatusCode, raw)
	}
	if res, _, _ := call(t, ts, "POST", path+"/google_chat", `{"url":"  "}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("no URL = %d, want 400", res.StatusCode)
	}

	// A webhook is removed through its own branch only, and an e-mail target is not a
	// webhook.
	id := fmt.Sprint(targets[0].ID)
	if res, _, _ := call(t, ts, "DELETE", "/v1/vulns/multi/main/notify/google_chat/"+id, ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("removing through another branch = %d, want 404", res.StatusCode)
	}
	if _, err := s.AddTarget(dev.ID, store.MediumEmail, "a@example.org"); err != nil {
		t.Fatal(err)
	}
	all, _ := s.Targets(dev.ID)
	for _, target := range all {
		if target.Medium == store.MediumEmail {
			path := path + "/google_chat/" + fmt.Sprint(target.ID)
			if res, _, _ := call(t, ts, "DELETE", path, ""); res.StatusCode != http.StatusNotFound {
				t.Errorf("removing an e-mail target as a webhook = %d, want 404", res.StatusCode)
			}
		}
	}
	res, body, _ = call(t, ts, "DELETE", path+"/google_chat/"+id, "")
	if res.StatusCode != http.StatusOK || len(webhooksOf(t, body)) != 0 {
		t.Errorf("removing = %d, %v", res.StatusCode, body)
	}
	if got := addressesOf(body); !slices.Equal(got, []string{"a@example.org"}) {
		t.Errorf("addresses after removing the webhook = %v", got)
	}
}

func TestJSONWebhookTargets(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	seed(t, s, "acme-api", "https://git.example.org/acme/api", "main")
	srv := &Server{Store: s, Token: token, Webhooks: &webhooks.Keeper{Store: s, Hosts: []string{"hooks.example.org"}}, DefaultPeriod: time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	const path = "/v1/vulns/acme-api/main/notify"

	res, body, raw := call(t, ts, "POST", path+"/webhook", `{"url": "https://hooks.example.org/in/abc?token=s3cret"}`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", res.StatusCode, raw)
	}
	hooks := body["webhooks"].([]any)
	if len(hooks) != 1 || strings.Contains(raw, "s3cret") || body["webhook_hosts"].([]any)[0] != "hooks.example.org" {
		t.Errorf("answer = %s", raw)
	}
	if res, _, raw := call(t, ts, "POST", path+"/webhook", `{"url": "https://169.254.169.254/latest"}`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("a host not allowed = %d: %s", res.StatusCode, raw)
	}
	id := int(hooks[0].(map[string]any)["id"].(float64))
	if res, _, _ := call(t, ts, "DELETE", fmt.Sprintf("%s/google_chat/%d", path, id), ""); res.StatusCode != http.StatusNotFound {
		t.Errorf("a webhook removed as a Chat space = %d", res.StatusCode)
	}
	res, body, _ = call(t, ts, "DELETE", fmt.Sprintf("%s/webhook/%d", path, id), "")
	if res.StatusCode != http.StatusOK || len(body["webhooks"].([]any)) != 0 {
		t.Errorf("removed = %d %v", res.StatusCode, body)
	}
}
