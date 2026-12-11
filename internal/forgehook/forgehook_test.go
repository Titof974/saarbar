package forgehook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
)

const secret = "example-secret-of-thirty-two-chars"

func hexMAC(key string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestVerify(t *testing.T) {
	body := []byte(`{"ref":"refs/heads/main"}`)
	good, bad := hexMAC(secret, body), hexMAC("another secret", body)
	cases := []struct {
		name, forge string
		header      http.Header
		ok          bool
	}{
		{"GitHub signed", GitHub, http.Header{"X-Hub-Signature-256": {"sha256=" + good}}, true},
		{"GitHub signed with another secret", GitHub, http.Header{"X-Hub-Signature-256": {"sha256=" + bad}}, false},
		{"GitHub without its prefix", GitHub, http.Header{"X-Hub-Signature-256": {good}}, false},
		{"GitHub unsigned", GitHub, http.Header{}, false},
		{"GitHub signed with SHA-1 only", GitHub, http.Header{"X-Hub-Signature": {"sha1=00"}}, false},
		{"GitLab with its token", GitLab, http.Header{"X-Gitlab-Token": {secret}}, true},
		{"GitLab with another", GitLab, http.Header{"X-Gitlab-Token": {"guess"}}, false},
		{"GitLab with none", GitLab, http.Header{}, false},
		{"Gitea signed", Gitea, http.Header{"X-Gitea-Signature": {good}}, true},
		{"Forgejo signed", Gitea, http.Header{"X-Forgejo-Signature": {good}}, true},
		{"Gitea signed with another secret", Gitea, http.Header{"X-Gitea-Signature": {bad}}, false},
		{"Gitea with no hex", Gitea, http.Header{"X-Gitea-Signature": {"not hex"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Verify(c.forge, secret, c.header, body)
			if (err == nil) != c.ok {
				t.Errorf("Verify = %v, want ok %v", err, c.ok)
			}
			if err != nil && !errors.Is(err, ErrSignature) {
				t.Errorf("Verify = %v, want ErrSignature", err)
			}
		})
	}
	// A body changed after signing is refused.
	header := http.Header{"X-Hub-Signature-256": {"sha256=" + good}}
	if err := Verify(GitHub, secret, header, []byte(`{"ref":"refs/heads/evil"}`)); err == nil {
		t.Error("a changed body was let in")
	}
	// No secret, nothing is let in, even a delivery signed with the empty one.
	if err := Verify(GitHub, "", http.Header{"X-Hub-Signature-256": {"sha256=" + hexMAC("", body)}}, body); err == nil {
		t.Error("an empty secret let a delivery in")
	}
	if err := Verify("bitbucket", secret, http.Header{}, body); err == nil {
		t.Error("an unknown forge was let in")
	}
}

const (
	sha  = "7a2142614650091e8820497184e56b994bdfeb29"
	zero = "0000000000000000000000000000000000000000"
)

func TestParse(t *testing.T) {
	cases := []struct {
		name, forge, event, body string
		want                     Event
	}{
		{"GitHub ping", GitHub, "ping", `{"zen":"Keep it simple."}`, Event{Kind: Ping, Name: "ping"}},
		{"GitHub push", GitHub, "push", `{"ref":"refs/heads/feature/x","after":"` + sha + `","repository":
			{"clone_url":"https://github.com/acme/widgets.git","ssh_url":"git@github.com:acme/widgets.git","html_url":"https://github.com/acme/widgets"}}`,
			Event{Kind: Push, Name: "push", Branch: "feature/x", Commit: sha, Addresses: []string{
				"https://github.com/acme/widgets.git", "git@github.com:acme/widgets.git", "https://github.com/acme/widgets"}}},
		{"GitHub tag", GitHub, "push", `{"ref":"refs/tags/v1","after":"` + sha + `"}`,
			Event{Kind: Other, Name: "push", Commit: sha, Ignored: "the push is to refs/tags/v1, which is no branch"}},
		{"GitHub branch deleted", GitHub, "push", `{"ref":"refs/heads/old","after":"` + zero + `","deleted":true}`,
			Event{Kind: Other, Name: "push", Commit: zero, Ignored: "the push deleted the branch old"}},
		{"GitHub pull request", GitHub, "pull_request", `{"action":"synchronize","pull_request":{
			"html_url":"https://github.com/acme/widgets/pull/3","head":{"ref":"fix","sha":"` + sha + `","repo":{"id":9}},
			"base":{"repo":{"id":9}}},"repository":{"clone_url":"https://github.com/acme/widgets.git"}}`,
			Event{Kind: PullRequest, Name: "pull_request", Branch: "fix", Commit: sha,
				Page: "https://github.com/acme/widgets/pull/3", Addresses: []string{"https://github.com/acme/widgets.git"}}},
		{"GitHub pull request from a fork", GitHub, "pull_request", `{"action":"opened","pull_request":{
			"head":{"ref":"fix","sha":"` + sha + `","repo":{"id":8}},"base":{"repo":{"id":9}}}}`,
			Event{Kind: Other, Name: "pull_request", Branch: "fix", Commit: sha, Ignored: "the pull request comes from a fork"}},
		{"GitHub pull request from a deleted fork", GitHub, "pull_request", `{"action":"opened","pull_request":{
			"head":{"ref":"fix","sha":"` + sha + `","repo":null},"base":{"repo":{"id":9}}}}`,
			Event{Kind: Other, Name: "pull_request", Branch: "fix", Commit: sha, Ignored: "the pull request comes from a fork"}},
		{"GitHub pull request labelled", GitHub, "pull_request", `{"action":"labeled","pull_request":{
			"head":{"ref":"fix","sha":"` + sha + `","repo":{"id":9}},"base":{"repo":{"id":9}}}}`,
			Event{Kind: Other, Name: "pull_request", Branch: "fix", Commit: sha, Ignored: "a pull request labeled brings no commit to check"}},
		{"GitHub issue", GitHub, "issues", `{}`, Event{Kind: Other, Name: "issues", Ignored: "the server does not act on issues events"}},
		{"no event at all", GitHub, "", `{}`, Event{Kind: Other, Ignored: "the delivery names no event"}},
		{"GitLab push", GitLab, "Push Hook", `{"object_kind":"push","ref":"refs/heads/main","after":"` + sha + `",
			"project":{"git_http_url":"https://gitlab.example.org/acme/widgets.git","git_ssh_url":"git@gitlab.example.org:acme/widgets.git","web_url":""}}`,
			Event{Kind: Push, Name: "Push Hook", Branch: "main", Commit: sha, Addresses: []string{
				"https://gitlab.example.org/acme/widgets.git", "git@gitlab.example.org:acme/widgets.git"}}},
		{"GitLab branch deleted", GitLab, "Push Hook", `{"ref":"refs/heads/old","after":"` + zero + `"}`,
			Event{Kind: Other, Name: "Push Hook", Commit: zero, Ignored: "the push deleted the branch old"}},
		{"GitLab merge request with commits", GitLab, "Merge Request Hook", `{"project":{"git_http_url":"https://gitlab.example.org/acme/widgets.git"},
			"object_attributes":{"action":"update","oldrev":"` + zero[:39] + `1","source_branch":"fix","source_project_id":4,"target_project_id":4,
			"url":"https://gitlab.example.org/acme/widgets/-/merge_requests/2","last_commit":{"id":"` + sha + `"}}}`,
			Event{Kind: PullRequest, Name: "Merge Request Hook", Branch: "fix", Commit: sha,
				Page: "https://gitlab.example.org/acme/widgets/-/merge_requests/2", Addresses: []string{"https://gitlab.example.org/acme/widgets.git"}}},
		{"GitLab merge request retitled", GitLab, "Merge Request Hook", `{"object_attributes":{"action":"update",
			"source_branch":"fix","source_project_id":4,"target_project_id":4,"last_commit":{"id":"` + sha + `"}}}`,
			Event{Kind: Other, Name: "Merge Request Hook", Branch: "fix", Commit: sha, Ignored: "a merge request update brings no commit to check"}},
		{"GitLab merge request from a fork", GitLab, "Merge Request Hook", `{"object_attributes":{"action":"open",
			"source_branch":"fix","source_project_id":5,"target_project_id":4,"last_commit":{"id":"` + sha + `"}}}`,
			Event{Kind: Other, Name: "Merge Request Hook", Branch: "fix", Commit: sha, Ignored: "the merge request comes from a fork"}},
		{"Gitea push", Gitea, "push", `{"ref":"refs/heads/main","after":"` + sha + `","repository":{"clone_url":"https://gitea.example.org/acme/widgets.git"}}`,
			Event{Kind: Push, Name: "push", Branch: "main", Commit: sha, Addresses: []string{"https://gitea.example.org/acme/widgets.git"}}},
		{"Gitea pull request", Gitea, "pull_request", `{"action":"synchronized","pull_request":{"html_url":"https://gitea.example.org/acme/widgets/pulls/1",
			"head":{"ref":"fix","sha":"` + sha + `","repo_id":3},"base":{"repo_id":3}},"repository":{"clone_url":"https://gitea.example.org/acme/widgets.git"}}`,
			Event{Kind: PullRequest, Name: "pull_request", Branch: "fix", Commit: sha,
				Page: "https://gitea.example.org/acme/widgets/pulls/1", Addresses: []string{"https://gitea.example.org/acme/widgets.git"}}},
		{"Gitea pull request closed", Gitea, "pull_request", `{"action":"closed","pull_request":{"head":{"ref":"fix","sha":"` + sha + `","repo_id":3},"base":{"repo_id":3}}}`,
			Event{Kind: Other, Name: "pull_request", Branch: "fix", Commit: sha, Ignored: "a pull request closed brings no commit to check"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			header := http.Header{"X-Github-Event": {c.event}, "X-Gitlab-Event": {c.event}, "X-Gitea-Event": {c.event}}
			got, err := Parse(c.forge, header, []byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			if got.Kind != c.want.Kind || got.Name != c.want.Name || got.Branch != c.want.Branch ||
				got.Commit != c.want.Commit || got.Page != c.want.Page || got.Ignored != c.want.Ignored ||
				len(got.Addresses) != len(c.want.Addresses) {
				t.Fatalf("Parse =\n %+v, want\n %+v", got, c.want)
			}
			for i := range got.Addresses {
				if got.Addresses[i] != c.want.Addresses[i] {
					t.Errorf("addresses = %v, want %v", got.Addresses, c.want.Addresses)
				}
			}
		})
	}
}

func TestParseRefusesWhatIsNotJSON(t *testing.T) {
	for _, forge := range Forges {
		for _, event := range []string{"push", "pull_request", "Push Hook", "Merge Request Hook"} {
			header := http.Header{"X-Github-Event": {event}, "X-Gitlab-Event": {event}, "X-Forgejo-Event": {event}}
			got, err := Parse(forge, header, []byte(`not json`))
			if err == nil && got.Kind != Other {
				t.Errorf("%s %s read %+v from no JSON", forge, event, got)
			}
		}
	}
	if _, err := Parse("bitbucket", http.Header{}, []byte(`{}`)); err == nil {
		t.Error("an unknown forge was read")
	}
}

func TestEventOf(t *testing.T) {
	if EventOf(Push) != EventPush || EventOf(PullRequest) != EventPullRequest || EventOf(Ping) != "" || EventOf(Other) != "" {
		t.Error("EventOf names the wrong events")
	}
}
