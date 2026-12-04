package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client answers from the GitHub REST API.
type Client struct {
	Org string
	// Token authenticates the requests.  Unset, only what the organization publishes is
	// listed.
	Token string
	// BaseURL is the API root, the public one unless a test points it elsewhere.
	BaseURL string
}

func (c Client) Name() string { return c.Org }

func (c Client) Authenticated() bool { return c.Token != "" }

// apiVersion is the REST API version the requests ask for, as GitHub spells it.
const apiVersion = "2022-11-28"

// pageSize is the largest page the API serves.
const pageSize = 100

// api reads with a deadline of its own: a request handler waiting on the dashboard has
// none, and a connection that never answers would hold it open.
var api = &http.Client{Timeout: 15 * time.Second}

func (c Client) Repositories(ctx context.Context) ([]Repository, error) {
	repositories := []Repository{}
	for page := 1; ; page++ {
		var body []struct {
			Name     string `json:"name"`
			CloneURL string `json:"clone_url"`
			Archived bool   `json:"archived"`
			Fork     bool   `json:"fork"`
		}
		path := fmt.Sprintf("orgs/%s/repos?type=all&sort=full_name&per_page=%d&page=%d",
			url.PathEscape(c.Org), pageSize, page)
		if err := c.get(ctx, path, &body); err != nil {
			return nil, err
		}
		for _, r := range body {
			// An archived repository takes no fix, and a fork's vulnerabilities are
			// upstream's, so neither is offered.
			if r.Archived || r.Fork {
				continue
			}
			// The HTTPS address, which the token that lists a private repository
			// also clones.
			repositories = append(repositories, Repository{Name: r.Name, URL: r.CloneURL})
		}
		if len(body) < pageSize {
			return repositories, nil
		}
	}
}

func (c Client) Branches(ctx context.Context, repository string) ([]string, error) {
	branches := []string{}
	for page := 1; ; page++ {
		var body []struct {
			Name string `json:"name"`
		}
		path := fmt.Sprintf("repos/%s/%s/branches?per_page=%d&page=%d",
			url.PathEscape(c.Org), url.PathEscape(repository), pageSize, page)
		if err := c.get(ctx, path, &body); err != nil {
			return nil, err
		}
		for _, b := range body {
			branches = append(branches, b.Name)
		}
		if len(body) < pageSize {
			return branches, nil
		}
	}
}

func (c Client) get(ctx context.Context, path string, into any) error {
	base := c.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := api.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s: %s", path, resp.Status, apiMessage(resp.Body))
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

// apiMessage is what the API says went wrong, or the body itself where it says it in some
// other shape.  It is read bounded: an error page is no reason to hold a large body.
func apiMessage(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		return err.Error()
	}
	var answer struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &answer) == nil && answer.Message != "" {
		return answer.Message
	}
	return strings.TrimSpace(string(raw))
}
