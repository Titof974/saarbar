package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/httpapi"
	"github.com/canarytech-io/saarbar/internal/kernel"
	"github.com/canarytech-io/saarbar/internal/rag"
	"github.com/canarytech-io/saarbar/internal/store"
)

// pollInterval is how often a check still queued or running is read again.
var pollInterval = 5 * time.Second

// Client calls the JSON API of a saarbar server with its main token, or with none for a
// server that asks for none, on its loopback address.
type Client struct {
	URL   string
	Token string
	HTTP  *http.Client
}

// Result is a check and the findings it reports, split into those the checkout's scanner
// configuration does not suppress and those it suppresses.
type Result struct {
	Check    store.Check     `json:"check"`
	Findings []store.Finding `json:"findings"`
	Ignored  []store.Finding `json:"ignored"`
	// Kernels are the kernels installed that the check left out of its scan.
	Kernels []store.Package `json:"kernels_not_scanned,omitempty"`
	// Exploited is how many flaws of the kernel known to be exploited were looked up on them.
	Exploited int `json:"exploited_kernel_flaws_checked,omitempty"`
	// Readings count every flaw of those kernels, read apart from the check.
	Readings []store.KernelReading `json:"kernel_flaws,omitempty"`
	// Modules are the modules of the kernel the findings are in, and how each stands.
	Modules []kernel.FlawModule `json:"kernel_modules,omitempty"`
}

// Inventory is where a package is installed, and the branches that cannot say.
type Inventory struct {
	Usages        []store.Usage `json:"usages"`
	Uninventoried []struct {
		Repository string `json:"repository"`
		Branch     string `json:"branch"`
	} `json:"uninventoried"`
}

// Packages asks where a package is installed across every branch the server holds.
func (c *Client) Packages(ctx context.Context, name, ecosystem string, contains bool, introduced, fixed string) (Inventory, error) {
	q := url.Values{"package": {name}}
	for k, v := range map[string]string{"ecosystem": ecosystem, "introduced": introduced, "fixed": fixed} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if contains {
		q.Set("contains", "true")
	}
	var answer Inventory
	if err := c.get(ctx, "/v1/inventory?"+q.Encode(), &answer); err != nil {
		return Inventory{}, err
	}
	return answer, nil
}

// Advisories is what the advisory watch found, and how it reads the feeds.
type Advisories struct {
	Watch struct {
		Enabled bool   `json:"enabled"`
		Period  string `json:"period,omitempty"`
	} `json:"watch"`
	Feeds   []store.Feed          `json:"feeds"`
	Matches []store.AdvisoryMatch `json:"matches"`
}

// Articles is what the article watch read and matched.
type Articles struct {
	Watch struct {
		Enabled   bool     `json:"enabled"`
		Period    string   `json:"period,omitempty"`
		Sources   []string `json:"sources,omitempty"`
		Extractor string   `json:"extractor,omitempty"`
		Prefilter bool     `json:"prefilter,omitempty"`
	} `json:"watch"`
	Matches  []store.ArticleMatch `json:"matches"`
	Articles []store.Article      `json:"articles"`
}

// Articles returns the article matches, of one repository's branch when one is named.
func (c *Client) Articles(ctx context.Context, repository, branch, since string) (Articles, error) {
	q, err := c.matchQuery(ctx, repository, branch, since)
	if err != nil {
		return Articles{}, err
	}
	var answer Articles
	if err := c.get(ctx, "/v1/articles?"+q.Encode(), &answer); err != nil {
		return Articles{}, err
	}
	return answer, nil
}

// matchQuery names a branch and a time to the endpoints that list matches.
func (c *Client) matchQuery(ctx context.Context, repository, branch, since string) (url.Values, error) {
	q := url.Values{}
	if repository != "" {
		name, _, err := c.resolve(ctx, repository)
		if err != nil {
			return nil, err
		}
		q.Set("repository", name)
		if branch != "" {
			q.Set("branch", branch)
		}
	}
	if since != "" {
		q.Set("since", since)
	}
	return q, nil
}

// Threats is what GET /v1/threats answers.
type Threats struct {
	Threats []store.Threat `json:"threats"`
	Past    bool           `json:"past"`
}

// Threats returns one threat per vulnerability the evidence tells of, of one repository's
// branch when one is named.
func (c *Client) Threats(ctx context.Context, repository, branch string, past bool) (Threats, error) {
	q, err := c.matchQuery(ctx, repository, branch, "")
	if err != nil {
		return Threats{}, err
	}
	if past {
		q.Set("past", "1")
	}
	var answer Threats
	if err := c.get(ctx, "/v1/threats?"+q.Encode(), &answer); err != nil {
		return Threats{}, err
	}
	return answer, nil
}

// Threat returns a threat by any of its names, past threats included, with its evidence,
// its history, its decisions and notes, its alerts and what it was told to whom.
func (c *Client) Threat(ctx context.Context, name string) (httpapi.ThreatDetail, error) {
	var answer httpapi.ThreatDetail
	if err := c.get(ctx, "/v1/threats/"+url.PathEscape(strings.TrimSpace(name)), &answer); err != nil {
		return httpapi.ThreatDetail{}, err
	}
	return answer, nil
}

// Ask has the server answer a question from its evidence, about one threat when one is
// named.
func (c *Client) Ask(ctx context.Context, question, threat string) (rag.Answer, error) {
	status, body, err := c.call(ctx, http.MethodPost, "/v1/ask",
		map[string]string{"question": question, "threat": threat})
	if err != nil {
		return rag.Answer{}, err
	}
	if status != http.StatusOK {
		return rag.Answer{}, apiError(status, body)
	}
	var answer rag.Answer
	if err := json.Unmarshal(body, &answer); err != nil {
		return rag.Answer{}, err
	}
	// The prompt is the evidence again, as the server's model read it.
	answer.Prompt = ""
	return answer, nil
}

// Alerts is what GET /v1/alerts answers.
type Alerts struct {
	Alerts []store.Alert `json:"alerts"`
}

// Alerts returns the alerts, of one repository's branch when one is named, in the states
// given as a comma-separated list, or in any.
func (c *Client) Alerts(ctx context.Context, repository, branch, state string) (Alerts, error) {
	q, err := c.matchQuery(ctx, repository, branch, "")
	if err != nil {
		return Alerts{}, err
	}
	if state != "" {
		q.Set("state", state)
	}
	var answer Alerts
	if err := c.get(ctx, "/v1/alerts?"+q.Encode(), &answer); err != nil {
		return Alerts{}, err
	}
	return answer, nil
}

// Advisories returns the advisories the watch matched, of one repository's branch when one
// is named.
func (c *Client) Advisories(ctx context.Context, repository, branch, since string) (Advisories, error) {
	q, err := c.matchQuery(ctx, repository, branch, since)
	if err != nil {
		return Advisories{}, err
	}
	var answer Advisories
	if err := c.get(ctx, "/v1/advisories?"+q.Encode(), &answer); err != nil {
		return Advisories{}, err
	}
	return answer, nil
}

// call sends a request and returns the status and the body.  A status other than 2xx is
// not an error here: some carry a body the caller reads.
func (c *Client) call(ctx context.Context, method, path string, in any) (int, []byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, body)
	if err != nil {
		return 0, nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	return res.StatusCode, out, err
}

// get sends a GET and decodes a 200 answer into out.
func (c *Client) get(ctx context.Context, path string, out any) error {
	status, body, err := c.call(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return apiError(status, body)
	}
	return json.Unmarshal(body, out)
}

// apiError reports a refused request with the body the server gave, which lists the
// branches of a repository when the one asked for is unknown or ambiguous.
func apiError(status int, body []byte) error {
	return fmt.Errorf("saarbar answered %d %s: %s",
		status, http.StatusText(status), bytes.TrimSpace(body))
}

// resolve returns the saarbar name and the clone address of a repository given by either.
func (c *Client) resolve(ctx context.Context, repository string) (name, address string, err error) {
	var answer struct {
		Branches []store.Summary `json:"branches"`
	}
	if err := c.get(ctx, "/v1/vulns", &answer); err != nil {
		return "", "", err
	}
	want := store.NormaliseRepository(repository)
	for _, s := range answer.Branches {
		b := s.Branch
		// An SBOM subject has no address, which no blank name should match.
		if b.Repository == repository || (want != "" && store.NormaliseRepository(b.RepoURL) == want) {
			return b.Repository, b.RepoURL, nil
		}
	}
	return "", "", fmt.Errorf("saarbar has no repository called or at %s", repository)
}

func checkPath(name, branch, id string) string {
	return "/v1/vulns/" + url.PathEscape(name) + "/" + url.PathEscape(branch) + "/checks/" + id
}

// result reads a check, "latest" or an id, and splits its findings on their suppression.
func (c *Client) result(ctx context.Context, name, branch, id string) (Result, error) {
	var r Result
	if err := c.get(ctx, checkPath(name, branch, id), &r); err != nil {
		return Result{}, err
	}
	findings, ignored := []store.Finding{}, []store.Finding{}
	for _, f := range r.Findings {
		if f.Ignored {
			ignored = append(ignored, f)
		} else {
			findings = append(findings, f)
		}
	}
	r.Findings, r.Ignored = findings, ignored
	return r, nil
}

// Findings returns the latest check of a branch.
func (c *Client) Findings(ctx context.Context, repository, branch string) (Result, error) {
	name, _, err := c.resolve(ctx, repository)
	if err != nil {
		return Result{}, err
	}
	return c.result(ctx, name, branch, "latest")
}

// Check has the server check a branch at a commit, waits for the check to finish and
// returns it.  When the branch is busy with another check, that one is waited for and the
// request made again, since it may be of another commit.
func (c *Client) Check(ctx context.Context, repository, branch, commit, pullRequest string) (Result, error) {
	name, address, err := c.resolve(ctx, repository)
	if err != nil {
		return Result{}, err
	}
	request := map[string]string{"repository": address, "branch": branch, "commit": commit}
	if pullRequest != "" {
		request["pull_request_url"] = pullRequest
	}
	for {
		status, body, err := c.call(ctx, http.MethodPost, "/v1/checks", request)
		if err != nil {
			return Result{}, err
		}
		var answer struct {
			Check   store.Check `json:"check"`
			CheckID int64       `json:"check_id"`
		}
		if status == http.StatusOK || status == http.StatusAccepted || status == http.StatusConflict {
			if err := json.Unmarshal(body, &answer); err != nil {
				return Result{}, err
			}
		}
		switch status {
		case http.StatusOK:
			return c.result(ctx, name, branch, strconv.FormatInt(answer.Check.ID, 10))
		case http.StatusAccepted:
			return c.wait(ctx, name, branch, answer.CheckID)
		case http.StatusConflict:
			if answer.CheckID == 0 {
				return Result{}, apiError(status, body)
			}
			if _, err := c.wait(ctx, name, branch, answer.CheckID); err != nil {
				return Result{}, err
			}
		default:
			return Result{}, apiError(status, body)
		}
	}
}

// wait reads a check until it is neither queued nor running.
func (c *Client) wait(ctx context.Context, name, branch string, id int64) (Result, error) {
	for {
		r, err := c.result(ctx, name, branch, strconv.FormatInt(id, 10))
		if err != nil {
			return Result{}, err
		}
		if r.Check.Status != store.StatusQueued && r.Check.Status != store.StatusRunning {
			return r, nil
		}
		select {
		case <-ctx.Done():
			return Result{}, errors.Join(
				fmt.Errorf("check %d is still %s", id, r.Check.Status), ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}
