// Package dependencytrack connects an OWASP Dependency-Track: each project version it
// holds becomes an SBOM subject of the server, checked from the CycloneDX BOM Dependency-
// Track gives; its analysts' audit decisions become an OpenVEX document beside it, trusted
// as vex.issuers says; and its own findings are kept, correlated with the server's threats
// by their identifiers.  It only reads.
package dependencytrack

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/canarytech-io/saarbar/internal/fetch"
)

// Project is a project version Dependency-Track holds.
type Project struct {
	UUID    string `json:"uuid"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Active  *bool  `json:"active"`
	Tags    []struct {
		Name string `json:"name"`
	} `json:"tags"`
	LastBOMImport int64 `json:"lastBomImport"`
}

// Finding is a vulnerability Dependency-Track finds in a component of a project, with
// its analysis.
type Finding struct {
	Component struct {
		Name    string `json:"name"`
		Group   string `json:"group"`
		Version string `json:"version"`
		Purl    string `json:"purl"`
	} `json:"component"`
	Vulnerability struct {
		VulnID   string           `json:"vulnId"`
		Source   string           `json:"source"`
		Severity string           `json:"severity"`
		Aliases  []map[string]any `json:"aliases"`
	} `json:"vulnerability"`
	Analysis struct {
		State      string `json:"state"`
		Suppressed bool   `json:"isSuppressed"`
	} `json:"analysis"`
}

// Names are every identifier the finding gives its vulnerability: its own first, then its
// aliases, sorted, so that the same finding always gives the same names in the same order.
func (f Finding) Names() []string {
	var aliases []string
	for _, alias := range f.Vulnerability.Aliases {
		for _, v := range alias {
			if s, ok := v.(string); ok && s != "" && s != f.Vulnerability.VulnID {
				aliases = append(aliases, s)
			}
		}
	}
	slices.Sort(aliases)
	return append([]string{f.Vulnerability.VulnID}, slices.Compact(aliases)...)
}

// API is what the connector reads of a Dependency-Track, whichever version serves it.
type API interface {
	Projects(ctx context.Context) ([]Project, error)
	BOM(ctx context.Context, project string) ([]byte, error)
	Findings(ctx context.Context, project string) ([]Finding, error)
}

// Client talks to a Dependency-Track with an API key.  Its requests are only GETs, retried
// a bounded number of times on a failure of the network or of the server.
type Client struct {
	URL    string // up to the host, without /api
	Key    string
	HTTP   *http.Client
	Tries  int
	Pause  time.Duration
	limits int64 // the size an answer may have
}

// NewClient returns a client of the Dependency-Track at a URL.
func NewClient(base, key string) *Client {
	return &Client{URL: strings.TrimRight(base, "/"), Key: key, HTTP: &http.Client{Timeout: 60 * time.Second},
		Tries: 3, Pause: 2 * time.Second, limits: 64 << 20}
}

// errStatus is an answer that is not a success.
type errStatus struct{ code int }

func (e errStatus) Error() string {
	return fmt.Sprintf("answered %d %s", e.code, http.StatusText(e.code))
}

// get reads a path as a type, giving its body and headers.  A 5xx or a failure of the
// network is retried; a 4xx is not: asking again would get the same answer.
func (c *Client) get(ctx context.Context, path string, query url.Values, authenticated bool, accept string) ([]byte, http.Header, error) {
	u := c.URL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var last error
	for try := 0; try < max(c.Tries, 1); try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(c.Pause * time.Duration(try)):
			}
		}
		header := http.Header{"Accept": {accept}}
		if authenticated {
			header["X-Api-Key"] = []string{c.Key}
		}
		res, err := fetch.Get(ctx, c.HTTP, u, header)
		if err != nil {
			// The URL is the configuration's, but kept out of the logs all the same.
			last = fmt.Errorf("GET %s: %w", path, fetch.WithoutAddress(err))
			continue
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, c.limits))
		res.Body.Close()
		switch {
		case err != nil:
			last = fmt.Errorf("GET %s: %w", path, err)
			continue
		case res.StatusCode >= 500:
			last = fmt.Errorf("GET %s: %w", path, errStatus{res.StatusCode})
			continue
		case res.StatusCode >= 300:
			return nil, nil, fmt.Errorf("GET %s: %w", path, errStatus{res.StatusCode})
		}
		return body, res.Header, nil
	}
	return nil, nil, last
}

// Version is the version the Dependency-Track says it is.
func (c *Client) Version(ctx context.Context) (string, error) {
	body, _, err := c.get(ctx, "/api/version", nil, false, jsonType)
	if err != nil {
		return "", err
	}
	var v struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Version == "" {
		return "", fmt.Errorf("/api/version says no version")
	}
	return v.Version, nil
}

// Adapter is the API of the version a Dependency-Track is, or an error for a version the
// connector does not know.  4.x and 5.x serve the same REST API v1.
func (c *Client) Adapter(version string) (API, error) {
	major, _, _ := strings.Cut(version, ".")
	switch major {
	case "4", "5":
		return v1{c}, nil
	}
	return nil, fmt.Errorf("Dependency-Track %s: no adapter for this version (4.x and 5.x are known)", version)
}

// v1 is the REST API v1, of Dependency-Track 4.x and 5.x.
type v1 struct{ c *Client }

const pageSize = 100

const jsonType = "application/json"

func (a v1) Projects(ctx context.Context) ([]Project, error) {
	var all []Project
	for page := 1; ; page++ {
		body, header, err := a.c.get(ctx, "/api/v1/project", url.Values{"pageSize": {strconv.Itoa(pageSize)},
			"pageNumber": {strconv.Itoa(page)}, "excludeInactive": {"true"}}, true, jsonType)
		if err != nil {
			return nil, err
		}
		var got []Project
		if err := json.Unmarshal(body, &got); err != nil {
			return nil, fmt.Errorf("the projects: %w", err)
		}
		all = append(all, got...)
		total, err := strconv.Atoi(header.Get("X-Total-Count"))
		if len(got) < pageSize || (err == nil && len(all) >= total) || page >= 1000 {
			return all, nil
		}
	}
}

func (a v1) BOM(ctx context.Context, project string) ([]byte, error) {
	// The export answers 406 to application/json: it serves CycloneDX's own type.
	body, _, err := a.c.get(ctx, "/api/v1/bom/cyclonedx/project/"+url.PathEscape(project),
		url.Values{"format": {"json"}, "variant": {"inventory"}}, true, "application/vnd.cyclonedx+json")
	return body, err
}

func (a v1) Findings(ctx context.Context, project string) ([]Finding, error) {
	body, _, err := a.c.get(ctx, "/api/v1/finding/project/"+url.PathEscape(project), url.Values{"suppressed": {"true"}}, true, jsonType)
	if err != nil {
		return nil, err
	}
	var fs []Finding
	if err := json.Unmarshal(body, &fs); err != nil {
		return nil, fmt.Errorf("the findings: %w", err)
	}
	return fs, nil
}
