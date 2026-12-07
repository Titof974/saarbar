package gitaccess

import (
	"net/url"
	"strings"
)

// Links are where a repository's pages sit on its host.  Each is empty when the host has
// no pages the server knows how to build.
type Links struct {
	// Commit is followed by a commit's hash.
	Commit string
	// Branch is followed by a branch's name, escaped as a path.
	Branch string
}

// LinksOf builds the links of a repository at address on a host of kind h.  The pages are
// on the repository's host over HTTPS: an SSH address's user and port belong to SSH, and
// an HTTPS one's port is where the pages are too.
func LinksOf(h Host, address string) Links {
	web := webBase(address)
	if web == "" {
		return Links{}
	}
	switch h {
	case GitHub:
		return Links{Commit: web + "/commit/", Branch: web + "/tree/"}
	case GitLab:
		return Links{Commit: web + "/-/commit/", Branch: web + "/-/tree/"}
	case Gitea, Forgejo:
		return Links{Commit: web + "/commit/", Branch: web + "/src/branch/"}
	}
	return Links{}
}

// webBase is the HTTPS address of a repository's pages, empty for an address that names
// no host and path.
func webBase(address string) string {
	s := strings.TrimSpace(address)
	var host, path string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return ""
		}
		host, path = u.Host, u.Path
		if u.Scheme != "https" && u.Scheme != "http" {
			host = u.Hostname()
		}
	} else if parts := scpForm.FindStringSubmatch(s); parts != nil {
		host, path = parts[2], parts[3]
	} else {
		return ""
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	if host == "" || path == "" {
		return ""
	}
	return "https://" + strings.ToLower(host) + "/" + path
}
