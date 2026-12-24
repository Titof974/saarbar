package store

import (
	"regexp"
	"strings"
)

// Branch sources.  A branch entered from the dashboard is checked on a period; one a
// request created is checked when asked, left alone by the scheduler, and dropped once
// retention has taken its checks.  An SBOM subject is checked from the SBOM last uploaded
// for it, on a period as well: it stands for what the server cannot clone, an image or a
// vendor's software.  An image's branch is a tag, or a digest, an image watch follows: it is
// pulled from its registry and scanned on a period, and added or deleted as the registry's
// tags change.  A tag's branch is a git tag a tag watch's rules select: checked on a period
// as a dashboard's branch is, and added or deleted as the repository's tags change.
const (
	SourceDashboard = "dashboard"
	SourceRequest   = "request"
	SourceSBOM      = "sbom"
	SourceImage     = "image"
	SourceTag       = "tag"
	// Monitored is no source but a filter of them: the branches the server watches on
	// its own, every one but a request's.
	Monitored = "monitored"
)

// Monitored reports whether the server watches the branch on its own: checks it on a
// period and matches what it installs against the advisories, the articles and the
// exploitation catalog.
func (b Branch) Monitored() bool { return b.Source != SourceRequest }

// Of reports whether the branch is of a source, or of the branches a filter of them
// selects: the monitored ones, or every one when empty.
func (b Branch) Of(source string) bool {
	switch source {
	case "":
		return true
	case Monitored:
		return b.Monitored()
	}
	return b.Source == source
}

// sourceFilter restricts a query on branches b to a source, or to the monitored ones.
func sourceFilter(source string) (string, []any) {
	switch source {
	case "":
		return "", nil
	case Monitored:
		return " AND b.source <> ?", []any{SourceRequest}
	}
	return " AND b.source = ?", []any{source}
}

// scpLike matches the address form git accepts without a scheme, "git@host:org/repo.git",
// which no URL parser accepts as a URL.
var scpLike = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// NormaliseRepository reduces a git address to the host and the path it names, so that the
// spellings of one repository compare equal: the scheme, any credentials, a trailing slash
// and the `.git` suffix all say nothing about which repository it is.
func NormaliseRepository(address string) string {
	s := strings.TrimSpace(address)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+len("://"):]
	} else if m := scpLike.FindStringSubmatch(s); m != nil {
		s = m[1] + "/" + m[2]
	}
	// Credentials belong to the caller, not to the repository.
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	host, path, ok := strings.Cut(s, "/")
	if !ok {
		return strings.ToLower(s)
	}
	path = strings.Trim(path, "/")
	path = strings.TrimSuffix(path, ".git")
	return strings.ToLower(host) + "/" + path
}
